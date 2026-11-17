// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

// the vendor answered something other than 200. distinct from a transport
// error only so the handler need not care which it was.
var errvendor = errors.New("weather vendor unavailable")

// weather lookups for activities/weatherconditions, fetched from open-meteo on
// the client's behalf.
//
// the point of the indirection is what the vendor sees. the coordinates are
// already coarsened by the client (~1 km, whole hour), but a direct call still
// hands open-meteo the user's ip address on every finished activity — an
// approximate home location, a training schedule, and a device to attach both
// to. proxied, the vendor sees this server and nothing else.
//
// that only holds if this server is not itself the leak, so:
//
//   - nothing here logs, stores or derives anything from a coordinate. the
//     cache is keyed by one and holds only the vendor's answer, in memory,
//     unattributed to any user.
//   - the request is authenticated but the useruuid is used for rate limiting
//     alone; it is never put next to the position.
//   - coordinates are re-coarsened server-side. a client that forgets to (an
//     old build, a third-party one) does not get to hand the vendor precision
//     the protocol says it never sends.
//
// there is deliberately no fallback to a direct client-side call when this
// endpoint is down. failing closed costs a weather chip; failing open would
// quietly restore the exposure the endpoint exists to remove.
const (
	// ~1.1 km at the equator. must match OpenMeteoWeather.COORD_DECIMALS on
	// the clients, or a proxied and a direct reading would cache separately.
	weathercoorddecimals = 2

	// past this age the forecast endpoint no longer carries history and
	// answers 400; the archive trails real time by a few days. 60 sits inside
	// both margins. mirrors the same constant on the clients.
	weatherarchiveafterdays = 60

	// half a step either side of the hour asked for
	weathermaxdriftseconds = 5400

	weathercachettl     = 6 * time.Hour
	weathercachemax     = 5000
	weathervendortimout = 8 * time.Second
)

type weatherproxy struct {
	client *http.Client
	// fields rather than consts so tests can point the vendor calls at a
	// stand-in, the way the pusher does with its fcm endpoint
	forecast string
	archive  string

	mu    sync.Mutex
	cache map[string]weatherentry
}

type weatherentry struct {
	body   []byte
	stored time.Time
}

// the normalized reading, and the exact json the clients store in
// activities.weatherconditions — identical whichever route produced it, so a
// vault never records which way the lookup went. pointers because 0 is a real
// humidity, a real wind bearing and a real wmo code (clear sky); omitempty on
// a value type would erase all three.
type weatherreading struct {
	TempC      float64  `json:"tempc"`
	FeelsC     *float64 `json:"feelsc,omitempty"`
	Humidity   *int     `json:"humidity,omitempty"`
	WindMps    *float64 `json:"windmps,omitempty"`
	WindDeg    *int     `json:"winddeg,omitempty"`
	Code       *int     `json:"code,omitempty"`
	ObservedAt int64    `json:"observedat,omitempty"`
	Source     string   `json:"source"`
}

// the vendor endpoints are env-overridable the way r2 and fcm config is, which
// is what lets a test point them at a stand-in — and, incidentally, what lets a
// self-hosted deployment aim them at its own open-meteo instance.
func newweatherproxy() *weatherproxy {
	forecast := os.Getenv("HEJJE_WEATHER_FORECAST_URL")
	if forecast == "" {
		forecast = "https://api.open-meteo.com/v1/forecast"
	}
	archive := os.Getenv("HEJJE_WEATHER_ARCHIVE_URL")
	if archive == "" {
		archive = "https://archive-api.open-meteo.com/v1/archive"
	}
	return &weatherproxy{
		client:   &http.Client{Timeout: weathervendortimout},
		forecast: forecast,
		archive:  archive,
		cache:    map[string]weatherentry{},
	}
}

// GET /v1/weather?lat=<deg>&lon=<deg>&at=<unixseconds> — the weather at a
// coarse place and hour. authenticated so this is not an open weather proxy
// for the internet; the identity goes no further than the rate limiter.
func weatherlookup(c *central, wp *weatherproxy, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, err := authenticate(c, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	// one activity yields one lookup, so a bucket this size is only ever
	// reached by something that is not recording activities
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}

	q := r.URL.Query()
	lat, laterr := strconv.ParseFloat(q.Get("lat"), 64)
	lon, lonerr := strconv.ParseFloat(q.Get("lon"), 64)
	at, aterr := strconv.ParseInt(q.Get("at"), 10, 64)
	if laterr != nil || lonerr != nil || aterr != nil {
		jsonerror(w, http.StatusBadRequest, "invalidparams")
		return
	}
	if !weathervalid(lat, lon, at) {
		jsonerror(w, http.StatusBadRequest, "invalidposition")
		return
	}

	body, err := wp.reading(weathercoarsen(lat), weathercoarsen(lon), weatherfloorhour(at))
	if err != nil {
		// the vendor being unreachable is not this server failing, and the
		// client treats every non-200 the same way: no chip. 502 keeps the two
		// distinguishable in a log that carries no coordinates.
		jsonerror(w, http.StatusBadGateway, "weatherunavailable")
		return
	}
	if body == nil {
		jsonerror(w, http.StatusNotFound, "noreading")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}

func weathervalid(lat, lon float64, at int64) bool {
	if math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) {
		return false
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return false
	}
	// null island is what a fix that never resolved looks like
	if lat == 0 && lon == 0 {
		return false
	}
	// an hour into the future absorbs clock skew; a week into it is a bad
	// timestamp, and the vendor would answer with a forecast rather than a
	// reading of something that happened
	return at > 0 && at < time.Now().Add(time.Hour).Unix()
}

func weathercoarsen(deg float64) float64 {
	scale := math.Pow(10, weathercoorddecimals)
	return math.Round(deg*scale) / scale
}

func weatherfloorhour(at int64) int64 { return at / 3600 * 3600 }

// reading answers from the cache when it can. the coarsening is what makes
// that worth having: every activity starting in the same square kilometre in
// the same hour is one key, so a city's worth of morning runs is one vendor
// call rather than hundreds.
func (wp *weatherproxy) reading(lat, lon float64, hour int64) ([]byte, error) {
	key := strconv.FormatFloat(lat, 'f', weathercoorddecimals, 64) + "," +
		strconv.FormatFloat(lon, 'f', weathercoorddecimals, 64) + "," +
		strconv.FormatInt(hour, 10)

	if body, ok := wp.cached(key); ok {
		return body, nil
	}
	reading, err := wp.fetch(lat, lon, hour)
	if err != nil {
		return nil, err
	}
	if reading == nil {
		return nil, nil
	}
	body, err := json.Marshal(reading)
	if err != nil {
		return nil, err
	}
	wp.store(key, body)
	return body, nil
}

func (wp *weatherproxy) cached(key string) ([]byte, bool) {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	e, ok := wp.cache[key]
	if !ok || time.Since(e.stored) > weathercachettl {
		return nil, false
	}
	return e.body, true
}

func (wp *weatherproxy) store(key string, body []byte) {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	if len(wp.cache) >= weathercachemax {
		wp.evict()
	}
	wp.cache[key] = weatherentry{body: body, stored: time.Now()}
}

// drops expired entries, and if that freed nothing the oldest half. called
// with the lock held. a weather cache has no correctness stake in any
// particular entry surviving, so the crude policy is the right one.
func (wp *weatherproxy) evict() {
	for k, e := range wp.cache {
		if time.Since(e.stored) > weathercachettl {
			delete(wp.cache, k)
		}
	}
	if len(wp.cache) < weathercachemax {
		return
	}
	keys := make([]string, 0, len(wp.cache))
	for k := range wp.cache {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return wp.cache[keys[i]].stored.Before(wp.cache[keys[j]].stored)
	})
	for _, k := range keys[:len(keys)/2] {
		delete(wp.cache, k)
	}
}

// the vendor's hourly response: parallel arrays, one per requested field, with
// hourly.time carrying the unix second each index stands for.
type openmeteohourly struct {
	Hourly struct {
		Time        []int64    `json:"time"`
		Temperature []*float64 `json:"temperature_2m"`
		Apparent    []*float64 `json:"apparent_temperature"`
		Humidity    []*float64 `json:"relative_humidity_2m"`
		Code        []*float64 `json:"weather_code"`
		WindSpeed   []*float64 `json:"wind_speed_10m"`
		WindDir     []*float64 `json:"wind_direction_10m"`
	} `json:"hourly"`
}

func (wp *weatherproxy) fetch(lat, lon float64, hour int64) (*weatherreading, error) {
	endpoint := wp.forecast
	if time.Since(time.Unix(hour, 0)) > weatherarchiveafterdays*24*time.Hour {
		endpoint = wp.archive
	}
	date := time.Unix(hour, 0).UTC().Format("2006-01-02")

	q := url.Values{}
	q.Set("latitude", strconv.FormatFloat(lat, 'f', weathercoorddecimals, 64))
	q.Set("longitude", strconv.FormatFloat(lon, 'f', weathercoorddecimals, 64))
	q.Set("hourly", "temperature_2m,apparent_temperature,relative_humidity_2m,"+
		"weather_code,wind_speed_10m,wind_direction_10m")
	q.Set("wind_speed_unit", "ms") // the vault stores m/s; open-meteo defaults to km/h
	q.Set("timeformat", "unixtime")
	q.Set("timezone", "UTC")
	q.Set("start_date", date)
	q.Set("end_date", date)

	resp, err := wp.client.Get(endpoint + "?" + q.Encode())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errvendor
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	var parsed openmeteohourly
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	h := parsed.Hourly

	index, closest := -1, int64(math.MaxInt64)
	for i, t := range h.Time {
		d := t - hour
		if d < 0 {
			d = -d
		}
		if d < closest {
			index, closest = i, d
		}
	}
	// a response for the wrong day is a bad request on our side, not a reading
	// to hand back and have filed against somebody's run
	if index < 0 || closest > weathermaxdriftseconds {
		return nil, nil
	}
	temp := atf(h.Temperature, index)
	if temp == nil {
		// the provider has gaps, and substituting a neighbouring hour would be
		// inventing the number the whole column exists to record
		return nil, nil
	}

	return &weatherreading{
		TempC:      math.Round(*temp*10) / 10,
		FeelsC:     round1(atf(h.Apparent, index)),
		Humidity:   ati(atf(h.Humidity, index)),
		WindMps:    round1(atf(h.WindSpeed, index)),
		WindDeg:    ati(atf(h.WindDir, index)),
		Code:       ati(atf(h.Code, index)),
		ObservedAt: h.Time[index],
		Source:     "open-meteo",
	}, nil
}

func atf(values []*float64, i int) *float64 {
	if i < 0 || i >= len(values) {
		return nil
	}
	return values[i]
}

func ati(v *float64) *int {
	if v == nil {
		return nil
	}
	n := int(math.Round(*v))
	return &n
}

func round1(v *float64) *float64 {
	if v == nil {
		return nil
	}
	r := math.Round(*v*10) / 10
	return &r
}
