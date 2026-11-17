// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// a stand-in for open-meteo: records what was asked and answers the parallel-
// array shape the real one does.
//
// A fake rather than the live vendor because what these tests are pinning is
// not the weather — it is what leaves this server. The recorded query is the
// assertion that matters most in this file.
type fakevendor struct {
	mu       sync.Mutex
	queries  []url.Values
	body     string
	status   int
	hitcount int
}

func (f *fakevendor) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.queries = append(f.queries, r.URL.Query())
		f.hitcount++
		status, body := f.status, f.body
		f.mu.Unlock()

		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	})
}

func (f *fakevendor) hits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hitcount
}

func (f *fakevendor) lastquery(t *testing.T) url.Values {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.queries) == 0 {
		t.Fatal("vendor was never called")
	}
	return f.queries[len(f.queries)-1]
}

// three hours around `hour`, the middle one being the answer
func hourlybody(hour int64, temps string) string {
	return fmt.Sprintf(`{"hourly":{
		"time":[%d,%d,%d],
		"temperature_2m":[%s],
		"apparent_temperature":[1.0,2.53,3.0],
		"relative_humidity_2m":[80,72,70],
		"weather_code":[3,61,61],
		"wind_speed_10m":[2.0,3.44,3.0],
		"wind_direction_10m":[200,210,215]
	}}`, hour-3600, hour, hour+3600, temps)
}

// a server whose weather proxy talks to the fake instead of open-meteo
func weatherserver(t *testing.T, v *fakevendor) (string, *fakevendor) {
	t.Helper()
	vendor := httptest.NewServer(v.handler())
	t.Cleanup(vendor.Close)
	t.Setenv("HEJJE_WEATHER_FORECAST_URL", vendor.URL+"/v1/forecast")
	t.Setenv("HEJJE_WEATHER_ARCHIVE_URL", vendor.URL+"/v1/archive")
	return newserver(t), v
}

// the hour the activity started in, an hour ago (so the forecast endpoint is
// the one chosen, as it is for every freshly recorded activity)
func recenthour() int64 { return time.Now().Add(-time.Hour).Unix() / 3600 * 3600 }

func TestWeatherLookup(t *testing.T) {
	hour := recenthour()
	base, vendor := weatherserver(t, &fakevendor{body: hourlybody(hour, "3.0,4.53,5.0")})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	code, resp := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour+2222), nil)
	if code != 200 {
		t.Fatalf("weather lookup: got %d %v", code, resp)
	}

	// 4.53 is the hour the activity started in; 3.0 and 5.0 are the hours
	// either side, and either would be weather the user was not out in.
	if got := resp["tempc"]; got != 4.5 {
		t.Errorf("tempc = %v, want 4.5 (rounded from 4.53)", got)
	}
	if got := resp["feelsc"]; got != 2.5 {
		t.Errorf("feelsc = %v, want 2.5", got)
	}
	if got := resp["humidity"]; got != float64(72) {
		t.Errorf("humidity = %v, want 72", got)
	}
	if got := resp["windmps"]; got != 3.4 {
		t.Errorf("windmps = %v, want 3.4", got)
	}
	if got := resp["winddeg"]; got != float64(210) {
		t.Errorf("winddeg = %v, want 210", got)
	}
	if got := resp["code"]; got != float64(61) {
		t.Errorf("code = %v, want 61", got)
	}
	if got := resp["observedat"]; got != float64(hour) {
		t.Errorf("observedat = %v, want %d", got, hour)
	}
	// the clients store this verbatim, and a vault must not record which route
	// the lookup took
	if got := resp["source"]; got != "open-meteo" {
		t.Errorf("source = %v, want open-meteo", got)
	}
	if vendor.hits() != 1 {
		t.Errorf("vendor hits = %d, want 1", vendor.hits())
	}
}

// The reason the endpoint exists. A client that sends full precision must not
// have it forwarded: the coarsening is a property of the proxy, not a promise
// the client is trusted to have kept.
func TestWeatherCoarsensBeforeForwarding(t *testing.T) {
	hour := recenthour()
	base, vendor := weatherserver(t, &fakevendor{body: hourlybody(hour, "3.0,4.5,5.0")})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	// a doorstep and a moment, as an old or third-party client might send it
	path := fmt.Sprintf("/v1/weather?lat=47.620512&lon=-122.349318&at=%d", hour+2222)
	if code, resp := alice.do("GET", path, nil); code != 200 {
		t.Fatalf("weather lookup: got %d %v", code, resp)
	}

	q := vendor.lastquery(t)
	if got := q.Get("latitude"); got != "47.62" {
		t.Errorf("forwarded latitude = %q, want 47.62", got)
	}
	if got := q.Get("longitude"); got != "-122.35" {
		t.Errorf("forwarded longitude = %q, want -122.35", got)
	}
	// a date, not a timestamp: nothing downstream learns the minute
	want := time.Unix(hour, 0).UTC().Format("2006-01-02")
	if got := q.Get("start_date"); got != want {
		t.Errorf("forwarded start_date = %q, want %q", got, want)
	}
	for _, v := range q {
		for _, s := range v {
			if strings.Contains(s, "47.6205") || strings.Contains(s, "122.3493") {
				t.Errorf("full-precision coordinate reached the vendor: %q", s)
			}
		}
	}
}

// The cache is the other half of what coarsening buys: everyone who ran in the
// same square kilometre in the same hour is one vendor call.
func TestWeatherCachesAcrossUsers(t *testing.T) {
	hour := recenthour()
	base, vendor := weatherserver(t, &fakevendor{body: hourlybody(hour, "3.0,4.5,5.0")})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	// deliberately different coordinates that coarsen onto the same square,
	// and different minutes of the same hour
	if code, _ := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.6203&lon=-122.3501&at=%d", hour+120), nil); code != 200 {
		t.Fatalf("alice lookup: %d", code)
	}
	if code, _ := bob.do("GET", fmt.Sprintf("/v1/weather?lat=47.6199&lon=-122.3499&at=%d", hour+3000), nil); code != 200 {
		t.Fatalf("bob lookup: %d", code)
	}
	if vendor.hits() != 1 {
		t.Errorf("vendor hits = %d, want 1 — the second lookup should have been cached", vendor.hits())
	}

	// a different hour is a different reading and must not be served stale
	if code, _ := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour-7200), nil); code != 200 {
		t.Fatalf("earlier-hour lookup: %d", code)
	}
	if vendor.hits() != 2 {
		t.Errorf("vendor hits = %d, want 2 after a different hour", vendor.hits())
	}
}

// Zero is a real humidity, a real bearing and a real wmo code (clear sky).
// Dropping them as empty would turn a clear calm day into an unknown one.
func TestWeatherKeepsZeroValues(t *testing.T) {
	hour := recenthour()
	body := fmt.Sprintf(`{"hourly":{"time":[%d],"temperature_2m":[0],
		"relative_humidity_2m":[0],"weather_code":[0],"wind_direction_10m":[0],
		"wind_speed_10m":[0]}}`, hour)
	base, _ := weatherserver(t, &fakevendor{body: body})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	code, resp := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour), nil)
	if code != 200 {
		t.Fatalf("weather lookup: got %d %v", code, resp)
	}
	for _, key := range []string{"tempc", "humidity", "code", "winddeg", "windmps"} {
		v, ok := resp[key]
		if !ok {
			t.Errorf("%s was dropped from the response", key)
			continue
		}
		if v != float64(0) {
			t.Errorf("%s = %v, want 0", key, v)
		}
	}
	// absent is still distinct from zero
	if _, ok := resp["feelsc"]; ok {
		t.Error("feelsc was invented for a response that carried none")
	}
}

func TestWeatherRejectsUnauthenticated(t *testing.T) {
	hour := recenthour()
	base, vendor := weatherserver(t, &fakevendor{body: hourlybody(hour, "3.0,4.5,5.0")})

	// an open weather proxy on this host would be someone else's free api
	resp, err := http.Get(base + fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour))
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated lookup = %d, want 401", resp.StatusCode)
	}
	if vendor.hits() != 0 {
		t.Error("an unauthenticated request reached the vendor")
	}
}

func TestWeatherRejectsBadPositions(t *testing.T) {
	hour := recenthour()
	base, vendor := weatherserver(t, &fakevendor{body: hourlybody(hour, "3.0,4.5,5.0")})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	for _, q := range []string{
		fmt.Sprintf("lat=0&lon=0&at=%d", hour),                                        // a fix that never resolved
		fmt.Sprintf("lat=91&lon=-122.35&at=%d", hour),                                 // off the globe
		fmt.Sprintf("lat=47.62&lon=200&at=%d", hour),                                  // off the globe
		fmt.Sprintf("lat=47.62&lon=-122.35&at=%d", 0),                                 // no timestamp
		fmt.Sprintf("lat=47.62&lon=-122.35&at=%d", -5),                                // before the epoch
		"lat=47.62&lon=-122.35&at=" + fmt.Sprint(time.Now().Add(48*time.Hour).Unix()), // the future
		"lat=notanumber&lon=-122.35&at=1",
		"lon=-122.35&at=1",
	} {
		if code, _ := alice.do("GET", "/v1/weather?"+q, nil); code != 400 {
			t.Errorf("lookup %q = %d, want 400", q, code)
		}
	}
	if vendor.hits() != 0 {
		t.Errorf("a rejected position still reached the vendor (%d hits)", vendor.hits())
	}
}

func TestWeatherVendorFailuresAreNotOurs(t *testing.T) {
	hour := recenthour()

	// the vendor is down or rate-limiting us
	base, _ := weatherserver(t, &fakevendor{status: 503, body: "over quota"})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, _ := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour), nil); code != 502 {
		t.Errorf("vendor 503 surfaced as %d, want 502", code)
	}
}

func TestWeatherGapsAreNoReading(t *testing.T) {
	hour := recenthour()

	// the provider has no temperature for that hour. falling back to a
	// neighbouring one would be inventing the number.
	base, _ := weatherserver(t, &fakevendor{body: hourlybody(hour, "3.0,null,5.0")})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, _ := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour), nil); code != 404 {
		t.Errorf("missing temperature = %d, want 404", code)
	}
}

func TestWeatherWrongDayIsRejected(t *testing.T) {
	hour := recenthour()

	// a response about a different day entirely — a bug on our side, not a
	// reading to file against somebody's run
	base, _ := weatherserver(t, &fakevendor{body: hourlybody(hour-86400, "3.0,4.5,5.0")})
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, _ := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour), nil); code != 404 {
		t.Errorf("wrong-day response = %d, want 404", code)
	}
}

func TestWeatherOldActivityUsesArchive(t *testing.T) {
	// a year back, past where the forecast endpoint keeps history
	hour := time.Now().AddDate(-1, 0, 0).Unix() / 3600 * 3600
	v := &fakevendor{body: hourlybody(hour, "3.0,4.5,5.0")}
	vendor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/archive") {
			t.Errorf("old activity asked %s, want the archive endpoint", r.URL.Path)
		}
		v.handler().ServeHTTP(w, r)
	}))
	t.Cleanup(vendor.Close)
	t.Setenv("HEJJE_WEATHER_FORECAST_URL", vendor.URL+"/v1/forecast")
	t.Setenv("HEJJE_WEATHER_ARCHIVE_URL", vendor.URL+"/v1/archive")

	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, resp := alice.do("GET", fmt.Sprintf("/v1/weather?lat=47.62&lon=-122.35&at=%d", hour), nil); code != 200 {
		t.Fatalf("archive lookup: got %d %v", code, resp)
	}
}

// The cache holds the vendor's answer and nothing else — no useruuid, no
// device, nothing that could turn it into a location history.
func TestWeatherCacheHoldsOnlyReadings(t *testing.T) {
	wp := newweatherproxy()
	wp.store("47.62,-122.35,1705327200", []byte(`{"tempc":4.5}`))

	for key, entry := range wp.cache {
		if strings.Contains(key, aliceuuid) {
			t.Errorf("cache key carries a user identity: %q", key)
		}
		var parsed map[string]any
		if err := json.Unmarshal(entry.body, &parsed); err != nil {
			t.Fatalf("cached body is not a reading: %v", err)
		}
		for k := range parsed {
			switch k {
			case "tempc", "feelsc", "humidity", "windmps", "winddeg", "code", "observedat", "source":
			default:
				t.Errorf("cached reading carries an unexpected field %q", k)
			}
		}
	}
}

func TestWeatherEvictionKeepsTheCacheBounded(t *testing.T) {
	wp := newweatherproxy()
	for i := 0; i < weathercachemax+100; i++ {
		wp.store(fmt.Sprintf("k%d", i), []byte(`{"tempc":1}`))
	}
	if len(wp.cache) > weathercachemax {
		t.Errorf("cache grew to %d, past the %d cap", len(wp.cache), weathercachemax)
	}
}

func TestWeatherCoarsenRounds(t *testing.T) {
	// truncation would bias every coordinate toward the equator and the prime
	// meridian, which over many activities is a signal of its own
	for in, want := range map[float64]float64{
		47.6205: 47.62, 47.6251: 47.63, -122.34931: -122.35, -0.1278: -0.13,
	} {
		if got := weathercoarsen(in); got != want {
			t.Errorf("weathercoarsen(%v) = %v, want %v", in, got, want)
		}
	}
	// 14:37 belongs to the 14:00 reading; rounding up would ask about an hour
	// the user may not have been outside for at all
	if got := weatherfloorhour(1705329422); got != 1705327200 {
		t.Errorf("weatherfloorhour = %d, want 1705327200", got)
	}
}
