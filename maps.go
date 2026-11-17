// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

// Basemap regions, so a phone can keep a place and draw its maps with no
// network at all.
//
// The whole reason this exists on the server rather than as files in a bucket
// is that nobody can guess which places people will want. Pre-cutting the eight
// hundred biggest cities would spend hours and gigabytes on a list that is
// still wrong for whoever lives in the eight hundred and first. Cutting on
// demand is a few seconds the first time anyone asks for a place, and nothing
// at all for a place nobody asks for.
//
// The archives are cut out of the Protomaps daily planet by byte-range request,
// so this box never holds the 128 GB the cuts come from.

// The places come from GeoNames (https://www.geonames.org), licensed under
// CC BY 4.0: 34,080 cities, cut down to an id, the names, the country, the
// coordinates and the population. Attribution is in NOTICE.
//
//go:embed mapdata/cities.tsv
var citiesTSV string

// city is one searchable place. The bounding box is derived rather than stored:
// see boundsfor.
type city struct {
	id      string
	name    string
	ascii   string // for matching, since "Bengaluru" is also typed "bengaluru"
	country string
	lat     float64
	lon     float64
	pop     int
	fold    string // lowercased ascii name, precomputed for search
}

var (
	citiesonce sync.Once
	cities     []city
)

func loadcities() []city {
	citiesonce.Do(func() {
		for line := range strings.SplitSeq(strings.TrimSpace(citiesTSV), "\n") {
			f := strings.Split(line, "\t")
			if len(f) < 7 {
				continue
			}
			lat, _ := strconv.ParseFloat(f[4], 64)
			lon, _ := strconv.ParseFloat(f[5], 64)
			pop, _ := strconv.Atoi(f[6])
			cities = append(cities, city{
				id: f[0], name: f[1], ascii: f[2], country: f[3],
				lat: lat, lon: lon, pop: pop, fold: strings.ToLower(f[2]),
			})
		}
		log.Printf("maps: %d cities loaded", len(cities))
	})
	return cities
}

// boundsfor is the box cut for a city, as west, south, east, north.
//
// Scaled by population rather than fixed, because a box that holds Mumbai is
// wasteful around a town of fifty thousand and a box that suits the town does
// not reach the edge of Mumbai. These are half-widths in degrees, so the
// largest is roughly 66km across at the equator — enough for the runs somebody
// actually does from home, which is what this is for.
func boundsfor(c city) (float64, float64, float64, float64) {
	var half float64
	switch {
	case c.pop >= 5_000_000:
		half = 0.30
	case c.pop >= 2_000_000:
		half = 0.22
	case c.pop >= 1_000_000:
		half = 0.18
	case c.pop >= 500_000:
		half = 0.14
	default:
		half = 0.11
	}
	return c.lon - half, c.lat - half, c.lon + half, c.lat + half
}

// foldquery lowercases and strips accents so "Malmö" is found by "malmo".
func foldquery(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// searchcities ranks a prefix match above a substring one, and population
// above both. Somebody typing "pun" wants Pune before Punta Arenas.
func searchcities(q string, limit int) []city {
	q = foldquery(q)
	if len(q) < 2 {
		return nil
	}
	type hit struct {
		c    city
		rank int
	}
	var hits []hit
	for _, c := range loadcities() {
		switch {
		case strings.HasPrefix(c.fold, q):
			hits = append(hits, hit{c, 0})
		case strings.Contains(c.fold, q):
			hits = append(hits, hit{c, 1})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].rank != hits[j].rank {
			return hits[i].rank < hits[j].rank
		}
		return hits[i].c.pop > hits[j].c.pop
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]city, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.c)
	}
	return out
}

// nearestcity is the best place to keep for somebody standing at a point.
//
// Not simply the closest: a runner in a suburb is inside a metro's box while
// also being nearer some small town, and the metro is the map they want. So a
// city whose box already contains the point wins, largest population first,
// and only if none does are we reduced to the nearest centre.
func nearestcity(lat, lon float64) (city, bool) {
	var containing city
	var best city
	foundContaining := false
	bestDist := math.MaxFloat64
	for _, c := range loadcities() {
		w, s, e, n := boundsfor(c)
		if lon >= w && lon <= e && lat >= s && lat <= n {
			if !foundContaining || c.pop > containing.pop {
				containing, foundContaining = c, true
			}
			continue
		}
		// Equirectangular is plenty: this only has to rank candidates, and at
		// city scale the error is metres.
		dlat := c.lat - lat
		dlon := (c.lon - lon) * math.Cos(lat*math.Pi/180)
		if d := dlat*dlat + dlon*dlon; d < bestDist {
			bestDist, best = d, c
		}
	}
	if foundContaining {
		return containing, true
	}
	// Beyond roughly 150km there is no city worth calling yours, and offering
	// one would download a map of somewhere the user is not.
	if bestDist > 1.8 {
		return city{}, false
	}
	return best, bestDist < math.MaxFloat64
}

func citybyid(id string) (city, bool) {
	for _, c := range loadcities() {
		if c.id == id {
			return c, true
		}
	}
	return city{}, false
}

// ─── the planet the cuts come from ──────────────────────────────────────────

const (
	planetbucket   = "https://build.protomaps.com"
	planetmetadata = "https://build-metadata.protomaps.dev/builds.json"
	planetmaxzoom  = 14
)

// pmtilesbin is the cutter this shells out to.
//
// The CLI rather than the go-pmtiles library on purpose. The library reaches
// its archives through gocloud, which links the S3, GCS and Azure drivers
// whether or not they are used: importing it took this server's binary from 18
// MB to 57 MB, tripling every deploy over a link that already struggles, to
// support two schemes we never use. The CLI is the same code, installed once on
// the box instead of shipped on every deploy.
func pmtilesbin() string {
	if p := os.Getenv("HEJJE_PMTILES_BIN"); p != "" {
		return p
	}
	return "/usr/local/bin/pmtiles"
}

// pmtilesready reports whether the cutter is actually present, so a box without
// it says so at startup rather than failing the first download of the day.
func pmtilesready() error {
	out, err := exec.Command(pmtilesbin(), "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w", pmtilesbin(), err)
	}
	log.Printf("maps: cutter is %s", strings.TrimSpace(string(out)))
	return nil
}

var (
	buildmu   sync.Mutex
	buildkey  string
	buildwhen time.Time
)

// currentbuild is the newest daily planet, remembered for an hour.
//
// The key has to be looked up rather than pinned: builds are dated and only the
// last week is kept, so a hardcoded one stops resolving within days and every
// cut starts failing at once.
func currentbuild() (string, error) {
	buildmu.Lock()
	defer buildmu.Unlock()
	if buildkey != "" && time.Since(buildwhen) < time.Hour {
		return buildkey, nil
	}
	req, err := http.NewRequest(http.MethodGet, planetmetadata, nil)
	if err != nil {
		return "", err
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	// The listing is oldest first, and each entry carries a "key" like
	// "20260828.pmtiles". Taking the last avoids parsing dates.
	var keys []string
	for _, part := range strings.Split(string(body), `"key"`)[1:] {
		if i := strings.Index(part, `"`); i >= 0 {
			rest := part[i+1:]
			if j := strings.Index(rest, `"`); j >= 0 {
				if k := strings.Trim(rest[:j], `: "`); strings.HasSuffix(k, ".pmtiles") {
					keys = append(keys, k)
				}
			}
		}
	}
	if len(keys) == 0 {
		return "", fmt.Errorf("no planet builds listed")
	}
	buildkey = keys[len(keys)-1]
	buildwhen = time.Now()
	log.Printf("maps: cutting from planet build %s", buildkey)
	return buildkey, nil
}

// ─── the cache ──────────────────────────────────────────────────────────────

// publishedregion is what this process knows about a cut that reached the
// bucket: which edition it was published under, and how big it turned out.
type publishedregion struct {
	edition string
	bytes   int64
}

type mapcache struct {
	dir string
	mu  sync.Mutex
	// One cut per region at a time. Without this, two phones asking for the
	// same new city at once would both spend fifteen seconds cutting it and
	// the second would overwrite the first mid-read.
	inflight map[string]chan struct{}

	// Where finished cuts are published, and the public origin they are read
	// back from. Unset means this box serves them itself, which is what a
	// deployment without map bucket credentials keeps doing.
	bucket *r2
	origin string

	// What has been published, by city id. Two jobs: it saves a HEAD against
	// the bucket on every repeat request, and it keeps the catalogue honest —
	// a published cut has no local copy left to measure, and without this the
	// search results would go back to calling it "about" an estimate.
	published map[string]publishedregion

	// Slots for cuts started by warming, capped at [maxwarms]. Only the
	// automatic path takes one, and it is dropped rather than queued when none
	// is free.
	cutslots chan struct{}

	// Every extract, whoever asked for it, runs holding one of these, so no
	// more than [maxcuts] ever run at once. [waiting] counts the requests
	// queued for one, and [cutwait] is how long each may queue. See acquirecut.
	cutting chan struct{}
	waiting atomic.Int32
	cutwait time.Duration
}

// How many cuts may run at once, whoever asked for them.
//
// Warming was capped and downloads were not, and downloads are the
// unauthenticated half: a few addresses asking for a few cold cities each
// started that many extracts side by side, on the box that answers every sync.
// Now a download that finds every slot taken waits its turn — a cut is a few
// seconds to a few tens of them — but only so many may wait, and none for long:
// past either it is told the box is busy and to come back, rather than holding
// a connection, and an apache worker, open for minutes.
const (
	maxcuts       = 3
	maxcutwaiters = 6
	cutwaitlimit  = 45 * time.Second
)

// errcutbusy: every cut slot is taken and the queue for one is full or took too
// long. Not a failure of the cut, and answered as one the phone retries.
var errcutbusy = errors.New("cutbusy")

// acquirecut takes a cut slot, waiting for one if need be. The caller frees it
// by receiving from m.cutting.
func (m *mapcache) acquirecut(ctx context.Context) error {
	select {
	case m.cutting <- struct{}{}:
		return nil
	default:
	}
	if m.waiting.Add(1) > maxcutwaiters {
		m.waiting.Add(-1)
		return errcutbusy
	}
	defer m.waiting.Add(-1)
	timer := time.NewTimer(m.cutwait)
	defer timer.Stop()
	select {
	case m.cutting <- struct{}{}:
		return nil
	case <-timer.C:
		return errcutbusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newmapcache(dir string, bucket *r2, origin string) (*mapcache, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &mapcache{
		dir:       dir,
		inflight:  map[string]chan struct{}{},
		bucket:    bucket,
		origin:    strings.TrimSuffix(origin, "/"),
		published: map[string]publishedregion{},
		cutslots:  make(chan struct{}, maxwarms),
		cutting:   make(chan struct{}, maxcuts),
		cutwait:   cutwaitlimit,
	}, nil
}

// publishing reports whether finished cuts go to the bucket rather than being
// served off this box. Both halves are needed: credentials to put the object
// there, and a public origin to send anybody to.
func (m *mapcache) publishing() bool { return m.bucket != nil && m.origin != "" }

func (m *mapcache) path(id string) string {
	return filepath.Join(m.dir, id+".pmtiles")
}

// size is the archive's size on disk, or 0 if it has not been cut.
func (m *mapcache) size(id string) int64 {
	fi, err := os.Stat(m.path(id))
	if err != nil {
		return 0
	}
	return fi.Size()
}

func (m *mapcache) have(id string) bool { return m.size(id) > 0 }

// known reports whether the real size of a region is established, on disk or
// in the bucket, as opposed to still being a guess.
func (m *mapcache) known(id string) bool {
	if m.have(id) {
		return true
	}
	_, ok := m.lookup(id)
	return ok
}

func (m *mapcache) lookup(id string) (publishedregion, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.published[id]
	return p, ok
}

func (m *mapcache) remember(id string, p publishedregion) {
	m.mu.Lock()
	m.published[id] = p
	m.mu.Unlock()
}

// single runs [fn] under a per-key lock, with any concurrent caller for the
// same key waiting on it rather than repeating the work.
//
// The waiter is told nothing but "the winner finished": it re-checks for the
// result itself, which is the only thing that stays correct whether the result
// landed on disk or in the bucket. Both the cut and the upload after it are
// expensive enough to be worth never doing twice at once, and they are keyed
// differently — the cut by city, the upload by object key, which carries the
// edition — so this is the shape both need rather than two copies of it.
func (m *mapcache) single(ctx context.Context, key string, fn func() error) error {
	m.mu.Lock()
	if wait, busy := m.inflight[key]; busy {
		m.mu.Unlock()
		select {
		case <-wait:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	done := make(chan struct{})
	m.inflight[key] = done
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.inflight, key)
		m.mu.Unlock()
		close(done)
	}()
	return fn()
}

// ensure returns the path of a region's archive on this box, cutting it if
// this is the first time anyone has asked.
func (m *mapcache) ensure(ctx context.Context, c city) (string, error) {
	return m.ensureat(ctx, c, m.path(c.id))
}

// ensureat is [ensure] into a named file, so the publish path can keep its cuts
// somewhere the serving path will never mistake for a finished archive.
func (m *mapcache) ensureat(ctx context.Context, c city, p string) (string, error) {
	if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
		return p, nil
	}
	// Keyed on the file rather than the city: two editions of the same place
	// are two different cuts and must not wait on each other.
	if err := m.single(ctx, p, func() error { return m.cut(ctx, c, p) }); err != nil {
		return "", err
	}
	if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
		return p, nil
	}
	return "", fmt.Errorf("cut of %s failed", c.id)
}

// scratch is where a cut lands on its way to the bucket.
//
// Stamped with the edition, unlike [path], and that is the whole point of it
// being a separate name. A cut is deleted once it is published, so a file still
// here is one whose upload failed — and reusing it under a later edition's key
// would put last month's roads behind a URL that says otherwise and is cached
// as immutable for a year. Stamped, a stale cut simply is not found, and the
// city is cut again.
func (m *mapcache) scratch(edition, id string) string {
	return filepath.Join(m.dir, edition+"-"+id+".pmtiles")
}

// cut extracts one region out of the current planet build, into [p].
func (m *mapcache) cut(ctx context.Context, c city, p string) error {
	if err := m.acquirecut(ctx); err != nil {
		return err
	}
	defer func() { <-m.cutting }()
	key, err := currentbuild()
	if err != nil {
		return err
	}
	w, s, e, n := boundsfor(c)
	bbox := fmt.Sprintf("%.4f,%.4f,%.4f,%.4f", w, s, e, n)

	// Cut to a temporary name and rename, so an interrupted cut cannot leave a
	// truncated archive behind. A half-written PMTiles file is a bad thing to
	// serve: its header is at the front, so it opens, reports sane bounds, and
	// then draws nothing where the missing bytes should be.
	tmp := p + ".part"
	os.Remove(tmp)
	start := time.Now()
	cmd := exec.CommandContext(ctx, pmtilesbin(),
		"extract", planetbucket+"/"+key, tmp,
		"--bbox="+bbox,
		"--maxzoom="+strconv.Itoa(planetmaxzoom),
		"--quiet",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("extract %s: %w: %s", c.id, err, strings.TrimSpace(string(out)))
	}
	fi, err := os.Stat(tmp)
	if err != nil || fi.Size() == 0 {
		os.Remove(tmp)
		return fmt.Errorf("extract %s produced nothing", c.id)
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	log.Printf("maps: cut %s (%s) in %s, %.1f MB",
		c.id, c.name, time.Since(start).Round(time.Second), float64(fi.Size())/1e6)
	return nil
}

// regioncachecontrol is stored on every published cut.
//
// "immutable" is not a hopeful claim here, it is a fact about the key: the
// edition is part of the path, and every publish asks the bucket before it
// cuts, so a key is written once and its bytes never change. (The exception is
// dev and prod both cutting the same new city in the same few seconds, and
// even then both cuts almost always come off the same planet.) A year is
// simply longer than any edition is kept.
//
// This is belt and braces alongside the bucket's cache rule, and it is the half
// that travels with the object: it stays correct if that rule is ever narrowed,
// and it is what any cache other than the one in front of this bucket would
// read.
const regioncachecontrol = "public, max-age=31536000, immutable"

// currentedition is the month a cut is published under, such as "2026-10".
//
// A month rather than the planet build the cut came from, which is what this
// used to be. Protomaps builds a new planet every day, so keying on the build
// gave every city a new object every day: cut again the first time anybody
// looked after midnight, a cold miss at the edge, and one more copy left in the
// bucket. A city's streets do not change from one day to the next, and a kept
// download is never refreshed at all, so daily bought nothing anybody could
// see.
//
// Each city is still cut from whichever planet is newest when the month's first
// ask for it arrives. Two cities in one edition may come from different
// builds, which nothing reads.
//
// UTC, so that dev and prod, which share these keys, agree on the month.
func currentedition() string { return editionclock().UTC().Format("2006-01") }

// editionclock is what [currentedition] reads the time from, so a test can pin
// the month rather than fail at midnight on the last day of one.
var editionclock = time.Now

// regionkey is where the [edition] of city [id] lives in the bucket.
//
// The edition is a path segment rather than part of the name so that a month's
// cuts sit under one prefix. It is also what keeps them fresh: a new month is a
// new key, so nobody is quietly served last year's roads.
//
// Nothing here deletes an old edition. The bucket's lifecycle rule does, by
// age: objects under regions/ are deleted 45 days after upload. That has to
// stay longer than a month plus however long a phone trusts a streaming URL,
// or a URL handed out on the last day of a month would 404 while the phone
// still believed it.
func regionkey(edition, id string) string {
	return "regions/" + edition + "/" + id + ".pmtiles"
}

// publish returns the public URL of a region in the bucket, cutting and
// uploading it if this is the first time anyone has asked for it this edition.
//
// The local copy is dropped once the object is up. The bucket is the only copy
// that matters after that, and keeping both is what would make this directory
// grow without bound on a disk it shares with every user's vault.
func (m *mapcache) publish(ctx context.Context, c city) (string, error) {
	edition := currentedition()
	key := regionkey(edition, c.id)
	if p, ok := m.lookup(c.id); ok && p.edition == edition {
		return m.origin + "/" + key, nil
	}

	err := m.single(ctx, key, func() error {
		// The memo is process-local and the bucket is not: a restart, or the
		// other deployment sharing these keys, may already have put it there.
		if n, err := m.bucket.objectsize(key); err != nil {
			log.Printf("maps: head %s: %v", key, err)
		} else if n > 0 {
			m.remember(c.id, publishedregion{edition: edition, bytes: n})
			return nil
		}
		p, err := m.ensureat(ctx, c, m.scratch(edition, c.id))
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		start := time.Now()
		if err := m.bucket.putobject(key, f, fi.Size(), regioncachecontrol); err != nil {
			return fmt.Errorf("publish %s: %w", c.id, err)
		}
		log.Printf("maps: published %s (%.1f MB) in %s",
			key, float64(fi.Size())/1e6, time.Since(start).Round(time.Second))
		m.remember(c.id, publishedregion{edition: edition, bytes: fi.Size()})
		// Best effort, and only after the memo is set: a cut left behind costs
		// disk rather than correctness, and the next ask finds the object and
		// skips straight past the cut anyway.
		f.Close()
		os.Remove(p)
		return nil
	})
	if err != nil {
		return "", err
	}
	// A waiter is handed nothing by [single], so this is also how it collects
	// the winner's result — and how a winner whose upload silently did nothing
	// is caught here rather than by redirecting somebody to a key with no
	// object behind it.
	if p, ok := m.lookup(c.id); !ok || p.edition != edition {
		return "", fmt.Errorf("publish of %s did not complete", c.id)
	}
	return m.origin + "/" + key, nil
}

// publishedurl is where a region can already be streamed from, or "" when
// there is nothing published for the current edition.
//
// It never cuts, and that is the whole point of it existing beside [publish].
// This runs on the search and location paths, where the honest answer to "is
// there a better basemap for here" is either yes-here-it-is or no — never a
// twenty-second wait nobody asked for. A no simply leaves the phone on the
// global z10 archive, which always works.
//
// [probe] allows one HEAD against the bucket when the memo has no answer. The
// search path passes false: it holds twenty-five cities and would otherwise
// open twenty-five connections to answer a keystroke. The location path passes
// true, because it asks about exactly one city and is the one that matters —
// it is what lets a phone stream its own city's detail immediately, rather
// than waiting for the worker to download it on wifi.
func (m *mapcache) publishedurl(c city, probe bool) string {
	if !m.publishing() {
		return ""
	}
	edition := currentedition()
	key := regionkey(edition, c.id)
	if p, ok := m.lookup(c.id); ok && p.edition == edition {
		return m.origin + "/" + key
	}
	if !probe {
		return ""
	}
	n, err := m.bucket.objectsize(key)
	if err != nil || n <= 0 {
		return ""
	}
	m.remember(c.id, publishedregion{edition: edition, bytes: n})
	return m.origin + "/" + key
}

// regionjson is one row of the catalogue, shared by search and nearest so the
// two cannot drift into describing the same place differently.
//
// "url" is present only when the archive is already in the bucket and can be
// read right now. Its absence is not an error and not a missing feature: it
// means this phone should draw the global archive, which is what every build
// before this one did for every region.
func regionjson(cache *mapcache, c city, probe bool) map[string]any {
	west, south, east, north := boundsfor(c)
	row := map[string]any{
		"id":      c.id,
		"name":    c.name,
		"country": c.country,
		"bounds":  []float64{west, south, east, north},
		// The real size once it has been cut, an estimate before. The phone
		// only needs this to say "about 8 MB" before somebody commits to the
		// download, and it gets more honest with use.
		"bytes":     sizefor(cache, c),
		"estimated": !cache.known(c.id),
	}
	if u := cache.publishedurl(c, probe); u != "" {
		row["url"] = u
	}
	return row
}

// ─── handlers ───────────────────────────────────────────────────────────────

// searchmaps answers the offline-maps search box.
//
// Deliberately unauthenticated and cheap: it reads no account data, and a
// download screen that demands a session before it will admit a city exists is
// a worse screen. The rate limiter is what keeps it from being a free search
// API for somebody else.
func searchmaps(cache *mapcache, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !limit.allow(clientip(r)) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	found := searchcities(q, 25)
	out := make([]map[string]any, 0, len(found))
	for _, c := range found {
		// No probing here: twenty-five rows would be twenty-five HEADs against
		// the bucket for one keystroke. A row that could have said "streamable"
		// and does not costs nothing — this screen is about downloading.
		out = append(out, regionjson(cache, c, false))
	}
	writejson(w, map[string]any{"regions": out})
}

// sizefor is the archive's real size once it exists, and an estimate until it
// does. A row that says 33 MB for a 14 MB download is a row somebody declines
// for the wrong reason, so the moment the truth is known it is used.
//
// The published figure counts even when it came from an earlier edition: a
// city's cut barely changes from month to month, so last month's real size is
// a far better answer than an estimate calibrated on seven other cities.
func sizefor(m *mapcache, c city) int64 {
	if n := m.size(c.id); n > 0 {
		return n
	}
	if p, ok := m.lookup(c.id); ok {
		return p.bytes
	}
	return estimatebytes(c)
}

// nearestmaps answers "which map covers where I am".
//
// This is what lets the phone keep the right place without anybody typing a
// name: it already knows where it is, because it records there.
func nearestmaps(cache *mapcache, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	if !limit.allow(clientip(r)) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	lat, laterr := strconv.ParseFloat(r.URL.Query().Get("lat"), 64)
	lon, lonerr := strconv.ParseFloat(r.URL.Query().Get("lon"), 64)
	if laterr != nil || lonerr != nil || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		jsonerror(w, http.StatusBadRequest, "badcoordinates")
		return
	}
	out := make([]map[string]any, 0, 1)
	if c, ok := nearestcity(lat, lon); ok {
		// One city, and the answer decides whether this phone draws street
		// detail or the global z10 archive, so this one is worth a HEAD.
		out = append(out, regionjson(cache, c, true))
	}
	writejson(w, map[string]any{"regions": out})
}

// estimatebytes guesses an archive size from the size of its box.
//
// Calibrated against seven cut by hand, in MB per square degree: Mysuru 50,
// Mumbai 60, Delhi 59, Chennai 68, Hyderabad 82, Bengaluru 91, Pune 94. The
// spread is urban density, which no box size can predict, so this takes the
// middle and the UI says "about".
func estimatebytes(c city) int64 {
	w, s, e, n := boundsfor(c)
	area := (e - w) * (n - s)
	mb := 0.4 + area*70
	if mb > 40 {
		mb = 40
	}
	return int64(mb * 1e6)
}

// downloadmap answers with a region, cutting it on first request.
//
// Where the bytes come from depends on the deployment. With a map bucket
// configured this redirects to it, so the box pays for the cut once and never
// for the download; without one it writes the file itself, which is what it
// always did. Clients need to know nothing either way — the redirect is
// followed by every HTTP client the app has ever used, including the builds
// already in people's hands.
func downloadmap(cache *mapcache, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(r.PathValue("id"), ".pmtiles")
	if !limit.allow(clientip(r)) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	c, ok := citybyid(id)
	if !ok {
		jsonerror(w, http.StatusNotFound, "nosuchregion")
		return
	}
	// Generous: a cold cut of a large city is fifteen to twenty seconds before
	// a single byte can be sent, and publishing it adds an upload on top.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	if cache.publishing() {
		u, err := cache.publish(ctx, c)
		if err != nil {
			writecuterror(w, err)
			return
		}
		// 302 rather than 301: the object behind this key is immutable, but
		// the key itself changes with every edition, so nothing should
		// remember the answer past this request.
		http.Redirect(w, r, u, http.StatusFound)
		return
	}

	p, err := cache.ensure(ctx, c)
	if err != nil {
		writecuterror(w, err)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	// A cut of a given city off a given planet build does not change, and the
	// phone stores it anyway, so let any proxy in between keep it too.
	w.Header().Set("Cache-Control", "public, max-age=604800")
	http.ServeContent(w, r, id+".pmtiles", fi.ModTime(), f)
}

// the answer to a download whose cut did not happen. Busy is told apart from
// failed: nothing is wrong, the cutter is occupied, and the phone should simply
// ask again in a minute.
func writecuterror(w http.ResponseWriter, err error) {
	if errors.Is(err, errcutbusy) {
		w.Header().Set("Retry-After", "60")
		jsonerror(w, http.StatusServiceUnavailable, "busy")
		return
	}
	log.Printf("maps: %v", err)
	jsonerror(w, http.StatusBadGateway, "cutfailed")
}

// mapsbucketfromenv reads the map bucket's own credentials, or nil when it has
// none and this box should go on serving cuts itself.
//
// Separate from [r2fromenv] and deliberately so. The media bucket holds user
// data, is namespaced per deployment by HEJJE_R2_PREFIX, and is swept when an
// account is deleted; the map bucket holds public OpenStreetMap cuts that are
// identical for everybody. Reusing the media client would inherit that prefix
// and split the two deployments' caches apart, which is exactly backwards: a
// cut of Mysuru made by dev is byte-for-byte the one prod wants, and paying
// the twenty-second cut twice to keep them apart buys nothing at all. So no
// prefix is read here, and none is applied.
func mapsbucketfromenv() *r2 {
	c := &r2{
		endpoint: strings.TrimSuffix(os.Getenv("HEJJE_MAPS_R2_ENDPOINT"), "/"),
		bucket:   os.Getenv("HEJJE_MAPS_R2_BUCKET"),
		region:   "auto",
		access:   os.Getenv("HEJJE_MAPS_R2_ACCESS_KEY"),
		secret:   os.Getenv("HEJJE_MAPS_R2_SECRET_KEY"),
	}
	if c.endpoint == "" || c.bucket == "" || c.access == "" || c.secret == "" {
		return nil
	}
	return c
}

// mapsorigin is the public base URL the published cuts are read back from,
// e.g. https://maps.hejje.app.
//
// This wants to be a custom domain in front of the bucket rather than the
// pub-*.r2.dev address: Cloudflare rate limits r2.dev and documents it as
// unsuitable for production, and it is the custom domain that puts the CDN in
// front, which is most of the point of publishing these at all. Unset means no
// redirecting, whatever the credentials say.
func mapsorigin() string { return strings.TrimSuffix(os.Getenv("HEJJE_MAPS_ORIGIN"), "/") }

// mapcachedir is where cut archives live on the box.
//
// Under the instance's own data dir rather than a fixed path, so dev and prod
// keep separate caches for free the same way they keep separate databases --
// they run as the same user, and a shared cache would have a dev deploy
// serving prod's downloads.
//
// Beside the data rather than in /tmp because a cut is expensive enough to be
// worth keeping across a reboot, and cheap enough that losing the lot costs
// only the next person to ask. PrivateTmp=true in the unit would lose it on
// every restart anyway.
//
// With a map bucket configured this is scratch space rather than a cache: a
// cut lands here, goes up, and is removed.
func mapcachedir(datadir string) string {
	if d := os.Getenv("HEJJE_MAPS_DIR"); d != "" {
		return d
	}
	return filepath.Join(datadir, "basemaps")
}

// ─── warming a region ───────────────────────────────────────────────────────

// How many warms may be cutting at once.
//
// A cut is a byte-range crawl of a 128 GB archive followed by an upload, and
// this box also answers every sync request. Over this, a warm is dropped rather
// than queued: the next view asks again, and a queue here would only convert a
// burst into a backlog nobody is waiting on. Fewer than [maxcuts], so a download
// somebody asked for by name always has a slot left to wait for, however busy a
// stranger's feed is keeping the warmer.
const maxwarms = 2

// How much a single edition's cuts may occupy before warming stops.
//
// The download path is unaffected -- somebody who asked for a city by name
// still gets it. This only stops the automatic path from filling the bucket
// with cities nobody chose, which is the failure mode of letting a view spend
// storage.
const maxpublishedbytes = 20 << 30

// warmed reports the total this process has published for [edition].
//
// Process-local and therefore an undercount after a restart, which is the
// right direction to be wrong in: it can only ever let more warming happen,
// never less, and the real ceiling is the bucket lifecycle rule that ages an
// old edition out.
func (m *mapcache) warmed(edition string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var total int64
	for _, p := range m.published {
		if p.edition == edition {
			total += p.bytes
		}
	}
	return total
}

// trywarm starts a cut in the background, or reports that it did not.
//
// Deliberately fire and forget. The caller is a phone that has already drawn a
// map from the global archive and is not waiting on the answer -- blocking it
// for the fifteen seconds this takes would buy nothing, since the style is
// built and the map is on screen.
//
// The context is the server's rather than the request's, for the same reason:
// the request is answered 202 immediately, and a cut that died the moment the
// phone got its response would never finish at all.
func (m *mapcache) trywarm(c city) bool {
	edition := currentedition()
	if m.warmed(edition) >= maxpublishedbytes {
		log.Printf("maps: warm of %s declined, edition %s is at its storage ceiling", c.id, edition)
		return false
	}
	select {
	case m.cutslots <- struct{}{}:
	default:
		return false
	}
	go func() {
		defer func() { <-m.cutslots }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if _, err := m.publish(ctx, c); err != nil {
			log.Printf("maps: warm of %s failed: %v", c.id, err)
		}
	}()
	return true
}

// warmcoords is the body of a warm request. Coordinates rather than a city id
// because the table of thirty four thousand places lives here and has no
// business being shipped to a phone; in the body rather than the query so the
// signature covers them.
type warmcoords struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

// warmmap asks for the region covering a point to be ready to stream.
//
// This is the path that makes a follower's city work. Nobody's own downloads
// can cut a place its residents never ask for -- an athlete on iOS never calls
// any of this, because MapKit draws their maps -- so the person who needs
// Cardiff cut is the Android viewer looking at a Cardiff run, and this is them
// saying so.
//
// # Why this one is authenticated when its neighbours are not
//
// Search and nearest are reads: cheap, answering only what places exist, and a
// download screen that demands a session before admitting a city exists is a
// worse screen. This one spends fifteen seconds of CPU and tens of megabytes
// of storage, automatically, without anybody tapping anything. Left open it
// would be a stranger's button for making this box work, thirty four thousand
// times over.
//
// # Why the identity is thrown away
//
// The server cannot see what anybody looks at, and that is a property of the
// design rather than an oversight. A warm request tied to a user would say
// "this person is reading about Cardiff", which for a follows feed is a fact
// about who they follow -- exactly the kind of thing the vault crypto exists to
// keep out of here. So the signature is checked to establish that a real
// registered device is asking, and the identity is then dropped on the floor:
// not logged, not counted, not stored. Anyone tempted to add a per-user metric
// here should read this paragraph first.
func warmmap(
	c *central,
	cache *mapcache,
	limit *ratelimiter,
	w http.ResponseWriter,
	r *http.Request,
) {
	// Authenticated, but the identity is deliberately not consulted: see above.
	_, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	if !limit.allow(clientip(r)) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	var req warmcoords
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if req.Lat < -90 || req.Lat > 90 || req.Lon < -180 || req.Lon > 180 {
		jsonerror(w, http.StatusBadRequest, "badcoordinates")
		return
	}
	city, ok := nearestcity(req.Lat, req.Lon)
	if !ok {
		// Nowhere within reach. Not an error: the phone draws the global
		// archive, which is what it was already doing.
		writejson(w, map[string]any{"regions": []any{}})
		return
	}
	// Already published is the common answer once a place has any following at
	// all, and it costs one HEAD rather than a cut.
	if u := cache.publishedurl(city, true); u != "" {
		writejson(w, map[string]any{"regions": []map[string]any{regionjson(cache, city, false)}})
		return
	}
	if !cache.publishing() {
		// Nowhere to publish to. The region can still be downloaded whole, so
		// this is not an error either.
		writejson(w, map[string]any{"regions": []map[string]any{regionjson(cache, city, false)}})
		return
	}
	started := cache.trywarm(city)
	// 202 either way, and without a url: the cut has not happened yet, and a
	// phone told "come back later" behaves the same whether the reason was a
	// busy box or a ceiling. It asks again the next time somebody opens an
	// activity there.
	w.WriteHeader(http.StatusAccepted)
	writejson(w, map[string]any{
		"regions": []map[string]any{regionjson(cache, city, false)},
		"warming": started,
	})
}
