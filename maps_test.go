// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// the offline basemap endpoints. the search half is pure and runs everywhere;
// the cut is network work against protomaps and runs only when asked for:
//
//	HEJJE_LIVE_MAPS=1 go test -run TestCutRegionLive -v

func TestCitiesLoad(t *testing.T) {
	all := loadcities()
	if len(all) < 30000 {
		t.Fatalf("expected the embedded table to hold tens of thousands of cities, got %d", len(all))
	}
	// the id is the cache filename on the server, so a collision would have two
	// cities overwriting each other's archive.
	seen := map[string]string{}
	for _, c := range all {
		if prev, dup := seen[c.id]; dup {
			t.Fatalf("duplicate id %q: %q and %q", c.id, prev, c.name)
		}
		seen[c.id] = c.name
		if strings.ContainsAny(c.id, "/\\. ") {
			t.Fatalf("id %q is not safe as a filename", c.id)
		}
	}
}

func TestSearchPrefersPrefixThenPopulation(t *testing.T) {
	// somebody typing "pun" wants Pune, not Punta Arenas: a prefix beats a
	// substring, and among prefixes the bigger city comes first.
	hits := searchcities("pune", 10)
	if len(hits) == 0 {
		t.Fatal("no hit for pune")
	}
	if hits[0].name != "Pune" {
		t.Fatalf("expected Pune first, got %q", hits[0].name)
	}

	mys := searchcities("mysuru", 10)
	if len(mys) == 0 || mys[0].id != "mysuru-in" {
		t.Fatalf("expected mysuru-in first, got %+v", mys)
	}
}

func TestSearchIgnoresCaseAndAccents(t *testing.T) {
	// the field is typed on a phone keyboard, so "malmo" has to find "Malmö".
	for _, q := range []string{"malmo", "MALMO", "  Malmo  "} {
		if len(searchcities(q, 5)) == 0 {
			t.Fatalf("no hit for %q", q)
		}
	}
}

func TestSearchNeedsTwoCharacters(t *testing.T) {
	// a single letter matches thousands of places and is never what somebody
	// means; answering nothing is cheaper than ranking twelve thousand hits on
	// every keystroke.
	if got := searchcities("m", 25); got != nil {
		t.Fatalf("expected nothing for a one-character query, got %d hits", len(got))
	}
}

func TestSearchMissesCleanly(t *testing.T) {
	if got := searchcities("zzzzqqqxx", 25); len(got) != 0 {
		t.Fatalf("expected no hits, got %d", len(got))
	}
}

func TestBoundsGrowWithPopulation(t *testing.T) {
	// a box that holds a metro is wasteful around a small town, and one that
	// suits the town does not reach the edge of the metro.
	small := city{lat: 12.0, lon: 77.0, pop: 100_000}
	big := city{lat: 12.0, lon: 77.0, pop: 9_000_000}
	sw, ss, se, sn := boundsfor(small)
	bw, bs, be, bn := boundsfor(big)
	if (se - sw) >= (be - bw) {
		t.Fatalf("a big city should get a wider box: %.2f vs %.2f", se-sw, be-bw)
	}
	if (sn - ss) >= (bn - bs) {
		t.Fatalf("a big city should get a taller box")
	}
	// centred on the city, whichever size.
	if mid := (sw + se) / 2; mid < 76.99 || mid > 77.01 {
		t.Fatalf("box not centred on the city: %.4f", mid)
	}
}

func TestEstimateIsInTheRightOrderOfMagnitude(t *testing.T) {
	// the row says "about 8 MB" before anybody commits to a download, so an
	// estimate that is out by 10x is a download declined for the wrong reason.
	// measured by hand: Mysuru 2.3 MB, Bengaluru 14.1 MB.
	mysuru, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}
	got := estimatebytes(mysuru)
	if got < 1e6 || got > 12e6 {
		t.Fatalf("mysuru estimated at %.1f MB, expected single-digit MB", float64(got)/1e6)
	}

	bengaluru, ok := citybyid("bengaluru-in")
	if !ok {
		t.Skip("bengaluru not in the table")
	}
	big := estimatebytes(bengaluru)
	if big <= got {
		t.Fatal("a bigger city should estimate larger than a smaller one")
	}
	if big > 60e6 {
		t.Fatalf("bengaluru estimated at %.1f MB, which nobody would tap", float64(big)/1e6)
	}
}

func TestSizeUsesTheTruthOnceItExists(t *testing.T) {
	dir := t.TempDir()
	cache, err := newmapcache(dir, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}
	if cache.have(c.id) {
		t.Fatal("an empty cache should hold nothing")
	}
	estimated := sizefor(cache, c)

	// a cut archive of a known size must be reported rather than guessed at.
	if err := os.WriteFile(cache.path(c.id), make([]byte, 1234567), 0o644); err != nil {
		t.Fatal(err)
	}
	if !cache.have(c.id) {
		t.Fatal("cache should now hold it")
	}
	if got := sizefor(cache, c); got != 1234567 {
		t.Fatalf("expected the real size 1234567, got %d (estimate was %d)", got, estimated)
	}
}

// TestCutRegionLive cuts a real city out of the Protomaps planet.
//
// what a pass proves that no unit test can: the planet build key still
// resolves (they are dated and only a week is kept, so a stale one breaks every
// cut at once), the bbox we build is accepted, and go-pmtiles writes an archive
// this box can actually serve.
func TestCutRegionLive(t *testing.T) {
	if os.Getenv("HEJJE_LIVE_MAPS") == "" {
		t.Skip("set HEJJE_LIVE_MAPS=1 to cut a real region")
	}
	dir := t.TempDir()
	cache, err := newmapcache(dir, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Fatal("mysuru not in the table")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	start := time.Now()
	p, err := cache.ensure(ctx, c)
	if err != nil {
		t.Fatalf("cut failed: %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("cut %s in %s, %.1f MB", c.name, time.Since(start).Round(time.Second), float64(fi.Size())/1e6)
	if fi.Size() < 500_000 {
		t.Fatalf("archive is only %d bytes, which is not a city", fi.Size())
	}
	// the header is written last, so its presence is what proves the cut ran to
	// completion rather than dying partway with the file already full size.
	head := make([]byte, 7)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Read(head); err != nil {
		t.Fatal(err)
	}
	if string(head) != "PMTiles" {
		t.Fatalf("no PMTiles magic at the front, got %q", head)
	}

	// asking again must not cut again.
	second := time.Now()
	if _, err := cache.ensure(ctx, c); err != nil {
		t.Fatalf("second ensure failed: %v", err)
	}
	if elapsed := time.Since(second); elapsed > 2*time.Second {
		t.Fatalf("a cached region took %s, so it was cut twice", elapsed)
	}
}

func TestNearestPrefersTheMetroYouAreStandingIn(t *testing.T) {
	// A runner in a Bengaluru suburb is inside the city's box and also near
	// some smaller town. The map they want is the city.
	c, ok := nearestcity(12.9507, 77.5848) // Lalbagh
	if !ok {
		t.Fatal("nothing found in central Bengaluru")
	}
	if c.id != "bengaluru-in" {
		t.Fatalf("expected bengaluru-in, got %q (%s)", c.id, c.name)
	}
}

func TestNearestFallsBackToTheClosestCentre(t *testing.T) {
	// Somewhere between towns, inside nobody's box: the nearest centre is
	// still the right answer, because that is where the roads go.
	if _, ok := nearestcity(12.60, 77.10); !ok {
		t.Fatal("expected a fallback city in rural Karnataka")
	}
}

func TestNearestGivesUpInTheOcean(t *testing.T) {
	// Offering a city 900km away would download a map of somewhere the user
	// is emphatically not.
	if c, ok := nearestcity(-40.0, -140.0); ok {
		t.Fatalf("expected nothing in the South Pacific, got %q", c.name)
	}
}

// ─── publishing to the bucket ───────────────────────────────────────────────

// mapsbucket is a stand-in for the map bucket: just enough of PUT and HEAD to
// exercise the publish path without a network.
//
// Purpose-built rather than reusing account_test.go's fakebucket, which speaks
// the list and delete verbs the account sweep needs and none of these.
type mapsbucket struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
	heads   int
}

func newmapsbucket() *mapsbucket {
	return &mapsbucket{objects: map[string][]byte{}}
}

func (b *mapsbucket) handler(bucket string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()

		// path-style addressing: everything after /<bucket>/ is the key
		key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/"+bucket), "/")
		switch r.Method {
		case http.MethodPut:
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			b.objects[key] = body
			b.puts++
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			b.heads++
			obj, ok := b.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(obj)))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
}

func (b *mapsbucket) get(key string) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	obj, ok := b.objects[key]
	return obj, ok
}

// newpublishingcache wires a cache to [bucket], pins the planet build so
// nothing here reaches for the network, and pins the month so nothing fails at
// midnight on the last day of one. The build is normally looked up hourly from
// Protomaps; a test that did that would fail on a bad train.
//
// It returns the edition everything is published under.
func newpublishingcache(t *testing.T, bucket *mapsbucket) (*mapcache, string) {
	t.Helper()
	srv := httptest.NewServer(bucket.handler("hejje-maps-test"))
	t.Cleanup(srv.Close)

	cache, err := newmapcache(t.TempDir(), &r2{
		endpoint: srv.URL,
		bucket:   "hejje-maps-test",
		region:   "auto",
		access:   "0123456789abcdef0123456789abcdef",
		secret:   "test-secret",
	}, "https://maps.example.test/")
	if err != nil {
		t.Fatal(err)
	}

	buildmu.Lock()
	buildkey, buildwhen = "20260831.pmtiles", time.Now()
	buildmu.Unlock()
	clock := editionclock
	editionclock = func() time.Time { return time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() {
		buildmu.Lock()
		buildkey, buildwhen = "", time.Time{}
		buildmu.Unlock()
		editionclock = clock
	})
	return cache, "2026-08"
}

func TestRegionKeyCarriesTheEdition(t *testing.T) {
	got := regionkey("2026-08", "mysuru-in")
	want := "regions/2026-08/mysuru-in.pmtiles"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// The edition has to be its own path segment, so a month's cuts sit under
	// one prefix.
	if !strings.HasPrefix(got, "regions/2026-08/") {
		t.Fatalf("%q does not sit under a per-edition prefix", got)
	}
}

// TestEditionIsTheMonth is the reason editions exist. Protomaps publishes a new
// planet every day, and keying on that put a fresh copy of every city in the
// bucket every day.
func TestEditionIsTheMonth(t *testing.T) {
	clock := editionclock
	t.Cleanup(func() { editionclock = clock })
	at := func(s string) string {
		ts, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		editionclock = func() time.Time { return ts }
		return currentedition()
	}

	if first, last := at("2026-10-01T00:05:00Z"), at("2026-10-31T23:55:00Z"); first != last {
		t.Fatalf("one month gave two editions, %q and %q", first, last)
	}
	if got := at("2026-11-01T00:05:00Z"); got != "2026-11" {
		t.Fatalf("got %q, want 2026-11", got)
	}
	// UTC, so dev and prod, which share keys, agree on the month wherever the
	// box thinks it is.
	if got := at("2026-10-31T22:00:00-05:00"); got != "2026-11" {
		t.Fatalf("got %q, want the UTC month 2026-11", got)
	}
}

func TestPublishingNeedsBothHalves(t *testing.T) {
	dir := t.TempDir()
	// Credentials with nowhere public to send anybody, and an origin with no
	// credentials to upload with, are each as good as no bucket at all.
	for _, tc := range []struct {
		name   string
		bucket *r2
		origin string
	}{
		{"neither", nil, ""},
		{"credentials only", &r2{endpoint: "x", bucket: "y", access: "z", secret: "w"}, ""},
		{"origin only", nil, "https://maps.example.test"},
	} {
		cache, err := newmapcache(dir, tc.bucket, tc.origin)
		if err != nil {
			t.Fatal(err)
		}
		if cache.publishing() {
			t.Fatalf("%s: expected the local path, not a redirect", tc.name)
		}
	}
}

// TestPublishUploadsAndDropsTheLocalCopy is the whole point of stage one: the
// box cuts once, the bucket keeps it, and the disk the vaults live on does not
// grow by a city every time somebody records in a new one.
func TestPublishUploadsAndDropsTheLocalCopy(t *testing.T) {
	bucket := newmapsbucket()
	cache, edition := newpublishingcache(t, bucket)
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}

	// Stand in for the cut itself: with the archive already on disk, ensure()
	// short-circuits and never shells out to go-pmtiles, so this covers the
	// publish half without needing the cutter or the planet.
	archive := []byte("not really pmtiles, but a known number of bytes")
	if err := os.WriteFile(cache.scratch(edition, c.id), archive, 0o644); err != nil {
		t.Fatal(err)
	}

	u, err := cache.publish(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://maps.example.test/" + regionkey(edition, c.id); u != want {
		t.Fatalf("redirected to %q, want %q", u, want)
	}
	stored, ok := bucket.get(regionkey(edition, c.id))
	if !ok {
		t.Fatal("nothing reached the bucket")
	}
	if string(stored) != string(archive) {
		t.Fatalf("stored %d bytes, uploaded %d", len(stored), len(archive))
	}
	if _, err := os.Stat(cache.scratch(edition, c.id)); !os.IsNotExist(err) {
		t.Fatal("the local copy should be gone once the object is up")
	}

	// Asking again must not cut, upload, or even reach the bucket: the memo
	// answers it. That is what keeps a popular city from costing a HEAD per
	// download.
	if _, err := cache.publish(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if bucket.puts != 1 {
		t.Fatalf("expected one upload for two asks, got %d", bucket.puts)
	}
}

// TestSizeSurvivesPublishing guards the regression publishing invites: the
// catalogue used to read sizes off the local file, which publishing deletes.
// Without the memo every published city would go back to advertising an
// estimate, and a row that says "about 33 MB" for a 14 MB download is a row
// somebody declines for the wrong reason.
func TestSizeSurvivesPublishing(t *testing.T) {
	bucket := newmapsbucket()
	cache, edition := newpublishingcache(t, bucket)
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}
	if cache.known(c.id) {
		t.Fatal("an empty cache should hold nothing")
	}

	archive := make([]byte, 1234567)
	if err := os.WriteFile(cache.scratch(edition, c.id), archive, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.publish(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cache.scratch(edition, c.id)); !os.IsNotExist(err) {
		t.Fatal("the local copy should be gone")
	}
	if !cache.known(c.id) {
		t.Fatal("a published region is still a known size, not a guess")
	}
	if got := sizefor(cache, c); got != 1234567 {
		t.Fatalf("expected the real size 1234567 after publishing, got %d", got)
	}
}

// TestRegionJSONOffersAStreamOnlyWhenItExists covers the contract stage two
// leans on: "url" present means the phone can read street detail right now,
// absent means draw the global archive. Absent is not an error, and asking the
// question must never start a cut — a search box that hung for twenty seconds
// per keystroke would be a worse screen than one that says nothing.
func TestRegionJSONOffersAStreamOnlyWhenItExists(t *testing.T) {
	bucket := newmapsbucket()
	cache, edition := newpublishingcache(t, bucket)
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}

	if row := regionjson(cache, c, true); row["url"] != nil {
		t.Fatalf("nothing is published yet, so no url should be offered: %v", row["url"])
	}
	if _, err := os.Stat(cache.scratch(edition, c.id)); !os.IsNotExist(err) {
		t.Fatal("asking whether a region is streamable must not cut one")
	}

	archive := []byte("stand-in for a real cut")
	if err := os.WriteFile(cache.scratch(edition, c.id), archive, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.publish(context.Background(), c); err != nil {
		t.Fatal(err)
	}

	row := regionjson(cache, c, false)
	want := "https://maps.example.test/" + regionkey(edition, c.id)
	if row["url"] != want {
		t.Fatalf("got %v, want %q", row["url"], want)
	}
	// The trailing slash on the configured origin must not survive into the
	// URL: "…test//regions/…" is a different object key on most origins and
	// a 404 on this one.
	if strings.Contains(want, "//regions/") {
		t.Fatalf("double slash in %q", want)
	}
}

// TestSearchDoesNotProbeTheBucket keeps the search path off the network. The
// memo may answer, but twenty-five rows must never become twenty-five HEADs
// for one keystroke.
func TestSearchDoesNotProbeTheBucket(t *testing.T) {
	bucket := newmapsbucket()
	cache, _ := newpublishingcache(t, bucket)
	for _, c := range searchcities("san", 25) {
		regionjson(cache, c, false)
	}
	if bucket.heads != 0 {
		t.Fatalf("search opened %d connections to the bucket, expected none", bucket.heads)
	}
}

// TestNearestProbesOnce is the other half: one city, one HEAD, and the answer
// remembered so a second ask is free.
func TestNearestProbesOnce(t *testing.T) {
	bucket := newmapsbucket()
	cache, edition := newpublishingcache(t, bucket)
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}
	// Put the object there without going through publish, standing in for the
	// other deployment — or this one before a restart — having cut it.
	bucket.objects[regionkey(edition, c.id)] = []byte("cut by somebody else")

	if row := regionjson(cache, c, true); row["url"] == nil {
		t.Fatal("a probe should find an object that is already in the bucket")
	}
	if bucket.heads != 1 {
		t.Fatalf("expected exactly one HEAD, got %d", bucket.heads)
	}
	if row := regionjson(cache, c, false); row["url"] == nil {
		t.Fatal("the memo should answer the second ask without a probe")
	}
	if bucket.heads != 1 {
		t.Fatalf("the second ask probed again: %d HEADs", bucket.heads)
	}
	// And the size learned from the probe replaces the estimate.
	if got := sizefor(cache, c); got != int64(len("cut by somebody else")) {
		t.Fatalf("expected the probed size, got %d", got)
	}
}

// TestPublishWillNotReuseAnEarlierEditionsCut is the one that would have
// shipped wrong. A cut is deleted once it is published, so a file left in the
// cache dir is one whose upload failed — and publishing it under a later
// edition's key would put old roads behind a URL naming a month they did not
// come from, cached as immutable for a year.
func TestPublishWillNotReuseAnEarlierEditionsCut(t *testing.T) {
	bucket := newmapsbucket()
	cache, edition := newpublishingcache(t, bucket)
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}

	// A cut sitting where the pre-publishing server used to keep them, and
	// where a cut from any other edition would also land.
	stale := []byte("roads from some earlier month")
	if err := os.WriteFile(cache.path(c.id), stale, 0o644); err != nil {
		t.Fatal(err)
	}
	// And one from a genuinely different edition, named as that edition.
	if err := os.WriteFile(cache.scratch("2026-07", c.id), stale, 0o644); err != nil {
		t.Fatal(err)
	}

	// Publishing must not pick up either. It has no cutter here, so the only
	// way it can succeed is by reusing one of them — which is the bug.
	_, err := cache.publish(context.Background(), c)
	if err == nil {
		if stored, ok := bucket.get(regionkey(edition, c.id)); ok && string(stored) == string(stale) {
			t.Fatal("published a cut from another edition under this edition's key")
		}
		t.Fatal("expected the cut to be attempted rather than an old file reused")
	}
	if _, published := bucket.get(regionkey(edition, c.id)); published {
		t.Fatal("nothing should have reached the bucket")
	}

	// The right file, stamped with this edition, is used.
	fresh := []byte("roads from the edition being published")
	if err := os.WriteFile(cache.scratch(edition, c.id), fresh, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.publish(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	stored, ok := bucket.get(regionkey(edition, c.id))
	if !ok {
		t.Fatal("nothing reached the bucket")
	}
	if string(stored) != string(fresh) {
		t.Fatalf("published %q, expected the current edition's cut", stored)
	}
}

// ─── warming ────────────────────────────────────────────────────────────────

func TestWarmStopsAtTheStorageCeiling(t *testing.T) {
	bucket := newmapsbucket()
	cache, edition := newpublishingcache(t, bucket)
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}
	// Stand in for an edition's worth of cities already published.
	cache.remember("somewhere-else", publishedregion{edition: edition, bytes: maxpublishedbytes})
	if cache.warmed(edition) < maxpublishedbytes {
		t.Fatal("the ceiling should already be reached")
	}
	if cache.trywarm(c) {
		t.Fatal("warming should stop once an edition is at its ceiling")
	}
	// A cut somebody asked for by name is a different budget and is unaffected:
	// nothing here consumed a slot.
	if len(cache.cutslots) != 0 {
		t.Fatal("a declined warm should not hold a cut slot")
	}
}

func TestWarmedCountsOnlyTheCurrentEdition(t *testing.T) {
	bucket := newmapsbucket()
	cache, edition := newpublishingcache(t, bucket)
	cache.remember("this-month", publishedregion{edition: edition, bytes: 1000})
	cache.remember("last-month", publishedregion{edition: "2026-07", bytes: 9_000_000})
	// Old editions age out of the bucket under a lifecycle rule, so counting
	// them would refuse to warm over storage that is on its way out.
	if got := cache.warmed(edition); got != 1000 {
		t.Fatalf("counted %d, expected only this edition's 1000", got)
	}
}

func TestWarmSlotsAreBounded(t *testing.T) {
	bucket := newmapsbucket()
	cache, _ := newpublishingcache(t, bucket)
	// Fill every slot, as a burst of views on a busy box would.
	for range maxwarms {
		cache.cutslots <- struct{}{}
	}
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}
	if cache.trywarm(c) {
		t.Fatal("warming should be dropped rather than queued when the box is busy")
	}
}

// takenslots fills every cut slot, as a box busy cutting would have them.
func takenslots(t *testing.T) *mapcache {
	t.Helper()
	cache, err := newmapcache(t.TempDir(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for range maxcuts {
		cache.cutting <- struct{}{}
	}
	return cache
}

// Every cut runs holding one of maxcuts slots, downloads included. Downloads
// were uncapped, and they are the unauthenticated half: a few addresses asking
// for a few cold cities each started that many extracts side by side. A cut
// that finds every slot taken waits its turn, but only briefly.
func TestCutsWaitBrieflyForOneOfFewSlots(t *testing.T) {
	cache := takenslots(t)
	cache.cutwait = 50 * time.Millisecond
	start := time.Now()
	if err := cache.acquirecut(context.Background()); !errors.Is(err, errcutbusy) {
		t.Fatalf("every slot taken: got %v, want errcutbusy", err)
	}
	if waited := time.Since(start); waited < cache.cutwait {
		t.Fatalf("gave up after %s, without waiting its turn", waited)
	}
	// a slot that comes free during the wait is taken
	cache.cutwait = 5 * time.Second
	go func() {
		time.Sleep(20 * time.Millisecond)
		<-cache.cutting
	}()
	if err := cache.acquirecut(context.Background()); err != nil {
		t.Fatalf("a slot freed during the wait: got %v", err)
	}
}

// Only so many may queue. One past maxcutwaiters is told busy at once, rather
// than holding a connection, and an apache worker, open while it waits.
func TestCutQueueIsBounded(t *testing.T) {
	cache := takenslots(t)
	cache.cutwait = 10 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	for range maxcutwaiters {
		go func() {
			cache.acquirecut(ctx)
			done <- struct{}{}
		}()
	}
	t.Cleanup(func() {
		cancel()
		for range maxcutwaiters {
			<-done
		}
	})
	for deadline := time.Now().Add(2 * time.Second); cache.waiting.Load() < maxcutwaiters; {
		if time.Now().After(deadline) {
			t.Fatal("the queue never filled")
		}
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	if err := cache.acquirecut(context.Background()); !errors.Is(err, errcutbusy) {
		t.Fatalf("one past a full queue: got %v, want errcutbusy", err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("one past a full queue waited %s instead of being refused at once", waited)
	}
}

// Busy reaches the phone as a 503 with a Retry-After, not as a failed cut: the
// region is fine, the box is occupied, and the download should come back.
func TestDownloadAnswersBusyWhileTheCutterIs(t *testing.T) {
	cache := takenslots(t)
	cache.cutwait = 20 * time.Millisecond
	c, ok := citybyid("mysuru-in")
	if !ok {
		t.Skip("mysuru not in the table")
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/maps/region/"+c.id+".pmtiles", nil)
	req.SetPathValue("id", c.id+".pmtiles")
	rec := httptest.NewRecorder()
	downloadmap(cache, newratelimiter(10, 1), rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" ||
		!strings.Contains(rec.Body.String(), `"busy"`) {
		t.Fatalf("got %d %s (Retry-After %q), want 503 busy with a Retry-After",
			rec.Code, rec.Body.String(), rec.Header().Get("Retry-After"))
	}
}

// TestWarmNeedsAuthentication is the guard the whole endpoint exists behind: a
// cut costs fifteen seconds and tens of megabytes, so an unauthenticated caller
// must not be able to start one.
func TestWarmNeedsAuthentication(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.db.Close()
	cache, err := newmapcache(dir, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	limit := newratelimiter(10, 0.05)

	body := `{"lat":51.4816,"lon":-3.1791}` // Cardiff
	req := httptest.NewRequest(http.MethodPost, "/v1/maps/warm", strings.NewReader(body))
	rec := httptest.NewRecorder()
	warmmap(c, cache, limit, rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("an unsigned warm was answered %d, expected 401", rec.Code)
	}
	// And nothing was spent: no cut started, no slot taken.
	if len(cache.cutslots) != 0 {
		t.Fatal("a refused warm took a cut slot")
	}
}
