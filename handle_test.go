// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// shortuuids as the clients mint them: 10 base62 chars, case significant.
const (
	aliceshort = "AliceShrt1"
	bobshort   = "BobShort22"
)

// the deployed schema before handles existed. CREATE TABLE IF NOT EXISTS
// skips a table that is already there, so a live central.db only ever gets
// the new columns through migrate — this is the one path the other tests,
// which all start from an empty directory, never take.
const preHandleDDL = `
CREATE TABLE IF NOT EXISTS profiles (
	uuid TEXT NOT NULL UNIQUE,
	shortuuid TEXT NOT NULL UNIQUE,
	firstname TEXT NOT NULL,
	lastname TEXT NOT NULL,
	publickey TEXT NOT NULL,
	keybackup TEXT,
	profileimage TEXT,
	bannerimage TEXT,
	followingcount INTEGER NOT NULL DEFAULT 0,
	followercount INTEGER NOT NULL DEFAULT 0,
	meta TEXT,
	createdat INTEGER NOT NULL
);`

func TestMigrateAddsHandleToExistingDB(t *testing.T) {
	dir := t.TempDir()
	old, err := sql.Open("sqlite", filepath.Join(dir, "central.db"))
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	if _, err := old.Exec(preHandleDDL); err != nil {
		t.Fatalf("legacy ddl: %v", err)
	}
	// a profile that predates the column, to prove the backfill-free design:
	// it must survive with a null handle rather than needing a data rewrite
	if _, err := old.Exec(
		`INSERT INTO profiles (uuid, shortuuid, firstname, lastname, publickey, createdat)
		 VALUES (?, ?, 'A', 'L', 'key', 1)`, aliceuuid, aliceshort); err != nil {
		t.Fatalf("legacy insert: %v", err)
	}
	old.Close()

	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral on legacy db: %v", err)
	}
	defer c.db.Close()

	for _, col := range []string{"handle", "handleupdatedat"} {
		has, err := hascolumn(c.db, "profiles", col)
		if err != nil || !has {
			t.Fatalf("profiles.%s after migrate: has=%v err=%v", col, has, err)
		}
	}
	// the unique index is what makes a claim race-safe, so its absence would
	// be a silent correctness hole rather than a loud failure
	for _, idx := range []string{"profiles_handle", "profiles_shortuuid_fold"} {
		var name string
		err := c.db.QueryRow(
			`SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?`, idx).Scan(&name)
		if err != nil {
			t.Fatalf("index %s after migrate: %v", idx, err)
		}
	}

	// the pre-existing row reads back, with no handle and its shortuuid intact
	p, err := c.profilebyuuid(aliceuuid)
	if err != nil || p == nil || p.Handle != nil || p.ShortUUID != aliceshort {
		t.Fatalf("legacy profile after migrate: %+v err=%v", p, err)
	}
	// and it can claim one, while its own shortuuid stays reserved
	if ok, err := c.sethandle(aliceuuid, "runner"); err != nil || !ok {
		t.Fatalf("claim on migrated db: ok=%v err=%v", ok, err)
	}
	if taken, err := c.handletaken("aliceshrt1", bobuuid); err != nil || !taken {
		t.Fatalf("shortuuid guard on migrated db: taken=%v err=%v", taken, err)
	}
	// opening again must be a no-op, not a second migration attempt
	c.db.Close()
	if _, err := opencentral(dir); err != nil {
		t.Fatalf("reopen migrated db: %v", err)
	}
}

// clears the change cooldown, so a test can try several handles in a row
// without the second one coming back 429. the only part of this the api
// deliberately offers no way to do.
func agehandle(t *testing.T, c *central, uuid string) {
	t.Helper()
	past := time.Now().Add(-handlecooldown - time.Hour).UnixMilli()
	if _, err := c.db.Exec(
		`UPDATE profiles SET handleupdatedat = ? WHERE uuid = ?`, past, uuid); err != nil {
		t.Fatalf("age handle: %v", err)
	}
}

func (tc *testclient) claimhandle(handle string) (int, map[string]any) {
	body, _ := json.Marshal(handlereq{Handle: handle})
	return tc.do("POST", "/v1/profile/handle", body)
}

func (tc *testclient) checkhandle(handle string) (int, map[string]any) {
	return tc.do("GET", "/v1/profile/handle/available?handle="+handle, nil)
}

func TestHandleShape(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"runner", ""},
		{"a.b_c9", ""},
		{"abc", ""},
		{"ab", "handlelength"},
		{"", "handlelength"},
		{"abcdefghijklmnopqrstuvwxyz01234", "handlelength"},
		{"bad-handle", "handlecharset"},
		{"bad handle", "handlecharset"},
		{"héllo", "handlecharset"},
		{".bob", "handleseparator"},
		{"bob_", "handleseparator"},
		{"bo..b", "handleseparator"},
		{"bo._b", "handleseparator"},
		{"admin", "handlereserved"},
		// exactly ten alphanumerics is the shortuuid space, refused whole
		{"abcdefghij", "handleprofilecode"},
		{"0123456789", "handleprofilecode"},
		{"a1b2c3d4e5", "handleprofilecode"},
		// ...and only that. one either side, or a separator anywhere in it,
		// puts the string somewhere no shortuuid can reach.
		{"abcdefghi", ""},
		{"abcdefghijk", ""},
		{"abcdefgh.i", ""},
		{"abcdefgh_i", ""},
	} {
		if got := handleshapeerror(tt.in); got != tt.want {
			t.Errorf("handleshapeerror(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	// what a user pastes out of a chat message or types with a stray shift
	for _, tt := range []struct{ in, want string }{
		{" @TrailRunner ", "trailrunner"},
		{"RUNNER", "runner"},
		{"@a.b", "a.b"},
	} {
		if got := normalizehandle(tt.in); got != tt.want {
			t.Errorf("normalizehandle(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestHandleClaim(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, aliceshort, alicedevice)
	bob := bootstrapuser(t, base, bobuuid, bobshort, bobdevice)

	// a fresh profile has no handle at all — the column stays null until a
	// claim, so clients fall back to the shortuuid
	code, resp := alice.do("GET", "/v1/profile/get", nil)
	if code != 200 || resp["handle"] != nil {
		t.Fatalf("fresh profile: got %d handle=%v, want 200 nil", code, resp["handle"])
	}

	if code, resp := alice.claimhandle(" @Runner "); code != 200 || resp["handle"] != "runner" {
		t.Fatalf("claim: got %d %v, want 200 handle=runner", code, resp)
	}

	// resolving works from either kind of string, and the shortuuid keeps
	// working with its case intact
	for _, lookup := range []string{"runner", "RUNNER", "@runner", aliceshort} {
		code, resp := bob.do("GET", "/v1/profile/get?handle="+lookup, nil)
		if code != 200 || resp["uuid"] != aliceuuid {
			t.Fatalf("lookup %q: got %d %v, want alice", lookup, code, resp)
		}
	}
	// a handle nobody holds is a clean 404, not somebody else's profile
	if code, _ := bob.do("GET", "/v1/profile/get?handle=nobodyhome", nil); code != 404 {
		t.Fatalf("unknown handle: got %d, want 404", code)
	}

	// taken, whatever case it is asked for in
	for _, want := range []string{"runner", "RUNNER"} {
		if code, resp := bob.claimhandle(want); code != 409 || resp["error"] != "handletaken" {
			t.Fatalf("claim taken %q: got %d %v, want 409 handletaken", want, code, resp)
		}
	}

	// a shortuuid is refused as a handle by shape, before availability is ever
	// consulted — so it reads as 400, not 409, and applies to your own as much
	// as to anyone else's. see TestHandleCannotEnterShortUuidSpace.
	for _, want := range []string{aliceshort, "aliceshrt1", "ALICESHRT1", bobshort} {
		if code, resp := bob.claimhandle(want); code != 400 || resp["error"] != "handleprofilecode" {
			t.Fatalf("claim shortuuid %q: got %d %v, want 400 handleprofilecode", want, code, resp)
		}
	}

	// shape rejections reach the client as something it can render
	for _, tt := range []struct {
		in   string
		want string
	}{
		{"ab", "handlelength"},
		{"bad-handle", "handlecharset"},
		{".bob", "handleseparator"},
		{"admin", "handlereserved"},
	} {
		if code, resp := alice.claimhandle(tt.in); code != 400 || resp["error"] != tt.want {
			t.Fatalf("claim %q: got %d %v, want 400 %s", tt.in, code, resp, tt.want)
		}
	}
}

func TestHandleAvailability(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, aliceshort, alicedevice)
	bob := bootstrapuser(t, base, bobuuid, bobshort, bobdevice)

	if code, resp := alice.claimhandle("runner"); code != 200 {
		t.Fatalf("claim: got %d %v", code, resp)
	}

	for _, tt := range []struct {
		in     string
		free   bool
		reason any
	}{
		{"freeone", true, nil},
		{"runner", false, "handletaken"},
		{"RUNNER", false, "handletaken"},
		// the shortuuid space, refused by shape before the database is asked
		{"aliceshrt1", false, "handleprofilecode"},
		{"ab", false, "handlelength"},
		{"admin", false, "handlereserved"},
	} {
		code, resp := bob.checkhandle(tt.in)
		if code != 200 || resp["available"] != tt.free || resp["reason"] != tt.reason {
			t.Fatalf("available %q: got %d %v, want available=%v reason=%v",
				tt.in, code, resp, tt.free, tt.reason)
		}
	}

	// your own handle reads as available to you, so re-submitting an
	// unchanged picker field is not an error
	if code, resp := alice.checkhandle("runner"); code != 200 || resp["available"] != true {
		t.Fatalf("own handle: got %d %v, want available", code, resp)
	}
}

func TestHandleCooldownAndRelease(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, aliceshort, alicedevice)
	bob := bootstrapuser(t, base, bobuuid, bobshort, bobdevice)

	if code, resp := alice.claimhandle("runner"); code != 200 {
		t.Fatalf("claim: got %d %v", code, resp)
	}
	// a second change inside the window is refused, with the wait attached so
	// the client can say when rather than just no
	code, resp := alice.claimhandle("sprinter")
	if code != 429 || resp["error"] != "handlecooldown" {
		t.Fatalf("cooldown: got %d %v, want 429 handlecooldown", code, resp)
	}
	if wait, _ := resp["retryafterms"].(float64); wait <= 0 {
		t.Fatalf("cooldown: retryafterms = %v, want positive", resp["retryafterms"])
	}
	// re-claiming the current handle stays a no-op success
	if code, resp := alice.claimhandle("runner"); code != 200 || resp["handle"] != "runner" {
		t.Fatalf("reclaim own: got %d %v, want 200 runner", code, resp)
	}

	// age the claim past the window, the only part of this the api cannot do
	agehandle(t, c, aliceuuid)

	if code, resp := alice.claimhandle("sprinter"); code != 200 || resp["handle"] != "sprinter" {
		t.Fatalf("change: got %d %v, want 200 sprinter", code, resp)
	}
	// and the old one is free immediately — no history, by design. the qr
	// codes that must not move are shortuuid-based, so nothing breaks.
	if code, resp := bob.claimhandle("runner"); code != 200 || resp["handle"] != "runner" {
		t.Fatalf("claim released: got %d %v, want 200 runner", code, resp)
	}
	// the released handle now resolves to its new owner
	code, resp = alice.do("GET", "/v1/profile/get?handle=runner", nil)
	if code != 200 || resp["uuid"] != bobuuid {
		t.Fatalf("resolve released: got %d %v, want bob", code, resp)
	}
	// while alice's shortuuid still resolves to alice, as it always will
	code, resp = bob.do("GET", "/v1/profile/get?handle="+aliceshort, nil)
	if code != 200 || resp["uuid"] != aliceuuid {
		t.Fatalf("resolve shortuuid: got %d %v, want alice", code, resp)
	}
}

// /v1/profile/set is a blind overwrite of the mutable subset; a handle in its
// body must not be a way around validation, uniqueness or the cooldown.
func TestSetProfileIgnoresHandle(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, aliceshort, alicedevice)
	bob := bootstrapuser(t, base, bobuuid, bobshort, bobdevice)

	if code, resp := alice.claimhandle("runner"); code != 200 {
		t.Fatalf("claim: got %d %v", code, resp)
	}

	stolen := "runner"
	body, _ := json.Marshal(profile{
		UUID: bobuuid, Handle: &stolen, FirstName: "Bob", LastName: "B",
	})
	code, resp := bob.do("POST", "/v1/profile/set", body)
	if code != 200 {
		t.Fatalf("setprofile: got %d %v", code, resp)
	}
	if resp["handle"] != nil {
		t.Fatalf("setprofile granted a handle: %v", resp["handle"])
	}
	// and alice still holds it
	code, resp = bob.do("GET", "/v1/profile/get?handle=runner", nil)
	if code != 200 || resp["uuid"] != aliceuuid {
		t.Fatalf("resolve after setprofile: got %d %v, want alice", code, resp)
	}
}

// the collision between the two namespaces, closed by shape rather than by
// lookup: the ten-character alphanumeric space belongs to shortuuids, so a
// handle in it is refused whether or not anybody holds it yet. that is what
// makes a *later* registration safe — the case a database check could never
// have covered.
func TestHandleCannotEnterShortUuidSpace(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, aliceshort, alicedevice)

	// bob does not exist, so nothing in the database objects to this. the
	// shape rule does, which is the entire point.
	for _, want := range []string{"bobshort22", "BobShort22", "abcdefghij", "0123456789"} {
		code, resp := alice.claimhandle(want)
		if code != 400 || resp["error"] != "handleprofilecode" {
			t.Fatalf("claim %q: got %d %v, want 400 handleprofilecode", want, code, resp)
		}
	}
	// the picker is told the same thing before the user submits
	if code, resp := alice.checkhandle("abcdefghij"); code != 200 ||
		resp["available"] != false || resp["reason"] != "handleprofilecode" {
		t.Fatalf("available: got %d %v, want unavailable handleprofilecode", code, resp)
	}

	// ten characters is the *only* length that overlaps, and only without a
	// separator — everything either side of it stays claimable
	for _, want := range []string{"bobshort2", "bobshort223", "bob.short2", "bob_short2"} {
		if code, resp := alice.claimhandle(want); code != 200 {
			t.Fatalf("claim %q: got %d %v, want 200", want, code, resp)
		}
		agehandle(t, c, aliceuuid) // so the next candidate isn't a cooldown hit
	}

	// bob can now register into that space, and nothing has to give way
	bootstrapuser(t, base, bobuuid, bobshort, bobdevice)
	code, resp := alice.do("GET", "/v1/profile/get?handle="+bobshort, nil)
	if code != 200 || resp["uuid"] != bobuuid {
		t.Fatalf("resolve bob: got %d %v, want bob", code, resp)
	}
}

// a shortuuid is claimed forever and resolves ahead of any handle, so an
// arbitrary string in that field would let a client shadow somebody's @name.
// the shape check at bootstrap is what the handle rule above rests on.
func TestBootstrapRejectsMalformedShortUuid(t *testing.T) {
	for _, bad := range []string{
		"runner",        // a handle-shaped squat: the attack the check exists for
		"",              // absent entirely
		"toolongforten", // 13
		"abcdefghi",     // 9
		"abcdefghi_",    // right length, not base62
		"abcdefghi-",
	} {
		base := newserver(t)
		tc := newclient(t, base)
		tc.useruuid, tc.deviceuuid = aliceuuid, alicedevice
		backup := "encrypted-privatekey-backup"
		body, _ := json.Marshal(bootstrapreq{
			Profile: profile{
				UUID: aliceuuid, ShortUUID: bad, FirstName: "A", LastName: "L",
				PublicKey: tc.publickeyb64(), KeyBackup: &backup,
			},
			Device: deviceinfo{UUID: alicedevice, Name: "dev", Agent: "android"},
			Row: row{
				Seq: 1, UUID: "row-alice", UserUUID: aliceuuid,
				CreatedAt: 1001, ModifiedAt: 1001,
				TableName: "profiles", TableUUID: aliceuuid,
				Data: "ciphertext", Key: "wrappedkey",
			},
		})
		code, resp := tc.do("POST", "/v1/sync/bootstrap", body)
		if code != 400 || resp["error"] != "invalidshortuuid" {
			t.Fatalf("bootstrap %q: got %d %v, want 400 invalidshortuuid", bad, code, resp)
		}
	}
}

// bootstrap is trust-on-first-use for the shortuuid; it must not also hand
// out a handle, or the validated claim path could be skipped entirely.
func TestBootstrapIgnoresHandle(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	tc.useruuid, tc.deviceuuid = aliceuuid, alicedevice
	wanted := "admin"
	backup := "encrypted-privatekey-backup"
	body, _ := json.Marshal(bootstrapreq{
		Profile: profile{
			UUID: aliceuuid, ShortUUID: aliceshort, Handle: &wanted,
			FirstName: "A", LastName: "L", PublicKey: tc.publickeyb64(), KeyBackup: &backup,
		},
		Device: deviceinfo{UUID: alicedevice, Name: "dev", Agent: "android"},
		Row: row{
			Seq: 1, UUID: "row-alice", UserUUID: aliceuuid,
			CreatedAt: 1001, ModifiedAt: 1001,
			TableName: "profiles", TableUUID: aliceuuid,
			Data: "ciphertext", Key: "wrappedkey",
		},
	})
	code, resp := tc.do("POST", "/v1/sync/bootstrap", body)
	if code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	}
	tc.cookie = resp["cookie"].(string)

	code, resp = tc.do("GET", "/v1/profile/get", nil)
	if code != 200 || resp["handle"] != nil {
		t.Fatalf("bootstrap granted a handle: got %d %v", code, resp)
	}
}

// handle/available is rationed because it is a membership oracle over the
// namespace, and a profile lookup by handle or shortuuid is the same oracle
// with the profile attached, so they spend from one bucket. by uuid is not a
// question about the namespace, and stays unlimited: it is how the apps
// refresh the people they already know.
func TestHandleLookupsShareTheNamespaceLimit(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	for i := 0; i < 20; i++ {
		if code, resp := alice.do("GET", "/v1/profile/get?handle=nobody"+itoa(i), nil); code != 404 {
			t.Fatalf("lookup %d inside the burst: got %d %v, want 404", i, code, resp)
		}
	}
	for _, path := range []string{
		"/v1/profile/get?handle=nobody20",
		"/v1/profile/get?shortuuid=bob0000001",
		"/v1/profile/handle/available?handle=somebody",
	} {
		if code, resp := alice.do("GET", path, nil); code != 429 || resp["error"] != "ratelimited" {
			t.Fatalf("%s past the shared burst: got %d %v, want 429 ratelimited", path, code, resp)
		}
	}
	if code, resp := alice.do("GET", "/v1/profile/get?uuid="+bobuuid, nil); code != 200 {
		t.Fatalf("a lookup by uuid after the burst: got %d %v", code, resp)
	}
}
