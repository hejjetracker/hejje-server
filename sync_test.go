// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testuser   = "11111111-2222-3333-4444-555555555555"
	testdevice = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	testshort  = "hejje12345"
)

// a minimal client speaking the sync protocol, signing exactly as the
// flutter app will (ed25519 over the raw message, base64(edpub‖xpub) keys)
type testclient struct {
	t          *testing.T
	base       string
	key        ed25519.PrivateKey
	xpub       []byte // x25519 half of the published identity key
	useruuid   string
	deviceuuid string
	cookie     string
	skew       time.Duration // added to timestamps to test replay rejection
	badsig     bool          // corrupt the signature to test verification
	appversion string        // X-App-Version; "" sends no header, as old builds do
	// X-Forwarded-For, the address apache would append; "" sends none. the
	// test server's peer is loopback, so clientip takes this as the caller.
	forwardedfor string
	// sign version 2, over the method and target as well (see auth.go)
	sigv2 bool
}

func newserver(t *testing.T) string {
	base, _ := newservercentral(t)
	return base
}

// as newserver, but hands back the central db too — for tests that assert on
// stored state the api does not read back (push tokens, say).
func newservercentral(t *testing.T) (string, *central) {
	t.Helper()
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	// a syntactically valid r2 config so the media endpoints are live in
	// tests; presigning is pure computation, nothing contacts this endpoint
	testr2 := &r2{
		endpoint: "https://testaccount.r2.cloudflarestorage.com",
		bucket:   "hejje-test", region: "auto",
		access: "testaccesskey", secret: "testsecretkey",
	}
	srv := httptest.NewServer(newmux(c, newstore(dir), testr2, dir))
	t.Cleanup(srv.Close)
	return srv.URL, c
}

func newclient(t *testing.T, base string) *testclient {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	xkey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	return &testclient{
		t: t, base: base, key: key, xpub: xkey.PublicKey().Bytes(),
		useruuid: testuser, deviceuuid: testdevice,
	}
}

func (tc *testclient) publickeyb64() string {
	edpub := tc.key.Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(append([]byte(edpub), tc.xpub...))
}

func (tc *testclient) cookiehash() string {
	if tc.cookie == "" {
		return nocookie
	}
	sum := sha256.Sum256([]byte(tc.cookie))
	return hex.EncodeToString(sum[:])
}

// signs and sends a request; returns status code and decoded json body
func (tc *testclient) do(method, path string, body []byte) (int, map[string]any) {
	tc.t.Helper()
	req, err := http.NewRequest(method, tc.base+path, bytes.NewReader(body))
	if err != nil {
		tc.t.Fatalf("new request: %v", err)
	}
	tc.sign(req, body)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tc.t.Fatalf("request %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// puts this client's headers for [body] on [req], signed as the apps sign
func (tc *testclient) sign(req *http.Request, body []byte) {
	ts := strconv.FormatInt(time.Now().Add(tc.skew).Unix(), 10)
	bodyhash := sha256.Sum256(body)
	msg := signedmessage(tc.useruuid, tc.deviceuuid, tc.cookiehash(), ts,
		hex.EncodeToString(bodyhash[:]))
	if tc.sigv2 {
		// the target as go's client will write it on the request line
		msg = signedmessagev2(req.Method, req.URL.RequestURI(), tc.useruuid, tc.deviceuuid,
			tc.cookiehash(), ts, hex.EncodeToString(bodyhash[:]))
		req.Header.Set(sigversionheader, "2")
	}
	sig := ed25519.Sign(tc.key, []byte(msg))
	if tc.badsig {
		sig[0] ^= 0xFF
	}
	req.Header.Set("X-User-UUID", tc.useruuid)
	req.Header.Set("X-Device-UUID", tc.deviceuuid)
	req.Header.Set("X-Timestamp", ts)
	req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(sig))
	if tc.appversion != "" {
		req.Header.Set(appversionheader, tc.appversion)
	}
	if tc.forwardedfor != "" {
		req.Header.Set("X-Forwarded-For", tc.forwardedfor)
	}
}

// the body bootstrapuser sends, for a test that wants the answer itself
func bootstrapbodyfor(tc *testclient, shortuuid string) []byte {
	backup := "encrypted-privatekey-backup"
	body, _ := json.Marshal(bootstrapreq{
		Profile: profile{
			UUID: tc.useruuid, ShortUUID: shortuuid,
			FirstName: "User", LastName: shortuuid,
			PublicKey: tc.publickeyb64(), KeyBackup: &backup,
		},
		Device: deviceinfo{UUID: tc.deviceuuid, Name: "dev", Agent: "android"},
		Row: row{
			Seq: 1, UUID: "row-" + shortuuid, UserUUID: tc.useruuid,
			CreatedAt: 1001, ModifiedAt: 1001,
			TableName: "profiles", TableUUID: tc.useruuid,
			Data: "ciphertext", Key: "wrappedkey",
		},
	})
	return body
}

func testrow(seq int64, uuid, tablename string) row {
	return row{
		Seq: seq, UUID: uuid, UserUUID: testuser,
		CreatedAt: 1000 + seq, ModifiedAt: 1000 + seq,
		TableName: tablename, TableUUID: uuid + "-t",
		Data: "ciphertext-" + uuid, Key: "wrappedkey-" + uuid,
	}
}

func (tc *testclient) bootstrap() (int, map[string]any) {
	backup := "encrypted-privatekey-backup"
	body, _ := json.Marshal(bootstrapreq{
		Profile: profile{
			UUID: testuser, ShortUUID: testshort,
			FirstName: "Ada", LastName: "L",
			PublicKey: tc.publickeyb64(), KeyBackup: &backup,
		},
		Device: deviceinfo{UUID: tc.deviceuuid, Name: "pixel", Agent: "android"},
		Row:    testrow(1, "row-profile", "profiles"),
	})
	return tc.do("POST", "/v1/sync/bootstrap", body)
}

func (tc *testclient) push(r row) (int, map[string]any) {
	body, _ := json.Marshal(r)
	return tc.do("POST", "/v1/sync/push", body)
}

func TestSyncProtocol(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)

	// state 1: no vault yet -> bootstrap
	code, resp := tc.bootstrap()
	if code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	}
	cookie, _ := resp["cookie"].(string)
	if cookie == "" {
		t.Fatal("bootstrap returned no cookie")
	}
	tc.cookie = cookie

	// second bootstrap for the same uuid must be rejected (tofu)
	tc2 := newclient(t, base)
	if code, resp := tc2.bootstrap(); code != 409 {
		t.Fatalf("duplicate bootstrap: got %d %v, want 409", code, resp)
	}

	// state 2: server behind -> sequential pushes
	if code, resp := tc.push(testrow(2, "row-act1", "activities")); code != 200 {
		t.Fatalf("push seq2: got %d %v", code, resp)
	}
	if code, resp := tc.push(testrow(3, "row-act1-gps", "routepoints")); code != 200 {
		t.Fatalf("push seq3: got %d %v", code, resp)
	}

	// replaying an applied seq -> serverahead
	code, resp = tc.push(testrow(3, "row-x", "activities"))
	if code != 409 || resp["error"] != "serverahead" {
		t.Fatalf("push stale seq: got %d %v, want 409 serverahead", code, resp)
	}
	// skipping ahead -> serverbehind
	code, resp = tc.push(testrow(9, "row-y", "activities"))
	if code != 409 || resp["error"] != "serverbehind" {
		t.Fatalf("push future seq: got %d %v, want 409 serverbehind", code, resp)
	}

	// upsert + seq bump: editing row-act1 moves it to seq 4, gap at seq 2
	edited := testrow(4, "row-act1", "activities")
	edited.Data = "ciphertext-v2"
	if code, resp := tc.push(edited); code != 200 {
		t.Fatalf("push edit: got %d %v", code, resp)
	}

	// status reflects the head
	code, resp = tc.do("GET", "/v1/sync/status", nil)
	if code != 200 || resp["exists"] != true || resp["headseq"] != float64(4) {
		t.Fatalf("status: got %d %v", code, resp)
	}

	// pull converges: 3 live rows (profile, gps, edited act1), head 4
	code, resp = tc.do("GET", "/v1/sync/pull?after=0", nil)
	if code != 200 {
		t.Fatalf("pull: got %d %v", code, resp)
	}
	rows := resp["rows"].([]any)
	if len(rows) != 3 || resp["headseq"] != float64(4) {
		t.Fatalf("pull: got %d rows head %v, want 3 rows head 4", len(rows), resp["headseq"])
	}
	last := rows[len(rows)-1].(map[string]any)
	if last["data"] != "ciphertext-v2" || last["seq"] != float64(4) {
		t.Fatalf("pull: edited row not at head: %v", last)
	}

	// incremental pull
	code, resp = tc.do("GET", "/v1/sync/pull?after=3", nil)
	if code != 200 || len(resp["rows"].([]any)) != 1 {
		t.Fatalf("incremental pull: got %d %v", code, resp)
	}

	// tombstone: deletion is a mutation at head+1
	tomb := testrow(5, "row-act1-gps", "routepoints")
	tomb.Deleted = true
	tomb.Data = ""
	if code, resp := tc.push(tomb); code != 200 {
		t.Fatalf("push tombstone: got %d %v", code, resp)
	}
	code, resp = tc.do("GET", "/v1/sync/pull?after=4", nil)
	rows = resp["rows"].([]any)
	if code != 200 || len(rows) != 1 || rows[0].(map[string]any)["deleted"] != true {
		t.Fatalf("pull tombstone: got %d %v", code, resp)
	}
}

func (tc *testclient) pushbatch(rows []row) (int, map[string]any) {
	body, _ := json.Marshal(pushbatchreq{Rows: rows})
	return tc.do("POST", "/v1/sync/pushbatch", body)
}

func TestPushBatch(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	if code, resp := tc.bootstrap(); code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	} else {
		tc.cookie = resp["cookie"].(string)
	}

	// contiguous batch at head+1 lands atomically
	batch := []row{
		testrow(2, "row-a", "activities"),
		testrow(3, "row-a-gps", "routepoints"),
		testrow(4, "row-b", "activities"),
	}
	code, resp := tc.pushbatch(batch)
	if code != 200 || resp["headseq"] != float64(4) {
		t.Fatalf("pushbatch: got %d %v, want 200 head 4", code, resp)
	}

	// replay of an applied batch -> serverahead with the current head
	code, resp = tc.pushbatch(batch)
	if code != 409 || resp["error"] != "serverahead" || resp["headseq"] != float64(4) {
		t.Fatalf("pushbatch replay: got %d %v, want 409 serverahead head 4", code, resp)
	}
	// batch that skips ahead -> serverbehind
	code, resp = tc.pushbatch([]row{testrow(9, "row-c", "activities")})
	if code != 409 || resp["error"] != "serverbehind" {
		t.Fatalf("pushbatch skip: got %d %v, want 409 serverbehind", code, resp)
	}
	// seq gap inside a batch is malformed, not a conflict
	code, resp = tc.pushbatch([]row{
		testrow(5, "row-d", "activities"),
		testrow(7, "row-e", "activities"),
	})
	if code != 400 || resp["error"] != "noncontiguousseq" {
		t.Fatalf("pushbatch gap: got %d %v, want 400 noncontiguousseq", code, resp)
	}
	// a single foreign row poisons the whole batch
	foreign := testrow(6, "row-f", "activities")
	foreign.UserUUID = "22222222-3333-4444-5555-666666666666"
	code, resp = tc.pushbatch([]row{testrow(5, "row-d", "activities"), foreign})
	if code != 403 {
		t.Fatalf("pushbatch foreign: got %d %v, want 403", code, resp)
	}
	// nothing from the rejected batches became visible
	code, resp = tc.do("GET", "/v1/sync/status", nil)
	if code != 200 || resp["headseq"] != float64(4) {
		t.Fatalf("status after rejects: got %d %v, want head 4", code, resp)
	}
}

func TestProfileSetGet(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	if code, resp := tc.bootstrap(); code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	} else {
		tc.cookie = resp["cookie"].(string)
	}

	// no params -> own profile, bootstrap values, no keybackup leaked
	code, resp := tc.do("GET", "/v1/profile/get", nil)
	if code != 200 || resp["firstname"] != "Ada" || resp["followingcount"] != float64(0) {
		t.Fatalf("get own profile: got %d %v", code, resp)
	}
	if _, leaked := resp["keybackup"]; leaked {
		t.Fatalf("get profile leaked keybackup: %v", resp)
	}

	// set replaces the mutable subset; identity fields in the body are ignored
	img := "b64-avatar-bytes"
	body, _ := json.Marshal(map[string]any{
		"uuid":      "22222222-3333-4444-5555-666666666666", // must be ignored
		"firstname": "Grace", "lastname": "Hopper",
		"profileimage": img, "bannerimage": "b64-banner-bytes",
		"followingcount": 3, "followercount": 7, "meta": `{"bio":"runner"}`,
	})
	code, resp = tc.do("POST", "/v1/profile/set", body)
	if code != 200 || resp["firstname"] != "Grace" || resp["profileimage"] != img ||
		resp["followercount"] != float64(7) || resp["uuid"] != testuser {
		t.Fatalf("set profile: got %d %v", code, resp)
	}

	// negative counts are malformed
	body, _ = json.Marshal(map[string]any{"firstname": "x", "followercount": -1})
	if code, resp := tc.do("POST", "/v1/profile/set", body); code != 400 {
		t.Fatalf("set negative count: got %d %v, want 400", code, resp)
	}

	// lookup by shortuuid sees the update; identity survived the set
	code, resp = tc.do("GET", "/v1/profile/get?shortuuid="+testshort, nil)
	if code != 200 || resp["firstname"] != "Grace" || resp["meta"] != `{"bio":"runner"}` ||
		resp["publickey"] != tc.publickeyb64() {
		t.Fatalf("get by shortuuid: got %d %v", code, resp)
	}

	// unknown target -> 404
	if code, _ := tc.do("GET", "/v1/profile/get?shortuuid=nope1234", nil); code != 404 {
		t.Fatalf("get unknown profile: got %d, want 404", code)
	}

	// unauthenticated requests are refused
	req, _ := http.NewRequest("GET", base+"/v1/profile/get", nil)
	raw, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("unauthenticated get: %v", err)
	}
	raw.Body.Close()
	if raw.StatusCode != 401 {
		t.Fatalf("unauthenticated get: got %d, want 401", raw.StatusCode)
	}
}

func TestAnchorRateLimit(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	if code, resp := tc.bootstrap(); code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	}

	get := func(ip string) int {
		req, _ := http.NewRequest("GET", base+"/v1/sync/anchor?useruuid="+testuser, nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("anchor: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	for i := 0; i < 10; i++ {
		if code := get("203.0.113.7"); code != 200 {
			t.Fatalf("anchor %d: got %d, want 200", i, code)
		}
	}
	if code := get("203.0.113.7"); code != 429 {
		t.Fatalf("anchor over burst: got %d, want 429", code)
	}
	if code := get("203.0.113.8"); code != 200 {
		t.Fatalf("anchor other ip: got %d, want 200", code)
	}
	req, _ := http.NewRequest("GET", base+"/v1/sync/anchor?useruuid="+testuser, nil)
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("anchor spoofed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 429 {
		t.Fatalf("anchor spoofed xff: got %d, want 429", resp.StatusCode)
	}
}

func TestRestoreFlow(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	if code, resp := tc.bootstrap(); code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	} else {
		tc.cookie = resp["cookie"].(string)
	}
	tc.push(testrow(2, "row-act1", "activities"))

	// state 3: fresh install. step 1 -> fetch the anchor row (no auth)
	resp, err := http.Get(base + "/v1/sync/anchor?useruuid=" + testuser)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("anchor: %v %d", err, resp.StatusCode)
	}
	var rec map[string]any
	json.NewDecoder(resp.Body).Decode(&rec)
	resp.Body.Close()
	if rec["tablename"] != "profiles" || rec["seq"] != float64(1) {
		t.Fatalf("anchor: %v", rec)
	}

	// step 2 -> register the new device
	fresh := &testclient{
		t: t, base: base, key: tc.key,
		useruuid:   testuser,
		deviceuuid: "ffffffff-1111-2222-3333-444444444444",
	}
	body, _ := json.Marshal(registerdevicereq{
		Device: deviceinfo{UUID: fresh.deviceuuid, Name: "pixel2", Agent: "android"},
	})
	code, out := fresh.do("POST", "/v1/sync/registerdevice", body)
	if code != 200 || out["cookie"] == "" || out["headseq"] != float64(2) {
		t.Fatalf("registerdevice: got %d %v", code, out)
	}
	fresh.cookie = out["cookie"].(string)

	// step 3 -> pull everything
	code, out = fresh.do("GET", "/v1/sync/pull?after=0", nil)
	if code != 200 || len(out["rows"].([]any)) != 2 {
		t.Fatalf("restore pull: got %d %v", code, out)
	}

	// a device that never registered cannot sync
	stranger := &testclient{
		t: t, base: base, key: tc.key,
		useruuid:   testuser,
		deviceuuid: "99999999-9999-9999-9999-999999999999",
		cookie:     "forged",
	}
	if code, _ := stranger.do("GET", "/v1/sync/status", nil); code != 401 {
		t.Fatalf("unregistered device: got %d, want 401", code)
	}
}

// A profile edit (e.g. changing the avatar) re-pushes the profile row at
// head+1, moving it off seq 1 and leaving a permanent gap there. The recovery
// anchor must follow the profile row by identity, not assume it sits at seq 1 —
// otherwise anyone who ever edited their profile can never restore (the anchor
// GET 404s with "nobackup" even though the vault is intact).
func TestAnchorFollowsEditedProfile(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	if code, resp := tc.bootstrap(); code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	} else {
		tc.cookie = resp["cookie"].(string)
	}
	// seq 2: an ordinary activity row
	if c, r := tc.push(testrow(2, "row-act1", "activities")); c != 200 {
		t.Fatalf("push seq2: got %d %v", c, r)
	}
	// seq 3: edit the profile — same securetable uuid as the bootstrap anchor,
	// re-pushed at head+1, which upserts it off seq 1.
	edited := testrow(3, "row-profile", "profiles")
	edited.Data = "ciphertext-profile-v2"
	if c, r := tc.push(edited); c != 200 {
		t.Fatalf("push edited profile: got %d %v", c, r)
	}

	// seq 1 is now a gap; the old WHERE seq=1 lookup would 404 here.
	resp, err := http.Get(base + "/v1/sync/anchor?useruuid=" + testuser)
	if err != nil {
		t.Fatalf("anchor: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("anchor after profile edit: got %d, want 200", resp.StatusCode)
	}
	var rec map[string]any
	json.NewDecoder(resp.Body).Decode(&rec)
	if rec["tablename"] != "profiles" || rec["seq"] != float64(3) {
		t.Fatalf("anchor: got %v, want the profile row at seq 3", rec)
	}
	if rec["data"] != "ciphertext-profile-v2" {
		t.Fatalf("anchor returned stale profile data: %v", rec["data"])
	}
}

func TestAuthRejections(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	if code, resp := tc.bootstrap(); code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	} else {
		tc.cookie = resp["cookie"].(string)
	}

	// corrupted signature
	tc.badsig = true
	if code, _ := tc.do("GET", "/v1/sync/status", nil); code != 401 {
		t.Fatalf("bad signature: got %d, want 401", code)
	}
	tc.badsig = false

	// stale timestamp (replay outside the window)
	tc.skew = -5 * time.Minute
	if code, _ := tc.do("GET", "/v1/sync/status", nil); code != 401 {
		t.Fatalf("stale timestamp: got %d, want 401", code)
	}
	tc.skew = 0

	// wrong key: same headers, different keypair
	imposter := newclient(t, base)
	imposter.cookie = tc.cookie
	if code, _ := imposter.do("GET", "/v1/sync/status", nil); code != 401 {
		t.Fatalf("imposter key: got %d, want 401", code)
	}

	// signature over a different body must not authorize this one
	r := testrow(2, "row-a", "activities")
	body, _ := json.Marshal(r)
	req, _ := http.NewRequest("POST", base+"/v1/sync/push", bytes.NewReader(body))
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	otherhash := sha256.Sum256([]byte("different body"))
	msg := signedmessage(tc.useruuid, tc.deviceuuid, tc.cookiehash(), ts,
		hex.EncodeToString(otherhash[:]))
	sig := ed25519.Sign(tc.key, []byte(msg))
	req.Header.Set("X-User-UUID", tc.useruuid)
	req.Header.Set("X-Device-UUID", tc.deviceuuid)
	req.Header.Set("X-Timestamp", ts)
	req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(sig))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("tampered request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("tampered body: got %d, want 401", resp.StatusCode)
	}

	// pushing a row for a different user is refused even with valid auth
	foreign := testrow(2, "row-b", "activities")
	foreign.UserUUID = "22222222-3333-4444-5555-666666666666"
	if code, _ := tc.push(foreign); code != 403 {
		t.Fatalf("foreign row: got %d, want 403", code)
	}
}

// account creation is the one write a stranger can make, so it is limited per
// address: ten in a burst, then the eleventh waits. somebody else's address is
// not held up by it.
func TestBootstrapIsRateLimitedPerAddress(t *testing.T) {
	base := newserver(t)
	signup := func(i int, from string) (int, map[string]any) {
		tc := newclient(t, base)
		tc.useruuid, tc.deviceuuid = hexuuid("fa", i), hexuuid("fb", i)
		tc.forwardedfor = from
		return tc.do("POST", "/v1/sync/bootstrap", bootstrapbodyfor(tc, fmt.Sprintf("s%09d", i)))
	}
	for i := 0; i < 10; i++ {
		if code, resp := signup(i, "203.0.113.7"); code != 200 {
			t.Fatalf("signup %d inside the burst: got %d %v", i, code, resp)
		}
	}
	if code, resp := signup(10, "203.0.113.7"); code != 429 || resp["error"] != "ratelimited" {
		t.Fatalf("signup past the burst: got %d %v, want 429 ratelimited", code, resp)
	}
	if code, resp := signup(11, "198.51.100.9"); code != 200 {
		t.Fatalf("another address was held up: got %d %v", code, resp)
	}
}

// registering a device takes the account key, so it is counted per account:
// enough for any restore, not enough to fill an account with device rows.
func TestRegisterDeviceIsRateLimitedPerAccount(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	register := func(i int) (int, map[string]any) {
		d := &testclient{
			t: t, base: base, key: alice.key, xpub: alice.xpub,
			useruuid: aliceuuid, deviceuuid: hexuuid("dc", i),
		}
		body, _ := json.Marshal(registerdevicereq{
			Device: deviceinfo{UUID: d.deviceuuid, Name: "dev", Agent: "android"},
		})
		return d.do("POST", "/v1/sync/registerdevice", body)
	}
	for i := 0; i < 10; i++ {
		if code, resp := register(i); code != 200 {
			t.Fatalf("registration %d inside the burst: got %d %v", i, code, resp)
		}
	}
	if code, resp := register(10); code != 429 || resp["error"] != "ratelimited" {
		t.Fatalf("registration past the burst: got %d %v, want 429 ratelimited", code, resp)
	}
}

// the plaintext profile is stored verbatim and served to everybody, so every
// field is capped — far past anything real — on both ways in.
func TestProfileFieldsAreCapped(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	body, _ := json.Marshal(profile{FirstName: strings.Repeat("n", maxnamebytes+1), LastName: "K"})
	code, resp := alice.do("POST", "/v1/profile/set", body)
	if code != 400 || resp["error"] != "fieldtoolarge" || resp["field"] != "firstname" {
		t.Fatalf("oversized name: got %d %v, want 400 fieldtoolarge firstname", code, resp)
	}
	body, _ = json.Marshal(profile{FirstName: strings.Repeat("n", maxnamebytes), LastName: "K"})
	if code, resp := alice.do("POST", "/v1/profile/set", body); code != 200 {
		t.Fatalf("a name at the cap: got %d %v", code, resp)
	}

	// bootstrap carries the same profile, and is refused before writing anything
	bob := newclient(t, base)
	bob.useruuid, bob.deviceuuid = bobuuid, bobdevice
	var req bootstrapreq
	json.Unmarshal(bootstrapbodyfor(bob, "bob0000001"), &req)
	meta := strings.Repeat("m", maxmetabytes+1)
	req.Profile.Meta = &meta
	body, _ = json.Marshal(req)
	code, resp = bob.do("POST", "/v1/sync/bootstrap", body)
	if code != 400 || resp["error"] != "fieldtoolarge" || resp["field"] != "meta" {
		t.Fatalf("oversized meta at bootstrap: got %d %v, want 400 fieldtoolarge meta", code, resp)
	}
	if code, resp := alice.do("GET", "/v1/profile/get?uuid="+bobuuid, nil); code != 404 {
		t.Fatalf("a refused bootstrap left a profile behind: got %d %v", code, resp)
	}
}

// what a handler actually took of a request body
type countingbody struct {
	r io.Reader
	n int
}

func (b *countingbody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += n
	return n, err
}

func (b *countingbody) Close() error { return nil }

// a body is read only once the headers name a registered, active device. a
// stranger's oversized post is refused for what its headers say, without a
// byte of it being buffered; a real device still meets the route's ceiling.
func TestBodiesAreReadAfterTheHeaders(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	mux := newmux(c, newstore(dir), nil, dir)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	alice := bootstrapuser(t, srv.URL, aliceuuid, "alice00001", alicedevice)

	// served straight off the mux, so what the handler read can be counted
	send := func(tc *testclient, path string, size int) (int, string, int) {
		raw := bytes.Repeat([]byte("x"), size)
		body := &countingbody{r: bytes.NewReader(raw)}
		req := httptest.NewRequest("POST", path, body)
		tc.sign(req, raw)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		msg, _ := out["error"].(string)
		return rec.Code, msg, body.n
	}

	stranger := newclient(t, srv.URL)
	stranger.useruuid, stranger.deviceuuid = hexuuid("5e", 1), hexuuid("5f", 1)
	wrongdevice := &testclient{t: t, base: srv.URL, key: alice.key, xpub: alice.xpub,
		useruuid: aliceuuid, deviceuuid: hexuuid("5f", 2)}
	for _, tc := range []struct {
		name   string
		client *testclient
		path   string
		want   string
	}{
		{"unknown user", stranger, "/v1/devices/revoke", "unknownuser"},
		{"unregistered device", wrongdevice, "/v1/devices/revoke", "unknowndevice"},
		{"unknown user on a data route", stranger, "/v1/secureshare/push", "unknownuser"},
		{"vault route, recovery directive", stranger, "/v1/sync/pushbatch", "unknownuser"},
	} {
		code, msg, read := send(tc.client, tc.path, 4<<20)
		if code != 401 || msg != tc.want || read != 0 {
			t.Fatalf("%s: got %d %q having read %d bytes, want 401 %q having read none",
				tc.name, code, msg, read, tc.want)
		}
	}

	if code, msg, _ := send(alice, "/v1/devices/revoke", smallbody+1); code != 413 || msg != "bodytoolarge" {
		t.Fatalf("a registered device past the route's ceiling: got %d %q, want 413 bodytoolarge", code, msg)
	}
}
