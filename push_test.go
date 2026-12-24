// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func (tc *testclient) settoken(token, platform string) (int, map[string]any) {
	body, _ := json.Marshal(pushtokenreq{Token: token, Platform: platform})
	return tc.do("POST", "/v1/push/token", body)
}

// the token a device reports is stored against it and comes back as a wake
// target; clearing it (sign-out) removes the device from the target list.
func TestPushTokenRoundTrip(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	if code, resp := alice.settoken("fcm-token-alice", pushfcm); code != 200 {
		t.Fatalf("settoken: got %d %v", code, resp)
	}
	targets, err := c.pushtargets(aliceuuid)
	if err != nil {
		t.Fatalf("pushtargets: %v", err)
	}
	if len(targets) != 1 || targets[0].token != "fcm-token-alice" ||
		targets[0].platform != pushfcm || targets[0].deviceuuid != alicedevice {
		t.Fatalf("expected alice's one fcm device, got %+v", targets)
	}

	if code, _ := alice.settoken("", ""); code != 200 {
		t.Fatalf("clear: got %d", code)
	}
	if targets, _ := c.pushtargets(aliceuuid); len(targets) != 0 {
		t.Fatalf("expected no targets after clearing, got %+v", targets)
	}
}

// the security property in settoken: a push token identifies a delivery
// endpoint, not a device. when a reinstall hands the same token to another
// device row — possibly another user's — the old row must stop pointing at
// it, or one person's wake-ups land on somebody else's phone.
func TestPushTokenIsExclusive(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	const shared = "the-same-registration-token"
	if code, _ := alice.settoken(shared, pushfcm); code != 200 {
		t.Fatal("alice settoken failed")
	}
	if code, _ := bob.settoken(shared, pushfcm); code != 200 {
		t.Fatal("bob settoken failed")
	}
	if targets, _ := c.pushtargets(aliceuuid); len(targets) != 0 {
		t.Fatalf("alice must have lost the token bob now owns, got %+v", targets)
	}
	if targets, _ := c.pushtargets(bobuuid); len(targets) != 1 {
		t.Fatalf("bob should hold the token, got %+v", targets)
	}
}

func TestPushTokenRejections(t *testing.T) {
	base, _ := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	if code, _ := alice.settoken("tok", "carrierpigeon"); code != http.StatusBadRequest {
		t.Fatalf("unknown platform: expected 400, got %d", code)
	}
	long := make([]byte, 1025)
	for i := range long {
		long[i] = 'a'
	}
	if code, _ := alice.settoken(string(long), pushfcm); code != http.StatusBadRequest {
		t.Fatalf("oversized token: expected 400, got %d", code)
	}
	// an apns token becomes a path segment at apple, so it has to be the hex
	// one is, and nothing that could walk the path
	for _, bad := range []string{"../../3/device/" + strings.Repeat("ab", 32), "abc?x=y", "not hex at all"} {
		if code, resp := alice.settoken(bad, pushapns); code != http.StatusBadRequest || resp["error"] != "badtoken" {
			t.Fatalf("apns token %q: got %d %v, want 400 badtoken", bad, code, resp)
		}
	}
	if code, resp := alice.settoken(strings.Repeat("0f", 32), pushapns); code != http.StatusOK {
		t.Fatalf("a real-shaped apns token: got %d %v", code, resp)
	}

	stranger := newclient(t, base)
	stranger.useruuid, stranger.deviceuuid = aliceuuid, alicedevice
	if code, _ := stranger.settoken("tok", pushfcm); code != http.StatusUnauthorized {
		t.Fatalf("unsigned by the device key: expected 401, got %d", code)
	}
}

// a mailbox push wakes every distinct recipient exactly once, and never the
// sender. the pusher here has no workers, so the queue is the observable.
func TestSharePushWakesRecipients(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	c.push = &pusher{c: c, queue: make(chan string, 16)}

	// two rows to bob: one wake, not two
	rows := []sharerow{
		alice.sharerowto(bobuuid, hexuuid("aaaa1111", 1), "sealed-handshake"),
		alice.sharerowto(bobuuid, hexuuid("aaaa1111", 2), "sealed-more"),
	}
	if code, resp := alice.sharepush(rows); code != 200 {
		t.Fatalf("sharepush: got %d %v", code, resp)
	}
	close(c.push.queue)
	var woken []string
	for u := range c.push.queue {
		woken = append(woken, u)
	}
	if len(woken) != 1 || woken[0] != bobuuid {
		t.Fatalf("expected exactly one wake for bob, got %v", woken)
	}
}

// whatever is waiting on the queue right now, without blocking
func drainwakes(q chan string) []string {
	var out []string
	for {
		select {
		case u := <-q:
			out = append(out, u)
		default:
			return out
		}
	}
}

// one wake per recipient per window, however many pushes reach them: a wake
// carries nothing, and on ios each one is a banner with a sound. one asked for
// inside the window is held to its end rather than dropped, so the last of a
// burst still wakes the device.
func TestWakesAreCoalescedPerRecipient(t *testing.T) {
	_, c := newservercentral(t)
	window := 150 * time.Millisecond
	p := &pusher{c: c, queue: make(chan string, 16), wakewindow: window}

	for i := 0; i < 5; i++ {
		p.wake(bobuuid)
	}
	p.wake(aliceuuid)
	if got := drainwakes(p.queue); fmt.Sprint(got) != fmt.Sprint([]string{bobuuid, aliceuuid}) {
		t.Fatalf("at once: got %v, want one wake each for bob and alice", got)
	}
	time.Sleep(window + window/2)
	if got := drainwakes(p.queue); fmt.Sprint(got) != fmt.Sprint([]string{bobuuid}) {
		t.Fatalf("at the end of the window: got %v, want the one wake held back for bob", got)
	}
	time.Sleep(window + window/2)
	if got := drainwakes(p.queue); len(got) != 0 {
		t.Fatalf("after that: got %v, want nothing more", got)
	}
}

// an unconfigured server must behave exactly as before this feature existed
func TestPushDisabledIsInert(t *testing.T) {
	base, c := newservercentral(t)
	if c.push != nil {
		t.Fatal("push should be nil without HEJJE_FCM_CREDENTIALS")
	}
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	rows := []sharerow{alice.sharerowto(bobuuid, hexuuid("aaaa2222", 1), "sealed")}
	if code, resp := alice.sharepush(rows); code != 200 {
		t.Fatalf("sharepush with push disabled: got %d %v", code, resp)
	}
	c.push.wake(bobuuid) // must not panic on the nil receiver
}

// stands in for google's oauth2 + fcm endpoints so the whole send path —
// jwt assertion, token exchange, message shape, error handling — is exercised
// without network.
type fakefcm struct {
	srv      *httptest.Server
	sent     []map[string]any
	mints    int
	failwith string // fcm errorCode to answer with, empty for success
}

func newfakefcm(t *testing.T) *fakefcm {
	t.Helper()
	f := &fakefcm{}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.mints++
		if r.FormValue("assertion") == "" {
			http.Error(w, "no assertion", http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": "test-access-token", "expires_in": 3600,
		})
	})
	mux.HandleFunc("/send", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-access-token" {
			http.Error(w, "bad auth "+got, http.StatusUnauthorized)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.sent = append(f.sent, body)
		if f.failwith != "" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, `{"error":{"code":404,"status":"NOT_FOUND","message":"gone",
			  "details":[{"errorCode":%q}]}}`, f.failwith)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"name": "projects/test/messages/1"})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func testpusher(t *testing.T, c *central, f *fakefcm) *pusher {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return &pusher{
		projectid: "test-project", endpoint: f.srv.URL + "/send",
		auth: &googleauth{
			email: "sender@test.iam.gserviceaccount.com", tokenuri: f.srv.URL + "/token",
			scope: fcmscope, key: key, client: f.srv.Client(),
		},
		client: f.srv.Client(), c: c, queue: make(chan string, 16),
	}
}

// the payload must stay contentless. this is the privacy property the whole
// design rests on: the server cannot read the sealed mailbox row, so anything
// descriptive here would be invented — and would hand the social graph to the
// push provider in plaintext. a failure here means someone added content.
func TestPushPayloadIsContentless(t *testing.T) {
	_, c := newservercentral(t)
	f := newfakefcm(t)
	p := testpusher(t, c, f)

	if err := p.send(pushtarget{deviceuuid: alicedevice, token: "tok", platform: pushfcm}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(f.sent) != 1 {
		t.Fatalf("expected one message, got %d", len(f.sent))
	}
	msg, ok := f.sent[0]["message"].(map[string]any)
	if !ok {
		t.Fatalf("no message object: %v", f.sent[0])
	}
	if _, present := msg["notification"]; present {
		t.Error("payload carries a notification block: android would render it " +
			"itself and the app would never run to decrypt what arrived")
	}
	data, _ := msg["data"].(map[string]any)
	for k, v := range data {
		if k != "kind" && k != "v" {
			t.Errorf("payload leaks %q=%v to the push provider", k, v)
		}
	}
	if msg["token"] != "tok" {
		t.Errorf("wrong target token: %v", msg["token"])
	}
}

// google issues access tokens for an hour, so a second send must reuse the
// cached one rather than paying for another rsa signature and round trip
func TestPushReusesAccessToken(t *testing.T) {
	_, c := newservercentral(t)
	f := newfakefcm(t)
	p := testpusher(t, c, f)

	for i := 0; i < 3; i++ {
		if err := p.send(pushtarget{deviceuuid: alicedevice, token: "tok"}); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if f.mints != 1 {
		t.Fatalf("expected 1 token mint for 3 sends, got %d", f.mints)
	}
}

// a token the provider reports as dead is dropped, so the device stops being
// retried on every subsequent mailbox write
func TestPushClearsDeadToken(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, _ := alice.settoken("doomed-token", pushfcm); code != 200 {
		t.Fatal("settoken failed")
	}
	f := newfakefcm(t)
	f.failwith = "UNREGISTERED"
	p := testpusher(t, c, f)

	err := p.send(pushtarget{deviceuuid: alicedevice, token: "doomed-token", platform: pushfcm})
	if err != errunregistered {
		t.Fatalf("expected errunregistered, got %v", err)
	}
	if targets, _ := c.pushtargets(aliceuuid); len(targets) != 0 {
		t.Fatalf("dead token should have been cleared, got %+v", targets)
	}
}

// migrate runs on every open, including databases that predate the push
// columns and databases already carrying them
func TestMigrateIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := migrate(c.db); err != nil {
			t.Fatalf("migrate run %d: %v", i+1, err)
		}
	}
	for _, col := range []string{"pushtoken", "pushplatform", "pushupdatedat", "revokedat", "appversion", "pqready"} {
		has, err := hascolumn(c.db, "devices", col)
		if err != nil || !has {
			t.Fatalf("devices.%s missing after migrate (err %v)", col, err)
		}
	}
	if has, _ := hascolumn(c.db, "devices", "nosuchcolumn"); has {
		t.Fatal("hascolumn reported a column that does not exist")
	}
}

// a database created before the push columns existed gets them on open, and
// loses the address column it was carrying — which is the actual upgrade path
// in production, in both directions
func TestMigrateUpgradesExistingDatabase(t *testing.T) {
	_, c := newservercentral(t)
	if _, err := c.db.Exec(`DROP TABLE devices;
		CREATE TABLE devices (
			uuid TEXT NOT NULL UNIQUE, useruuid TEXT NOT NULL, name TEXT NOT NULL,
			agent TEXT NOT NULL, ipaddress TEXT NOT NULL, status TEXT NOT NULL,
			cookiehash TEXT NOT NULL, createdat INTEGER NOT NULL,
			lastseenat INTEGER NOT NULL)`); err != nil {
		t.Fatalf("recreate pre-push devices table: %v", err)
	}
	if has, _ := hascolumn(c.db, "devices", "pushtoken"); has {
		t.Fatal("test setup failed: table should start without pushtoken")
	}
	if err := migrate(c.db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, col := range []string{"pushtoken", "pushplatform", "pushupdatedat", "revokedat", "appversion", "pqready"} {
		if has, _ := hascolumn(c.db, "devices", col); !has {
			t.Fatalf("devices.%s not added by migrate", col)
		}
	}
	// the one column a deployed database has to *lose*: every stored address
	// goes with it, which is the point of dropping it rather than leaving it
	// unread.
	if has, _ := hascolumn(c.db, "devices", "ipaddress"); has {
		t.Fatal("devices.ipaddress not dropped by migrate")
	}
	// and a second run over the migrated table is still a no-op
	if err := migrate(c.db); err != nil {
		t.Fatalf("migrate again: %v", err)
	}
}

// pushfromenv degrades to nil rather than failing the server
func TestPushFromEnvUnconfigured(t *testing.T) {
	_, c := newservercentral(t)
	t.Setenv("HEJJE_FCM_CREDENTIALS", "")
	if p := pushfromenv(c); p != nil {
		t.Fatal("expected nil pusher when the env var is unset")
	}
	t.Setenv("HEJJE_FCM_CREDENTIALS", "/nonexistent/creds.json")
	if p := pushfromenv(c); p != nil {
		t.Fatal("expected nil pusher when the credentials file is missing")
	}
}

// a real service-account json is parsed into a working sender
func TestPushFromEnvParsesServiceAccount(t *testing.T) {
	_, c := newservercentral(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	sa, _ := json.Marshal(serviceaccount{
		Type:        "service_account",
		ProjectID:   "hejje-test",
		ClientEmail: "sender@hejje-test.iam.gserviceaccount.com",
		PrivateKey: string(pem.EncodeToMemory(
			&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	path := t.TempDir() + "/sa.json"
	if err := os.WriteFile(path, sa, 0o600); err != nil {
		t.Fatalf("write service account: %v", err)
	}
	t.Setenv("HEJJE_FCM_CREDENTIALS", path)

	p := pushfromenv(c)
	if p == nil {
		t.Fatal("expected a pusher from a valid service account")
	}
	if p.projectid != "hejje-test" {
		t.Errorf("project id: got %q", p.projectid)
	}
	if p.endpoint != "https://fcm.googleapis.com/v1/projects/hejje-test/messages:send" {
		t.Errorf("endpoint: got %q", p.endpoint)
	}
	// no token_uri in the json, so it must fall back to google's
	if p.auth.tokenuri != "https://oauth2.googleapis.com/token" {
		t.Errorf("tokenuri: got %q", p.auth.tokenuri)
	}
	if p.auth.scope != fcmscope {
		t.Errorf("scope: got %q", p.auth.scope)
	}
	if _, err := p.auth.assertion(); err != nil {
		t.Errorf("assertion: %v", err)
	}
}
