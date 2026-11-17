// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// stands in for apple's push endpoint so the whole send path — provider token,
// headers, payload shape, error handling — is exercised without network.
// mirrors fakefcm in push_test.go.
type fakeapns struct {
	srv      *httptest.Server
	paths    []string
	headers  []http.Header
	bodies   []map[string]any
	bearers  []string
	failwith string // apns "reason" to answer with, empty for success
	status   int    // status for a failure, defaults to 400
}

func newfakeapns(t *testing.T) *fakeapns {
	t.Helper()
	f := &fakeapns{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.paths = append(f.paths, r.URL.Path)
		f.headers = append(f.headers, r.Header.Clone())
		f.bearers = append(f.bearers, r.Header.Get("Authorization"))
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.bodies = append(f.bodies, body)
		if f.failwith != "" {
			status := f.status
			if status == 0 {
				status = http.StatusBadRequest
			}
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]any{"reason": f.failwith})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func testapns(t *testing.T, f *fakeapns) *apnssender {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p-256 key: %v", err)
	}
	return &apnssender{
		keyid: "ABC1234567", teamid: "936S343RG2", topic: "app.hejje.ios",
		host: f.srv.URL, key: key, client: f.srv.Client(),
	}
}

// the payload must stay contentless, for the same reason the fcm one must:
// the server cannot read the sealed mailbox row, so anything descriptive here
// would be invented, and would hand the social graph to apple in plaintext.
// a failure here means someone added content.
func TestAPNSPayloadIsContentless(t *testing.T) {
	f := newfakeapns(t)
	a := testapns(t, f)

	if err := a.send(pushtarget{deviceuuid: alicedevice, token: "ios-token", platform: pushapns}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(f.bodies) != 1 {
		t.Fatalf("expected one message, got %d", len(f.bodies))
	}
	aps, ok := f.bodies[0]["aps"].(map[string]any)
	if !ok {
		t.Fatalf("no aps object: %v", f.bodies[0])
	}
	// an allowlist rather than a denylist: a new key is a leak until somebody
	// has thought about what it tells apple
	for k := range aps {
		switch k {
		case "alert", "mutable-content", "sound":
		default:
			t.Errorf("payload carries unexpected aps key %q=%v", k, aps[k])
		}
	}
	for k := range f.bodies[0] {
		if k != "aps" {
			t.Errorf("payload carries a custom key %q outside aps", k)
		}
	}
	alert, _ := aps["alert"].(map[string]any)
	if alert["title"] != apnstitle || alert["body"] != apnsbody {
		t.Errorf("alert is not the generic fallback: %v", alert)
	}
	// without this the extension never runs and the banner can never say more
	if aps["mutable-content"] != float64(1) {
		t.Errorf("mutable-content must be 1, got %v", aps["mutable-content"])
	}
}

// the device token is the path, never the payload, and the headers are what
// make this an alert apple will actually deliver rather than a throttled
// background wake-up.
func TestAPNSRequestShape(t *testing.T) {
	f := newfakeapns(t)
	a := testapns(t, f)
	before := time.Now().Unix()

	if err := a.send(pushtarget{deviceuuid: alicedevice, token: "ios-token", platform: pushapns}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if f.paths[0] != "/3/device/ios-token" {
		t.Errorf("path: got %q", f.paths[0])
	}
	h := f.headers[0]
	if got := h.Get("apns-topic"); got != "app.hejje.ios" {
		t.Errorf("apns-topic: got %q", got)
	}
	// background would be throttled and undelivered; that is the whole reason
	// ios gets a visible banner instead of android's silent data message
	if got := h.Get("apns-push-type"); got != "alert" {
		t.Errorf("apns-push-type: got %q, want alert", got)
	}
	if got := h.Get("apns-priority"); got != "10" {
		t.Errorf("apns-priority: got %q", got)
	}
	if got := h.Get("apns-collapse-id"); got != apnscollapse {
		t.Errorf("apns-collapse-id: got %q — without it N mailbox rows stack N identical banners", got)
	}
	exp, err := strconv.ParseInt(h.Get("apns-expiration"), 10, 64)
	if err != nil {
		t.Fatalf("apns-expiration %q: %v", h.Get("apns-expiration"), err)
	}
	if exp <= before {
		t.Errorf("apns-expiration is in the past: %d", exp)
	}
}

// the provider token is a jwt we sign ourselves; apple validates it against
// the public half of the .p8 and rejects anything that is not es256 with the
// key id in the header.
func TestAPNSProviderTokenShape(t *testing.T) {
	f := newfakeapns(t)
	a := testapns(t, f)

	if err := a.send(pushtarget{token: "tok", platform: pushapns}); err != nil {
		t.Fatalf("send: %v", err)
	}
	auth := f.bearers[0]
	if !strings.HasPrefix(auth, "bearer ") {
		t.Fatalf("authorization: got %q", auth)
	}
	parts := strings.Split(strings.TrimPrefix(auth, "bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("expected a three-part jwt, got %d parts", len(parts))
	}
	var header map[string]string
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode jwt header: %v", err)
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatalf("jwt header is not json: %v", err)
	}
	if header["alg"] != "ES256" || header["kid"] != "ABC1234567" {
		t.Errorf("jwt header: got %v", header)
	}
	var claims map[string]any
	raw, _ = base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(raw, &claims)
	if claims["iss"] != "936S343RG2" {
		t.Errorf("jwt iss: got %v", claims["iss"])
	}
	// es256 is the fixed-width r||s pair, not the asn.1 sequence — apple
	// rejects the latter, and the difference is invisible until it does
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode jwt signature: %v", err)
	}
	if len(sig) != 64 {
		t.Errorf("signature is %d bytes, want a raw 64-byte r||s pair", len(sig))
	}
}

// apple caps how often a provider token may be minted, so a burst of wake-ups
// has to reuse one rather than signing per send
func TestAPNSReusesProviderToken(t *testing.T) {
	f := newfakeapns(t)
	a := testapns(t, f)

	for i := 0; i < 3; i++ {
		if err := a.send(pushtarget{token: "tok"}); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if f.bearers[0] != f.bearers[1] || f.bearers[1] != f.bearers[2] {
		t.Fatal("expected one minted provider token across three sends")
	}
	// and an aged-out one is replaced rather than sent stale
	a.minted = time.Now().Add(-2 * apnstokenttl)
	if err := a.send(pushtarget{token: "tok"}); err != nil {
		t.Fatalf("send after expiry: %v", err)
	}
	if f.bearers[3] == f.bearers[0] {
		t.Fatal("expected a freshly minted token once the cached one aged out")
	}
}

// a token apple reports as permanently dead is dropped, so the device stops
// being retried on every subsequent mailbox write. BadDeviceToken is on this
// list because it is also what a sandbox token gets from the production host:
// that token genuinely cannot deliver here, and the client re-registers the
// right one on its next launch.
// device tokens shaped as apple issues them: hex, which setpushtoken insists on
var (
	doomedapnstoken = strings.Repeat("d0", 32)
	goodapnstoken   = strings.Repeat("60", 32)
)

func TestAPNSClearsDeadToken(t *testing.T) {
	for _, reason := range []string{"Unregistered", "BadDeviceToken", "DeviceTokenNotForTopic"} {
		t.Run(reason, func(t *testing.T) {
			base, c := newservercentral(t)
			alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
			if code, _ := alice.settoken(doomedapnstoken, pushapns); code != 200 {
				t.Fatal("settoken failed")
			}
			f := newfakeapns(t)
			f.failwith = reason
			if reason == "Unregistered" {
				f.status = http.StatusGone
			}
			p := &pusher{c: c, apns: testapns(t, f)}

			err := p.sendapns(pushtarget{deviceuuid: alicedevice, token: doomedapnstoken, platform: pushapns})
			if err != errunregistered {
				t.Fatalf("expected errunregistered, got %v", err)
			}
			if targets, _ := c.pushtargets(aliceuuid); len(targets) != 0 {
				t.Fatalf("dead token should have been cleared, got %+v", targets)
			}
		})
	}
}

// the opposite case: apple being briefly unavailable must not cost the device
// its registration, or an outage would silently unsubscribe everyone
func TestAPNSKeepsTokenOnTransientFailure(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, _ := alice.settoken(goodapnstoken, pushapns); code != 200 {
		t.Fatal("settoken failed")
	}
	f := newfakeapns(t)
	f.failwith, f.status = "TooManyRequests", http.StatusTooManyRequests
	p := &pusher{c: c, apns: testapns(t, f)}

	err := p.sendapns(pushtarget{deviceuuid: alicedevice, token: goodapnstoken, platform: pushapns})
	if err == nil || err == errunregistered {
		t.Fatalf("expected a plain error, got %v", err)
	}
	if targets, _ := c.pushtargets(aliceuuid); len(targets) != 1 {
		t.Fatalf("a transient failure must not clear the token, got %+v", targets)
	}
}

// deliver is where a target meets its provider. the property under test is
// that a deployment configured for only one platform skips the other rather
// than erroring or, worse, sending an ios token to fcm.
func TestPushDeliverRoutesByPlatform(t *testing.T) {
	_, c := newservercentral(t)
	f := newfakeapns(t)

	// ios only: an apns target is sent, an fcm target is skipped
	iosonly := &pusher{c: c, apns: testapns(t, f)}
	if err := iosonly.deliver(pushtarget{deviceuuid: alicedevice, token: "ios", platform: pushapns}); err != nil {
		t.Fatalf("apns target with apns configured: %v", err)
	}
	if len(f.bodies) != 1 {
		t.Fatalf("expected the apns target to be sent, got %d", len(f.bodies))
	}
	if err := iosonly.deliver(pushtarget{deviceuuid: bobdevice, token: "android", platform: pushfcm}); err != nil {
		t.Fatalf("fcm target with no fcm credentials should be skipped, got %v", err)
	}

	// android only: the apns target must not fall through to the fcm sender,
	// which would post an ios token to google
	fcmfake := newfakefcm(t)
	androidonly := testpusher(t, c, fcmfake)
	if err := androidonly.deliver(pushtarget{deviceuuid: alicedevice, token: "ios", platform: pushapns}); err != nil {
		t.Fatalf("apns target with no apns configured should be skipped, got %v", err)
	}
	if len(fcmfake.sent) != 0 {
		t.Fatalf("an ios token was sent to fcm: %v", fcmfake.sent)
	}

	// a null platform column predates the ios client and means fcm
	if err := androidonly.deliver(pushtarget{deviceuuid: bobdevice, token: "legacy", platform: ""}); err != nil {
		t.Fatalf("legacy target: %v", err)
	}
	if len(fcmfake.sent) != 1 {
		t.Fatalf("an unset platform should go to fcm, got %d sends", len(fcmfake.sent))
	}
}

func TestAPNSFromEnvUnconfigured(t *testing.T) {
	for _, k := range []string{"HEJJE_APNS_KEY", "HEJJE_APNS_KEYID", "HEJJE_APNS_TEAMID", "HEJJE_APNS_TOPIC", "HEJJE_APNS_ENV"} {
		t.Setenv(k, "")
	}
	if a := apnsfromenv(); a != nil {
		t.Fatal("expected nil when nothing is set")
	}
	// a half-filled configuration is a deployment mistake and must not start
	// up as a working-looking sender
	t.Setenv("HEJJE_APNS_KEYID", "ABC1234567")
	t.Setenv("HEJJE_APNS_TEAMID", "936S343RG2")
	if a := apnsfromenv(); a != nil {
		t.Fatal("expected nil for a partial configuration")
	}
}

func TestAPNSFromEnvParsesAuthKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	path := t.TempDir() + "/AuthKey.p8"
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write auth key: %v", err)
	}
	t.Setenv("HEJJE_APNS_KEY", path)
	t.Setenv("HEJJE_APNS_KEYID", "ABC1234567")
	t.Setenv("HEJJE_APNS_TEAMID", "936S343RG2")
	t.Setenv("HEJJE_APNS_TOPIC", "app.hejje.ios")

	// unset means production, because that is what testflight and app store
	// builds register against
	t.Setenv("HEJJE_APNS_ENV", "")
	a := apnsfromenv()
	if a == nil {
		t.Fatal("expected a sender from a valid auth key")
	}
	if a.host != apnsprodhost {
		t.Errorf("default host: got %q, want production", a.host)
	}
	if _, err := a.bearer(); err != nil {
		t.Errorf("bearer: %v", err)
	}

	// the dev deployment has to say so: a token from a development-signed
	// build only works against sandbox
	t.Setenv("HEJJE_APNS_ENV", "sandbox")
	if a := apnsfromenv(); a == nil || a.host != apnssandboxhost {
		t.Errorf("sandbox host: got %+v", a)
	}

	// and a typo must not silently deliver nothing against the wrong host
	t.Setenv("HEJJE_APNS_ENV", "staging")
	if a := apnsfromenv(); a != nil {
		t.Error("an unknown HEJJE_APNS_ENV must disable apns rather than guess")
	}
}

func TestAPNSKeyRejections(t *testing.T) {
	if _, err := parseapnskey([]byte("not a pem file")); err == nil {
		t.Error("expected an error for non-pem input")
	}

	rsakey, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(rsakey)
	if _, err := parseapnskey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Error("expected an error for an rsa key — that is the fcm credential, not the apns one")
	}

	// the curve matters: es256 signatures are fixed at 32-byte halves, so a
	// p-384 key would produce tokens apple silently rejects
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(p384)
	if _, err := parseapnskey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Error("expected an error for a key that is not on p-256")
	}
}

// apns configured on its own must produce a working pusher: the nil return
// from pushfromenv means "no push at all", and before apns.go it could only
// ever mean "no fcm".
func TestPushFromEnvAPNSOnly(t *testing.T) {
	_, c := newservercentral(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	path := t.TempDir() + "/AuthKey.p8"
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write auth key: %v", err)
	}
	t.Setenv("HEJJE_FCM_CREDENTIALS", "")
	t.Setenv("HEJJE_APNS_KEY", path)
	t.Setenv("HEJJE_APNS_KEYID", "ABC1234567")
	t.Setenv("HEJJE_APNS_TEAMID", "936S343RG2")
	t.Setenv("HEJJE_APNS_TOPIC", "app.hejje.ios")

	p := pushfromenv(c)
	if p == nil {
		t.Fatal("expected a pusher with only apns configured")
	}
	if p.apns == nil {
		t.Error("apns sender missing")
	}
	if p.auth != nil {
		t.Error("fcm should be off with no credentials")
	}
	p.wake(aliceuuid) // must not panic with half the providers absent
}
