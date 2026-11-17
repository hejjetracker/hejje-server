// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// the device manager driven against a real deployment, over TLS and through
// apache. runs only when the base url is given (i.e. deliberately, never in
// ci), mirroring TestPushLive and TestR2Live:
//
//	HEJJE_LIVE_BASE=https://dev.hejje.app go test -run TestDeviceManagerLive -v
//
// what a pass proves that the unit tests cannot: the migration ran on a
// database that predates it, the two new routes are actually reachable through
// the proxy (a missing ProxyPass answers 404 from the static vhost, which no
// local test can catch), and a revoked device really is answered `wipe` by the
// deployed binary rather than by a test double.
//
// it registers a throwaway account. the uuids are random and logged, so the
// rows it leaves can be removed afterwards:
//
//	sqlite3 <datadir>/central.db "DELETE FROM profiles WHERE uuid='<user>';
//	                              DELETE FROM devices WHERE useruuid='<user>';"
//	rm <datadir>/<user>.db*
func TestDeviceManagerLive(t *testing.T) {
	base := os.Getenv("HEJJE_LIVE_BASE")
	if base == "" {
		t.Skip("HEJJE_LIVE_BASE not set")
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	xkey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate x25519 key: %v", err)
	}
	useruuid, first := randuuid(t), randuuid(t)
	short := randshortuuid(t)
	tc := &testclient{
		t: t, base: base, key: key, xpub: xkey.PublicKey().Bytes(),
		useruuid: useruuid, deviceuuid: first,
	}
	t.Logf("live account %s (@%s) on %s", useruuid, short, base)
	t.Logf("device A %s", first)

	// ── the account, and the device row bootstrap creates ────────────────────
	backup := "live-test-keybackup"
	body, _ := json.Marshal(bootstrapreq{
		Profile: profile{
			UUID: useruuid, ShortUUID: short,
			FirstName: "Live", LastName: "Test",
			PublicKey: tc.publickeyb64(), KeyBackup: &backup,
		},
		Device: deviceinfo{UUID: first, Name: "Pixel 8 (live test)", Agent: "Android 15"},
		Row: row{
			Seq: 1, UUID: "row-" + short, UserUUID: useruuid,
			CreatedAt: 1, ModifiedAt: 1,
			TableName: "profiles", TableUUID: useruuid,
			Data: "ciphertext", Key: "wrappedkey",
		},
	})
	code, resp := tc.do("POST", "/v1/sync/bootstrap", body)
	if code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	}
	tc.cookie, _ = resp["cookie"].(string)

	// ── a second device, as a recovery-key restore would add one ─────────────
	second := randuuid(t)
	t.Logf("device B %s", second)
	b := &testclient{t: t, base: base, key: key, xpub: tc.xpub, useruuid: useruuid, deviceuuid: second}
	body, _ = json.Marshal(registerdevicereq{
		Device: deviceinfo{UUID: second, Name: "iPhone (live test)", Agent: "iOS 18.2"},
	})
	if code, resp := b.do("POST", "/v1/sync/registerdevice", body); code != 200 {
		t.Fatalf("registerdevice: got %d %v", code, resp)
	} else {
		b.cookie, _ = resp["cookie"].(string)
	}

	// ── GET /v1/devices ──────────────────────────────────────────────────────
	code, resp = tc.do("GET", "/v1/devices", nil)
	if code != 200 {
		t.Fatalf("list: got %d %v — is /v1/ proxied to the dev instance?", code, resp)
	}
	devices := devicelist(resp)
	if len(devices) != 2 {
		t.Fatalf("list: got %v, want both devices", devices)
	}
	if this := finddevice(t, devices, first); this["current"] != true {
		t.Fatalf("calling device not flagged current: %v", this)
	}
	other := finddevice(t, devices, second)
	if other["status"] != "active" || other["name"] != "iPhone (live test)" {
		t.Fatalf("second device listed wrong: %v", other)
	}
	if _, present := other["ipaddress"]; present {
		t.Fatalf("deployed build still reports an address: %v", other)
	}
	t.Logf("listed %d devices, addresses absent", len(devices))

	// ── sign B out from A ────────────────────────────────────────────────────
	body, _ = json.Marshal(revokedevicereq{UUID: second})
	code, resp = tc.do("POST", "/v1/devices/revoke", body)
	if code != 200 {
		t.Fatalf("revoke: got %d %v", code, resp)
	}
	revoked := finddevice(t, devicelist(resp), second)
	if revoked["status"] != "revoked" || revoked["revokedat"] == nil {
		t.Fatalf("revoke did not mark the row: %v", revoked)
	}
	t.Logf("device B signed out at %v", revoked["revokedat"])

	// A is untouched and still syncs
	if code, resp := tc.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("revoking device broke its own session: got %d %v", code, resp)
	}

	// ── B is told to wipe, which is what makes shipped clients act ───────────
	code, resp = b.do("GET", "/v1/sync/status", nil)
	if code != 401 || resp["error"] != "wipe" {
		t.Fatalf("revoked device: got %d %v, want 401 wipe", code, resp)
	}
	t.Log("revoked device answered 401 wipe")

	// ── and gets back in with the account key, re-arming its own tombstone ───
	b.cookie = ""
	body, _ = json.Marshal(registerdevicereq{
		Device: deviceinfo{UUID: second, Name: "iPhone (live test)", Agent: "iOS 18.2"},
	})
	if code, resp := b.do("POST", "/v1/sync/registerdevice", body); code != 200 {
		t.Fatalf("re-register after revoke: got %d %v", code, resp)
	} else {
		b.cookie, _ = resp["cookie"].(string)
	}
	if code, resp := b.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("re-registered device: got %d %v", code, resp)
	}
	code, resp = tc.do("GET", "/v1/devices", nil)
	if code != 200 || len(devicelist(resp)) != 2 {
		t.Fatalf("after re-register: got %d %v, want the same two rows", code, resp)
	}
	if back := finddevice(t, devicelist(resp), second); back["status"] != "active" || back["revokedat"] != nil {
		t.Fatalf("re-registered device not re-armed: %v", back)
	}
	t.Log("revoked device re-registered under its own uuid and syncs again")

	t.Logf("CLEANUP: user %s", useruuid)
}

func randuuid(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random: %v", err)
	}
	h := hex.EncodeToString(b)
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// ten base62 characters, the shape bootstrap enforces (see isshortuuid).
func randshortuuid(t *testing.T) string {
	t.Helper()
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random: %v", err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}
