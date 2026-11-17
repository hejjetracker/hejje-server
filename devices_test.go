// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const seconddevice = "a2a2a2a2-1111-2222-3333-444444444444"

// a second device of an existing account, armed through registerdevice.
//
// it shares the identity key deliberately: every device of an account holds
// it — that is how a restore works — and it is the reason a sign-out is a
// withdrawal of access rather than a cryptographic lockout.
func adddevice(t *testing.T, tc *testclient, deviceuuid, name string) *testclient {
	t.Helper()
	second := &testclient{
		t: t, base: tc.base, key: tc.key, xpub: tc.xpub,
		useruuid: tc.useruuid, deviceuuid: deviceuuid,
	}
	body, _ := json.Marshal(registerdevicereq{
		Device: deviceinfo{UUID: deviceuuid, Name: name, Agent: "ios 18.2"},
	})
	code, resp := second.do("POST", "/v1/sync/registerdevice", body)
	if code != 200 {
		t.Fatalf("registerdevice %s: got %d %v", name, code, resp)
	}
	cookie, _ := resp["cookie"].(string)
	if cookie == "" {
		t.Fatalf("registerdevice %s returned no cookie", name)
	}
	second.cookie = cookie
	return second
}

func (tc *testclient) listdevices() (int, []map[string]any) {
	tc.t.Helper()
	code, resp := tc.do("GET", "/v1/devices", nil)
	return code, devicelist(resp)
}

func (tc *testclient) revoke(deviceuuid string) (int, map[string]any) {
	body, _ := json.Marshal(revokedevicereq{UUID: deviceuuid})
	return tc.do("POST", "/v1/devices/revoke", body)
}

func devicelist(resp map[string]any) []map[string]any {
	raw, _ := resp["devices"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		if m, ok := r.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func finddevice(t *testing.T, devices []map[string]any, uuid string) map[string]any {
	t.Helper()
	for _, d := range devices {
		if d["uuid"] == uuid {
			return d
		}
	}
	t.Fatalf("device %s not in list %v", uuid, devices)
	return nil
}

// the whole arc of the device manager: two devices listed, one signed out from
// the other, the signed-out one told to wipe, and the same physical device
// getting back in with the recovery key afterwards.
func TestDeviceManager(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	second := adddevice(t, alice, seconddevice, "iPhone")

	code, devices := alice.listdevices()
	if code != 200 || len(devices) != 2 {
		t.Fatalf("list: got %d %v, want 2 devices", code, devices)
	}
	// the caller's own row is flagged rather than filtered out
	if this := finddevice(t, devices, alicedevice); this["current"] != true {
		t.Fatalf("calling device not flagged current: %v", this)
	}
	other := finddevice(t, devices, seconddevice)
	if other["current"] != false || other["status"] != "active" ||
		other["name"] != "iPhone" || other["agent"] != "ios 18.2" {
		t.Fatalf("second device listed wrong: %v", other)
	}
	if other["revokedat"] != nil {
		t.Fatalf("an active device carries a revokedat: %v", other)
	}
	// the address column is gone, and nothing may put it back on the wire
	if _, present := other["ipaddress"]; present {
		t.Fatalf("device list still reports an address: %v", other)
	}

	// signing the second device out answers with the refreshed list, so the
	// manager repaints from the server rather than from what it assumed
	code, resp := alice.revoke(seconddevice)
	if code != 200 {
		t.Fatalf("revoke: got %d %v", code, resp)
	}
	revoked := finddevice(t, devicelist(resp), seconddevice)
	if revoked["status"] != "revoked" || revoked["revokedat"] == nil {
		t.Fatalf("revoke did not mark the row: %v", revoked)
	}
	// active first, so the tombstone sorts below the live device
	if list := devicelist(resp); list[0]["uuid"] != alicedevice {
		t.Fatalf("revoked device did not sort last: %v", list)
	}

	// the revoking device is untouched and still works
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("revoking device broke its own session: got %d %v", code, resp)
	}

	// and the signed-out one is told to wipe — the same directive a device
	// whose row is missing entirely gets, which is what makes a sign-out reach
	// clients built before this endpoint existed
	code, resp = second.do("GET", "/v1/sync/status", nil)
	if code != 401 || resp["error"] != "wipe" {
		t.Fatalf("revoked device: got %d %v, want 401 wipe", code, resp)
	}

	// a restore with the recovery key gets the device back in, under its own
	// uuid: the client's wipe drops the stored device uuid, but on iOS a
	// keychain item survives app deletion, so a reinstall can arrive holding
	// the uuid of its own tombstone
	revived := adddevice(t, alice, seconddevice, "iPhone")
	if code, resp := revived.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("re-registered device: got %d %v, want 200", code, resp)
	}
	_, devices = alice.listdevices()
	if len(devices) != 2 {
		t.Fatalf("re-registering minted a second row: %v", devices)
	}
	back := finddevice(t, devices, seconddevice)
	if back["status"] != "active" || back["revokedat"] != nil {
		t.Fatalf("re-registered device not re-armed: %v", back)
	}
}

// an *active* device uuid is still a conflict: that device holds a working
// cookie, and handing out a second one behind its back is the failure
// registerdevice's guard exists to prevent.
func TestRegisterActiveDeviceStillConflicts(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	// signed cookielessly, as registerdevice always is — the server verifies
	// this endpoint against nocookie, so a client holding one signs it "-" too
	// (see COOKIELESS_PATHS on the clients)
	fresh := &testclient{
		t: t, base: base, key: alice.key, xpub: alice.xpub,
		useruuid: aliceuuid, deviceuuid: alicedevice,
	}
	body, _ := json.Marshal(registerdevicereq{
		Device: deviceinfo{UUID: alicedevice, Name: "dev", Agent: "android"},
	})
	if code, resp := fresh.do("POST", "/v1/sync/registerdevice", body); code != 409 {
		t.Fatalf("re-registering an active device: got %d %v, want 409", code, resp)
	}
}

// a device uuid belongs to the account that registered it. naming it from
// another account — at a bootstrap self-signed by a key minted for the
// purpose, or at a registerdevice signed by any account at all — used to move
// the device over, and its owner's next sync was told to wipe.
func TestDeviceUuidStaysWithItsAccount(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	tablet := adddevice(t, alice, seconddevice, "tablet")
	if code, resp := alice.revoke(seconddevice); code != 200 {
		t.Fatalf("revoke: got %d %v", code, resp)
	}

	// a brand-new account naming alice's phone
	mallory := newclient(t, base)
	mallory.useruuid, mallory.deviceuuid = malloryuuid, alicedevice
	if code, resp := mallory.do("POST", "/v1/sync/bootstrap", bootstrapbodyfor(mallory, "mallory001")); code != 409 || resp["error"] != "deviceexists" {
		t.Fatalf("bootstrap naming another account's device: got %d %v, want 409 deviceexists", code, resp)
	}
	// refused before anything was written, so no half-made account is left
	if p, err := c.profilebyuuid(malloryuuid); err != nil || p != nil {
		t.Fatalf("the refused bootstrap created a profile: %v %v", p, err)
	}

	// an account of its own, naming alice's phone and then her revoked tablet,
	// whose tombstone is still hers
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	for _, uuid := range []string{alicedevice, seconddevice} {
		taker := &testclient{t: t, base: base, key: bob.key, xpub: bob.xpub, useruuid: bobuuid, deviceuuid: uuid}
		body, _ := json.Marshal(registerdevicereq{Device: deviceinfo{UUID: uuid, Name: "mine now", Agent: "android"}})
		if code, resp := taker.do("POST", "/v1/sync/registerdevice", body); code != 409 || resp["error"] != "deviceexists" {
			t.Fatalf("registerdevice naming alice's %s: got %d %v, want 409 deviceexists", uuid, code, resp)
		}
	}

	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("alice's phone after all that: got %d %v", code, resp)
	}
	// and her own revoked tablet re-arms exactly as it always did
	tablet.cookie = ""
	body, _ := json.Marshal(registerdevicereq{Device: deviceinfo{UUID: seconddevice, Name: "tablet", Agent: "ios 18.2"}})
	if code, resp := tablet.do("POST", "/v1/sync/registerdevice", body); code != 200 {
		t.Fatalf("alice re-arming her own tablet: got %d %v", code, resp)
	}
}

// a device's name and agent are the client's own words, shown back in the
// device manager and the admin roster: control characters out, cut to length,
// and never a reason to fail a registration.
func TestDeviceLabelsAreCleaned(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	second := &testclient{t: t, base: base, key: alice.key, xpub: alice.xpub,
		useruuid: aliceuuid, deviceuuid: seconddevice}
	body, _ := json.Marshal(registerdevicereq{Device: deviceinfo{
		UUID: seconddevice, Name: "  Asha\x00's\nphone ", Agent: strings.Repeat("é", maxdevicelabel+50),
	}})
	if code, resp := second.do("POST", "/v1/sync/registerdevice", body); code != 200 {
		t.Fatalf("registerdevice with messy labels: got %d %v", code, resp)
	}
	_, devices := alice.listdevices()
	d := finddevice(t, devices, seconddevice)
	if d["name"] != "Asha'sphone" {
		t.Fatalf("name: got %q, want control characters and edge spaces gone", d["name"])
	}
	if n := utf8.RuneCountInString(d["agent"].(string)); n != maxdevicelabel {
		t.Fatalf("agent: %d characters, want cut to %d", n, maxdevicelabel)
	}
}

// the revoke is scoped to the caller's own devices in the WHERE clause, so
// another user's device uuid is answered exactly as an unknown one is —
// this endpoint must not report whether a uuid exists on some other account.
func TestRevokeIsScopedToCaller(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	if code, resp := bob.revoke(alicedevice); code != 404 || resp["error"] != "unknowndevice" {
		t.Fatalf("cross-account revoke: got %d %v, want 404 unknowndevice", code, resp)
	}
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("alice's device was revoked by bob: got %d %v", code, resp)
	}
	// and bob only ever sees his own
	_, devices := bob.listdevices()
	if len(devices) != 1 || devices[0]["uuid"] != bobdevice {
		t.Fatalf("bob's list leaked: %v", devices)
	}
}

func TestRevokeValidation(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	adddevice(t, alice, seconddevice, "iPhone")

	if code, resp := alice.revoke("not-a-uuid!"); code != 400 || resp["error"] != "invaliduuid" {
		t.Fatalf("malformed uuid: got %d %v, want 400 invaliduuid", code, resp)
	}
	if code, resp := alice.revoke("cccccccc-1111-2222-3333-444444444444"); code != 404 {
		t.Fatalf("unknown uuid: got %d %v, want 404", code, resp)
	}

	// revoking twice is a no-op success: the user's intent is already
	// satisfied, and a retry after a dropped response must not read as a
	// failure. the first revoke is the one that dates the row.
	code, resp := alice.revoke(seconddevice)
	if code != 200 {
		t.Fatalf("revoke: got %d %v", code, resp)
	}
	first := finddevice(t, devicelist(resp), seconddevice)["revokedat"]
	time.Sleep(2 * time.Millisecond)
	code, resp = alice.revoke(seconddevice)
	if code != 200 {
		t.Fatalf("second revoke: got %d %v, want 200", code, resp)
	}
	if again := finddevice(t, devicelist(resp), seconddevice)["revokedat"]; again != first {
		t.Fatalf("second revoke moved revokedat: %v then %v", first, again)
	}
}

// a revoked device is already excluded from pushtargets by its status, but the
// token identifies a delivery endpoint another install may legitimately claim
// later, so the sign-out must let go of it.
func TestRevokeClearsPushToken(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	second := adddevice(t, alice, seconddevice, "iPhone")

	if code, resp := second.settoken("fcm-token-second", pushfcm); code != 200 {
		t.Fatalf("settoken: got %d %v", code, resp)
	}
	if targets, _ := c.pushtargets(aliceuuid); len(targets) != 1 {
		t.Fatalf("expected one wakeable device, got %+v", targets)
	}
	if code, resp := alice.revoke(seconddevice); code != 200 {
		t.Fatalf("revoke: got %d %v", code, resp)
	}
	if targets, _ := c.pushtargets(aliceuuid); len(targets) != 0 {
		t.Fatalf("revoked device still a wake target: %+v", targets)
	}
	var token, platform *string
	if err := c.db.QueryRow(`SELECT pushtoken, pushplatform FROM devices WHERE uuid = ?`,
		seconddevice).Scan(&token, &platform); err != nil {
		t.Fatalf("read back device: %v", err)
	}
	if token != nil || platform != nil {
		t.Fatalf("revoke left a token behind: %v %v", token, platform)
	}
}

// tombstones do not clear themselves — a wiped device comes back under a fresh
// uuid — so without the sweep every sign-out leaves a row on the account
// forever.
func TestSweepDevices(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	old := adddevice(t, alice, seconddevice, "old iPhone")
	recent := adddevice(t, alice, "a3a3a3a3-1111-2222-3333-444444444444", "spare")

	for _, d := range []string{old.deviceuuid, recent.deviceuuid} {
		if code, resp := alice.revoke(d); code != 200 {
			t.Fatalf("revoke %s: got %d %v", d, code, resp)
		}
	}
	// backdate one past the retention window
	now := time.Now().UnixMilli()
	if _, err := c.db.Exec(`UPDATE devices SET revokedat = ? WHERE uuid = ?`,
		now-devicettlmilliseconds-1, old.deviceuuid); err != nil {
		t.Fatalf("backdate: %v", err)
	}

	n, err := c.sweepdevices(now)
	if err != nil || n != 1 {
		t.Fatalf("sweep: got %d (err %v), want 1", n, err)
	}
	_, devices := alice.listdevices()
	if len(devices) != 2 {
		t.Fatalf("after sweep: %v, want the active device and the recent tombstone", devices)
	}
	finddevice(t, devices, alicedevice)
	finddevice(t, devices, recent.deviceuuid)
}

// the app build travels in a header on every request, so the column tracks the
// install rather than the registration: an update has to land without the user
// re-registering anything, and a build that reports nothing must not erase what
// the last one said.
func TestAppVersionTracksTheInstalledBuild(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	stored := func() string {
		var v *string
		if err := c.db.QueryRow(`SELECT appversion FROM devices WHERE uuid = ?`,
			alicedevice).Scan(&v); err != nil {
			t.Fatalf("read appversion: %v", err)
		}
		if v == nil {
			return ""
		}
		return *v
	}
	// bootstrapped without the header, as a client predating it does
	if v := stored(); v != "" {
		t.Fatalf("appversion from a client that sent none: %q", v)
	}

	alice.appversion = "1.0.0 (27)"
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("status: got %d %v", code, resp)
	}
	if v := stored(); v != "1.0.0 (27)" {
		t.Fatalf("first report: got %q", v)
	}

	// an update is recorded even though lastseenat is inside the touch
	// interval — the version is the half of the write that cannot wait
	alice.appversion = "1.1.0 (28)"
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("status: got %d %v", code, resp)
	}
	if v := stored(); v != "1.1.0 (28)" {
		t.Fatalf("after an update: got %q", v)
	}

	// length is cut at the door: this lands in the admin page and in a json
	// response, and the column is not storage (control characters cannot get
	// this far through a real request — net/http refuses to send them — so
	// they are covered in TestAppVersionHeaderIsSanitised)
	alice.appversion = "9.9.9 (padded out well past the limit)"
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("status: got %d %v", code, resp)
	}
	if v := stored(); len(v) > maxappversionlen || v != "9.9.9 (padded out well past the" {
		t.Fatalf("unsanitised version stored: %q", v)
	}

	// a request from a build that reports nothing leaves the last known value
	before := stored()
	alice.appversion = ""
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("status: got %d %v", code, resp)
	}
	if v := stored(); v != before {
		t.Fatalf("a silent build erased the version: %q became %q", before, v)
	}

	// and the device manager reports it
	_, devices := alice.listdevices()
	if this := finddevice(t, devices, alicedevice); this["appversion"] != before {
		t.Fatalf("device list: got %v, want %q", this["appversion"], before)
	}
}

// the header is attacker-controlled text on its way to an html page and a json
// response, so it is filtered where it is read rather than trusted downstream.
// go's own client refuses to send some of these, but nothing says the caller is
// go's client.
func TestAppVersionHeaderIsSanitised(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"", ""},
		{"  1.0.0 (27)  ", "1.0.0 (27)"},
		{"1.0.0\x07\x00 (27)", "1.0.0 (27)"},
		{"<script>alert(1)</script>", "<script>alert(1)</script>"}, // escaped at render, not here
		{strings.Repeat("9", 64), strings.Repeat("9", maxappversionlen)},
		{"1.0.0 é 🚀", "1.0.0"},
	} {
		r := httptest.NewRequest("GET", "/v1/sync/status", nil)
		r.Header[appversionheader] = []string{tt.in}
		if got := appversion(r); got != tt.want {
			t.Errorf("appversion(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// re-registering a device from a build that reports no version must not wipe
// the column either — resetdevice is an upsert, and excluded.appversion would
// otherwise overwrite with nothing.
func TestRegisterKeepsAKnownAppVersion(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	second := adddevice(t, alice, seconddevice, "spare")
	second.appversion = "1.0.0 (27)"
	if code, resp := second.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("status: got %d %v", code, resp)
	}

	if _, err := c.resetdevice(
		deviceinfo{UUID: seconddevice, Name: "spare", Agent: "ios 18.2"},
		aliceuuid, ""); err != nil {
		t.Fatalf("resetdevice: %v", err)
	}
	var v *string
	if err := c.db.QueryRow(`SELECT appversion FROM devices WHERE uuid = ?`,
		seconddevice).Scan(&v); err != nil {
		t.Fatalf("read appversion: %v", err)
	}
	if v == nil || *v != "1.0.0 (27)" {
		t.Fatalf("re-registration dropped the version: %v", v)
	}
}

// lastseenat feeds a list that says "2 hours ago", so it is written at most
// once a minute rather than on every authenticated request — of which a single
// sync cycle is a handful, back to back.
func TestTouchDeviceIsRateLimited(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	lastseen := func() int64 {
		var v int64
		if err := c.db.QueryRow(`SELECT lastseenat FROM devices WHERE uuid = ?`,
			alicedevice).Scan(&v); err != nil {
			t.Fatalf("read lastseenat: %v", err)
		}
		return v
	}
	registered := lastseen()

	for i := 0; i < 3; i++ {
		if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
			t.Fatalf("status: got %d %v", code, resp)
		}
	}
	if now := lastseen(); now != registered {
		t.Fatalf("lastseenat moved within the interval: %d then %d", registered, now)
	}

	// backdate past the interval and the next request records it
	if _, err := c.db.Exec(`UPDATE devices SET lastseenat = ? WHERE uuid = ?`,
		registered-touchinterval-1, alicedevice); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("status: got %d %v", code, resp)
	}
	if now := lastseen(); now < registered {
		t.Fatalf("lastseenat not refreshed after the interval: %d", now)
	}
}
