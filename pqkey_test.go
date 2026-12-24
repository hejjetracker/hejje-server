// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// an x-wing key this client's account would publish
func (tc *testclient) newpqkey() string {
	tc.t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		tc.t.Fatalf("ml-kem key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(append(dk.EncapsulationKey().Bytes(), tc.xpub...))
}

func (tc *testclient) signpqkey(useruuid, pqkey string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(tc.key, []byte(pqkeymessage(useruuid, pqkey))))
}

func (tc *testclient) publishpqkey(pqkey, signature string) (int, map[string]any) {
	body, _ := json.Marshal(pqkeyreq{PQKey: pqkey, Signature: signature})
	return tc.do("POST", "/v1/profile/pqkey", body)
}

// what anybody looking this account up is given
func (tc *testclient) servedpqkey() (key, sig any) {
	tc.t.Helper()
	code, out := tc.do("GET", "/v1/profile/get?uuid="+tc.useruuid, nil)
	if code != 200 {
		tc.t.Fatalf("profile/get: %d %v", code, out)
	}
	return out["pqkey"], out["pqkeysig"]
}

func (tc *testclient) mustbootstrap() {
	tc.t.Helper()
	code, out := tc.bootstrap()
	if code != 200 {
		tc.t.Fatalf("bootstrap: %d %v", code, out)
	}
	tc.cookie = out["cookie"].(string)
}

// the same account on another device
func (tc *testclient) seconddevice(uuid string) *testclient {
	tc.t.Helper()
	other := *tc
	other.deviceuuid, other.cookie = uuid, ""
	body, _ := json.Marshal(registerdevicereq{Device: deviceinfo{UUID: uuid, Name: "tablet", Agent: "android"}})
	code, out := other.do("POST", "/v1/sync/registerdevice", body)
	if code != 200 {
		tc.t.Fatalf("registerdevice: %d %v", code, out)
	}
	other.cookie = out["cookie"].(string)
	return &other
}

func TestPQKeyPublishAndServe(t *testing.T) {
	tc := newclient(t, newserver(t))
	tc.mustbootstrap()
	if key, sig := tc.servedpqkey(); key != nil || sig != nil {
		t.Fatalf("a key was served before one was published: %v %v", key, sig)
	}

	pqkey := tc.newpqkey()
	signature := tc.signpqkey(tc.useruuid, pqkey)
	for i := 0; i < 2; i++ { // every start sends it again
		if code, out := tc.publishpqkey(pqkey, signature); code != 200 {
			t.Fatalf("publish %d: %d %v", i+1, code, out)
		}
	}
	if key, sig := tc.servedpqkey(); key != pqkey || sig != signature {
		t.Fatalf("served %v %v", key, sig)
	}

	// fixed from here, however well the replacement is signed
	other := tc.newpqkey()
	if code, out := tc.publishpqkey(other, tc.signpqkey(tc.useruuid, other)); code != 409 || out["error"] != "keymismatch" {
		t.Fatalf("replacing the key: %d %v", code, out)
	}
	if key, _ := tc.servedpqkey(); key != pqkey {
		t.Fatal("a refused key replaced the published one")
	}

	// and an ordinary profile edit does not touch it
	body, _ := json.Marshal(map[string]any{"firstname": "Ada", "pqkey": other})
	if code, out := tc.do("POST", "/v1/profile/set", body); code != 200 || out["pqkey"] != pqkey {
		t.Fatalf("profile/set: %d %v", code, out["pqkey"])
	}
}

func TestPQKeyRejections(t *testing.T) {
	tc := newclient(t, newserver(t))
	tc.mustbootstrap()
	good := tc.newpqkey()
	raw, _ := base64.StdEncoding.DecodeString(good)
	unreduced := append([]byte{0xff, 0xff, 0xff}, raw[3:]...)
	stranger := newclient(t, tc.base)

	for name, c := range map[string]struct{ key, sig, want string }{
		"empty":                  {"", "", "invalidpqkey"},
		"not base64":             {"!!", "", "invalidpqkey"},
		"short":                  {base64.StdEncoding.EncodeToString(raw[:1184]), "", "invalidpqkey"},
		"coefficients too big":   {base64.StdEncoding.EncodeToString(unreduced), "", "invalidpqkey"},
		"no signature":           {good, "", "badkeysignature"},
		"somebody else's":        {good, stranger.signpqkey(tc.useruuid, good), "badkeysignature"},
		"for another account":    {good, tc.signpqkey("another-account", good), "badkeysignature"},
		"signed a different key": {good, tc.signpqkey(tc.useruuid, tc.newpqkey()), "badkeysignature"},
	} {
		if code, out := tc.publishpqkey(c.key, c.sig); code != 400 || out["error"] != c.want {
			t.Errorf("%s: %d %v, want %s", name, code, out, c.want)
		}
	}
	if key, _ := tc.servedpqkey(); key != nil {
		t.Fatal("a refused key was stored")
	}

	unsigned := *tc
	unsigned.badsig = true
	if code, _ := unsigned.publishpqkey(good, tc.signpqkey(tc.useruuid, good)); code != 401 {
		t.Fatalf("an unauthenticated publish answered %d", code)
	}
}

// a device on an older build would lose the share key in a message it cannot
// open, so one in use holds the key back until it can.
func TestPQKeyWaitsForEveryDeviceInUse(t *testing.T) {
	base, c := newservercentral(t)
	phone := newclient(t, base)
	phone.mustbootstrap()
	pqkey := phone.newpqkey()
	signature := phone.signpqkey(phone.useruuid, pqkey)
	phone.publishpqkey(pqkey, signature)

	const tabletuuid = "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff"
	tablet := phone.seconddevice(tabletuuid)
	if key, _ := phone.servedpqkey(); key != nil {
		t.Fatal("served while a device in use cannot open it")
	}
	if code, out := tablet.publishpqkey(pqkey, signature); code != 200 {
		t.Fatalf("second device: %d %v", code, out)
	}
	if key, _ := phone.servedpqkey(); key != pqkey {
		t.Fatal("not served although every device can open it")
	}

	setseen := func(at time.Time) {
		t.Helper()
		if _, err := c.db.Exec(`UPDATE devices SET pqready = NULL, lastseenat = ? WHERE uuid = ?`,
			at.UnixMilli(), tabletuuid); err != nil {
			t.Fatal(err)
		}
	}
	// one that has not been used for a month does not hold it back
	setseen(time.Now().Add(-pqdevicewindow - time.Hour))
	if key, _ := phone.servedpqkey(); key != pqkey {
		t.Fatal("held back by a device nobody uses")
	}
	setseen(time.Now())
	if key, _ := phone.servedpqkey(); key != nil {
		t.Fatal("served while a device in use cannot open it")
	}
	// nor one that was signed out
	body, _ := json.Marshal(revokedevicereq{UUID: tabletuuid})
	if code, out := phone.do("POST", "/v1/devices/revoke", body); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if key, _ := phone.servedpqkey(); key != pqkey {
		t.Fatal("held back by a device that was signed out")
	}

	// the same device signed back in may be running an older build, so it has
	// to say again that it can
	if _, err := c.db.Exec(`UPDATE devices SET pqready = 1 WHERE uuid = ?`, tabletuuid); err != nil {
		t.Fatal(err)
	}
	phone.seconddevice(tabletuuid)
	if key, _ := phone.servedpqkey(); key != nil {
		t.Fatal("a re-registered device kept its old mark")
	}
}

// a device that only reads what is shared, as the windows app does, opens no
// message sealed to the key and loses nothing by it. so it neither holds the
// key back nor proves that anything in the account can open one.
func TestPQKeyIgnoresADeviceThatOnlyReads(t *testing.T) {
	base, c := newservercentral(t)
	phone := newclient(t, base)
	phone.mustbootstrap()
	pqkey := phone.newpqkey()
	signature := phone.signpqkey(phone.useruuid, pqkey)

	pc := phone.seconddevice("aaaaaaaa-bbbb-cccc-dddd-ffffffffffff")
	body, _ := json.Marshal(map[string]any{"pqkey": pqkey, "signature": signature, "opens": false})
	if code, out := pc.do("POST", "/v1/profile/pqkey", body); code != 200 {
		t.Fatalf("publish: %d %v", code, out)
	}
	if key, _ := phone.servedpqkey(); key != nil {
		t.Fatal("served on the word of a device that opens nothing, beside a phone that cannot")
	}
	// nor once the phone has been in a drawer for longer than the window: it
	// is still the only device here that takes an acceptance
	if _, err := c.db.Exec(`UPDATE devices SET lastseenat = ? WHERE uuid = ?`,
		time.Now().Add(-pqdevicewindow-time.Hour).UnixMilli(), phone.deviceuuid); err != nil {
		t.Fatal(err)
	}
	if key, _ := pc.servedpqkey(); key != nil {
		t.Fatal("served although no device has said it can open it")
	}

	if code, out := phone.publishpqkey(pqkey, signature); code != 200 {
		t.Fatalf("the phone: %d %v", code, out)
	}
	if key, _ := pc.servedpqkey(); key != pqkey {
		t.Fatal("held back by a device that has nothing to open")
	}
}

// ios keeps copies of the vectors the android tests read, and windows links
// them. skipped where the clients are not checked out beside the server.
func TestPQVectorCopiesMatch(t *testing.T) {
	for _, name := range []string{"pqseal_vectors.json", "xwing_vectors.json"} {
		canonical, err := os.ReadFile(filepath.Join("..", "android-native", "core", "src", "test", "resources", name))
		if os.IsNotExist(err) {
			t.Skip("the clients are not checked out here")
		}
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join("..", "ios-native", "HejjeTests", "Fixtures", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")),
			bytes.ReplaceAll(canonical, []byte("\r\n"), []byte("\n"))) {
			t.Errorf("the ios copy of %s differs: copy it over again", name)
		}
	}
}

// the key and signature every client is held to are ones this server takes.
func TestPQVectorIsAKeyThisServerAccepts(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "android-native", "core", "src", "test", "resources", "pqseal_vectors.json"))
	if os.IsNotExist(err) {
		t.Skip("the clients are not checked out here")
	}
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		UserUUID  string `json:"useruuid"`
		PublicKey string `json:"identityPublicKeyBase64"`
		PQKey     string `json:"pqkeyBase64"`
		Signature string `json:"pqkeySignatureBase64"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if !validpqkey(v.PQKey) {
		t.Error("validpqkey refuses the vector's key")
	}
	pub, err := parsepublickey(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(v.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte(pqkeymessage(v.UserUUID, v.PQKey)), sig) {
		t.Error("the vector's signature does not verify over pqkeymessage")
	}
}
