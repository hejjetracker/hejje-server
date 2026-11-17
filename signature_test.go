// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// version 2 request signatures: what they bind, and how a device moves onto
// them. see the comment at the top of auth.go.

// the replay the audit proved: headers made for one request, sent unchanged to
// another endpoint that takes the same body, inside their minute. version 1
// signs no endpoint, so it passed; version 2 signs the method and target.
func TestSignatureV2IsBoundToTheEndpoint(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	alice.sigv2 = true

	read, _ := http.NewRequest("GET", base+"/v1/devices", nil)
	alice.sign(read, nil)
	resp, err := http.DefaultClient.Do(read)
	if err != nil {
		t.Fatalf("GET /v1/devices: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("a version 2 request: got %d, want 200", resp.StatusCode)
	}

	replay, _ := http.NewRequest("POST", base+"/v1/account/delete", nil)
	replay.Header = read.Header.Clone()
	resp, err = http.DefaultClient.Do(replay)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("headers signed for GET /v1/devices, replayed at POST /v1/account/delete: got %d, want 401", resp.StatusCode)
	}
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("alice's account after the replay: got %d %v", code, resp)
	}

	// the query is the target too, escapes and all, as it came: a signature
	// over one cursor is good for that cursor and not for another
	if code, resp := alice.do("GET", "/v1/sync/pull?after=0&limit=10&from=%40alice", nil); code != 200 {
		t.Fatalf("a version 2 request with an escaped query: got %d %v", code, resp)
	}
	pull, _ := http.NewRequest("GET", base+"/v1/sync/pull?after=0", nil)
	alice.sign(pull, nil)
	pull.URL.RawQuery = "after=99"
	resp, err = http.DefaultClient.Do(pull)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("a query changed under its signature: got %d, want 401", resp.StatusCode)
	}
}

// a device is held to version 2 from its first version 2 request, so an
// updated phone is protected at once rather than when the last old build is
// switched off. a device that never signed version 2 keeps working on 1.
func TestSignatureV2HoldsTheDeviceToIt(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	tablet := adddevice(t, alice, seconddevice, "tablet")

	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("version 1 before any version 2: got %d %v", code, resp)
	}
	alice.sigv2 = true
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("the first version 2 request: got %d %v", code, resp)
	}
	alice.sigv2 = false
	for _, path := range []string{"/v1/sync/status", "/v1/devices"} {
		if code, resp := alice.do("GET", path, nil); code != 401 || resp["error"] != "sigversion" {
			t.Fatalf("version 1 from a device that has signed version 2, %s: got %d %v, want 401 sigversion",
				path, code, resp)
		}
	}
	// the tablet has never signed version 2, and is not affected
	if code, resp := tablet.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("version 1 from another device of the account: got %d %v", code, resp)
	}
}

// the switch for when every client in use signs version 2
func TestSignatureV1CanBeSwitchedOff(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	sigv1allowed = false
	t.Cleanup(func() { sigv1allowed = true })

	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 401 || resp["error"] != "sigversion" {
		t.Fatalf("version 1 with it switched off: got %d %v, want 401 sigversion", code, resp)
	}
	alice.sigv2 = true
	if code, resp := alice.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("version 2 with version 1 switched off: got %d %v", code, resp)
	}
	// and an account can still be made and a device added on version 2 alone
	bob := newclient(t, base)
	bob.useruuid, bob.deviceuuid, bob.sigv2 = bobuuid, bobdevice, true
	if code, resp := bob.do("POST", "/v1/sync/bootstrap", bootstrapbodyfor(bob, "bob0000001")); code != 200 {
		t.Fatalf("bootstrap on version 2: got %d %v", code, resp)
	}
}

// a version this server does not know is refused rather than read as 1: a
// header nobody sends today must not quietly mean the weakest thing it could
func TestUnknownSignatureVersionIsRefused(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	req, _ := http.NewRequest("GET", base+"/v1/sync/status", nil)
	alice.sign(req, nil)
	req.Header.Set(sigversionheader, "3")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != 401 || out["error"] != "sigversion" {
		t.Fatalf("X-Signature-Version: 3: got %d %v, want 401 sigversion", resp.StatusCode, out)
	}
}

// ─── vectors ────────────────────────────────────────────────────────────────

// the shared vectors every client is checked against. this server is what
// verifies, so it is what makes them:
//
//	HEJJE_WRITE_VECTORS=1 go test -run TestSignatureVectors
//
// writes testdata/signature_vectors.json from the inputs in it; copy the file
// to the clients afterwards (see TestSignatureVectorCopiesMatch).
const signaturevectors = "testdata/signature_vectors.json"

type signaturevectorfile struct {
	Comment          string            `json:"comment"`
	PrivateKeyBase64 string            `json:"privateKeyBase64"`
	PublicKeyBase64  string            `json:"publicKeyBase64"`
	Cases            []signaturevector `json:"cases"`
}

type signaturevector struct {
	Name            string `json:"name"`
	Method          string `json:"method"`
	Target          string `json:"target"`
	UserUUID        string `json:"useruuid"`
	DeviceUUID      string `json:"deviceuuid"`
	Cookie          string `json:"cookie"`
	CookieHash      string `json:"cookiehash"`
	Timestamp       string `json:"timestamp"`
	Body            string `json:"body"`
	BodyHash        string `json:"bodyhash"`
	Message         string `json:"message"`
	SignatureBase64 string `json:"signatureBase64"`
}

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// what the vector's derived fields should be, from its inputs
func (v signaturevector) derived(key ed25519.PrivateKey) signaturevector {
	v.CookieHash = nocookie
	if v.Cookie != "" {
		v.CookieHash = sha256hex(v.Cookie)
	}
	v.BodyHash = sha256hex(v.Body)
	v.Message = signedmessagev2(v.Method, v.Target, v.UserUUID, v.DeviceUUID, v.CookieHash, v.Timestamp, v.BodyHash)
	v.SignatureBase64 = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(v.Message)))
	return v
}

func TestSignatureVectors(t *testing.T) {
	raw, err := os.ReadFile(signaturevectors)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file signaturevectorfile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	seed, err := base64.StdEncoding.DecodeString(file.PrivateKeyBase64)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("private key is not a 32-byte seed: %v", err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub, err := parsepublickey(file.PublicKeyBase64)
	if err != nil || !bytes.Equal(pub, key.Public().(ed25519.PublicKey)) {
		t.Fatalf("the public key's signing half does not belong to the private key: %v", err)
	}

	if os.Getenv("HEJJE_WRITE_VECTORS") == "1" {
		for i, v := range file.Cases {
			file.Cases[i] = v.derived(key)
		}
		// a file people read: & in a query stays &, not &
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(file); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(signaturevectors, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %d vectors to %s", len(file.Cases), signaturevectors)
		return
	}

	for _, v := range file.Cases {
		want := v.derived(key)
		if v.CookieHash != want.CookieHash || v.BodyHash != want.BodyHash || v.Message != want.Message {
			t.Errorf("%s: stored fields disagree with the server's own construction:\n got %q\nwant %q",
				v.Name, v.Message, want.Message)
		}
		sig, err := base64.StdEncoding.DecodeString(v.SignatureBase64)
		if err != nil || !ed25519.Verify(pub, []byte(v.Message), sig) {
			t.Errorf("%s: the stored signature does not verify", v.Name)
		}
		// go's ed25519 is deterministic, so a client whose signer is too (tink
		// on android) can match these bytes exactly
		if v.SignatureBase64 != want.SignatureBase64 {
			t.Errorf("%s: the stored signature is not the one this key makes", v.Name)
		}
	}
	// and the property itself: one case's signature is no good for another's
	// message, even where only the target differs
	for i, a := range file.Cases {
		sig, _ := base64.StdEncoding.DecodeString(a.SignatureBase64)
		for j, b := range file.Cases {
			if i != j && ed25519.Verify(pub, []byte(b.Message), sig) {
				t.Errorf("the signature for %q verifies %q", a.Name, b.Name)
			}
		}
	}
}

// the clients keep byte-identical copies, as they do crypto_vectors.json; a
// copy that drifts would test a client against vectors this server no longer
// makes. skipped where the clients are not checked out beside the server.
func TestSignatureVectorCopiesMatch(t *testing.T) {
	canonical, err := os.ReadFile(signaturevectors)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	for _, copy := range []string{
		"../android-native/app/src/test/resources/signature_vectors.json",
		"../ios-native/HejjeTests/Fixtures/signature_vectors.json",
	} {
		got, err := os.ReadFile(filepath.FromSlash(copy))
		if os.IsNotExist(err) {
			t.Logf("%s: not checked out here", copy)
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", copy, err)
		}
		if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")),
			bytes.ReplaceAll(canonical, []byte("\r\n"), []byte("\n"))) {
			t.Errorf("%s differs from %s: copy it over again", copy, signaturevectors)
		}
	}
}
