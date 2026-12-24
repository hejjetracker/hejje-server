// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const linksession = "q3Jx0b-Lm2_Pz9TkVw4aYc"

func (tc *testclient) linkoffer(session, sealed string) (int, map[string]any) {
	body, _ := json.Marshal(linkofferreq{Session: session, Sealed: sealed})
	return tc.do("POST", "/v1/link/offer", body)
}

// claims as the computer does: no account, no signature, just the session.
func linkclaim(t *testing.T, base, session string) (int, string) {
	t.Helper()
	resp, err := http.Get(base + "/v1/link/claim?session=" + session)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		Sealed string `json:"sealed"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out.Sealed
}

// the whole exchange: nothing waiting, the phone leaves an offer, the
// computer collects it exactly once.
func TestLinkOfferThenClaim(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	if code, _ := linkclaim(t, base, linksession); code != http.StatusNoContent {
		t.Fatalf("claim before any offer: got %d, want 204", code)
	}

	code, resp := alice.linkoffer(linksession, `{"ciphertext":"c","epk":"e","mac":"m","nonce":"n"}`)
	if code != 200 {
		t.Fatalf("offer: got %d %v", code, resp)
	}
	if _, ok := resp["expiresat"].(float64); !ok {
		t.Fatalf("offer answered without expiresat: %v", resp)
	}

	code, sealed := linkclaim(t, base, linksession)
	if code != 200 || sealed != `{"ciphertext":"c","epk":"e","mac":"m","nonce":"n"}` {
		t.Fatalf("claim: got %d %q", code, sealed)
	}
	if code, _ := linkclaim(t, base, linksession); code != http.StatusNoContent {
		t.Fatalf("second claim: got %d, want 204 (handed out once)", code)
	}
}

// only a signed-in device can leave an offer.
func TestLinkOfferNeedsAccount(t *testing.T) {
	base := newserver(t)
	body := strings.NewReader(`{"session":"` + linksession + `","sealed":"x"}`)
	resp, err := http.Post(base+"/v1/link/offer", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned offer: got %d, want 401", resp.StatusCode)
	}
}

// a second offer under a session must not replace the first, whoever sends
// it: the computer would otherwise sign in to an account its owner never
// confirmed.
func TestLinkFirstOfferWins(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	if code, resp := alice.linkoffer(linksession, "alices"); code != 200 {
		t.Fatalf("first offer: got %d %v", code, resp)
	}
	if code, resp := bob.linkoffer(linksession, "bobs"); code != http.StatusConflict || resp["error"] != "sessiontaken" {
		t.Fatalf("second offer: got %d %v, want 409 sessiontaken", code, resp)
	}
	if _, sealed := linkclaim(t, base, linksession); sealed != "alices" {
		t.Fatalf("claim got %q, want the first offer", sealed)
	}
}

func TestLinkRejectsMalformedOffers(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	cases := []struct {
		name, session, sealed, want string
	}{
		{"short session", "abc", "x", "invalidsession"},
		{"session with a slash", strings.Repeat("a", 21) + "/", "x", "invalidsession"},
		{"empty sealed", linksession, "", "invalidsealed"},
		{"oversized sealed", linksession, strings.Repeat("x", linkmaxsealed+1), "invalidsealed"},
	}
	for _, tc := range cases {
		code, resp := alice.linkoffer(tc.session, tc.sealed)
		if code != http.StatusBadRequest || resp["error"] != tc.want {
			t.Errorf("%s: got %d %v, want 400 %s", tc.name, code, resp, tc.want)
		}
	}
	if code, _ := linkclaim(t, base, "abc"); code != http.StatusBadRequest {
		t.Errorf("claim with a short session: got %d, want 400", code)
	}
}

// an offer nobody collects is gone after linkttl, and does not hold the
// session against a fresh one.
func TestLinkOfferExpires(t *testing.T) {
	d := newlinkdrop()
	t0 := time.Unix(1_700_000_000, 0)
	if err := d.put(linksession, "sealed", t0); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.take(linksession, t0.Add(linkttl+time.Second)); ok {
		t.Fatal("an expired offer was handed out")
	}

	if err := d.put(linksession, "first", t0); err != nil {
		t.Fatal(err)
	}
	if err := d.put(linksession, "second", t0.Add(linkttl+time.Second)); err != nil {
		t.Fatalf("a fresh offer was refused over an expired one: %v", err)
	}
	if sealed, ok := d.take(linksession, t0.Add(linkttl+2*time.Second)); !ok || sealed != "second" {
		t.Fatalf("got %q %v, want the fresh offer", sealed, ok)
	}
}

func TestLinkDropIsBounded(t *testing.T) {
	d := newlinkdrop()
	now := time.Unix(1_700_000_000, 0)
	for i := range linkmaxoffers {
		d.offers[fmt.Sprintf("session%015d", i)] = linkoffer{"x", now.Add(linkttl)}
	}
	if err := d.put(linksession, "sealed", now); err != errlinkfull {
		t.Fatalf("got %v, want errlinkfull", err)
	}
}

// an x-wing key's worth of bytes, as the computer leaves it: standard base64
var linkpqkey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, linkkeylength))

// leaves a key as the computer does: no account, no signature.
func linkleavekey(t *testing.T, base, session, key string) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(linkkeyreq{Session: session, Key: key})
	resp, err := http.Post(base+"/v1/link/key", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("leave key: %v", err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (tc *testclient) linkkey(session string) (int, map[string]any) {
	return tc.do("GET", "/v1/link/key?session="+session, nil)
}

// the computer leaves its key unsigned, and the phone fetches it signed, as
// often as it needs to.
func TestLinkKeyThenFetch(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	if code, _ := alice.linkkey(linksession); code != http.StatusNoContent {
		t.Fatalf("fetch before any key: got %d, want 204", code)
	}
	code, resp := linkleavekey(t, base, linksession, linkpqkey)
	if code != 200 {
		t.Fatalf("leave key: got %d %v", code, resp)
	}
	if _, ok := resp["expiresat"].(float64); !ok {
		t.Fatalf("key answered without expiresat: %v", resp)
	}
	for i := range 2 {
		code, resp := alice.linkkey(linksession)
		if code != 200 || resp["key"] != linkpqkey {
			t.Fatalf("fetch %d: got %d %v", i+1, code, resp)
		}
	}
}

// the key is public, but only a signed-in phone has a reason to ask for it.
func TestLinkKeyFetchNeedsAccount(t *testing.T) {
	base := newserver(t)
	linkleavekey(t, base, linksession, linkpqkey)
	resp, err := http.Get(base + "/v1/link/key?session=" + linksession)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned fetch: got %d, want 401", resp.StatusCode)
	}
}

// a second key under a session must not replace the first: the code on screen
// vouches for the first one only.
func TestLinkFirstKeyWins(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, linkkeylength))

	if code, resp := linkleavekey(t, base, linksession, linkpqkey); code != 200 {
		t.Fatalf("first key: got %d %v", code, resp)
	}
	if code, resp := linkleavekey(t, base, linksession, other); code != http.StatusConflict || resp["error"] != "sessiontaken" {
		t.Fatalf("second key: got %d %v, want 409 sessiontaken", code, resp)
	}
	if _, resp := alice.linkkey(linksession); resp["key"] != linkpqkey {
		t.Fatalf("fetch got %v, want the first key", resp["key"])
	}
}

func TestLinkRejectsMalformedKeys(t *testing.T) {
	base := newserver(t)
	cases := []struct {
		name, session, key, want string
	}{
		{"short session", "abc", linkpqkey, "invalidsession"},
		{"not base64", linksession, strings.Repeat("!", 1624), "invalidkey"},
		{"x25519 alone", linksession, base64.StdEncoding.EncodeToString(make([]byte, 32)), "invalidkey"},
		{"a byte short", linksession, base64.StdEncoding.EncodeToString(make([]byte, linkkeylength-1)), "invalidkey"},
		{"a byte long", linksession, base64.StdEncoding.EncodeToString(make([]byte, linkkeylength+1)), "invalidkey"},
		{"empty", linksession, "", "invalidkey"},
	}
	for _, tc := range cases {
		code, resp := linkleavekey(t, base, tc.session, tc.key)
		if code != http.StatusBadRequest || resp["error"] != tc.want {
			t.Errorf("%s: got %d %v, want 400 %s", tc.name, code, resp, tc.want)
		}
	}
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, _ := alice.linkkey("abc"); code != http.StatusBadRequest {
		t.Errorf("fetch with a short session: got %d, want 400", code)
	}
}

// a key lives as long as an offer, and an expired one does not hold the
// session against a fresh one.
func TestLinkKeyExpires(t *testing.T) {
	d := newlinkdrop()
	t0 := time.Unix(1_700_000_000, 0)
	if err := d.putkey(linksession, "first", t0); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.key(linksession, t0.Add(linkttl-time.Second)); !ok {
		t.Fatal("a live key was not handed out")
	}
	if _, ok := d.key(linksession, t0.Add(linkttl+time.Second)); ok {
		t.Fatal("an expired key was handed out")
	}
	if err := d.putkey(linksession, "second", t0.Add(linkttl+time.Second)); err != nil {
		t.Fatalf("a fresh key was refused over an expired one: %v", err)
	}
	if key, ok := d.key(linksession, t0.Add(linkttl+2*time.Second)); !ok || key != "second" {
		t.Fatalf("got %q %v, want the fresh key", key, ok)
	}
}

func TestLinkKeysAreBounded(t *testing.T) {
	d := newlinkdrop()
	now := time.Unix(1_700_000_000, 0)
	for i := range linkmaxoffers {
		d.keys[fmt.Sprintf("session%015d", i)] = linkkey{"x", now.Add(linkttl)}
	}
	if err := d.putkey(linksession, "key", now); err != errlinkfull {
		t.Fatalf("got %v, want errlinkfull", err)
	}
}

// an answer sealed with x-wing is about 1.7 KB and must travel whole.
func TestLinkOfferTakesAnXWingAnswer(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	sealed := `{"ciphertext":"` + strings.Repeat("c", 132) + `","epk":"` +
		base64.StdEncoding.EncodeToString(make([]byte, 1120)) + `","kem":"xwing","mac":"m","nonce":"n"}`
	if code, resp := alice.linkoffer(linksession, sealed); code != 200 {
		t.Fatalf("offer: got %d %v", code, resp)
	}
	if _, got := linkclaim(t, base, linksession); got != sealed {
		t.Fatal("the claim did not hand back the whole answer")
	}
}

// one address cannot fill the drop with keys.
func TestLinkKeyRateLimitedPerAddress(t *testing.T) {
	base := newserver(t)
	var last int
	for i := range 11 {
		last, _ = linkleavekey(t, base, fmt.Sprintf("%s%d", linksession, i), linkpqkey)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("eleventh key in a burst: got %d, want 429", last)
	}
}

// one account cannot fill the drop.
func TestLinkOfferRateLimitedPerAccount(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	var last int
	for i := range 6 {
		last, _ = alice.linkoffer(fmt.Sprintf("%s%d", linksession, i), "x")
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("sixth offer in a burst: got %d, want 429", last)
	}
}
