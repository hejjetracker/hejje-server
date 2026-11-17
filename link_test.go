// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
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
