// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// a stand-in for google: the developer api, the oauth2 token exchange and the
// public key set, all on one server, so the real code path runs end to end.
type playfixture struct {
	store *playstore
	srv   *httptest.Server
	key   *rsa.PrivateKey

	// what the developer api answers with, swappable per test.
	subscription map[string]any
	substatus    int
	acked        []string

	// how many times google's key set was fetched
	certfetches atomic.Int32
}

const testpubsubaud = "https://dev.hejje.app/v1/billing/play/notify"
const testpubsubemail = "rtdn@hejje-test.iam.gserviceaccount.com"

func newplayfixture(t *testing.T) *playfixture {
	t.Helper()
	signing, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	f := &playfixture{key: signing, substatus: http.StatusOK}

	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": "test-access-token", "expires_in": 3600,
		})
	})
	mux.HandleFunc("/certs", func(w http.ResponseWriter, r *http.Request) {
		f.certfetches.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kid": "testkid", "kty": "RSA",
			"n": base64.RawURLEncoding.EncodeToString(signing.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(signing.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/v3/applications/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, ":acknowledge") {
			f.acked = append(f.acked, r.URL.Path)
			w.WriteHeader(http.StatusOK)
			return
		}
		if f.substatus != http.StatusOK {
			w.WriteHeader(f.substatus)
			return
		}
		json.NewEncoder(w).Encode(f.subscription)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)

	apikey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	f.store = &playstore{
		auth: &googleauth{
			email: "api@hejje-test.iam.gserviceaccount.com", tokenuri: f.srv.URL + "/token",
			scope: playscope, key: apikey, client: f.srv.Client(),
		},
		pkg: "app.hejje", host: f.srv.URL + "/v3", certsurl: f.srv.URL + "/certs",
		client: f.srv.Client(), pubsubaud: testpubsubaud, pubsubemail: testpubsubemail,
	}
	return f
}

// idtoken signs a google-shaped OIDC token with the fixture's key.
func (f *playfixture) idtoken(t *testing.T, claims map[string]any) string {
	t.Helper()
	return f.idtokenkid(t, "testkid", claims)
}

// idtokenkid is idtoken naming any key id, as a caller of the webhook can.
func (f *playfixture) idtokenkid(t *testing.T, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	signing := b64url(header) + "." + b64url(body)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign id token: %v", err)
	}
	return signing + "." + b64url(sig)
}

func (f *playfixture) goodclaims() map[string]any {
	return map[string]any{
		"aud": testpubsubaud, "iss": "https://accounts.google.com",
		"email": testpubsubemail, "email_verified": true,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
}

func (f *playfixture) pushrequest(t *testing.T, token string, notification any) *http.Request {
	t.Helper()
	inner, _ := json.Marshal(notification)
	envelope, _ := json.Marshal(map[string]any{"message": map[string]any{
		"data": base64.StdEncoding.EncodeToString(inner), "messageId": "1",
	}})
	req := httptest.NewRequest("POST", "/v1/billing/play/notify", strings.NewReader(string(envelope)))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req
}

// the mapping is the table under Renewal in BILLING.md. the states that still
// unlock and the ones that do not are the whole contract.
func TestPlayStateMapping(t *testing.T) {
	expiry := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	cases := []struct {
		state   string
		want    string
		unlocks bool
	}{
		{"SUBSCRIPTION_STATE_ACTIVE", "active", true},
		{"SUBSCRIPTION_STATE_CANCELED", "cancelled", true},
		{"SUBSCRIPTION_STATE_IN_GRACE_PERIOD", "grace", true},
		{"SUBSCRIPTION_STATE_PAUSED", "paused", false},
		{"SUBSCRIPTION_STATE_ON_HOLD", "onhold", false},
		{"SUBSCRIPTION_STATE_EXPIRED", "expired", false},
		{"SUBSCRIPTION_STATE_PENDING", "onhold", false},
		{"SOMETHING_GOOGLE_ADDED_LATER", "expired", false},
	}
	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			sub := &playsubscription{SubscriptionState: tc.state}
			sub.LineItems = append(sub.LineItems, playlineitem{
				ProductID: "pro.monthly", ExpiryTime: expiry.Format(time.RFC3339),
			})

			sp, err := purchasefromplay("tok", sub, []byte("{}"))
			if err != nil {
				t.Fatalf("purchasefromplay: %v", err)
			}
			if sp.status != tc.want {
				t.Errorf("status: got %q want %q", sp.status, tc.want)
			}
			if unlockedstatuses[sp.status] != tc.unlocks {
				t.Errorf("%q unlocks: got %v want %v", sp.status, unlockedstatuses[sp.status], tc.unlocks)
			}
			if sp.expiresat == nil || *sp.expiresat != expiry.UnixMilli() {
				t.Errorf("expiresat: got %v want %d", sp.expiresat, expiry.UnixMilli())
			}
			if sp.productid != "pro.monthly" {
				t.Errorf("productid: got %q", sp.productid)
			}
		})
	}
}

// a push with no credentials, the wrong audience, or from the wrong service
// account is dropped. this is the only authentication these requests have.
func TestPlayPushAuthentication(t *testing.T) {
	f := newplayfixture(t)
	now := time.Now()

	t.Run("a good token passes", func(t *testing.T) {
		req := f.pushrequest(t, f.idtoken(t, f.goodclaims()), map[string]any{})
		if err := f.store.verifypush(req, now); err != nil {
			t.Fatalf("a valid push was rejected: %v", err)
		}
	})
	t.Run("no authorization header", func(t *testing.T) {
		if err := f.store.verifypush(f.pushrequest(t, "", map[string]any{}), now); err == nil {
			t.Fatal("an unauthenticated push was accepted")
		}
	})
	t.Run("another audience", func(t *testing.T) {
		claims := f.goodclaims()
		claims["aud"] = "https://someone-else.example/notify"
		if err := f.store.verifypush(f.pushrequest(t, f.idtoken(t, claims), nil), now); err == nil {
			t.Fatal("a push for another audience was accepted")
		}
	})
	t.Run("another service account", func(t *testing.T) {
		claims := f.goodclaims()
		claims["email"] = "attacker@evil.iam.gserviceaccount.com"
		if err := f.store.verifypush(f.pushrequest(t, f.idtoken(t, claims), nil), now); err == nil {
			t.Fatal("a push from another service account was accepted")
		}
	})
	t.Run("an expired token", func(t *testing.T) {
		claims := f.goodclaims()
		claims["exp"] = time.Now().Add(-time.Hour).Unix()
		if err := f.store.verifypush(f.pushrequest(t, f.idtoken(t, claims), nil), now); err == nil {
			t.Fatal("an expired token was accepted")
		}
	})
	t.Run("signed by someone else", func(t *testing.T) {
		other := newplayfixture(t)
		// the other fixture's key, presented with our kid: the signature must
		// be what decides, not the header.
		if err := f.store.verifypush(f.pushrequest(t, other.idtoken(t, f.goodclaims()), nil), now); err == nil {
			t.Fatal("a token signed by another key was accepted")
		}
	})
	t.Run("unconfigured refuses rather than skips", func(t *testing.T) {
		bare := &playstore{}
		if err := bare.verifypush(f.pushrequest(t, f.idtoken(t, f.goodclaims()), nil), now); err == nil {
			t.Fatal("an unconfigured endpoint accepted a push")
		}
	})
}

// a kid google has not listed is worth one fetch of its keys, since it rotates
// them, but not one per request: anybody can post to the webhook, and the kid is
// whatever they wrote in the token.
func TestPlayRefetchesKeysAtMostOnceAMinute(t *testing.T) {
	f := newplayfixture(t)
	now := time.Now()
	for i := 0; i < 5; i++ {
		req := f.pushrequest(t, f.idtokenkid(t, "nosuchkid"+strconv.Itoa(i), f.goodclaims()), nil)
		if err := f.store.verifypush(req, now); err == nil {
			t.Fatal("a token under an unknown kid verified")
		}
	}
	if got := f.certfetches.Load(); got != 1 {
		t.Fatalf("five unknown kids in a minute fetched google's keys %d times, want 1", got)
	}
	// the key it did fetch still verifies the real thing
	if err := f.store.verifypush(f.pushrequest(t, f.idtoken(t, f.goodclaims()), nil), now); err != nil {
		t.Fatalf("a good push after the misses: %v", err)
	}
	// and a minute on, a rotation can be followed again
	later := now.Add(2 * time.Minute)
	f.store.verifypush(f.pushrequest(t, f.idtokenkid(t, "rotated", f.goodclaims()), nil), later)
	if got := f.certfetches.Load(); got != 2 {
		t.Fatalf("after the minute: %d fetches, want 2", got)
	}
}

func TestPlayPushDecoding(t *testing.T) {
	f := newplayfixture(t)
	req := f.pushrequest(t, "", map[string]any{
		"version": "1.0", "packageName": "app.hejje",
		"subscriptionNotification": map[string]any{
			"notificationType": 4, "purchaseToken": "tok-123", "subscriptionId": "pro.monthly",
		},
	})
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	n, err := decodepush(body)
	if err != nil {
		t.Fatalf("decodepush: %v", err)
	}
	if n.PackageName != "app.hejje" {
		t.Errorf("package: got %q", n.PackageName)
	}
	if n.SubscriptionNotification == nil || n.SubscriptionNotification.PurchaseToken != "tok-123" {
		t.Fatalf("subscription notification: %+v", n.SubscriptionNotification)
	}
}

// acknowledgement is a promise that the entitlement exists, so it must happen
// after binding and only while google is still waiting for one.
func TestPlayAcknowledgesOnlyWhilePending(t *testing.T) {
	f := newplayfixture(t)
	f.subscription = map[string]any{
		"subscriptionState":    "SUBSCRIPTION_STATE_ACTIVE",
		"acknowledgementState": "ACKNOWLEDGEMENT_STATE_PENDING",
		"lineItems": []map[string]any{{
			"productId": "pro.monthly", "expiryTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"autoRenewingPlan": map[string]any{"autoRenewEnabled": true},
		}},
	}
	sp, sub, err := f.store.lookup("tok-123", time.Now())
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if sp.status != "active" || sub.AcknowledgementState != "ACKNOWLEDGEMENT_STATE_PENDING" {
		t.Fatalf("lookup gave %+v / %q", sp, sub.AcknowledgementState)
	}
	if err := f.store.acknowledge(sp.productid, sp.id); err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	if len(f.acked) != 1 || !strings.Contains(f.acked[0], "pro.monthly") || !strings.Contains(f.acked[0], "tok-123") {
		t.Fatalf("acknowledge hit %v", f.acked)
	}
}

func TestPlayLookupOnAnUnknownToken(t *testing.T) {
	f := newplayfixture(t)
	f.substatus = http.StatusNotFound
	if _, _, err := f.store.lookup("nope", time.Now()); err == nil {
		t.Fatal("an unknown token looked up cleanly")
	}
}
