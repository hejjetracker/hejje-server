// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// the google play half of hejje pro: reading a subscription's real state from
// the play developer api, acknowledging what we have delivered, and taking
// real-time developer notifications over pub/sub. see BILLING.md.
//
// as on the apple side, a notification is only a wake-up. its body names a
// purchase token and nothing more is believed: current state is re-fetched and
// recomputed, which is what makes pub/sub's at-least-once, unordered delivery
// harmless without a dedup table.

const (
	playapi = "https://androidpublisher.googleapis.com/androidpublisher/v3"

	// google's public keys for the oidc token on a pub/sub push.
	googlecerts = "https://www.googleapis.com/oauth2/v3/certs"

	// a purchase google is still waiting to hear we have honoured.
	playpending = "ACKNOWLEDGEMENT_STATE_PENDING"
)

type playstore struct {
	auth *googleauth
	pkg  string
	// the api root and google's key set, fields rather than consts so a test
	// can point the whole path at a stand-in. same reason *pusher keeps its
	// fcm endpoint in a field.
	host     string
	certsurl string
	client   *http.Client

	// what a pub/sub push must prove about itself: the audience configured on
	// the subscription, and the service account google pushes as. both are
	// checked — the audience alone would be satisfied by any google project
	// that guessed it.
	pubsubaud   string
	pubsubemail string

	// google's signing keys, cached. they rotate, so a kid that misses forces
	// one refetch rather than a rejection — at most one a minute (tried): the
	// kid is whatever the caller wrote in the token, on an endpoint anybody
	// can post to.
	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
	tried   time.Time
}

// playfromenv builds the play client, or nil when it is not configured. nil
// means the play billing paths answer 503 and everything else keeps working.
func playfromenv(client *http.Client) *playstore {
	pkg := os.Getenv("HEJJE_PLAY_PACKAGE")
	if pkg == "" {
		log.Printf("play: not configured, unset: HEJJE_PLAY_PACKAGE")
		return nil
	}
	auth, err := loadserviceaccount("HEJJE_PLAY_CREDENTIALS", playscope, client)
	if auth == nil {
		// the same courtesy the apple side now gets, and for the same reason:
		// the package being set while the credentials are not is the shape of a
		// half-finished deploy, and it is worth saying which half.
		log.Printf("play: not configured, HEJJE_PLAY_CREDENTIALS unusable: %v", err)
		return nil
	}
	return &playstore{
		auth: auth, pkg: pkg, client: client,
		host: playapi, certsurl: googlecerts,
		pubsubaud:   os.Getenv("HEJJE_PLAY_PUBSUB_AUD"),
		pubsubemail: os.Getenv("HEJJE_PLAY_PUBSUB_EMAIL"),
	}
}

// ─── the play developer api ─────────────────────────────────────────────────

// the subset of SubscriptionPurchaseV2 this server reads.
type playsubscription struct {
	SubscriptionState    string         `json:"subscriptionState"`
	AcknowledgementState string         `json:"acknowledgementState"`
	LatestOrderID        string         `json:"latestOrderId"`
	LineItems            []playlineitem `json:"lineItems"`

	ExternalAccountIdentifiers *struct {
		ObfuscatedExternalAccountID string `json:"obfuscatedExternalAccountId"`
	} `json:"externalAccountIdentifiers"`
	TestPurchase *struct{} `json:"testPurchase"`
}

// one base plan inside the subscription: monthly or yearly, and the server does
// not care which. the period only ever reaches it as expiryTime.
type playlineitem struct {
	ProductID        string `json:"productId"`
	ExpiryTime       string `json:"expiryTime"`
	AutoRenewingPlan *struct {
		AutoRenewEnabled bool `json:"autoRenewEnabled"`
	} `json:"autoRenewingPlan"`
}

func (p *playstore) get(path string) ([]byte, error) {
	access, err := p.auth.token()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("GET", p.host+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, errnotfound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("play api %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	return body, nil
}

// lookup is the whole play read path: ask the api about one purchase token and
// normalise the answer onto the shared vocabulary. the raw subscription comes
// back too, because the link path has to see acknowledgementState and that is
// play's business rather than anything the shared shape should carry.
func (p *playstore) lookup(token string, _ time.Time) (*storepurchase, *playsubscription, error) {
	body, err := p.get("/applications/" + url.PathEscape(p.pkg) +
		"/purchases/subscriptionsv2/tokens/" + url.PathEscape(token))
	if err != nil {
		return nil, nil, err
	}
	var sub playsubscription
	if err := json.Unmarshal(body, &sub); err != nil {
		return nil, nil, err
	}
	sp, err := purchasefromplay(token, &sub, body)
	if err != nil {
		return nil, nil, err
	}
	return sp, &sub, nil
}

// google's subscription states, mapped onto the Renewal table in BILLING.md.
var playstates = map[string]string{
	"SUBSCRIPTION_STATE_ACTIVE":          "active",
	"SUBSCRIPTION_STATE_CANCELED":        "cancelled",
	"SUBSCRIPTION_STATE_IN_GRACE_PERIOD": "grace",
	"SUBSCRIPTION_STATE_ON_HOLD":         "onhold",
	"SUBSCRIPTION_STATE_PAUSED":          "paused",
	"SUBSCRIPTION_STATE_EXPIRED":         "expired",
	// a pending purchase has not been paid for yet, so it must not unlock.
	// it is not in BILLING.md's table because nothing about it is a
	// subscription state we act on; locked is the whole behaviour.
	"SUBSCRIPTION_STATE_PENDING": "onhold",
	// a purchase google has stopped honouring, e.g. a chargeback.
	"SUBSCRIPTION_STATE_PENDING_PURCHASE_CANCELED": "expired",
}

func purchasefromplay(token string, sub *playsubscription, raw []byte) (*storepurchase, error) {
	status, known := playstates[sub.SubscriptionState]
	if !known {
		// an unmapped state is locked rather than guessed at. google adds
		// states over time and inventing an unlock for one we have never seen
		// is the wrong direction to be wrong in.
		status = "expired"
		log.Printf("play: unmapped subscriptionState %q", sub.SubscriptionState)
	}

	sp := &storepurchase{
		id: token, source: sourceplay, status: status, raw: string(raw),
	}
	// the furthest expiry across line items, and auto-renew if any item still
	// renews. a subscriber holds one base plan at a time, but the api answers
	// with a list, and reading all of it costs nothing. a free trial's expiry
	// is the day the trial ends, and the first charge moves it on.
	var latest int64
	for _, item := range sub.LineItems {
		if sp.productid == "" {
			sp.productid = item.ProductID
		}
		if item.AutoRenewingPlan != nil && item.AutoRenewingPlan.AutoRenewEnabled {
			sp.autorenew = true
		}
		if item.ExpiryTime == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, item.ExpiryTime)
		if err != nil {
			continue
		}
		if ms := t.UnixMilli(); ms > latest {
			latest = ms
		}
	}
	if latest > 0 {
		sp.expiresat = &latest
	}
	if sub.ExternalAccountIdentifiers != nil {
		sp.token = sub.ExternalAccountIdentifiers.ObfuscatedExternalAccountID
	}
	return sp, nil
}

// needsacknowledging: google is still waiting to hear, and there is something
// to acknowledge. a purchase that has not been paid for yet is not one — google
// refuses the call until it clears — and neither is one that has already ended.
// an allowlist rather than a denylist, for the reason unmapped states lock: a
// state added later is not something to promise delivery against unseen.
func (s *playsubscription) needsacknowledging() bool {
	if s.AcknowledgementState != playpending {
		return false
	}
	switch s.SubscriptionState {
	case "SUBSCRIPTION_STATE_ACTIVE", "SUBSCRIPTION_STATE_IN_GRACE_PERIOD",
		"SUBSCRIPTION_STATE_ON_HOLD", "SUBSCRIPTION_STATE_PAUSED", "SUBSCRIPTION_STATE_CANCELED":
		return true
	}
	return false
}

// acknowledge tells google we have delivered what was bought.
//
// deliberately server-side and deliberately after binding: google auto-refunds
// anything left unacknowledged for three days, so acknowledging is a promise
// that the entitlement exists. doing it on the client would acknowledge
// purchases this server never recorded, turning a recoverable failure into a
// silent one.
func (p *playstore) acknowledge(productid, token string) error {
	if productid == "" {
		return errors.New("play: cannot acknowledge without a product id")
	}
	access, err := p.auth.token()
	if err != nil {
		return err
	}
	endpoint := p.host + "/applications/" + url.PathEscape(p.pkg) +
		"/purchases/subscriptions/" + url.PathEscape(productid) +
		"/tokens/" + url.PathEscape(token) + ":acknowledge"
	req, err := http.NewRequest("POST", endpoint, strings.NewReader("{}"))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("play acknowledge %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	return nil
}

// ─── real-time developer notifications ──────────────────────────────────────

// the pub/sub push envelope. the notification itself is base64 in message.data.
type pubsubpush struct {
	Message struct {
		Data      string `json:"data"`
		MessageID string `json:"messageId"`
	} `json:"message"`
	Subscription string `json:"subscription"`
}

// the DeveloperNotification google publishes.
type playnotification struct {
	Version                  string `json:"version"`
	PackageName              string `json:"packageName"`
	EventTimeMillis          string `json:"eventTimeMillis"`
	SubscriptionNotification *struct {
		NotificationType int    `json:"notificationType"`
		PurchaseToken    string `json:"purchaseToken"`
		SubscriptionID   string `json:"subscriptionId"`
	} `json:"subscriptionNotification"`
	VoidedPurchaseNotification *struct {
		PurchaseToken string `json:"purchaseToken"`
		OrderID       string `json:"orderId"`
		ProductType   int    `json:"productType"`
	} `json:"voidedPurchaseNotification"`
	TestNotification *struct {
		Version string `json:"version"`
	} `json:"testNotification"`
}

// decodepush unwraps the envelope. it does not authenticate anything; that is
// verifypush, which every caller must run first.
func decodepush(body []byte) (*playnotification, error) {
	var env pubsubpush
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(env.Message.Data)
	if err != nil {
		// pub/sub uses standard base64, but be forgiving of the url alphabet
		// rather than dropping a real notification over padding.
		raw, err = base64.RawURLEncoding.DecodeString(env.Message.Data)
		if err != nil {
			return nil, err
		}
	}
	var n playnotification
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

var errbadpush = errors.New("badpush")

// verifypush authenticates a pub/sub push from the OIDC token in the
// Authorization header. these requests carry no hejje credentials — google is
// calling us — so this *is* the authentication, and it runs before anything
// else touches the database.
func (p *playstore) verifypush(r *http.Request, now time.Time) error {
	if p.pubsubaud == "" || p.pubsubemail == "" {
		// refusing rather than skipping: a deployment that exposes this
		// endpoint without configuring what to check would accept anything.
		return errors.New("play: pub/sub audience or email not configured")
	}
	header := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return errbadpush
	}
	claims, err := p.verifyidtoken(strings.TrimSpace(token), now)
	if err != nil {
		return err
	}
	if claims.Aud != p.pubsubaud || claims.Email != p.pubsubemail || !claims.EmailVerified {
		return errbadpush
	}
	if claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com" {
		return errbadpush
	}
	if now.Unix() >= claims.Exp {
		return errbadpush
	}
	return nil
}

type oidcclaims struct {
	Aud           string `json:"aud"`
	Iss           string `json:"iss"`
	Exp           int64  `json:"exp"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

func (p *playstore) verifyidtoken(token string, now time.Time) (*oidcclaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errbadpush
	}
	headerjson, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errbadpush
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerjson, &header); err != nil {
		return nil, errbadpush
	}
	// RS256 only, for the same reason the apple side takes ES256 only.
	if header.Alg != "RS256" || header.Kid == "" {
		return nil, errbadpush
	}
	key, err := p.signingkey(header.Kid, now)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errbadpush
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return nil, errbadpush
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errbadpush
	}
	var claims oidcclaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errbadpush
	}
	return &claims, nil
}

// signingkey returns google's public key for [kid], refetching the set when
// the kid is unknown. google rotates these, so an unknown kid is an ordinary
// event rather than an attack, and must not be cached as a failure.
func (p *playstore) signingkey(kid string, now time.Time) (*rsa.PublicKey, error) {
	p.mu.Lock()
	key, have := p.keys[kid]
	stale := now.Sub(p.fetched) > time.Hour
	recent := !p.tried.IsZero() && now.Sub(p.tried) < time.Minute
	if (!have || stale) && !recent {
		p.tried = now
	}
	p.mu.Unlock()
	if have && !stale {
		return key, nil
	}
	if recent {
		// asked google within the last minute already: a kid it did not list
		// then is not one to fetch for again, whoever sent it
		if have {
			return key, nil
		}
		return nil, errbadpush
	}
	keys, err := p.fetchkeys()
	if err != nil {
		if have {
			// google unreachable and we hold a key that matches: use it rather
			// than dropping a notification we can still authenticate.
			return key, nil
		}
		return nil, err
	}
	p.mu.Lock()
	p.keys, p.fetched = keys, now
	key, have = keys[kid]
	p.mu.Unlock()
	if !have {
		return nil, errbadpush
	}
	return key, nil
}

func (p *playstore) fetchkeys() (map[string]*rsa.PublicKey, error) {
	resp, err := p.client.Get(p.certsurl)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("google certs " + resp.Status)
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	out := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(n),
			E: int(new(big.Int).SetBytes(e).Int64()),
		}
	}
	if len(out) == 0 {
		return nil, errors.New("google certs carried no usable rsa keys")
	}
	return out, nil
}
