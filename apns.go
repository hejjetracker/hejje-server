// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// apns wake-ups, the ios half of push.go.
//
// the privacy invariant is the same and is not negotiable: the server routes
// sealed mailbox rows and cannot read one, so nothing here may name a sender
// or a kind. what differs is that apple will not reliably deliver a silent
// data push — background pushes are throttled and explicitly best-effort — so
// the ios wake-up has to be a *visible* alert with a deliberately generic
// body. mutable-content lets a notification service extension replace that
// body with the real text once the device has decrypted the row; until that
// extension exists the generic string is what the user sees, which is a
// working notification and still leaks nothing.
const (
	apnsprodhost    = "https://api.push.apple.com"
	apnssandboxhost = "https://api.sandbox.push.apple.com"

	// apple rejects a provider token minted more than an hour ago, and also
	// rejects minting more often than once every 20 minutes. fifty leaves
	// room on both sides.
	apnstokenttl = 50 * time.Minute

	// a wake-up is only worth showing while it is still news. after this the
	// row is found by the next foreground poll anyway, and a banner about it
	// would be telling the user something they have already seen in the app.
	apnsexpiry = 24 * time.Hour

	// every wake-up carries the same nothing, so one pending delivery makes
	// another redundant — the same reasoning as the drop in push.go's queue.
	// without this apple stacks N identical generic banners for N mailbox
	// rows. note the server cannot do better than a single bucket: a
	// per-sender collapse id would be exactly the leak this design exists to
	// avoid, so this stays one banner even once the extension can name a
	// sender.
	apnscollapse = "share"
)

// the fallback banner. deliberately says nothing about who or what, because
// it is composed here, on the server, which knows neither. a notification
// service extension overwrites it after decrypting; this is what shows when
// there is no extension, when it fails, and when the device is locked and
// cannot reach the keys it would need to decrypt anything.
//
// a "loc-key" pointing into the app's Localizable.strings would keep even
// this copy on the client where the rest of it lives, but it fails ugly: a
// build whose bundle is missing that key shows the raw key to the user. a
// literal string cannot do that.
const (
	apnstitle = "Hejje"
	apnsbody  = "You have a new notification."
)

type apnssender struct {
	keyid  string
	teamid string
	topic  string // the app bundle id, which is also the apns topic
	// host without a trailing slash; a field rather than a const so tests can
	// point the whole send path at a stand-in, as push.go does for fcm
	host   string
	key    *ecdsa.PrivateKey
	client *http.Client

	// cached provider token. minting one costs an ecdsa signature, and apple
	// rate-limits how often we may do it.
	mu     sync.Mutex
	token  string
	minted time.Time
}

// apnsfromenv builds the ios sender from HEJJE_APNS_*. all of them unset
// means ios push is simply off: the server runs fine without it and ios
// clients fall back to polling, exactly as they do today. mirrors the way
// pushfromenv treats a missing fcm service account.
//
// HEJJE_APNS_ENV picks the host, and it is per *deployment* rather than
// global: a token minted by a development-signed build is only valid against
// the sandbox host, and a testflight or app store build only against
// production. dev.hejje.app therefore wants sandbox and hejje.app wants
// production. the two environments never share a token, which is why — unlike
// the fcm service account, which both deployments deliberately share — the
// two instances cannot be pointed at one apns environment.
func apnsfromenv() *apnssender {
	path := os.Getenv("HEJJE_APNS_KEY")
	keyid := os.Getenv("HEJJE_APNS_KEYID")
	teamid := os.Getenv("HEJJE_APNS_TEAMID")
	topic := os.Getenv("HEJJE_APNS_TOPIC")
	if path == "" && keyid == "" && teamid == "" && topic == "" {
		return nil
	}
	// a half-filled configuration is a deployment mistake, not a request to
	// run without ios push. say so, rather than starting up silently degraded.
	if path == "" || keyid == "" || teamid == "" || topic == "" {
		log.Printf("apns: ignoring partial configuration — need HEJJE_APNS_KEY, " +
			"HEJJE_APNS_KEYID, HEJJE_APNS_TEAMID and HEJJE_APNS_TOPIC together")
		return nil
	}
	host, err := apnshost(os.Getenv("HEJJE_APNS_ENV"))
	if err != nil {
		log.Printf("apns: %v", err)
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("apns: cannot read HEJJE_APNS_KEY %q: %v", path, err)
		return nil
	}
	key, err := parseapnskey(raw)
	if err != nil {
		log.Printf("apns: bad auth key in %q: %v", path, err)
		return nil
	}
	return &apnssender{
		keyid: keyid, teamid: teamid, topic: topic, host: host, key: key,
		// apns speaks http/2 only and will not answer an http/1.1 request.
		// the default transport negotiates h2 over tls anyway; asking for it
		// explicitly means a later transport tweak cannot quietly take ios
		// push down.
		client: &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{ForceAttemptHTTP2: true},
		},
	}
}

// apnshost maps HEJJE_APNS_ENV onto apple's two hosts. unset means production,
// because that is what the app store and testflight builds — the ones real
// users run — register against; a dev deployment has to say so explicitly.
func apnshost(env string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "", "production", "prod":
		return apnsprodhost, nil
	case "sandbox", "development", "dev":
		return apnssandboxhost, nil
	}
	return "", fmt.Errorf("unknown HEJJE_APNS_ENV %q, want production or sandbox", env)
}

// parseapnskey reads the .p8 apple hands out, which is a pkcs#8 pem holding a
// p-256 key. the curve check belongs here rather than at the first send: the
// es256 signature below is fixed at 32-byte halves, and a key on another
// curve would quietly produce tokens apple rejects.
func parseapnskey(pemtext []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemtext)
	if block == nil {
		return nil, errors.New("not pem")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ecdsa key")
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("not on p-256, which es256 requires")
	}
	return key, nil
}

// send delivers one wake-up to one ios device. as with fcm, anything added to
// this payload is handed to the push provider in plaintext, so it stays
// generic; see the file comment.
func (a *apnssender) send(t pushtarget) error {
	bearer, err := a.bearer()
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"aps": map[string]any{
			"alert": map[string]any{
				"title": apnstitle,
				"body":  apnsbody,
			},
			// the extension only gets to run — and so the banner can only
			// ever say more than apnsbody — if this is set
			"mutable-content": 1,
			"sound":           "default",
		},
	})
	if err != nil {
		return err
	}
	// escaped as well as validated on the way in (setpushtoken): a token
	// stored before that check existed is still a path segment and nothing
	// more
	req, err := http.NewRequest(http.MethodPost, a.host+"/3/device/"+url.PathEscape(t.token), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+bearer)
	req.Header.Set("apns-topic", a.topic)
	// alert, not background: apple throttles background pushes and does not
	// promise to deliver them, which would make the wake-up useless
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-collapse-id", apnscollapse)
	req.Header.Set("apns-expiration", strconv.FormatInt(time.Now().Add(apnsexpiry).Unix(), 10))
	req.Header.Set("content-type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var e struct {
		Reason string `json:"reason"`
	}
	json.NewDecoder(resp.Body).Decode(&e)
	switch e.Reason {
	// the app was uninstalled, or the token belongs to a different app or to
	// a different apns environment than this deployment sends to. all three
	// mean the stored token can never deliver: drop it so the device stops
	// being retried on every mailbox write, and let the client register its
	// real token again on next launch.
	case "Unregistered", "BadDeviceToken", "DeviceTokenNotForTopic":
		return errunregistered
	}
	return errors.New("apns " + resp.Status + " " + e.Reason)
}

// bearer returns the cached provider token, minting one when it is missing or
// old. unlike google's oauth2 token this is not fetched from anywhere: it is
// a jwt we sign ourselves and apple validates against the public half of the
// .p8, so there is no round trip to pay for, only the signature.
func (a *apnssender) bearer() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && time.Since(a.minted) < apnstokenttl {
		return a.token, nil
	}
	// marshalled rather than concatenated: kid and iss come from the
	// environment, and a stray quote in either would otherwise forge the
	// json around it
	header, err := json.Marshal(map[string]string{"alg": "ES256", "kid": a.keyid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims, err := json.Marshal(map[string]any{"iss": a.teamid, "iat": now.Unix()})
	if err != nil {
		return "", err
	}
	signing := b64url(header) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		return "", err
	}
	// jws wants the raw fixed-width pair, not the asn.1 sequence SignASN1
	// would return. p-256 puts both halves inside 32 bytes, which
	// parseapnskey has already guaranteed.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	a.token = signing + "." + b64url(sig)
	a.minted = now
	return a.token, nil
}
