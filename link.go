// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// device linking: how a computer signs in by having a phone scan it.
//
// the computer shows a qr code carrying a random session id and the public
// half of a throwaway identity it has just minted. the phone, already signed
// in, scans it, seals the account's masterkey to that key and leaves the
// sealed blob here under the session id. the computer has no account yet and
// so cannot sign anything; it collects the blob by session id alone.
//
// the server is a dead drop and nothing more. the blob is sealed to a key that
// reached the phone through its camera, never through this server, so a
// server that wanted to read the blob, or swap in one of its own, has nothing
// to work with. that is also why collecting needs no authentication: knowing a
// session id gets you a blob only the computer that minted it can open.
//
// the masterkey opens the whole account and can never be changed, so a copy of
// a blob sealed with x25519 alone is one a quantum computer could open one day.
// a computer that knows x-wing also leaves its x-wing key here, 1216 bytes, too
// many for a code a phone reads at a glance. its code carries the key's sha-256
// ("x") and a secret ("t") this server never sees. a phone that knows x-wing
// fetches the key, checks it against the hash and seals the masterkey to it
// with the secret inside. so this server can neither swap the key nor seal an
// answer of its own to it: the computer opens nothing without the secret.
// phones that know only x25519 answer to the camera's key as before.
//
// held in memory only. an offer lives for linkttl and is handed out once; a
// restart loses whatever was in flight, which costs the user one rescan.
const (
	linkttl = 3 * time.Minute

	// a sealed masterkey is about 1.7 KB of json under x-wing and a few hundred
	// bytes under x25519; this is headroom, not a budget. it bounds memory
	// alongside linkmaxoffers: 10k offers and 10k keys at the caps is about
	// 60 MB, and the limiters keep any one account or address well short.
	linkmaxsealed = 4096
	linkmaxoffers = 10000

	// an x-wing public key: ml-kem-768's 1184 bytes, then x25519's 32
	linkkeylength = 1216

	// a key is 1624 characters of base64 in a two-field json body
	linkmaxbody = 8 << 10
)

// 16 random bytes as unpadded base64url is 22 characters; longer is allowed
// so a client can raise the entropy without a server change
var linksessionre = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)

var (
	errlinktaken = errors.New("sessiontaken")
	errlinkfull  = errors.New("linkbusy")
)

type linkoffer struct {
	sealed  string
	expires time.Time
}

type linkkey struct {
	key     string
	expires time.Time
}

type linkdrop struct {
	mu     sync.Mutex
	offers map[string]linkoffer
	keys   map[string]linkkey
}

func newlinkdrop() *linkdrop {
	return &linkdrop{offers: map[string]linkoffer{}, keys: map[string]linkkey{}}
}

// put leaves an offer under a session. the first offer wins: a second phone
// scanning the same code, or a replayed request, must not replace what the
// first one left, or the computer could be handed a different account than
// the one its owner confirmed.
func (d *linkdrop) put(session, sealed string, now time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweeplocked(now)
	if _, ok := d.offers[session]; ok {
		return errlinktaken
	}
	if len(d.offers) >= linkmaxoffers {
		return errlinkfull
	}
	d.offers[session] = linkoffer{sealed: sealed, expires: now.Add(linkttl)}
	return nil
}

// take hands an offer out exactly once.
func (d *linkdrop) take(session string, now time.Time) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	offer, ok := d.offers[session]
	if !ok {
		return "", false
	}
	delete(d.offers, session)
	if now.After(offer.expires) {
		return "", false
	}
	return offer.sealed, true
}

// putkey leaves a computer's x-wing key under its session. the first key wins,
// as the first offer does: the code on screen vouches for one key, a phone
// handed any other gives up, so a later one could only get in the way.
func (d *linkdrop) putkey(session, key string, now time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweeplocked(now)
	if _, ok := d.keys[session]; ok {
		return errlinktaken
	}
	if len(d.keys) >= linkmaxoffers {
		return errlinkfull
	}
	d.keys[session] = linkkey{key: key, expires: now.Add(linkttl)}
	return nil
}

// key hands out the key under a session for as long as it lives. unlike an
// offer it is not used up: it is public, and a phone whose first fetch was
// cut off must be able to ask again.
func (d *linkdrop) key(session string, now time.Time) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	k, ok := d.keys[session]
	if !ok || now.After(k.expires) {
		return "", false
	}
	return k.key, true
}

// sweeplocked drops expired offers and keys. it runs on every put rather than
// on a timer: the maps are small, and an offer nobody collects should not
// outlive the next one somebody leaves.
func (d *linkdrop) sweeplocked(now time.Time) {
	for session, offer := range d.offers {
		if now.After(offer.expires) {
			delete(d.offers, session)
		}
	}
	for session, k := range d.keys {
		if now.After(k.expires) {
			delete(d.keys, session)
		}
	}
}

type linkofferreq struct {
	Session string `json:"session"`
	Sealed  string `json:"sealed"`
}

// POST /v1/link/offer — the phone leaves a sealed sign-in for a computer.
//
// signed like any request, so only a device of a real account can leave one,
// and limited per account so one account cannot fill the drop.
func linkofferhandler(c *central, d *linkdrop, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	var req linkofferreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if !linksessionre.MatchString(req.Session) {
		jsonerror(w, http.StatusBadRequest, "invalidsession")
		return
	}
	if req.Sealed == "" || len(req.Sealed) > linkmaxsealed {
		jsonerror(w, http.StatusBadRequest, "invalidsealed")
		return
	}
	now := time.Now()
	switch err := d.put(req.Session, req.Sealed, now); {
	case errors.Is(err, errlinktaken):
		jsonerror(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, errlinkfull):
		jsonerror(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writejson(w, map[string]any{"expiresat": now.Add(linkttl).UnixMilli()})
}

// GET /v1/link/claim?session= — the computer collects it.
//
// 204 means nothing is waiting: not offered yet, already collected, or
// expired. the computer polls every couple of seconds while its code is on
// screen, which the per-ip limit allows with room to spare.
func linkclaimhandler(d *linkdrop, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	if !limit.allow(clientip(r)) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	session := r.URL.Query().Get("session")
	if !linksessionre.MatchString(session) {
		jsonerror(w, http.StatusBadRequest, "invalidsession")
		return
	}
	sealed, ok := d.take(session, time.Now())
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writejson(w, map[string]any{"sealed": sealed})
}

type linkkeyreq struct {
	Session string `json:"session"`
	Key     string `json:"key"`
}

// POST /v1/link/key — the computer leaves its x-wing key under its session,
// before it shows the code.
//
// unsigned like a claim, since the computer has no account yet, and so limited
// per address. nothing here is secret: the code on screen carries the key's
// hash, so a key left by anybody else fails the phone's check.
func linkkeyhandler(d *linkdrop, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	if !limit.allow(clientip(r)) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	body, ok := readbody(w, r, linkmaxbody)
	if !ok {
		return
	}
	var req linkkeyreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if !linksessionre.MatchString(req.Session) {
		jsonerror(w, http.StatusBadRequest, "invalidsession")
		return
	}
	if raw, err := base64.StdEncoding.DecodeString(req.Key); err != nil || len(raw) != linkkeylength {
		jsonerror(w, http.StatusBadRequest, "invalidkey")
		return
	}
	now := time.Now()
	switch err := d.putkey(req.Session, req.Key, now); {
	case errors.Is(err, errlinktaken):
		jsonerror(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, errlinkfull):
		jsonerror(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writejson(w, map[string]any{"expiresat": now.Add(linkttl).UnixMilli()})
}

// GET /v1/link/key?session= — the phone fetches the computer's x-wing key.
//
// signed, as the offer that follows it is, and limited per account. 204 means
// no key under that session: it has expired, or the computer never left one. a
// phone holding a code that promises a key gives up then, rather than fall back
// on x25519 for a server that might be holding the key back on purpose.
func linkkeygethandler(c *central, d *linkdrop, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, _, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	session := r.URL.Query().Get("session")
	if !linksessionre.MatchString(session) {
		jsonerror(w, http.StatusBadRequest, "invalidsession")
		return
	}
	key, ok := d.key(session, time.Now())
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writejson(w, map[string]any{"key": key})
}
