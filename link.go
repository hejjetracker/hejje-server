// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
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
// held in memory only. an offer lives for linkttl and is handed out once; a
// restart loses whatever was in flight, which costs the user one rescan.
const (
	linkttl = 3 * time.Minute

	// a sealed masterkey is a few hundred bytes of json; this is headroom, not
	// a budget. it bounds memory alongside linkmaxoffers: 10k offers at the cap
	// is 20 MB, and the per-account limiter keeps any one account well short.
	linkmaxsealed = 2048
	linkmaxoffers = 10000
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

type linkdrop struct {
	mu     sync.Mutex
	offers map[string]linkoffer
}

func newlinkdrop() *linkdrop {
	return &linkdrop{offers: map[string]linkoffer{}}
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

// sweeplocked drops expired offers. it runs on every put rather than on a
// timer: the map is small, and an offer nobody collects should not outlive the
// next one somebody leaves.
func (d *linkdrop) sweeplocked(now time.Time) {
	for session, offer := range d.offers {
		if now.After(offer.expires) {
			delete(d.offers, session)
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
