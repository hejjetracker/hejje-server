// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// the @handle: a human-typable alias for a profile, and only ever a lookup
// shortcut. nothing downstream stores one — the instant a lookup resolves,
// every table, payload and cache key is the useruuid — which is exactly what
// lets a handle be given up and re-claimed by somebody else without leaving a
// dangling reference anywhere.
//
// the permanent identifier remains the shortuuid: derived from the master
// key, claimed at bootstrap forever, and what profile links and qr codes
// carry. a handle is the string you say out loud; a shortuuid is the string
// you print.

const (
	minhandle = 3
	maxhandle = 30
	// a shortuuid is exactly this many base62 characters — see the clients'
	// Kdf.shortHandle, which builds it from 60 bits of the useruuid hash.
	shortuuidlength = 10
	// how long a claimed handle is held before it can be changed again.
	// changing frees the old handle immediately (no history table, by
	// design), so this is what keeps release-and-grab from being a game
	// somebody can play at speed.
	handlecooldown = 30 * 24 * time.Hour
)

// names that must never sit at hejje.app/profile/<x> under a stranger's
// control. not a moderation list — just the handful that would read as the
// product itself speaking.
var reservedhandles = map[string]bool{
	"admin": true, "administrator": true, "moderator": true, "root": true,
	"hejje": true, "official": true, "support": true, "help": true,
	"system": true, "security": true, "api": true, "www": true,
	"dev": true, "staging": true, "profile": true, "settings": true,
}

// strips what a paste or a scanned link tends to carry around an identifier,
// without touching case: the shortuuid half of a lookup is case-significant
// base62, so folding here would break exactly the links that must not break.
func trimhandle(raw string) string {
	return strings.TrimPrefix(strings.TrimSpace(raw), "@")
}

// the canonical stored form of what a user typed: " @TrailRunner " -> "trailrunner".
// case is folded rather than rejected because a handle is something people
// retype off a screenshot or out of a chat message.
func normalizehandle(raw string) string {
	return strings.ToLower(trimhandle(raw))
}

// why [handle] cannot be claimed, or "" when its shape is fine. shape only —
// whether anybody already holds it is a database question (handletaken).
func handleshapeerror(handle string) string {
	if len(handle) < minhandle || len(handle) > maxhandle {
		return "handlelength"
	}
	if issep(handle[0]) || issep(handle[len(handle)-1]) {
		return "handleseparator"
	}
	for i := 0; i < len(handle); i++ {
		ch := handle[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
		case issep(ch):
			// separators may join parts but never double up: "a..b" and
			// "a._b" read as typos of "a.b" and are the cheapest way to
			// impersonate somebody at a glance.
			if issep(handle[i-1]) {
				return "handleseparator"
			}
		default:
			// ascii lowercase only. anything else — uppercase (already
			// folded, so this is a non-letter), punctuation, or the whole
			// homoglyph zoo above u+007f — is out.
			return "handlecharset"
		}
	}
	// the shortuuid namespace, closed off by shape rather than by lookup.
	//
	// handles are lowercase [a-z0-9._] and a case-folded shortuuid is exactly
	// ten of [a-z0-9], so the *only* strings the two namespaces share are the
	// ten-character alphanumeric ones. refusing that one length class makes
	// them disjoint by construction — which is worth more than checking the
	// database, because it holds for shortuuids that do not exist yet. no
	// registration can ever collide with a handle already claimed, so nothing
	// downstream has to cope with one that does.
	//
	// this only holds while shortuuids really are ten base62 characters, which
	// is why bootstrap enforces [isshortuuid] rather than trusting the client.
	if looksliketheshortuuidspace(handle) {
		return "handleprofilecode"
	}
	if reservedhandles[handle] {
		return "handlereserved"
	}
	return ""
}

// whether [handle] — already lowercase and known to be of the handle charset —
// falls in the space a folded shortuuid could occupy.
func looksliketheshortuuidspace(handle string) bool {
	if len(handle) != shortuuidlength {
		return false
	}
	for i := 0; i < len(handle); i++ {
		if issep(handle[i]) {
			return false
		}
	}
	return true
}

// whether [s] is a well-formed shortuuid: exactly ten base62 characters.
//
// Enforced at bootstrap because the whole handle/shortuuid separation rests on
// it. The server cannot check that a shortuuid was really derived from a master
// key — recomputing shortHandle(useruuid) would prove nothing, since the
// useruuid is client-asserted too and the derivation inverts trivially — but it
// can confine the value to a shape handles are refused. Without that, a client
// could claim `runner` as its shortuuid and shadow the handle @runner, because
// profilebylookup resolves shortuuids first.
func isshortuuid(s string) bool {
	if len(s) != shortuuidlength {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') {
			return false
		}
	}
	return true
}

func issep(ch byte) bool { return ch == '.' || ch == '_' }

type handlereq struct {
	Handle string `json:"handle"`
}

// POST /v1/profile/handle — claims, or changes, the caller's @handle.
//
// deliberately not folded into /v1/profile/set: that endpoint is a blind
// overwrite of the mutable subset with no conflict path, while a claim has a
// validation verdict, a uniqueness verdict and a cooldown the client has to
// be able to tell apart and act on.
func claimhandle(c *central, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req handlereq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	handle := normalizehandle(req.Handle)
	if reason := handleshapeerror(handle); reason != "" {
		jsonerror(w, http.StatusBadRequest, reason)
		return
	}

	current, updatedat, err := c.handlestate(auth.useruuid)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	// re-claiming what you already hold is a no-op rather than a cooldown
	// hit: a retried request must not cost the caller thirty days.
	if current == handle {
		writeprofile(c, w, auth.useruuid)
		return
	}
	// availability before the cooldown on purpose: "that name is taken" is
	// the more actionable answer, and if it is taken then how long the caller
	// has left to wait is beside the point.
	taken, err := c.handletaken(handle, auth.useruuid)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	if taken {
		jsonerror(w, http.StatusConflict, "handletaken")
		return
	}
	if updatedat > 0 {
		if wait := time.Until(time.UnixMilli(updatedat).Add(handlecooldown)); wait > 0 {
			writejsonstatus(w, http.StatusTooManyRequests, map[string]any{
				"error": "handlecooldown", "retryafterms": wait.Milliseconds(),
			})
			return
		}
	}

	claimed, err := c.sethandle(auth.useruuid, handle)
	switch {
	// somebody claimed the same string between the check above and this
	// write: the unique index catches a rival handle, the NOT EXISTS guard
	// inside the statement catches a rival bootstrap's shortuuid.
	case err != nil && strings.Contains(err.Error(), "UNIQUE constraint"):
		jsonerror(w, http.StatusConflict, "handletaken")
	case err != nil:
		jsonerror(w, http.StatusInternalServerError, "storage")
	case !claimed:
		jsonerror(w, http.StatusConflict, "handletaken")
	default:
		writeprofile(c, w, auth.useruuid)
	}
}

// GET /v1/profile/handle/available?handle=<x> — a yes/no for the handle
// picker, so a user learns a name is gone while typing rather than on submit.
//
// this is a membership oracle over the profile namespace, which is what the
// rest of the api is careful not to hand out cheaply: authenticated like
// /v1/profile/get, and rate limited per user so a picker can poll it per
// keystroke while nobody can walk the namespace with it.
func handleavailable(c *central, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, err := authenticate(c, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	handle := normalizehandle(r.URL.Query().Get("handle"))
	// a bad shape answers 200 with a reason rather than 400: to the picker
	// "too short" is a thing to render under the field as the user types,
	// not a failed request.
	if reason := handleshapeerror(handle); reason != "" {
		writejson(w, map[string]any{
			"handle": handle, "available": false, "reason": reason,
		})
		return
	}
	taken, err := c.handletaken(handle, auth.useruuid)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	out := map[string]any{"handle": handle, "available": !taken}
	if taken {
		out["reason"] = "handletaken"
	}
	writejson(w, out)
}

// re-reads and writes the caller's profile, so a mutation always answers with
// the stored truth rather than an echo of what the client sent.
func writeprofile(c *central, w http.ResponseWriter, useruuid string) {
	p, err := c.profilebyuuid(useruuid)
	if err != nil || p == nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	writejson(w, p.publicview())
}
