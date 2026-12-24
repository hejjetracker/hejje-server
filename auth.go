// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// zero-trust request auth. every request carries:
//
//	X-User-UUID          the user
//	X-Device-UUID        the device
//	X-Timestamp          unix seconds; rejected outside +/-60s (anti-replay)
//	X-Signature          base64 ed25519 signature over the message below
//	X-Signature-Version  "2", or absent for the original version
//
// the message, by version:
//
//	1  useruuid|deviceuuid|cookiehash|timestamp|sha256hex(body)
//	2  v2|METHOD|target|useruuid|deviceuuid|cookiehash|timestamp|sha256hex(body)
//
// target is the request-target — path and query, exactly as they arrive.
// version 1 binds a signature to a user, a device, a minute and a body, but
// not to an endpoint: a captured one could be replayed inside its minute
// against any route taking the same body, and account deletion takes any body.
// version 2 binds it to the method and target as well. the server accepts both
// until sigv1allowed is turned off, and holds a device to version 2 from the
// first request it signs with it (see verifydevice).
//
// cookiehash is sha256hex of the device cookie, binding the request to a
// registered device without the cookie itself ever transiting again; it is
// "-" for bootstrap/registerdevice, where no cookie exists yet. the exact
// replay of an idempotent request inside the window is harmless; a modified
// replay fails because the body hash is under the signature.
//
// one further header is optional and carries no authority:
//
//	X-App-Version  the build the client is running, recorded on the device row
const (
	nocookie     = "-"
	maxclockskew = 60 * time.Second

	sigversionheader = "X-Signature-Version"

	appversionheader = "X-App-Version"
	// long enough for "1.0.0 (27)" and anything a future platform wants to
	// pack in, short enough that the column cannot be used as storage
	maxappversionlen = 32
)

// the client's reported build, sanitised for storage and display.
//
// deliberately outside the signature: it is a diagnostic — who is still on the
// build with the bug — not a credential, and nothing is ever authorised by it,
// so leaving it unsigned costs nothing and keeps the signed message stable for
// every client already in the field. it is still attacker-controlled text that
// lands in an html page and a json response, so it is filtered to printable
// ascii and truncated here rather than trusted anywhere downstream.
func appversion(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get(appversionheader))
	var b strings.Builder
	for _, ch := range raw {
		if ch < 0x20 || ch > 0x7e {
			continue
		}
		if b.Len() == maxappversionlen {
			break
		}
		b.WriteRune(ch)
	}
	return strings.TrimSpace(b.String())
}

type authinfo struct {
	useruuid   string
	deviceuuid string
	// the signature version the request was verified under (see verifyheaders)
	sigversion int
}

// full authentication for established devices: resolves the user's key and
// the device cookie from the central db, checks device status, verifies the
// signature, and updates the device audit trail.
func authenticate(c *central, r *http.Request, body []byte) (*authinfo, error) {
	p, d, err := authheaders(c, r)
	if err != nil {
		return nil, err
	}
	auth, err := verifydevice(r, body, p, d)
	if err != nil {
		return nil, err
	}
	c.touchdevice(auth.deviceuuid, appversion(r), auth.sigversion)
	return auth, nil
}

// the half of authenticate that needs no body: the user exists, this device of
// theirs is registered and still signed in, and the request is fresh. split
// out so a handler can run it before reading what was sent (readauthenticated).
// the error strings and their order are authenticate's own.
func authheaders(c *central, r *http.Request) (*profile, devicestate, error) {
	p, err := c.profilebyuuid(r.Header.Get("X-User-UUID"))
	if err != nil || p == nil {
		return nil, devicestate{}, errors.New("unknownuser")
	}
	d, err := c.deviceauth(p.UUID, r.Header.Get("X-Device-UUID"))
	if err != nil {
		return nil, devicestate{}, errors.New("unknowndevice")
	}
	if d.status != "active" {
		// a plain refusal, not the wipe directive resolvesession answers with:
		// these endpoints are not a recovery path and no client drives one off
		// them. the sync cycle runs constantly and is where a signed-out device
		// finds out, which is the single place that ought to say so.
		return nil, devicestate{}, errors.New("devicerevoked")
	}
	if _, err := freshtimestamp(r); err != nil {
		return nil, devicestate{}, err
	}
	return p, d, nil
}

// verifyheaders for a registered device: also refuses a signature older than
// the device has already moved past. once a device has signed with v2 it is
// held to v2, because a v1 signature from it is then either a build that went
// backwards or somebody replaying a captured one at another endpoint — which
// is exactly what v2 exists to stop.
func verifydevice(r *http.Request, body []byte, p *profile, d devicestate) (*authinfo, error) {
	auth, err := verifyheaders(r, body, p.PublicKey, d.cookiehash)
	if err != nil {
		return nil, err
	}
	if auth.sigversion < d.sigfloor {
		return nil, errors.New("sigversion")
	}
	return auth, nil
}

// readauthenticated is authenticate for a request with a body, and how every
// signed POST reads one.
//
// the order is the point of it. a body can only be verified once it has been
// read, so reading first meant any stranger could make the server buffer the
// route's whole body limit just by sending one. the header checks come first
// instead: a request that does not name a registered, active device with a
// fresh timestamp is refused for the price of two lookups, and device uuids are
// not something a stranger has. writes its own error responses; ok false means
// the request has been answered.
func readauthenticated(c *central, w http.ResponseWriter, r *http.Request, limit int64) (*authinfo, []byte, bool) {
	p, d, err := authheaders(c, r)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return nil, nil, false
	}
	body, ok := readbody(w, r, limit)
	if !ok {
		return nil, nil, false
	}
	auth, err := verifydevice(r, body, p, d)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return nil, nil, false
	}
	c.touchdevice(auth.deviceuuid, appversion(r), auth.sigversion)
	return auth, body, true
}

// a recovery directive handed back to a stranded client instead of an
// authinfo: the three server-side artifacts a vault client depends on — its
// central profile, this device, and the per-user vault — are inconsistent
// after a data loss, and this says how to recover. flag is the error string
// the client keys off (see syncengine.dart).
type recovery struct{ flag string }

// missing is the directive for a request whose account, or whose vault, is not
// here. unknownuser asks the client to upload everything again, which is right
// when this server lost it and exactly wrong when the owner deleted it: their
// other phone would answer by bringing the account back. that one is told to
// wipe, the directive every client already obeys.
func missing(c *central, useruuid string) (*recovery, error) {
	deleted, err := c.isdeleted(useruuid)
	if err != nil {
		// not a guess either way: one answer re-uploads an account and the
		// other erases it
		return nil, errors.New("storage")
	}
	if deleted {
		return &recovery{"wipe"}, nil
	}
	return &recovery{"unknownuser"}, nil
}

// full session resolution for the vault sync endpoints. it goes beyond
// authenticate by reconciling the vault's existence with the central record
// and driving the client's recovery when they disagree:
//
//	account deleted by its owner -> wipe         (see missing, above)
//	profile missing              -> unknownuser  (client bootstraps: case 1)
//	device missing or revoked,
//	vault kept                   -> wipe         (client restores from the
//	                                              vault via its recovery key:
//	                                              case 3)
//	authenticated, vault missing -> unknownuser  (client bootstraps a full
//	                                              re-upload: case 2; the
//	                                              central profile is
//	                                              deliberately preserved, so
//	                                              the account keeps its
//	                                              handle, and its uuid stays
//	                                              pinned to its public key.
//	                                              the keys a new device
//	                                              restores from went with the
//	                                              vault, and are back once
//	                                              this one has re-uploaded)
//
// exactly one of (auth, rec) is non-nil when err is nil.
func resolvesession(c *central, s *store, r *http.Request, body []byte) (*authinfo, *recovery, error) {
	p, d, rec, err := sessionheaders(c, s, r)
	if err != nil || rec != nil {
		return nil, rec, err
	}
	return sessionverify(c, s, r, body, p, d)
}

// readsession is resolvesession for a request with a body, splitting it the way
// readauthenticated splits authenticate: every recovery directive is decided
// from the headers alone, so they are all answered before the body is read,
// and only a request from a registered, active device costs the server one.
// writes its own responses; ok false means the request has been answered.
func readsession(c *central, s *store, w http.ResponseWriter, r *http.Request, limit int64) (*authinfo, []byte, bool) {
	p, d, rec, err := sessionheaders(c, s, r)
	switch {
	case err != nil:
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return nil, nil, false
	case rec != nil:
		writerecovery(w, rec)
		return nil, nil, false
	}
	body, ok := readbody(w, r, limit)
	if !ok {
		return nil, nil, false
	}
	auth, rec, err := sessionverify(c, s, r, body, p, d)
	switch {
	case err != nil:
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return nil, nil, false
	case rec != nil:
		writerecovery(w, rec)
		return nil, nil, false
	}
	return auth, body, true
}

// the body-free half of resolvesession. returns the profile and the device's
// state for sessionverify, or a recovery directive, or an error.
func sessionheaders(c *central, s *store, r *http.Request) (*profile, devicestate, *recovery, error) {
	p, err := c.profilebyuuid(r.Header.Get("X-User-UUID"))
	if err != nil {
		return nil, devicestate{}, nil, errors.New("storage")
	}
	if p == nil {
		rec, err := missing(c, r.Header.Get("X-User-UUID")) // case 1
		return nil, devicestate{}, rec, err
	}
	d, derr := c.deviceauth(p.UUID, r.Header.Get("X-Device-UUID"))
	if derr != nil {
		// this device is unknown. if the vault survived, the client must
		// restore from it (case 3); if not, there is nothing to restore, so
		// send it down the bootstrap path. neither answer is verified — a
		// missing device leaves no cookie to check the signature against — but
		// both only tell the client to run a subsequent *verified* recovery.
		if s.exists(p.UUID) {
			return nil, devicestate{}, &recovery{"wipe"}, nil // case 3
		}
		rec, err := missing(c, p.UUID)
		return nil, devicestate{}, rec, err
	}
	if d.status != "active" {
		// signed out from another device. deliberately the *same* directive a
		// missing row gets rather than a status of its own: wipe is the exact
		// action wanted here — discard the local vault, land on
		// register/restore — and every client already in the field understands
		// it, so a sign-out reaches devices running builds that predate this
		// endpoint. a new error string would leave those silently offline
		// holding all their data, which is the one outcome a sign-out must not
		// have.
		//
		// unconditional, unlike the missing-device branch above, which first
		// checks that there is a vault to restore from. a signed-out device
		// erasing its copy is the intent even when the server has since lost
		// the vault: the copy on every *active* device still re-bootstraps
		// (case 2), and this one was told to let go of its own.
		return nil, devicestate{}, &recovery{"wipe"}, nil
	}
	if _, err := freshtimestamp(r); err != nil {
		return nil, devicestate{}, nil, err
	}
	return p, d, nil, nil
}

// the half of resolvesession that needs the body: the signature, then whether
// the vault the signature was made for still exists.
func sessionverify(c *central, s *store, r *http.Request, body []byte, p *profile, d devicestate) (*authinfo, *recovery, error) {
	auth, err := verifydevice(r, body, p, d)
	if err != nil {
		return nil, nil, err
	}
	// verified but the vault is gone — the server lost this user's encrypted
	// data. return unknownuser so the client bootstraps a full re-upload
	// (case 2). the central profile is kept intact: it is what holds the
	// account's handle, and what pins its uuid to its public key, so nobody
	// else can bootstrap it in the meantime.
	if !s.exists(p.UUID) {
		rec, err := missing(c, p.UUID)
		return nil, rec, err
	}
	c.touchdevice(auth.deviceuuid, appversion(r), auth.sigversion)
	return auth, nil, nil
}

// signature verification against an explicit publickey + cookiehash; used
// directly by bootstrap (key from the request body) and registerdevice
// (key from the profile, no cookie yet).
func verifyheaders(r *http.Request, body []byte, publickeypem, cookiehash string) (*authinfo, error) {
	useruuid := r.Header.Get("X-User-UUID")
	deviceuuid := r.Header.Get("X-Device-UUID")
	if !uuidre.MatchString(useruuid) || !uuidre.MatchString(deviceuuid) {
		return nil, errors.New("invaliduuid")
	}
	ts, err := freshtimestamp(r)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Signature"))
	if err != nil {
		return nil, errors.New("invalidsignature")
	}
	pub, err := parsepublickey(publickeypem)
	if err != nil {
		return nil, errors.New("invalidpublickey")
	}
	sum := sha256.Sum256(body)
	timestamp, bodyhash := strconv.FormatInt(ts, 10), hex.EncodeToString(sum[:])
	var version int
	var msg string
	switch r.Header.Get(sigversionheader) {
	case "2":
		version = 2
		msg = signedmessagev2(r.Method, r.URL.RequestURI(), useruuid, deviceuuid, cookiehash, timestamp, bodyhash)
	case "":
		if !sigv1allowed {
			return nil, errors.New("sigversion")
		}
		version = 1
		msg = signedmessage(useruuid, deviceuuid, cookiehash, timestamp, bodyhash)
	default:
		return nil, errors.New("sigversion")
	}
	if !ed25519.Verify(pub, []byte(msg), sig) {
		return nil, errors.New("badsignature")
	}
	return &authinfo{useruuid: useruuid, deviceuuid: deviceuuid, sigversion: version}, nil
}

// whether a request may still be signed with version 1. true until every
// client in use signs version 2; HEJJE_SIGV1=off turns it off (see main). a
// variable rather than a constant so a test can do the same.
var sigv1allowed = true

// the request's X-Timestamp, refused when it is unreadable or outside the
// replay window. its own function so the header checks can run it before a
// body is read; verifyheaders runs it again after, which is the check that
// always held.
func freshtimestamp(r *http.Request) (int64, error) {
	ts, err := strconv.ParseInt(r.Header.Get("X-Timestamp"), 10, 64)
	if err != nil {
		return 0, errors.New("invalidtimestamp")
	}
	skew := time.Since(time.Unix(ts, 0))
	if skew > maxclockskew || skew < -maxclockskew {
		return 0, errors.New("staletimestamp")
	}
	return ts, nil
}

func signedmessage(useruuid, deviceuuid, cookiehash, timestamp, bodyhash string) string {
	return useruuid + "|" + deviceuuid + "|" + cookiehash + "|" + timestamp + "|" + bodyhash
}

// the version 2 message: version 1's, after the method and the request-target,
// so a signature is good at the one endpoint it was made for. the target is
// what the client's http library put on the request line — the clients sign
// from the request they have built, not from the string they built it from —
// and what reaches this server through apache unchanged: mod_proxy passes the
// query through raw, and every path the api has is plain ascii.
func signedmessagev2(method, target, useruuid, deviceuuid, cookiehash, timestamp, bodyhash string) string {
	return "v2|" + method + "|" + target + "|" +
		signedmessage(useruuid, deviceuuid, cookiehash, timestamp, bodyhash)
}

// the client publishes base64 of 64 bytes — ed25519 pub (32) ‖ x25519 pub
// (32); see lib/services/crypto.dart. only the signing half matters here,
// the x25519 half is for other clients wrapping shared activity keys.
func parsepublickey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	if len(raw) != 2*ed25519.PublicKeySize {
		return nil, errors.New("bad key length")
	}
	return ed25519.PublicKey(raw[:ed25519.PublicKeySize]), nil
}

// production requests reach us through the local apache proxy, so RemoteAddr
// is always loopback and the real client is in X-Forwarded-For. mod_proxy
// *appends* the peer address to any XFF the client sent, so only the last
// entry is trustworthy — earlier ones are attacker-controlled. XFF is only
// consulted when the connection actually came from loopback.
func clientip(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return host
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return host
	}
	parts := strings.Split(xff, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	if net.ParseIP(last) == nil {
		return host
	}
	return last
}
