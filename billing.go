// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// hejje pro: who may use it right now, and the one-time launch claim. see
// BILLING.md, which is the design this file implements.
//
// what is here is the part that needs no store credentials: the entitlement
// read, manual grants and the launch claim. the store paths (/v1/billing/link
// and the two notify webhooks) write into the same purchases table and end in
// the same recomputeentitlement, so they add rows to read rather than a second
// way of deciding.

const billingddl = `
CREATE TABLE IF NOT EXISTS purchases (
	id            TEXT NOT NULL,
	source        TEXT NOT NULL,
	useruuid      TEXT,
	productid     TEXT NOT NULL,
	status        TEXT NOT NULL,
	expiresat     INTEGER,
	autorenew     INTEGER NOT NULL DEFAULT 1,
	accounttoken  TEXT,
	boundat       INTEGER NOT NULL,
	unboundat     INTEGER,
	raw           TEXT,
	updatedat     INTEGER NOT NULL,
	PRIMARY KEY (source, id)
);
CREATE INDEX IF NOT EXISTS purchases_user ON purchases(useruuid);
CREATE INDEX IF NOT EXISTS purchases_expiry ON purchases(expiresat);
CREATE TABLE IF NOT EXISTS grants (
	useruuid  TEXT NOT NULL,
	kind      TEXT NOT NULL,
	expiresat INTEGER,
	note      TEXT,
	createdat INTEGER NOT NULL,
	revokedat INTEGER,
	PRIMARY KEY (useruuid, kind)
);
CREATE TABLE IF NOT EXISTS entitlements (
	useruuid  TEXT NOT NULL UNIQUE,
	plan      TEXT NOT NULL,
	status    TEXT NOT NULL,
	source    TEXT NOT NULL,
	expiresat INTEGER,
	note      TEXT,
	updatedat INTEGER NOT NULL
);`

const (
	grantmanual      = "manual"
	grantlaunchclaim = "launchclaim"

	planfree = "free"
	planpro  = "pro"

	sourceplay     = "play"
	sourceappstore = "appstore"
)

// the normalised store states that still unlock, per the Renewal table in
// BILLING.md. a grant is always 'active' while unrevoked.
//
// not 'paused': google gives a paused subscriber no access, and the
// expiresat it reports during a pause is not a date this server should be
// trusting to decide one. a pause that is only scheduled is still ACTIVE
// until it starts, so the paid period before it is unaffected.
var unlockedstatuses = map[string]bool{
	"active": true, "grace": true, "cancelled": true,
}

// the wire shape, on /v1/billing/entitlement and /v1/sync/status alike.
// expiresat is unix milliseconds; nil never expires.
type entitlement struct {
	Plan      string `json:"plan"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	ExpiresAt *int64 `json:"expiresat,omitempty"`
}

var freeentitlement = entitlement{Plan: planfree, Status: "none", Source: "none"}

type claimoffer struct {
	Kind       string `json:"kind"`
	Days       int    `json:"days"`
	ClaimUntil int64  `json:"claimuntil"`
}

// the launch claim's configuration. nil means there is no offer, which is
// every deployment that has not set both times.
type claimconfig struct {
	cutoff time.Time // accounts created strictly before this may claim
	until  time.Time // claims are refused from this instant on
	days   int
}

func claimfromenv() *claimconfig {
	cutoff, errc := time.Parse(time.RFC3339, os.Getenv("HEJJE_CLAIM_CUTOFF"))
	until, erru := time.Parse(time.RFC3339, os.Getenv("HEJJE_CLAIM_UNTIL"))
	if errc != nil || erru != nil {
		return nil
	}
	days := 90
	if raw := os.Getenv("HEJJE_CLAIM_DAYS"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			// loud rather than fatal, like a bad admin address: a typo must not
			// take sync down, and must not quietly hand out a different length
			log.Printf("billing: ignoring HEJJE_CLAIM_DAYS=%q, using %d", raw, days)
		} else {
			days = n
		}
	}
	return &claimconfig{cutoff: cutoff, until: until, days: days}
}

// ─── reads ──────────────────────────────────────────────────────────────────

// the caller's entitlement as it stands at [now]. the stored row is a
// conclusion reached when something last changed, and time has moved since:
// a row past its expiry reads as lapsed here, whatever it said when written.
func (c *central) entitlementfor(useruuid string, now time.Time) (entitlement, error) {
	var e entitlement
	var expires sql.NullInt64
	err := c.db.QueryRow(
		`SELECT plan, status, source, expiresat FROM entitlements WHERE useruuid = ?`, useruuid).
		Scan(&e.Plan, &e.Status, &e.Source, &expires)
	if err == sql.ErrNoRows {
		return freeentitlement, nil
	}
	if err != nil {
		return freeentitlement, err
	}
	if expires.Valid {
		v := expires.Int64
		e.ExpiresAt = &v
	}
	return e.asof(now), nil
}

// the stored row read at [now]: pro whose expiry has passed is free and
// expired, whatever it said when it was written. the admin roster reads rows
// through this too, so the operator's page and the client never disagree on
// who has Premium.
func (e entitlement) asof(now time.Time) entitlement {
	if e.ExpiresAt != nil && *e.ExpiresAt <= now.UnixMilli() && e.Plan == planpro {
		e.Plan, e.Status = planfree, "expired"
	}
	return e
}

// the launch offer, if this caller may still take it; nil otherwise. a failed
// lookup answers no offer rather than an error: the offer is a button, and a
// missing button is the right way for it to fail.
func (c *central) offerfor(useruuid string, now time.Time) *claimoffer {
	if c.claim == nil || !now.Before(c.claim.until) {
		return nil
	}
	eligible, err := c.claimeligible(useruuid)
	if err != nil || !eligible {
		return nil
	}
	var one int
	err = c.db.QueryRow(`SELECT 1 FROM grants WHERE useruuid = ? AND kind = ?`,
		useruuid, grantlaunchclaim).Scan(&one)
	if err != sql.ErrNoRows {
		return nil
	}
	return &claimoffer{Kind: grantlaunchclaim, Days: c.claim.days, ClaimUntil: c.claim.until.UnixMilli()}
}

func (c *central) claimeligible(useruuid string) (bool, error) {
	var createdat int64
	err := c.db.QueryRow(`SELECT createdat FROM profiles WHERE uuid = ?`, useruuid).Scan(&createdat)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return createdat < c.claim.cutoff.UnixMilli(), nil
}

// ─── purchases ──────────────────────────────────────────────────────────────

// one subscription as its store currently describes it, normalised onto the
// vocabulary in the Renewal table of BILLING.md. both stores are reduced to
// this before anything is written, so the rest of billing has one shape to
// reason about rather than two.
type storepurchase struct {
	// play: the purchase token. apple: originalTransactionId. stable per
	// subscription in each store, which is what makes (source, id) the
	// idempotency key for link and for both webhooks.
	id        string
	source    string
	productid string
	status    string
	expiresat *int64
	autorenew bool
	// the uuid stamped into the transaction at purchase time, if the store
	// carried one back: appAccountToken / obfuscatedExternalAccountId.
	token string
	raw   string
}

// erralreadybound is the deliberate refusal at the centre of Restore: one
// subscription belongs to one hejje account, permanently. see the
// "alreadybound is refused, deliberately" section of BILLING.md — allowing a
// re-bind would make a store purchase a side door around account recovery,
// which is the one thing the key-derived identity exists to prevent.
var erralreadybound = errors.New("alreadybound")

// errnotfound is either store answering "no such purchase". both produce it,
// so it lives here rather than in one of them.
var errnotfound = errors.New("notfound")

// binds [sp] to [useruuid] and recomputes. a nil useruuid binds nothing and
// only refreshes the stored state, which is what a webhook does: the store is
// telling us about a purchase whose owner we already know, or do not.
//
// idempotent on (source, id) by construction, because that is the primary key
// and every path here is an upsert. re-linking the same purchase to the same
// user is a no-op, which is what makes Restore safe to run on every launch.
func (c *central) recordpurchase(sp *storepurchase, useruuid string, now time.Time) error {
	var owner sql.NullString
	err := c.db.QueryRow(`SELECT useruuid FROM purchases WHERE source = ? AND id = ?`,
		sp.source, sp.id).Scan(&owner)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	bound := owner.Valid && owner.String != ""
	switch {
	case useruuid == "":
		// a webhook: keep whatever binding exists, including none.
		if bound {
			useruuid = owner.String
		}
	case bound && owner.String != useruuid:
		return erralreadybound
	}

	var user any
	if useruuid != "" {
		user = useruuid
	}
	var exp any
	if sp.expiresat != nil {
		exp = *sp.expiresat
	}
	autorenew := 0
	if sp.autorenew {
		autorenew = 1
	}
	nowms := now.UnixMilli()
	// the binding only ever lands on an unbound row. the select above is what
	// gives a friendly refusal, but it is not what decides: two accounts
	// linking one unbound purchase at the same moment both read it unbound,
	// and with a plain overwrite here the second replaced the first's binding
	// while the first had already been recomputed into pro — two premium
	// accounts on one subscription until the first one's row lapsed.
	if _, err := c.db.Exec(
		`INSERT INTO purchases
		   (id, source, useruuid, productid, status, expiresat, autorenew,
		    accounttoken, boundat, raw, updatedat)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (source, id) DO UPDATE SET
		   useruuid = CASE WHEN COALESCE(purchases.useruuid, '') = ''
		                   THEN excluded.useruuid ELSE purchases.useruuid END,
		   productid = excluded.productid, status = excluded.status,
		   expiresat = excluded.expiresat, autorenew = excluded.autorenew,
		   accounttoken = COALESCE(excluded.accounttoken, purchases.accounttoken),
		   raw = excluded.raw, updatedat = excluded.updatedat`,
		sp.id, sp.source, user, sp.productid, sp.status, exp, autorenew,
		nullable(sp.token), nowms, sp.raw, nowms); err != nil {
		return err
	}
	if useruuid == "" {
		// nothing to recompute against; the binding arrives with link, or
		// with the accounttoken lookup on the next notification.
		return nil
	}
	// which account the row is bound to now: this one, or one whose link got
	// there first. the store state written above is that account's to see.
	var holder string
	if err := c.db.QueryRow(`SELECT COALESCE(useruuid, '') FROM purchases WHERE source = ? AND id = ?`,
		sp.source, sp.id).Scan(&holder); err != nil {
		return err
	}
	if holder != useruuid {
		if holder != "" {
			if err := c.recomputeentitlement(holder, now); err != nil {
				return err
			}
		}
		return erralreadybound
	}
	return c.recomputeentitlement(useruuid, now)
}

// the account a store transaction names through the identifier stamped into it
// at purchase time, or "" when it names none we can resolve.
//
// this is what lets a purchase bind from a notification alone, even though the
// client never managed to call link: the stamp both stores echo back makes
// their own record self-describing. see "Binding at purchase time" in
// BILLING.md.
func (c *central) userforaccounttoken(source, token string) string {
	if token == "" {
		return ""
	}
	var useruuid string
	switch source {
	case sourceplay:
		// obfuscatedAccountId holds the useruuid unmodified: 64 hex characters
		// into a field that takes exactly 64.
		if err := c.db.QueryRow(`SELECT uuid FROM profiles WHERE uuid = ?`,
			strings.ToLower(token)).Scan(&useruuid); err != nil {
			return ""
		}
		return useruuid
	case sourceappstore:
		// appAccountToken must be a real UUID, so it can only carry the first
		// 16 bytes of the useruuid — 32 of its 64 hex characters. that makes
		// the reverse lookup a prefix match on the primary key.
		prefix := strings.ToLower(strings.ReplaceAll(token, "-", ""))
		if len(prefix) != 32 || !ishex(prefix) {
			return ""
		}
		rows, err := c.db.Query(`SELECT uuid FROM profiles WHERE uuid LIKE ? LIMIT 2`, prefix+"%")
		if err != nil {
			return ""
		}
		defer rows.Close()
		var found []string
		for rows.Next() {
			var uuid string
			if err := rows.Scan(&uuid); err != nil {
				return ""
			}
			found = append(found, uuid)
		}
		// 128 bits of prefix will not collide in practice, but binding a
		// subscription to the wrong account is bad enough that an ambiguous
		// answer is treated as no answer rather than resolved by picking one.
		if len(found) != 1 {
			return ""
		}
		return found[0]
	}
	return ""
}

// appleaccounttoken is the other half of the lookup above: the UUID a client
// stamps into an app store purchase for [useruuid].
//
// apple's appAccountToken must be a real UUID, and a useruuid is a 32-byte
// sha-256 hex string, so only the first 16 bytes fit. the derivation is
// deterministic, so one account always produces one token. "" for a useruuid
// that is not the 64 hex characters this scheme assumes, which is what the
// UUID-shaped uuids in the older tests are.
func appleaccounttoken(useruuid string) string {
	h := strings.ToLower(useruuid)
	if len(h) < 32 || !ishex(h[:32]) {
		return ""
	}
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// stampdisagrees reports whether a purchase names, through the stamp it was
// bought with, an account other than [useruuid].
//
// the stamp is the account the purchase was made for, so it decides who may
// bind it even before anybody has. without this, a second hejje account on the
// same store account could take a purchase whose link never got through: play's
// queryPurchasesAsync and storekit's currentEntitlements both answer per store
// account, so Restore on account b posts account a's purchase.
//
// compared against the caller rather than resolved through profiles, so the
// answer is the same whether or not the stamped account still exists. that is
// rule 6 under Security in BILLING.md: no membership oracle. a purchase with no
// stamp, which a resubscribe from the store's own ui can produce, disagrees
// with nobody.
func stampdisagrees(source, stamp, useruuid string) bool {
	if stamp == "" {
		return false
	}
	switch source {
	case sourceplay:
		return !strings.EqualFold(stamp, useruuid)
	case sourceappstore:
		mine := appleaccounttoken(useruuid)
		return mine == "" || !strings.EqualFold(stamp, mine)
	}
	return false
}

func ishex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ─── writes ─────────────────────────────────────────────────────────────────

var (
	errnooffer        = errors.New("nooffer")
	errnoteligible    = errors.New("noteligible")
	erralreadyclaimed = errors.New("alreadyclaimed")
)

// takes the launch claim for [useruuid]. the insert is what makes it once-only:
// the grants primary key refuses a second row for the same kind, including one
// whose first claim was revoked.
func (c *central) claimlaunch(useruuid string, now time.Time) (entitlement, error) {
	if c.claim == nil || !now.Before(c.claim.until) {
		return freeentitlement, errnooffer
	}
	eligible, err := c.claimeligible(useruuid)
	if err != nil {
		return freeentitlement, err
	}
	if !eligible {
		return freeentitlement, errnoteligible
	}
	expires := now.Add(time.Duration(c.claim.days) * 24 * time.Hour).UnixMilli()
	res, err := c.db.Exec(
		`INSERT OR IGNORE INTO grants (useruuid, kind, expiresat, note, createdat)
		 VALUES (?, ?, ?, 'launch claim', ?)`,
		useruuid, grantlaunchclaim, expires, now.UnixMilli())
	if err != nil {
		return freeentitlement, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return freeentitlement, erralreadyclaimed
	}
	if err := c.recomputeentitlement(useruuid, now); err != nil {
		return freeentitlement, err
	}
	return c.entitlementfor(useruuid, now)
}

// replaces [useruuid]'s manual grant. [expires] nil never lapses. no profile
// check: support may grant ahead of a tester's first sync, and a grant for a
// uuid that never registers is an inert row.
func (c *central) grant(useruuid string, expires *time.Time, note string, now time.Time) error {
	var exp any
	if expires != nil {
		exp = expires.UnixMilli()
	}
	if _, err := c.db.Exec(
		`INSERT INTO grants (useruuid, kind, expiresat, note, createdat) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (useruuid, kind) DO UPDATE SET
		   expiresat = excluded.expiresat, note = excluded.note,
		   createdat = excluded.createdat, revokedat = NULL`,
		useruuid, grantmanual, exp, note, now.UnixMilli()); err != nil {
		return err
	}
	return c.recomputeentitlement(useruuid, now)
}

// revokes the manual grant only. a launch claim is the user's, and taking one
// back is a different decision that deserves a different command.
func (c *central) ungrant(useruuid string, now time.Time) error {
	if _, err := c.db.Exec(
		`UPDATE grants SET revokedat = ? WHERE useruuid = ? AND kind = ? AND revokedat IS NULL`,
		now.UnixMilli(), useruuid, grantmanual); err != nil {
		return err
	}
	return c.recomputeentitlement(useruuid, now)
}

type candidate struct {
	status  string
	source  string
	expires *int64
	note    *string
}

func (k candidate) unlocksat(now int64) bool {
	return unlockedstatuses[k.status] && (k.expires == nil || *k.expires > now)
}

// the only writer of entitlements. reads every purchase bound to the user and
// every unrevoked grant, and stores the best: among those that unlock now, an
// unbounded one first, otherwise the latest expiry. with none unlocking it
// keeps the most recently lapsed one, so the client can still say when Pro
// ended; with no candidates at all the row goes.
func (c *central) recomputeentitlement(useruuid string, now time.Time) error {
	var all []candidate

	rows, err := c.db.Query(
		`SELECT status, source, expiresat FROM purchases WHERE useruuid = ?`, useruuid)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k candidate
		var exp sql.NullInt64
		if err := rows.Scan(&k.status, &k.source, &exp); err != nil {
			rows.Close()
			return err
		}
		if exp.Valid {
			v := exp.Int64
			k.expires = &v
		}
		all = append(all, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = c.db.Query(
		`SELECT kind, expiresat, note FROM grants WHERE useruuid = ? AND revokedat IS NULL`, useruuid)
	if err != nil {
		return err
	}
	for rows.Next() {
		k := candidate{status: "active"}
		var exp sql.NullInt64
		var note sql.NullString
		if err := rows.Scan(&k.source, &exp, &note); err != nil {
			rows.Close()
			return err
		}
		if k.source == grantmanual {
			k.source = "grant"
		}
		if exp.Valid {
			v := exp.Int64
			k.expires = &v
		}
		if note.Valid {
			v := note.String
			k.note = &v
		}
		all = append(all, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	if len(all) == 0 {
		_, err := c.db.Exec(`DELETE FROM entitlements WHERE useruuid = ?`, useruuid)
		return err
	}

	nowms := now.UnixMilli()
	best, found := candidate{}, false
	for _, k := range all {
		if !k.unlocksat(nowms) {
			continue
		}
		if !found || later(k.expires, best.expires) {
			best, found = k, true
		}
	}
	plan := planpro
	if !found {
		// nothing unlocks: remember the one that ended last, for the date
		plan = planfree
		for _, k := range all {
			if !found || later(k.expires, best.expires) {
				best, found = k, true
			}
		}
		if best.status == "active" {
			best.status = "expired"
		}
	}

	var exp any
	if best.expires != nil {
		exp = *best.expires
	}
	var note any
	if best.note != nil {
		note = *best.note
	}
	_, err = c.db.Exec(
		`INSERT INTO entitlements (useruuid, plan, status, source, expiresat, note, updatedat)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (useruuid) DO UPDATE SET
		   plan = excluded.plan, status = excluded.status, source = excluded.source,
		   expiresat = excluded.expiresat, note = excluded.note, updatedat = excluded.updatedat`,
		useruuid, plan, best.status, best.source, exp, note, nowms)
	return err
}

// whether expiry [a] runs later than [b], nil being never.
func later(a, b *int64) bool {
	switch {
	case a == nil:
		return b != nil
	case b == nil:
		return false
	default:
		return *a > *b
	}
}

// ─── handlers ───────────────────────────────────────────────────────────────

// GET /v1/billing/entitlement — the paywall's explicit refresh. the routine
// path is /v1/sync/status, which carries the same two fields.
func getentitlement(c *central, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, err := authenticate(c, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	now := time.Now()
	e, err := c.entitlementfor(auth.useruuid, now)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	out := map[string]any{"entitlement": e}
	if offer := c.offerfor(auth.useruuid, now); offer != nil {
		out["offer"] = offer
	}
	writejson(w, out)
}

// POST /v1/billing/claim — the one-time launch claim. the body is empty and
// read only so the signature covers it; nothing in a request may name the
// account, the length or the plan.
func claimhandler(c *central, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, _, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	e, err := c.claimlaunch(auth.useruuid, time.Now())
	switch {
	case errors.Is(err, errnooffer):
		jsonerror(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errnoteligible):
		jsonerror(w, http.StatusForbidden, err.Error())
	case errors.Is(err, erralreadyclaimed):
		jsonerror(w, http.StatusConflict, err.Error())
	case err != nil:
		log.Printf("billing: claim for %s failed: %v", auth.useruuid, err)
		jsonerror(w, http.StatusInternalServerError, "storage")
	default:
		log.Printf("billing: launch claim taken by %s", auth.useruuid)
		writejson(w, map[string]any{"entitlement": e})
	}
}

// ─── store handlers ─────────────────────────────────────────────────────────

// POST /v1/billing/link — bind a verified purchase to the calling account.
//
// the body carries a store token and nothing else. plan, status and expiresat
// are outputs; the account is the authenticated caller, taken from the verified
// X-User-UUID and never from the body. see the security rules in BILLING.md.
type linkreq struct {
	Source string `json:"source"`
	// appstore: transaction.jwsRepresentation from storekit 2.
	JWS string `json:"jws"`
	// play: the purchase token.
	Token string `json:"token"`
}

func linkhandler(c *central, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	var req linkreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "badrequest")
		return
	}

	now := time.Now()
	var sp *storepurchase
	switch req.Source {
	case sourceappstore:
		if c.apple == nil {
			jsonerror(w, http.StatusServiceUnavailable, "billingdisabled")
			return
		}
		// the jws proves which subscription this is; its contents are not the
		// state we store. the api answer is, for the same reason a webhook
		// re-fetches: the device's copy is a moment old the instant it is sent.
		txn, err := c.apple.verifytransaction(req.JWS, now)
		if err != nil {
			jsonerror(w, http.StatusBadRequest, "badpurchase")
			return
		}
		sp, err = c.apple.lookup(txn.OriginalTransactionID, now)
		if err != nil {
			storefailed(w, sourceappstore, auth.useruuid, err)
			return
		}
		// the api answer carries the stamp only on transactions that had one;
		// the jws the client just proved is the better source for it.
		if sp.token == "" {
			sp.token = txn.AppAccountToken
		}
		if stampdisagrees(sp.source, sp.token, auth.useruuid) {
			bindfailed(w, auth.useruuid, erralreadybound)
			return
		}
		if err := c.recordpurchase(sp, auth.useruuid, now); err != nil {
			bindfailed(w, auth.useruuid, err)
			return
		}
	case sourceplay:
		if c.play == nil {
			jsonerror(w, http.StatusServiceUnavailable, "billingdisabled")
			return
		}
		if req.Token == "" {
			jsonerror(w, http.StatusBadRequest, "badpurchase")
			return
		}
		got, sub, err := c.play.lookup(req.Token, now)
		if err != nil {
			storefailed(w, sourceplay, auth.useruuid, err)
			return
		}
		sp = got
		if stampdisagrees(sp.source, sp.token, auth.useruuid) {
			bindfailed(w, auth.useruuid, erralreadybound)
			return
		}
		if err := c.recordpurchase(sp, auth.useruuid, now); err != nil {
			bindfailed(w, auth.useruuid, err)
			return
		}
		// only now. google auto-refunds anything unacknowledged for three
		// days, so acknowledging is a promise that we have delivered the
		// goods — and nothing is delivered until the row above exists. a
		// failure here is logged rather than failed: the binding is done, the
		// client should see its entitlement, and the next notification about
		// this purchase acknowledges it (see refreshpurchase).
		if sub.needsacknowledging() {
			if err := c.play.acknowledge(sp.productid, sp.id); err != nil {
				log.Printf("billing: play acknowledge for %s failed: %v", auth.useruuid, err)
			}
		}
	default:
		jsonerror(w, http.StatusBadRequest, "badsource")
		return
	}

	e, err := c.entitlementfor(auth.useruuid, now)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	log.Printf("billing: %s purchase linked to %s (%s, %s)",
		sp.source, auth.useruuid, sp.productid, sp.status)
	writejson(w, map[string]any{"entitlement": e})
}

func storefailed(w http.ResponseWriter, store, useruuid string, err error) {
	if errors.Is(err, errnotfound) {
		// the store does not know this purchase. a forged token and a genuinely
		// unknown one answer the same way, which is the membership-oracle rule.
		jsonerror(w, http.StatusBadRequest, "badpurchase")
		return
	}
	log.Printf("billing: %s lookup for %s failed: %v", store, useruuid, err)
	jsonerror(w, http.StatusBadGateway, "storeunavailable")
}

func bindfailed(w http.ResponseWriter, useruuid string, err error) {
	if errors.Is(err, erralreadybound) {
		// deliberate and permanent; the client renders it as an explanation and
		// a way out, never as a bare failure. see BILLING.md.
		jsonerror(w, http.StatusConflict, "alreadybound")
		return
	}
	log.Printf("billing: binding for %s failed: %v", useruuid, err)
	jsonerror(w, http.StatusInternalServerError, "storage")
}

// POST /v1/billing/apple/notify — app store server notifications v2.
//
// apple is calling us, so there are no hejje credentials on the request and
// the signature verification is the authentication. it runs before anything
// here touches the database.
func applenotify(c *central, w http.ResponseWriter, r *http.Request) {
	if c.apple == nil {
		jsonerror(w, http.StatusServiceUnavailable, "billingdisabled")
		return
	}
	body, ok := readbody(w, r, smallbody)
	if !ok {
		return
	}
	var envelope struct {
		SignedPayload string `json:"signedPayload"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.SignedPayload == "" {
		jsonerror(w, http.StatusBadRequest, "badrequest")
		return
	}
	now := time.Now()
	payload, err := c.apple.verifyjws(envelope.SignedPayload, now)
	if err != nil {
		log.Printf("billing: rejected an unverifiable apple notification")
		jsonerror(w, http.StatusUnauthorized, "badsignature")
		return
	}
	var notification struct {
		NotificationType string `json:"notificationType"`
		Subtype          string `json:"subtype"`
		Data             struct {
			BundleID              string `json:"bundleId"`
			SignedTransactionInfo string `json:"signedTransactionInfo"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &notification); err != nil {
		jsonerror(w, http.StatusBadRequest, "badrequest")
		return
	}
	// apple sends this from the console to prove the endpoint works. there is
	// no transaction behind it, so acknowledging is the whole job.
	if notification.NotificationType == "TEST" {
		log.Printf("billing: apple test notification received")
		writejson(w, map[string]any{"ok": true})
		return
	}
	if notification.Data.SignedTransactionInfo == "" {
		writejson(w, map[string]any{"ok": true})
		return
	}
	txn, err := c.apple.verifytransaction(notification.Data.SignedTransactionInfo, now)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, "badsignature")
		return
	}
	if err := c.refreshpurchase(sourceappstore, txn.OriginalTransactionID, txn.AppAccountToken, now); err != nil {
		// 5xx so apple retries; it does so for about three days, which is a
		// better queue than one written here. see Webhooks in BILLING.md.
		log.Printf("billing: apple notification %s/%s failed: %v",
			notification.NotificationType, notification.Subtype, err)
		jsonerror(w, http.StatusInternalServerError, "retry")
		return
	}
	writejson(w, map[string]any{"ok": true})
}

// POST /v1/billing/play/notify — real-time developer notifications, delivered
// as a pub/sub push. the OIDC token on the request is the authentication.
func playnotify(c *central, w http.ResponseWriter, r *http.Request) {
	if c.play == nil {
		jsonerror(w, http.StatusServiceUnavailable, "billingdisabled")
		return
	}
	now := time.Now()
	if err := c.play.verifypush(r, now); err != nil {
		log.Printf("billing: rejected an unverifiable play push: %v", err)
		jsonerror(w, http.StatusUnauthorized, "badsignature")
		return
	}
	body, ok := readbody(w, r, smallbody)
	if !ok {
		return
	}
	notification, err := decodepush(body)
	if err != nil {
		jsonerror(w, http.StatusBadRequest, "badrequest")
		return
	}
	if notification.PackageName != "" && notification.PackageName != c.play.pkg {
		// authenticated, but about some other app. answering 200 stops pub/sub
		// retrying something that will never become ours.
		writejson(w, map[string]any{"ok": true})
		return
	}
	var token string
	switch {
	case notification.TestNotification != nil:
		log.Printf("billing: play test notification received")
		writejson(w, map[string]any{"ok": true})
		return
	case notification.SubscriptionNotification != nil:
		token = notification.SubscriptionNotification.PurchaseToken
	case notification.VoidedPurchaseNotification != nil:
		// a refund or chargeback. the same re-fetch handles it: google reports
		// the subscription as no longer honoured.
		token = notification.VoidedPurchaseNotification.PurchaseToken
	}
	if token == "" {
		writejson(w, map[string]any{"ok": true})
		return
	}
	if err := c.refreshpurchase(sourceplay, token, "", now); err != nil {
		// 5xx so pub/sub retries, which it does with backoff for seven days.
		log.Printf("billing: play notification failed: %v", err)
		jsonerror(w, http.StatusInternalServerError, "retry")
		return
	}
	writejson(w, map[string]any{"ok": true})
}

// refreshpurchase is the shared body of both webhooks: ask the store what is
// true now, store it, recompute.
//
// the notification's own contents are never the source of truth — it is a
// wake-up saying *this purchase changed*, nothing more. re-reading and
// recomputing is what makes the handler idempotent and order-independent, so
// duplicate and late deliveries produce the same correct answer with no dedup
// table behind them.
func (c *central) refreshpurchase(source, id, hinttoken string, now time.Time) error {
	var sp *storepurchase
	var sub *playsubscription
	var err error
	switch source {
	case sourceappstore:
		sp, err = c.apple.lookup(id, now)
	case sourceplay:
		sp, sub, err = c.play.lookup(id, now)
	default:
		return errors.New("unknown source " + source)
	}
	if err != nil {
		if errors.Is(err, errnotfound) {
			// the store has forgotten it; nothing to record and retrying will
			// not change that, so this is success as far as the sender is
			// concerned.
			return nil
		}
		return err
	}
	if sp.token == "" {
		sp.token = hinttoken
	}
	// an unbound purchase may still name its account through the stamp it
	// carries, which is how a purchase binds when link never got through.
	useruuid := c.userforaccounttoken(source, sp.token)
	err = c.recordpurchase(sp, useruuid, now)
	if errors.Is(err, erralreadybound) {
		// the stamp disagrees with the binding on record. the binding wins —
		// it is the permanent one — and the refresh still has to land, so it
		// runs again with no account named.
		err = c.recordpurchase(sp, "", now)
	}
	if err != nil || sub == nil || !sub.needsacknowledging() {
		return err
	}
	return c.acknowledgebound(sp)
}

// acknowledgebound acknowledges a play purchase from the webhook path, once it
// is bound to an account.
//
// link acknowledges too, but it cannot be the only place: a purchase whose link
// never got through, or one that was still pending when link ran and was paid
// for afterwards (a slow payment method, which google reports as
// SUBSCRIPTION_STATE_PENDING until it clears), would otherwise sit
// unacknowledged until google refunds it on day three. the notification that
// announces the payment is the moment to acknowledge it.
//
// an unbound purchase is left alone, since acknowledging is the promise that the
// entitlement exists and there is nobody for it to exist for yet. a failure is
// returned rather than logged, so the endpoint answers 5xx and pub/sub redelivers
// it; the retry re-reads the purchase and finds it acknowledged or not.
func (c *central) acknowledgebound(sp *storepurchase) error {
	var owner sql.NullString
	if err := c.db.QueryRow(`SELECT useruuid FROM purchases WHERE source = ? AND id = ?`,
		sp.source, sp.id).Scan(&owner); err != nil {
		return err
	}
	if !owner.Valid || owner.String == "" {
		return nil
	}
	return c.play.acknowledge(sp.productid, sp.id)
}
