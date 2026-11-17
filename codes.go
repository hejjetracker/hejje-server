// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// redemption codes: a string somebody can be given that turns their account
// Premium, usually for good. minted by the operator with -mkcodes, typed into
// the app, and redeemed exactly once.
//
// this is deliberately a third kind of grant rather than a second way of being
// Premium. a redeemed code writes one row into grants with kind 'code', and
// from there billing.go's recomputeentitlement decides what the account may do
// exactly as it does for a purchase or a launch claim. nothing downstream —
// the entitlement read, /v1/sync/status, either client — needs to know codes
// exist.
//
// no money moves through here. the codes give access away; they are never sold
// outside the store, which is what would put the app on the wrong side of
// Play's payments policy.

const codesddl = `
CREATE TABLE IF NOT EXISTS codes (
	code      TEXT NOT NULL PRIMARY KEY,
	batch     TEXT,
	days      INTEGER,
	maxuses   INTEGER NOT NULL DEFAULT 1,
	uses      INTEGER NOT NULL DEFAULT 0,
	expiresat INTEGER,
	createdat INTEGER NOT NULL,
	revokedat INTEGER
);
CREATE TABLE IF NOT EXISTS redemptions (
	code       TEXT NOT NULL,
	useruuid   TEXT NOT NULL,
	redeemedat INTEGER NOT NULL,
	PRIMARY KEY (code, useruuid)
);
CREATE INDEX IF NOT EXISTS redemptions_user ON redemptions(useruuid);`

// grantcode is the kind written into grants by a redemption, and so also the
// source the clients see on the entitlement. one row per account by the grants
// primary key, which is the second half of why an account may redeem only once.
const grantcode = "code"

// crockford base32, which is the alphabet chosen for how it reads aloud and
// how it is typed rather than for how it packs: I, L, O and U are simply not
// in it, so there is no letter/digit pair to confuse and no accidental word to
// print on a card. a typed I, L or O is folded onto the digit it was meant to
// be by [normalisecode], so getting it wrong still works.
const codealphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// 12 characters is 60 bits. the space is not the defence on its own — the
// redeem endpoint is authenticated and rate limited per account — but it does
// mean a code cannot be arrived at by typing near one that worked.
const codelength = 12

// how a code is written down for a human: HEJJ-E123-4567.
const codegroup = 4

// formatcode groups a normalised code for printing and sharing. the clients
// accept it with or without the dashes.
func formatcode(code string) string {
	var out strings.Builder
	for i, r := range code {
		if i > 0 && i%codegroup == 0 {
			out.WriteByte('-')
		}
		out.WriteRune(r)
	}
	return out.String()
}

// normalisecode reduces what somebody typed to what is stored: upper case, no
// separators, and the three lookalike letters folded onto their digits. it does
// not check the length or the alphabet — [redeem] does that by simply not
// finding the row, which is also the answer for a code that never existed.
func normalisecode(raw string) string {
	var out strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		switch r {
		case ' ', '-', '_', '.':
			continue
		case 'O':
			out.WriteRune('0')
		case 'I', 'L':
			out.WriteRune('1')
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

func newcode() (string, error) {
	var out strings.Builder
	limit := big.NewInt(int64(len(codealphabet)))
	for range codelength {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		out.WriteByte(codealphabet[n.Int64()])
	}
	return out.String(), nil
}

var (
	errunknowncode     = errors.New("unknowncode")
	errcodeused        = errors.New("codeused")
	errcodeexpired     = errors.New("codeexpired")
	erralreadyredeemed = errors.New("alreadyredeemed")
)

type coderow struct {
	code      string
	batch     string
	days      *int
	maxuses   int
	uses      int
	expiresat *int64
	createdat int64
	revoked   bool
}

// lifetime reports whether redeeming this code hands out Premium with no end.
func (r coderow) lifetime() bool { return r.days == nil }

// mintcodes writes [n] fresh codes and returns them. [days] nil means every
// code in the batch unlocks Premium for good; [expires] nil means the codes
// themselves never stop working.
func (c *central) mintcodes(n int, batch string, days *int, expires *time.Time, now time.Time) ([]string, error) {
	out := make([]string, 0, n)
	for range n {
		code, err := newcode()
		if err != nil {
			return out, err
		}
		var exp, d any
		if expires != nil {
			exp = expires.UnixMilli()
		}
		if days != nil {
			d = *days
		}
		// OR IGNORE rather than a retry loop: a collision in 2^60 is not worth
		// a branch, and one short batch is a harmless way to find out.
		res, err := c.db.Exec(
			`INSERT OR IGNORE INTO codes (code, batch, days, maxuses, uses, expiresat, createdat)
			 VALUES (?, ?, ?, 1, 0, ?, ?)`,
			code, nullable(batch), d, exp, now.UnixMilli())
		if err != nil {
			return out, err
		}
		if rows, _ := res.RowsAffected(); rows == 1 {
			out = append(out, code)
		}
	}
	return out, nil
}

func (c *central) codefor(code string) (coderow, error) {
	var r coderow
	var batch sql.NullString
	var days sql.NullInt64
	var exp, revoked sql.NullInt64
	err := c.db.QueryRow(
		`SELECT code, batch, days, maxuses, uses, expiresat, createdat, revokedat
		 FROM codes WHERE code = ?`, code).
		Scan(&r.code, &batch, &days, &r.maxuses, &r.uses, &exp, &r.createdat, &revoked)
	if err != nil {
		return r, err
	}
	r.batch = batch.String
	if days.Valid {
		v := int(days.Int64)
		r.days = &v
	}
	if exp.Valid {
		v := exp.Int64
		r.expiresat = &v
	}
	r.revoked = revoked.Valid
	return r, nil
}

// revokecode stops a code being redeemed from now on. redemptions already made
// are untouched: taking back what somebody was given is a separate decision,
// and -ungrant is where it lives.
func (c *central) revokecode(code string, now time.Time) error {
	res, err := c.db.Exec(
		`UPDATE codes SET revokedat = ? WHERE code = ? AND revokedat IS NULL`,
		now.UnixMilli(), code)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errunknowncode
	}
	return nil
}

// redeem turns [raw] into Premium for [useruuid].
//
// the whole of it is one transaction, and the gate is the conditional UPDATE of
// uses rather than the SELECT above it: two devices redeeming the last use of
// the same code at the same instant both read uses < maxuses, and only one of
// them changes a row. the SELECT is there to say *why* when the answer is no.
func (c *central) redeem(useruuid, raw string, now time.Time) (entitlement, error) {
	code := normalisecode(raw)
	if code == "" {
		return freeentitlement, errunknowncode
	}
	nowms := now.UnixMilli()

	tx, err := c.db.Begin()
	if err != nil {
		return freeentitlement, err
	}
	defer tx.Rollback()

	// one code per account, ever. checked before anything is spent so that a
	// second code typed by somebody already Premium is refused intact rather
	// than burnt. the redemptions row is what remembers this, not the grant:
	// a grant can be revoked, and that must not hand out another go.
	var prior string
	err = tx.QueryRow(`SELECT code FROM redemptions WHERE useruuid = ? LIMIT 1`, useruuid).Scan(&prior)
	if err == nil {
		return freeentitlement, erralreadyredeemed
	}
	if err != sql.ErrNoRows {
		return freeentitlement, err
	}

	var days sql.NullInt64
	var maxuses, uses int
	var exp, revoked sql.NullInt64
	err = tx.QueryRow(
		`SELECT days, maxuses, uses, expiresat, revokedat FROM codes WHERE code = ?`, code).
		Scan(&days, &maxuses, &uses, &exp, &revoked)
	switch {
	case err == sql.ErrNoRows:
		return freeentitlement, errunknowncode
	case err != nil:
		return freeentitlement, err
	// a revoked code reads as one that never existed. it was withdrawn, and
	// saying so would only tell whoever is holding it that it was once real.
	case revoked.Valid:
		return freeentitlement, errunknowncode
	case exp.Valid && exp.Int64 <= nowms:
		return freeentitlement, errcodeexpired
	case uses >= maxuses:
		return freeentitlement, errcodeused
	}

	res, err := tx.Exec(
		`UPDATE codes SET uses = uses + 1
		 WHERE code = ? AND uses < maxuses AND revokedat IS NULL
		   AND (expiresat IS NULL OR expiresat > ?)`, code, nowms)
	if err != nil {
		return freeentitlement, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return freeentitlement, errcodeused
	}

	if _, err := tx.Exec(
		`INSERT INTO redemptions (code, useruuid, redeemedat) VALUES (?, ?, ?)`,
		code, useruuid, nowms); err != nil {
		return freeentitlement, err
	}

	// nil expiry is what makes a code lifetime: grants already treats it as
	// never lapsing, recomputeentitlement's later() already ranks it above any
	// dated subscription, and both clients already read a null expiresat as
	// Premium with no date. nothing here needed teaching what forever means.
	var grantexp any
	note := "code " + formatcode(code)
	if days.Valid {
		grantexp = now.Add(time.Duration(days.Int64) * 24 * time.Hour).UnixMilli()
	}
	if _, err := tx.Exec(
		`INSERT INTO grants (useruuid, kind, expiresat, note, createdat) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (useruuid, kind) DO UPDATE SET
		   expiresat = excluded.expiresat, note = excluded.note,
		   createdat = excluded.createdat, revokedat = NULL`,
		useruuid, grantcode, grantexp, note, nowms); err != nil {
		return freeentitlement, err
	}
	if err := tx.Commit(); err != nil {
		return freeentitlement, err
	}

	// outside the transaction because it reads purchases and grants together
	// and writes one row of its own; the redemption is already durable, and a
	// failure here is recovered by the next call that recomputes.
	if err := c.recomputeentitlement(useruuid, now); err != nil {
		return freeentitlement, err
	}
	return c.entitlementfor(useruuid, now)
}

// ─── handler ────────────────────────────────────────────────────────────────

type redeemreq struct {
	Code string `json:"code"`
}

// POST /v1/billing/redeem — turn a code into Premium for the calling account.
//
// the account is the authenticated caller and the length comes from the stored
// row, so the body carries the code and nothing else. the limiter is the only
// thing standing between this and a guessing machine, so it is tighter than the
// rest of billing and counts failures the same as successes.
func redeemhandler(c *central, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	var req redeemreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "badrequest")
		return
	}
	e, err := c.redeem(auth.useruuid, req.Code, time.Now())
	switch {
	case errors.Is(err, errunknowncode):
		jsonerror(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errcodeexpired):
		jsonerror(w, http.StatusGone, err.Error())
	case errors.Is(err, errcodeused):
		jsonerror(w, http.StatusConflict, err.Error())
	case errors.Is(err, erralreadyredeemed):
		jsonerror(w, http.StatusConflict, err.Error())
	case err != nil:
		log.Printf("billing: redeem for %s failed: %v", auth.useruuid, err)
		jsonerror(w, http.StatusInternalServerError, "storage")
	default:
		log.Printf("billing: code redeemed by %s", auth.useruuid)
		writejson(w, map[string]any{"entitlement": e})
	}
}

// ─── operator commands ──────────────────────────────────────────────────────

// -mkcodes / -codes / -revokecode. lives here rather than beside
// rungrantcommand in main.go because all of it is this file's schema. returns
// the process exit code.
func runcodecommand(c *central, mk int, batch string, days int, until string, list bool, revoke string) int {
	now := time.Now()
	switch {
	case revoke != "":
		code := normalisecode(revoke)
		if err := c.revokecode(code, now); err != nil {
			log.Printf("revokecode %s: %v", formatcode(code), err)
			return 1
		}
		log.Printf("revoked %s", formatcode(code))
		return 0
	case list:
		return printcodes(c)
	}

	var expires *time.Time
	if until != "" {
		t, err := time.Parse(time.RFC3339, until)
		if err != nil {
			log.Printf("-codeuntil must be rfc3339, e.g. 2026-12-31T23:59:59Z: %v", err)
			return 2
		}
		if !t.After(now) {
			log.Printf("-codeuntil %s is already in the past", until)
			return 2
		}
		expires = &t
	}
	var d *int
	if days > 0 {
		d = &days
	}
	codes, err := c.mintcodes(mk, batch, d, expires, now)
	if err != nil {
		log.Printf("mkcodes: %v (%d written before it failed)", err, len(codes))
		return 1
	}
	length := "premium for good"
	if d != nil {
		length = fmt.Sprintf("%d days of premium", *d)
	}
	log.Printf("minted %d codes, each single use, %s", len(codes), length)
	// to stdout rather than the log, so a batch can be piped straight into the
	// file it is going to be handed out from
	for _, code := range codes {
		fmt.Println(formatcode(code))
	}
	return 0
}

func printcodes(c *central) int {
	rows, err := c.db.Query(
		`SELECT c.code, c.batch, c.days, c.uses, c.maxuses, c.expiresat, c.revokedat, r.useruuid
		 FROM codes c LEFT JOIN redemptions r ON r.code = c.code
		 ORDER BY c.createdat, c.code`)
	if err != nil {
		log.Printf("codes: %v", err)
		return 1
	}
	defer rows.Close()
	for rows.Next() {
		var code string
		var batch, redeemer sql.NullString
		var days, exp, revoked sql.NullInt64
		var uses, maxuses int
		if err := rows.Scan(&code, &batch, &days, &uses, &maxuses, &exp, &revoked, &redeemer); err != nil {
			log.Printf("codes: %v", err)
			return 1
		}
		state := fmt.Sprintf("%d/%d used", uses, maxuses)
		switch {
		case revoked.Valid:
			state = "revoked"
		case exp.Valid && exp.Int64 <= time.Now().UnixMilli():
			state = "expired"
		}
		length := "lifetime"
		if days.Valid {
			length = fmt.Sprintf("%dd", days.Int64)
		}
		fmt.Printf("%s  %-8s  %-10s  %-16s  %s\n",
			formatcode(code), length, state, batch.String, redeemer.String)
	}
	if err := rows.Err(); err != nil {
		log.Printf("codes: %v", err)
		return 1
	}
	return 0
}
