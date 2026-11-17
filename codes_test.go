// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func mintone(t *testing.T, c *central, days *int, expires *time.Time, now time.Time) string {
	t.Helper()
	codes, err := c.mintcodes(1, "test", days, expires, now)
	if err != nil {
		t.Fatalf("mintcodes: %v", err)
	}
	if len(codes) != 1 {
		t.Fatalf("minted %d codes, want 1", len(codes))
	}
	return codes[0]
}

func TestNormaliseCodeFoldsHowPeopleType(t *testing.T) {
	// every one of these is the same code written the way somebody might type
	// it: lower case, spaced, dashed, and with the letters that are not in the
	// alphabet used for the digits they look like.
	want := "0123456789AB"
	for _, raw := range []string{
		"0123456789AB",
		"0123-4567-89ab",
		" 0123 4567 89AB ",
		"O123456789ab",
		"0i23456789AB",
		"0L23456789AB",
	} {
		if got := normalisecode(raw); got != want {
			t.Errorf("normalisecode(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestFormatCodeGroupsInFours(t *testing.T) {
	if got := formatcode("0123456789AB"); got != "0123-4567-89AB" {
		t.Fatalf("formatcode = %q", got)
	}
}

func TestMintedCodesAreInTheAlphabetAndDistinct(t *testing.T) {
	c := newcentral(t)
	codes, err := c.mintcodes(50, "launch", nil, nil, time.Now())
	if err != nil {
		t.Fatalf("mintcodes: %v", err)
	}
	if len(codes) != 50 {
		t.Fatalf("minted %d, want 50", len(codes))
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if len(code) != codelength {
			t.Fatalf("%q is %d chars, want %d", code, len(code), codelength)
		}
		if strings.ContainsAny(code, "ILOU") {
			t.Fatalf("%q contains a letter the alphabet excludes", code)
		}
		for _, r := range code {
			if !strings.ContainsRune(codealphabet, r) {
				t.Fatalf("%q contains %q, which is outside the alphabet", code, r)
			}
		}
		if seen[code] {
			t.Fatalf("%q was minted twice", code)
		}
		seen[code] = true
		// a minted code has to survive the round trip a person puts it through
		if normalisecode(formatcode(code)) != code {
			t.Fatalf("%q did not survive format then normalise", code)
		}
	}
}

func TestRedeemLifetimeCodeUnlocksWithNoExpiry(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	code := mintone(t, c, nil, nil, now)

	e, err := c.redeem(aliceuuid, formatcode(code), now)
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if e.Plan != planpro || e.Source != grantcode || e.ExpiresAt != nil {
		t.Fatalf("got %+v, want pro/code with no expiry", e)
	}
	// and it is still on in ten years, which is the whole point of lifetime
	if e := mustentitlement(t, c, aliceuuid, now.Add(10*365*24*time.Hour)); e.Plan != planpro {
		t.Fatalf("lapsed later: %+v", e)
	}
}

func TestRedeemDatedCodeExpires(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	days := 30
	code := mintone(t, c, &days, nil, now)

	e, err := c.redeem(aliceuuid, code, now)
	if err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if e.Plan != planpro || e.ExpiresAt == nil {
		t.Fatalf("got %+v, want pro with an expiry", e)
	}
	if e := mustentitlement(t, c, aliceuuid, now.Add(31*24*time.Hour)); e.Plan != planfree {
		t.Fatalf("still pro after 31 days: %+v", e)
	}
}

func TestCodeIsSingleUse(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	code := mintone(t, c, nil, nil, now)

	if _, err := c.redeem(aliceuuid, code, now); err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	if _, err := c.redeem(bobuuid, code, now); !errors.Is(err, errcodeused) {
		t.Fatalf("second redeem by another account: %v, want codeused", err)
	}
	if e := mustentitlement(t, c, bobuuid, now); e.Plan != planfree {
		t.Fatalf("bob got pro from a spent code: %+v", e)
	}
}

func TestAccountMayRedeemOnlyOneCode(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	first := mintone(t, c, nil, nil, now)
	second := mintone(t, c, nil, nil, now)

	if _, err := c.redeem(aliceuuid, first, now); err != nil {
		t.Fatalf("first redeem: %v", err)
	}
	if _, err := c.redeem(aliceuuid, second, now); !errors.Is(err, erralreadyredeemed) {
		t.Fatalf("second redeem: %v, want alreadyredeemed", err)
	}
	// refused intact: the second code must still be worth giving to somebody
	var uses int
	if err := c.db.QueryRow(`SELECT uses FROM codes WHERE code = ?`, second).Scan(&uses); err != nil {
		t.Fatal(err)
	}
	if uses != 0 {
		t.Fatalf("the refused code was spent anyway: uses = %d", uses)
	}
}

// a revoked grant must not hand the account another go, which is why the bar is
// the redemptions row rather than the grant.
func TestUngrantDoesNotReopenRedemption(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	code := mintone(t, c, nil, nil, now)
	if _, err := c.redeem(aliceuuid, code, now); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if _, err := c.db.Exec(
		`UPDATE grants SET revokedat = ? WHERE useruuid = ? AND kind = ?`,
		now.UnixMilli(), aliceuuid, grantcode); err != nil {
		t.Fatal(err)
	}
	if err := c.recomputeentitlement(aliceuuid, now); err != nil {
		t.Fatal(err)
	}
	another := mintone(t, c, nil, nil, now)
	if _, err := c.redeem(aliceuuid, another, now); !errors.Is(err, erralreadyredeemed) {
		t.Fatalf("redeem after revoke: %v, want alreadyredeemed", err)
	}
}

func TestUnknownAndRevokedCodesReadAlike(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	code := mintone(t, c, nil, nil, now)
	if err := c.revokecode(code, now); err != nil {
		t.Fatalf("revokecode: %v", err)
	}
	if _, err := c.redeem(aliceuuid, code, now); !errors.Is(err, errunknowncode) {
		t.Fatalf("revoked code: %v, want unknowncode", err)
	}
	if _, err := c.redeem(bobuuid, "ZZZZ-ZZZZ-ZZZZ", now); !errors.Is(err, errunknowncode) {
		t.Fatalf("never minted: %v, want unknowncode", err)
	}
	if _, err := c.redeem(bobuuid, "   ", now); !errors.Is(err, errunknowncode) {
		t.Fatalf("empty: %v, want unknowncode", err)
	}
	// revoking twice is not an error worth a second exit code, but it is not a
	// success either: the operator should hear that nothing changed
	if err := c.revokecode(code, now); !errors.Is(err, errunknowncode) {
		t.Fatalf("second revoke: %v, want unknowncode", err)
	}
}

func TestCodeWindowCloses(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	until := now.Add(24 * time.Hour)
	code := mintone(t, c, nil, &until, now)

	if _, err := c.redeem(aliceuuid, code, now.Add(25*time.Hour)); !errors.Is(err, errcodeexpired) {
		t.Fatalf("past the window: %v, want codeexpired", err)
	}
	if _, err := c.redeem(aliceuuid, code, now); err != nil {
		t.Fatalf("inside the window: %v", err)
	}
}

// the conditional UPDATE is the gate, not the SELECT above it: everyone who
// races for the last use reads uses < maxuses, and exactly one must win.
func TestConcurrentRedeemSpendsOneUse(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	code := mintone(t, c, nil, nil, now)

	const racers = 8
	var wg sync.WaitGroup
	won := make([]bool, racers)
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// a different account each, so alreadyredeemed cannot be what stops them
			user := strings.Repeat(string(rune('a'+i)), 8) + "-1111-2222-3333-444444444444"
			_, err := c.redeem(user, code, now)
			won[i] = err == nil
		}()
	}
	wg.Wait()

	winners := 0
	for _, w := range won {
		if w {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("%d accounts redeemed the same single-use code", winners)
	}
	var uses int
	if err := c.db.QueryRow(`SELECT uses FROM codes WHERE code = ?`, code).Scan(&uses); err != nil {
		t.Fatal(err)
	}
	if uses != 1 {
		t.Fatalf("uses = %d, want 1", uses)
	}
	var redemptions int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM redemptions WHERE code = ?`, code).Scan(&redemptions); err != nil {
		t.Fatal(err)
	}
	if redemptions != 1 {
		t.Fatalf("%d redemption rows, want 1", redemptions)
	}
}

// a lifetime code is the strongest thing the billing tables can say, so it has
// to survive a subscription lapsing underneath it.
func TestLifetimeCodeOutlivesALapsedSubscription(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	insertpurchase(t, c, "tok", aliceuuid, "active", now.Add(30*24*time.Hour))
	code := mintone(t, c, nil, nil, now)
	if _, err := c.redeem(aliceuuid, code, now); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if _, err := c.db.Exec(
		`UPDATE purchases SET status = 'expired' WHERE id = 'tok'`); err != nil {
		t.Fatal(err)
	}
	later := now.Add(60 * 24 * time.Hour)
	if err := c.recomputeentitlement(aliceuuid, later); err != nil {
		t.Fatal(err)
	}
	e := mustentitlement(t, c, aliceuuid, later)
	if e.Plan != planpro || e.Source != grantcode || e.ExpiresAt != nil {
		t.Fatalf("got %+v, want the code still holding", e)
	}
}

// what the operator's -codes listing joins on. cheap to get wrong and invisible
// until somebody needs to know who has a code.
func TestRedemptionRecordsWhoUsedIt(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	code := mintone(t, c, nil, nil, now)
	if _, err := c.redeem(aliceuuid, code, now); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	var user string
	var at int64
	if err := c.db.QueryRow(
		`SELECT useruuid, redeemedat FROM redemptions WHERE code = ?`, code).Scan(&user, &at); err != nil {
		t.Fatal(err)
	}
	if user != aliceuuid || at != now.UnixMilli() {
		t.Fatalf("redemption row: %s at %d", user, at)
	}
	row, err := c.codefor(code)
	if err != nil {
		t.Fatal(err)
	}
	if !row.lifetime() || row.uses != 1 || row.batch != "test" || row.revoked {
		t.Fatalf("code row: %+v", row)
	}
	// and the grant carries the code, so a row in grants can be traced back
	var note sql.NullString
	if err := c.db.QueryRow(
		`SELECT note FROM grants WHERE useruuid = ? AND kind = ?`, aliceuuid, grantcode).
		Scan(&note); err != nil {
		t.Fatal(err)
	}
	if note.String != "code "+formatcode(code) {
		t.Fatalf("grant note = %q", note.String)
	}
}

// deleting an account takes the link between it and the code, but must not give
// the code back: a spent code that could be reused by deleting an account would
// be a code anybody could use forever.
func TestDeletingAnAccountLeavesTheCodeSpent(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	code := mintone(t, c, nil, nil, now)
	if _, err := c.redeem(aliceuuid, code, now); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if err := c.deleteuser(aliceuuid); err != nil {
		t.Fatalf("deleteuser: %v", err)
	}

	var rows int
	if err := c.db.QueryRow(
		`SELECT COUNT(*) FROM redemptions WHERE useruuid = ?`, aliceuuid).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("%d redemption rows survived the account", rows)
	}
	if _, err := c.redeem(bobuuid, code, now); !errors.Is(err, errcodeused) {
		t.Fatalf("redeem after the holder deleted their account: %v, want codeused", err)
	}
	row, err := c.codefor(code)
	if err != nil {
		t.Fatal(err)
	}
	if row.uses != 1 {
		t.Fatalf("uses = %d, want the code still spent", row.uses)
	}
}
