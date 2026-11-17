// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"
)

// ─── over the wire ──────────────────────────────────────────────────────────

func bootstrapped(t *testing.T) (*testclient, *central) {
	t.Helper()
	base, c := newservercentral(t)
	tc := newclient(t, base)
	code, resp := tc.bootstrap()
	if code != 200 {
		t.Fatalf("bootstrap: %d %v", code, resp)
	}
	tc.cookie = resp["cookie"].(string)
	return tc, c
}

func openclaim(c *central, cutoff time.Time) {
	c.claim = &claimconfig{cutoff: cutoff, until: time.Now().Add(24 * time.Hour), days: 90}
}

func TestStatusCarriesFreeEntitlementAndNoOfferByDefault(t *testing.T) {
	tc, _ := bootstrapped(t)

	code, resp := tc.do("GET", "/v1/sync/status", nil)
	if code != 200 {
		t.Fatalf("status: %d %v", code, resp)
	}
	e, ok := resp["entitlement"].(map[string]any)
	if !ok || e["plan"] != "free" || e["status"] != "none" {
		t.Fatalf("entitlement on status: %v", resp["entitlement"])
	}
	if _, has := resp["offer"]; has {
		t.Fatalf("offer without a configured claim: %v", resp["offer"])
	}

	code, resp = tc.do("GET", "/v1/billing/entitlement", nil)
	if code != 200 || resp["entitlement"].(map[string]any)["plan"] != "free" {
		t.Fatalf("billing/entitlement: %d %v", code, resp)
	}
}

func TestLaunchClaimOnceThenPro(t *testing.T) {
	tc, c := bootstrapped(t)
	openclaim(c, time.Now().Add(time.Hour))

	_, resp := tc.do("GET", "/v1/sync/status", nil)
	offer, ok := resp["offer"].(map[string]any)
	if !ok || offer["kind"] != "launchclaim" || offer["days"] != float64(90) {
		t.Fatalf("offer before claiming: %v", resp["offer"])
	}

	before := time.Now()
	code, resp := tc.do("POST", "/v1/billing/claim", nil)
	if code != 200 {
		t.Fatalf("claim: %d %v", code, resp)
	}
	e := resp["entitlement"].(map[string]any)
	if e["plan"] != "pro" || e["source"] != "launchclaim" || e["status"] != "active" {
		t.Fatalf("entitlement after claim: %v", e)
	}
	want := before.Add(90 * 24 * time.Hour).UnixMilli()
	if got := int64(e["expiresat"].(float64)); got < want || got > want+60_000 {
		t.Fatalf("claim expiry %d, want ~%d", got, want)
	}

	if code, resp := tc.do("POST", "/v1/billing/claim", nil); code != 409 || resp["error"] != "alreadyclaimed" {
		t.Fatalf("second claim: %d %v", code, resp)
	}

	_, resp = tc.do("GET", "/v1/sync/status", nil)
	if _, has := resp["offer"]; has {
		t.Fatal("offer still shown after claiming")
	}
	if resp["entitlement"].(map[string]any)["plan"] != "pro" {
		t.Fatalf("status after claim: %v", resp["entitlement"])
	}
}

func TestLaunchClaimRefusals(t *testing.T) {
	t.Run("not configured", func(t *testing.T) {
		tc, _ := bootstrapped(t)
		if code, resp := tc.do("POST", "/v1/billing/claim", nil); code != 404 || resp["error"] != "nooffer" {
			t.Fatalf("got %d %v", code, resp)
		}
	})
	t.Run("window closed", func(t *testing.T) {
		tc, c := bootstrapped(t)
		c.claim = &claimconfig{
			cutoff: time.Now().Add(time.Hour), until: time.Now().Add(-time.Second), days: 90,
		}
		if code, resp := tc.do("POST", "/v1/billing/claim", nil); code != 404 {
			t.Fatalf("got %d %v", code, resp)
		}
		if _, resp := tc.do("GET", "/v1/sync/status", nil); resp["offer"] != nil {
			t.Fatalf("offer after the window: %v", resp["offer"])
		}
	})
	t.Run("account after cutoff", func(t *testing.T) {
		tc, c := bootstrapped(t)
		openclaim(c, time.Now().Add(-time.Hour))
		if code, resp := tc.do("POST", "/v1/billing/claim", nil); code != 403 || resp["error"] != "noteligible" {
			t.Fatalf("got %d %v", code, resp)
		}
		if _, resp := tc.do("GET", "/v1/sync/status", nil); resp["offer"] != nil {
			t.Fatalf("offer to an ineligible account: %v", resp["offer"])
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		tc, c := bootstrapped(t)
		openclaim(c, time.Now().Add(time.Hour))
		tc.badsig = true
		if code, _ := tc.do("POST", "/v1/billing/claim", nil); code != 401 {
			t.Fatalf("bad signature claimed: %d", code)
		}
	})
}

func TestDeleteAccountClearsGrantsAndUnbindsPurchases(t *testing.T) {
	tc, c := bootstrapped(t)
	openclaim(c, time.Now().Add(time.Hour))
	if code, _ := tc.do("POST", "/v1/billing/claim", nil); code != 200 {
		t.Fatal("claim")
	}
	insertpurchase(t, c, "tok-1", testuser, "active", time.Now().Add(time.Hour))

	if err := c.deleteuser(testuser); err != nil {
		t.Fatalf("deleteuser: %v", err)
	}
	var n int
	c.db.QueryRow(`SELECT COUNT(*) FROM grants WHERE useruuid = ?`, testuser).Scan(&n)
	if n != 0 {
		t.Fatalf("%d grants survived deletion", n)
	}
	c.db.QueryRow(`SELECT COUNT(*) FROM entitlements WHERE useruuid = ?`, testuser).Scan(&n)
	if n != 0 {
		t.Fatal("entitlement survived deletion")
	}
	var owner sql.NullString
	var unbound sql.NullInt64
	if err := c.db.QueryRow(`SELECT useruuid, unboundat FROM purchases WHERE id = 'tok-1'`).
		Scan(&owner, &unbound); err != nil {
		t.Fatalf("purchase row was deleted, not unbound: %v", err)
	}
	if owner.Valid || !unbound.Valid {
		t.Fatalf("purchase still bound: owner=%v unboundat=%v", owner, unbound)
	}
}

// ─── recompute ──────────────────────────────────────────────────────────────

func newcentral(t *testing.T) *central {
	t.Helper()
	c, err := opencentral(t.TempDir())
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	t.Cleanup(func() { c.db.Close() })
	return c
}

func insertpurchase(t *testing.T, c *central, id, user, status string, expires time.Time) {
	t.Helper()
	now := time.Now().UnixMilli()
	if _, err := c.db.Exec(
		`INSERT INTO purchases (id, source, useruuid, productid, status, expiresat, boundat, updatedat)
		 VALUES (?, 'play', ?, 'pro_monthly', ?, ?, ?, ?)`,
		id, user, status, expires.UnixMilli(), now, now); err != nil {
		t.Fatalf("insert purchase: %v", err)
	}
	if err := c.recomputeentitlement(user, time.Now()); err != nil {
		t.Fatalf("recompute: %v", err)
	}
}

func mustentitlement(t *testing.T, c *central, user string, at time.Time) entitlement {
	t.Helper()
	e, err := c.entitlementfor(user, at)
	if err != nil {
		t.Fatalf("entitlementfor: %v", err)
	}
	return e
}

// one subscription belongs to one account. recordpurchase reads the binding
// before it writes, so accounts linking one unbound purchase at the same moment
// all read it unbound: the write has to be what decides, or each of them is
// recomputed into premium on the one subscription.
func TestConcurrentLinksBindAPurchaseOnce(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	expires := now.Add(30 * 24 * time.Hour).UnixMilli()
	sp := &storepurchase{
		id: "shared-token", source: sourceplay, productid: "pro_monthly",
		status: "active", expiresat: &expires, autorenew: true, raw: "{}",
	}

	const accounts = 16
	errs := make([]error, accounts)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range accounts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = c.recordpurchase(sp, hexuuid("ac", i), now)
		}()
	}
	close(start)
	wg.Wait()

	var holder string
	if err := c.db.QueryRow(`SELECT useruuid FROM purchases WHERE id = 'shared-token'`).Scan(&holder); err != nil {
		t.Fatalf("read holder: %v", err)
	}
	won := 0
	for i, err := range errs {
		user := hexuuid("ac", i)
		e := mustentitlement(t, c, user, now)
		switch {
		case err == nil:
			won++
			if user != holder {
				t.Errorf("%s was told it holds the purchase, which is bound to %s", user, holder)
			}
			if e.Plan != planpro {
				t.Errorf("the holder %s is not premium", user)
			}
		case errors.Is(err, erralreadybound):
			if e.Plan == planpro {
				t.Errorf("%s lost the race and is premium anyway", user)
			}
		default:
			t.Errorf("%s: %v", user, err)
		}
	}
	if won != 1 {
		t.Fatalf("%d accounts were bound to one purchase, want 1", won)
	}
}

func TestUnboundedGrantBeatsEverything(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	insertpurchase(t, c, "tok", aliceuuid, "active", now.Add(400*24*time.Hour))
	if err := c.grant(aliceuuid, nil, "beta tester", now); err != nil {
		t.Fatal(err)
	}
	e := mustentitlement(t, c, aliceuuid, now)
	if e.Plan != "pro" || e.Source != "grant" || e.ExpiresAt != nil {
		t.Fatalf("got %+v", e)
	}
}

func TestLaterExpiryWinsAndUngrantFallsBack(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	insertpurchase(t, c, "tok", aliceuuid, "cancelled", now.Add(10*24*time.Hour))
	far := now.Add(60 * 24 * time.Hour)
	if err := c.grant(aliceuuid, &far, "comp", now); err != nil {
		t.Fatal(err)
	}
	if e := mustentitlement(t, c, aliceuuid, now); e.Source != "grant" || *e.ExpiresAt != far.UnixMilli() {
		t.Fatalf("later grant should win: %+v", e)
	}

	// the case a single table could not survive: the grant must not have been
	// overwritten by the purchase, and revoking it must fall back to the purchase
	if err := c.ungrant(aliceuuid, now); err != nil {
		t.Fatal(err)
	}
	e := mustentitlement(t, c, aliceuuid, now)
	if e.Plan != "pro" || e.Source != "play" || e.Status != "cancelled" {
		t.Fatalf("after ungrant: %+v", e)
	}
}

func TestLockedPurchaseStatusesDoNotUnlock(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	insertpurchase(t, c, "tok", aliceuuid, "refunded", now.Add(20*24*time.Hour))
	if e := mustentitlement(t, c, aliceuuid, now); e.Plan != "free" || e.Status != "refunded" {
		t.Fatalf("refund unlocked: %+v", e)
	}
}

func TestLapseIsDecidedAtReadTime(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	soon := now.Add(time.Hour)
	if err := c.grant(aliceuuid, &soon, "", now); err != nil {
		t.Fatal(err)
	}
	if e := mustentitlement(t, c, aliceuuid, now); e.Plan != "pro" {
		t.Fatalf("before expiry: %+v", e)
	}
	// nothing recomputes in between; the read alone has to notice
	e := mustentitlement(t, c, aliceuuid, soon.Add(time.Minute))
	if e.Plan != "free" || e.Status != "expired" || e.ExpiresAt == nil || *e.ExpiresAt != soon.UnixMilli() {
		t.Fatalf("after expiry: %+v", e)
	}
}

func TestLapsedCandidatesKeepTheLastEndDate(t *testing.T) {
	c := newcentral(t)
	now := time.Now()
	insertpurchase(t, c, "old", aliceuuid, "expired", now.Add(-40*24*time.Hour))
	insertpurchase(t, c, "newer", aliceuuid, "expired", now.Add(-5*24*time.Hour))
	e := mustentitlement(t, c, aliceuuid, now)
	if e.Plan != "free" || e.ExpiresAt == nil || *e.ExpiresAt != now.Add(-5*24*time.Hour).UnixMilli() {
		t.Fatalf("got %+v", e)
	}
}

func TestRevokedClaimCannotBeClaimedAgain(t *testing.T) {
	c := newcentral(t)
	if _, err := c.db.Exec(
		`INSERT INTO profiles (uuid, shortuuid, firstname, lastname, publickey, createdat)
		 VALUES (?, ?, 'A', 'L', 'key', 1)`, aliceuuid, aliceshort); err != nil {
		t.Fatal(err)
	}
	openclaim(c, time.Now().Add(time.Hour))
	now := time.Now()
	if _, err := c.claimlaunch(aliceuuid, now); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := c.db.Exec(`UPDATE grants SET revokedat = ? WHERE useruuid = ?`, now.UnixMilli(), aliceuuid); err != nil {
		t.Fatal(err)
	}
	if err := c.recomputeentitlement(aliceuuid, now); err != nil {
		t.Fatal(err)
	}
	if e := mustentitlement(t, c, aliceuuid, now); e.Plan != "free" {
		t.Fatalf("revoked claim still pro: %+v", e)
	}
	if _, err := c.claimlaunch(aliceuuid, now); err != erralreadyclaimed {
		t.Fatalf("reclaim after revoke: %v", err)
	}
	if c.offerfor(aliceuuid, now) != nil {
		t.Fatal("offer shown after a revoked claim")
	}
}

func TestManualGrantDoesNotRevokeClaim(t *testing.T) {
	c := newcentral(t)
	if _, err := c.db.Exec(
		`INSERT INTO profiles (uuid, shortuuid, firstname, lastname, publickey, createdat)
		 VALUES (?, ?, 'A', 'L', 'key', 1)`, aliceuuid, aliceshort); err != nil {
		t.Fatal(err)
	}
	openclaim(c, time.Now().Add(time.Hour))
	now := time.Now()
	if _, err := c.claimlaunch(aliceuuid, now); err != nil {
		t.Fatal(err)
	}
	if err := c.grant(aliceuuid, nil, "", now); err != nil {
		t.Fatal(err)
	}
	if err := c.ungrant(aliceuuid, now); err != nil {
		t.Fatal(err)
	}
	if e := mustentitlement(t, c, aliceuuid, now); e.Plan != "pro" || e.Source != "launchclaim" {
		t.Fatalf("ungrant took the claim too: %+v", e)
	}
}
