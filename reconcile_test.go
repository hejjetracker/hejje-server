// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"testing"
	"time"
)

// the daily re-read, which is what a refund falls back on when its notification
// never arrives. a yearly plan is why these matter: without the pass, a refund
// nobody told the server about would leave premium on until the paid year ended.

func playsub(state, token string, expires time.Time, renews bool) map[string]any {
	return map[string]any{
		"subscriptionState":          state,
		"acknowledgementState":       "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED",
		"externalAccountIdentifiers": map[string]any{"obfuscatedExternalAccountId": token},
		"lineItems": []map[string]any{{
			"productId": "hejje.premium", "expiryTime": expires.UTC().Format(time.RFC3339),
			"offerDetails":     map[string]any{"basePlanId": "yearly", "offerId": "trial14"},
			"autoRenewingPlan": map[string]any{"autoRenewEnabled": renews},
		}},
	}
}

func linkplay(t *testing.T, tc *testclient, token string) {
	t.Helper()
	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceplay, "token": token,
	}); code != 200 {
		t.Fatalf("link: %d %v", code, resp)
	}
}

// as though the row had last been read [ago], which is what makes it due.
func lastread(t *testing.T, c *central, ago time.Duration) {
	t.Helper()
	if _, err := c.db.Exec(`UPDATE purchases SET updatedat = ?`, time.Now().Add(-ago).UnixMilli()); err != nil {
		t.Fatalf("age purchases: %v", err)
	}
}

func mustreconcile(t *testing.T, c *central) reconciled {
	t.Helper()
	r, err := c.reconcile(time.Now(), 0)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return r
}

func TestReconcileTakesPremiumBackAfterALostPlayRefund(t *testing.T) {
	tc, c, _, pf := withstores(t)
	now := time.Now()
	pf.subscription = playsub("SUBSCRIPTION_STATE_ACTIVE", tc.useruuid, now.Add(360*24*time.Hour), true)
	linkplay(t, tc, "tok-year")
	if e := mustentitlement(t, c, tc.useruuid, now); e.Plan != planpro {
		t.Fatalf("a paid year did not unlock: %+v", e)
	}

	// refunded and revoked. google ends it on the spot, and the message saying
	// so is the one that got lost.
	pf.subscription = playsub("SUBSCRIPTION_STATE_EXPIRED", tc.useruuid, now.Add(-time.Minute), false)
	lastread(t, c, 25*time.Hour)

	if r := mustreconcile(t, c); r != (reconciled{read: 1, changed: 1}) {
		t.Fatalf("pass: %+v", r)
	}
	if e := mustentitlement(t, c, tc.useruuid, now); e.Plan == planpro {
		t.Fatalf("still premium after a refund: %+v", e)
	}
	// finished, so there is nothing left to ask about
	lastread(t, c, 25*time.Hour)
	if r := mustreconcile(t, c); r.read != 0 {
		t.Fatalf("an ended purchase was read again: %+v", r)
	}
}

func TestReconcileTakesPremiumBackAfterALostAppleRefund(t *testing.T) {
	tc, c, af, _ := withstores(t)
	now := time.Now()
	txn := af.transaction(now.Add(360*24*time.Hour).UnixMilli(), "")
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)
	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": af.sign(t, txn),
	}); code != 200 {
		t.Fatalf("link: %d %v", code, resp)
	}

	refunded := af.transaction(now.Add(360*24*time.Hour).UnixMilli(), "")
	refunded["revocationDate"] = now.UnixMilli()
	af.body = af.subscriptionbody(t, refunded, applestatusrevoked, 0)
	lastread(t, c, 25*time.Hour)

	if r := mustreconcile(t, c); r != (reconciled{read: 1, changed: 1}) {
		t.Fatalf("pass: %+v", r)
	}
	if e := mustentitlement(t, c, tc.useruuid, now); e.Plan == planpro || e.Status != "refunded" {
		t.Fatalf("after an apple refund: %+v", e)
	}
}

// the trial's end is the first expiry a yearly buyer has, and the renewal that
// follows it is the message that must not cost them the year they then paid for.
func TestReconcileCarriesATrialIntoItsPaidYear(t *testing.T) {
	tc, c, _, pf := withstores(t)
	now := time.Now()
	pf.subscription = playsub("SUBSCRIPTION_STATE_ACTIVE", tc.useruuid, now.Add(time.Hour), true)
	linkplay(t, tc, "tok-trial")

	paid := now.Add(365 * 24 * time.Hour)
	pf.subscription = playsub("SUBSCRIPTION_STATE_ACTIVE", tc.useruuid, paid, true)
	lastread(t, c, 25*time.Hour)
	mustreconcile(t, c)

	later := now.Add(48 * time.Hour)
	if e := mustentitlement(t, c, tc.useruuid, later); e.Plan != planpro {
		t.Fatalf("premium ended with the trial: %+v", e)
	}
}

func TestReconcileReadsOnlyWhatIsDue(t *testing.T) {
	c := newcentral(t)
	pf := newplayfixture(t)
	c.play = pf.store
	now := time.Now()
	pf.subscription = playsub("SUBSCRIPTION_STATE_ACTIVE", "", now.Add(time.Hour), true)

	insertpurchase(t, c, "ended", prouuid, "expired", now.Add(-time.Hour))
	insertpurchase(t, c, "refunded", prouuid, "refunded", now.Add(time.Hour))
	insertpurchase(t, c, "abandoned", prouuid, "onhold", now.Add(-100*24*time.Hour))
	insertpurchase(t, c, "deleted", otheruuid, "active", now.Add(time.Hour))
	if _, err := c.db.Exec(`UPDATE purchases SET useruuid = NULL WHERE id = 'deleted'`); err != nil {
		t.Fatal(err)
	}
	lastread(t, c, 25*time.Hour)
	// read an hour ago by a notification
	insertpurchase(t, c, "fresh", prouuid, "active", now.Add(time.Hour))
	if r := mustreconcile(t, c); r.read != 0 {
		t.Fatalf("read %d purchases, none was due", r.read)
	}

	for _, status := range []string{"active", "cancelled", "grace", "paused", "onhold"} {
		insertpurchase(t, c, "due-"+status, prouuid, status, now.Add(time.Hour))
	}
	if _, err := c.db.Exec(`UPDATE purchases SET updatedat = ? WHERE id LIKE 'due-%'`,
		now.Add(-25*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if r := mustreconcile(t, c); r.read != 5 {
		t.Fatalf("read %d purchases, want every unfinished one", r.read)
	}
}

func TestReconcileCarriesOnPastAStoreThatIsDown(t *testing.T) {
	tc, c, af, pf := withstores(t)
	now := time.Now()
	pf.subscription = playsub("SUBSCRIPTION_STATE_ACTIVE", tc.useruuid, now.Add(time.Hour), true)
	linkplay(t, tc, "tok-1")
	txn := af.transaction(now.Add(time.Hour).UnixMilli(), "")
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)
	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": af.sign(t, txn),
	}); code != 200 {
		t.Fatalf("link: %d %v", code, resp)
	}
	lastread(t, c, 25*time.Hour)
	// google first, so its failure is ahead of apple's read
	if _, err := c.db.Exec(`UPDATE purchases SET updatedat = updatedat - 1000 WHERE source = 'play'`); err != nil {
		t.Fatal(err)
	}

	pf.substatus = http.StatusInternalServerError
	if r := mustreconcile(t, c); r != (reconciled{read: 2, failed: 1}) {
		t.Fatalf("pass: %+v", r)
	}
	// an outage says nothing about whether somebody paid, so nothing changed,
	// and the purchase it could not read is still due
	if e := mustentitlement(t, c, tc.useruuid, now); e.Plan != planpro {
		t.Fatalf("an outage took premium away: %+v", e)
	}
	pf.substatus = http.StatusOK
	if r := mustreconcile(t, c); r != (reconciled{read: 1}) {
		t.Fatalf("retry: %+v", r)
	}
}

func TestReconcileSkipsAStoreThatIsNotConfigured(t *testing.T) {
	c := newcentral(t)
	insertpurchase(t, c, "tok-1", prouuid, "active", time.Now().Add(time.Hour))
	lastread(t, c, 25*time.Hour)
	if r := mustreconcile(t, c); r != (reconciled{}) {
		t.Fatalf("pass with no store configured: %+v", r)
	}
}
