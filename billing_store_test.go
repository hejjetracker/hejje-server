// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// the signed-request helper takes raw bytes; every billing body here is json.
func dojson(tc *testclient, method, path string, body any) (int, map[string]any) {
	tc.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		tc.t.Fatalf("marshal %s: %v", path, err)
	}
	return tc.do(method, path, raw)
}

func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// a useruuid of the shape the real clients derive: 64 hex characters. the
// apple account-token lookup is a prefix match on exactly that, so the
// UUID-shaped uuids the older tests use cannot exercise it.
const (
	prouuid   = "a1b2c3d4e5f6071829304a5b6c7d8e9f00112233445566778899aabbccddeeff"
	prodevice = "d1d1d1d1-1111-2222-3333-444444444444"
	otheruuid = "ffeeddccbbaa99887766554433221100f9e8d7c6b5a4039281706f5e4d3c2b1a"
	otherdev  = "d2d2d2d2-1111-2222-3333-444444444444"
)

// ─── linking ────────────────────────────────────────────────────────────────

// wires a fixture pair onto a running server and hands back the clients.
func withstores(t *testing.T) (*testclient, *central, *applefixture, *playfixture) {
	t.Helper()
	base, c := newservercentral(t)
	tc := bootstrapuser(t, base, prouuid, "hejjepro01", prodevice)
	af, pf := newapplefixture(t), newplayfixture(t)
	c.apple, c.play = af.store, pf.store
	return tc, c, af, pf
}

func (f *applefixture) subscriptionbody(t *testing.T, txn map[string]any, status int, autorenew int) func() any {
	t.Helper()
	return func() any {
		return applesubstatus{
			Environment: "Production", BundleID: "app.hejje.ios",
			Data: []applesubgroup{{LastTransactions: []applelasttransaction{{
				OriginalTransactionID: "10000001", Status: status,
				SignedTransactionInfo: f.sign(t, txn),
				SignedRenewalInfo:     f.sign(t, map[string]any{"autoRenewStatus": autorenew}),
			}}}},
		}
	}
}

func TestLinkBindsAnAppStorePurchaseAndUnlocksPro(t *testing.T) {
	tc, c, af, _ := withstores(t)
	expires := time.Now().Add(30 * 24 * time.Hour).UnixMilli()
	txn := af.transaction(expires, "")
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)

	code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": af.sign(t, txn),
	})
	if code != 200 {
		t.Fatalf("link: %d %v", code, resp)
	}
	e := resp["entitlement"].(map[string]any)
	if e["plan"] != "pro" || e["status"] != "active" || e["source"] != sourceappstore {
		t.Fatalf("entitlement after link: %v", e)
	}

	// and it must ride on the routine sync path, not only the explicit read
	code, resp = tc.do("GET", "/v1/sync/status", nil)
	if code != 200 || resp["entitlement"].(map[string]any)["plan"] != "pro" {
		t.Fatalf("status after link: %d %v", code, resp)
	}

	var count int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM purchases WHERE source = ? AND id = ?`,
		sourceappstore, "10000001").Scan(&count); err != nil || count != 1 {
		t.Fatalf("purchases rows: %d (%v)", count, err)
	}
}

// restore runs link on every launch, so re-linking the same purchase to the
// same account has to be an ordinary 200 rather than a conflict.
func TestLinkIsIdempotentForTheSameAccount(t *testing.T) {
	tc, c, af, _ := withstores(t)
	txn := af.transaction(time.Now().Add(720*time.Hour).UnixMilli(), "")
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)
	jws := af.sign(t, txn)

	for i := range 3 {
		if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
			"source": sourceappstore, "jws": jws,
		}); code != 200 {
			t.Fatalf("link %d: %d %v", i, code, resp)
		}
	}
	var count int
	c.db.QueryRow(`SELECT COUNT(*) FROM purchases`).Scan(&count)
	if count != 1 {
		t.Fatalf("relinking made %d rows, want 1", count)
	}
}

// one subscription belongs to one hejje account, permanently. this is the
// refusal the whole key-derived identity design depends on: without it a store
// purchase would be a side door around account recovery.
func TestLinkRefusesAPurchaseBoundToAnotherAccount(t *testing.T) {
	alice, c, af, _ := withstores(t)
	txn := af.transaction(time.Now().Add(720*time.Hour).UnixMilli(), "")
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)
	jws := af.sign(t, txn)

	if code, resp := dojson(alice, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": jws,
	}); code != 200 {
		t.Fatalf("alice link: %d %v", code, resp)
	}

	bob := bootstrapuser(t, alice.base, otheruuid, "hejjepro02", otherdev)

	code, resp := dojson(bob, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": jws,
	})
	if code != 409 || resp["error"] != "alreadybound" {
		t.Fatalf("bob link: %d %v, want 409 alreadybound", code, resp)
	}
	// and bob must not have been given anything
	code, resp = bob.do("GET", "/v1/billing/entitlement", nil)
	if code != 200 || resp["entitlement"].(map[string]any)["plan"] != "free" {
		t.Fatalf("bob entitlement: %d %v", code, resp)
	}
	var owner string
	c.db.QueryRow(`SELECT useruuid FROM purchases WHERE id = ?`, "10000001").Scan(&owner)
	if owner != alice.useruuid {
		t.Fatalf("owner moved to %s", owner)
	}
}

func TestLinkRejectsAForgedPurchase(t *testing.T) {
	tc, _, af, _ := withstores(t)
	other := newapplefixture(t)
	txn := af.transaction(time.Now().Add(720*time.Hour).UnixMilli(), "")

	code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": other.sign(t, txn),
	})
	if code != 400 || resp["error"] != "badpurchase" {
		t.Fatalf("forged link: %d %v, want 400 badpurchase", code, resp)
	}
}

func TestLinkRejectsAnUnknownSource(t *testing.T) {
	tc, _, _, _ := withstores(t)
	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": "stripe", "token": "x",
	}); code != 400 || resp["error"] != "badsource" {
		t.Fatalf("link: %d %v, want 400 badsource", code, resp)
	}
}

// a deployment with no store credentials must still run: every other endpoint
// works and the client falls back to free.
func TestLinkIs503WithoutCredentials(t *testing.T) {
	tc, c := bootstrapped(t)
	c.apple, c.play = nil, nil
	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": "x.y.z",
	}); code != 503 || resp["error"] != "billingdisabled" {
		t.Fatalf("link: %d %v, want 503 billingdisabled", code, resp)
	}
	// the entitlement read is the part that needs no credentials, and must
	// keep answering
	if code, resp := tc.do("GET", "/v1/billing/entitlement", nil); code != 200 {
		t.Fatalf("entitlement: %d %v", code, resp)
	}
}

func TestLinkBindsAPlayPurchaseAndAcknowledges(t *testing.T) {
	tc, _, _, pf := withstores(t)
	pf.subscription = map[string]any{
		"subscriptionState":    "SUBSCRIPTION_STATE_ACTIVE",
		"acknowledgementState": "ACKNOWLEDGEMENT_STATE_PENDING",
		"lineItems": []map[string]any{{
			"productId":        "app.hejje.pro.monthly",
			"expiryTime":       time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339),
			"autoRenewingPlan": map[string]any{"autoRenewEnabled": true},
		}},
	}
	code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceplay, "token": "play-token-1",
	})
	if code != 200 {
		t.Fatalf("link: %d %v", code, resp)
	}
	if resp["entitlement"].(map[string]any)["plan"] != "pro" {
		t.Fatalf("entitlement: %v", resp["entitlement"])
	}
	// acknowledged, and only after the row existed
	if len(pf.acked) != 1 {
		t.Fatalf("acknowledged %d times, want 1", len(pf.acked))
	}
}

// google auto-refunds an unacknowledged purchase after three days, so an
// acknowledgement that fails must not lose the binding with it.
func TestPlayBindingSurvivesAFailedAcknowledge(t *testing.T) {
	tc, c, _, pf := withstores(t)
	pf.subscription = map[string]any{
		"subscriptionState":    "SUBSCRIPTION_STATE_ACTIVE",
		"acknowledgementState": "ACKNOWLEDGEMENT_STATE_PENDING",
		"lineItems": []map[string]any{{
			"productId":  "app.hejje.pro.monthly",
			"expiryTime": time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339),
		}},
	}
	// no product id reaches acknowledge, so it fails
	pf.subscription["lineItems"].([]map[string]any)[0]["productId"] = ""

	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceplay, "token": "play-token-2",
	}); code != 200 {
		t.Fatalf("link: %d %v", code, resp)
	}
	var status string
	if err := c.db.QueryRow(`SELECT status FROM purchases WHERE id = ?`, "play-token-2").
		Scan(&status); err != nil || status != "active" {
		t.Fatalf("purchase after a failed acknowledge: %q (%v)", status, err)
	}
}

// the stamp decides who may bind a purchase, even one nobody has bound yet.
// restore answers per store account, so a second hejje account on the same
// google account would otherwise post the first one's purchase and keep it.
func TestLinkRefusesAPlayPurchaseStampedForAnotherAccount(t *testing.T) {
	tc, c, _, pf := withstores(t)
	pf.subscription = map[string]any{
		"subscriptionState":    "SUBSCRIPTION_STATE_ACTIVE",
		"acknowledgementState": "ACKNOWLEDGEMENT_STATE_PENDING",
		// otheruuid has no profile on this server. the answer must not
		// depend on that, or link would say which accounts exist.
		"externalAccountIdentifiers": map[string]any{"obfuscatedExternalAccountId": otheruuid},
		"lineItems": []map[string]any{{
			"productId":  "app.hejje.pro.monthly",
			"expiryTime": time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339),
		}},
	}
	code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceplay, "token": "play-token-stamped",
	})
	if code != 409 || resp["error"] != "alreadybound" {
		t.Fatalf("link: %d %v, want 409 alreadybound", code, resp)
	}
	var rows int
	c.db.QueryRow(`SELECT COUNT(*) FROM purchases WHERE id = ?`, "play-token-stamped").Scan(&rows)
	if rows != 0 || len(pf.acked) != 0 {
		t.Fatalf("a refused link left %d rows and %d acknowledgements", rows, len(pf.acked))
	}

	// the same purchase stamped for the caller binds, in either case
	pf.subscription["externalAccountIdentifiers"] = map[string]any{
		"obfuscatedExternalAccountId": strings.ToUpper(tc.useruuid),
	}
	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceplay, "token": "play-token-stamped",
	}); code != 200 {
		t.Fatalf("link stamped for the caller: %d %v", code, resp)
	}
}

func TestLinkRefusesAnAppStorePurchaseStampedForAnotherAccount(t *testing.T) {
	tc, _, af, _ := withstores(t)
	txn := af.transaction(time.Now().Add(720*time.Hour).UnixMilli(), appleaccounttoken(otheruuid))
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)
	code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": af.sign(t, txn),
	})
	if code != 409 || resp["error"] != "alreadybound" {
		t.Fatalf("link: %d %v, want 409 alreadybound", code, resp)
	}
}

// ─── webhooks ───────────────────────────────────────────────────────────────

// playpush delivers one authenticated subscription notification for [token].
func playpush(t *testing.T, tc *testclient, pf *playfixture, token string) (int, map[string]any) {
	t.Helper()
	notification, _ := json.Marshal(map[string]any{
		"version": "1.0", "packageName": "app.hejje",
		"subscriptionNotification": map[string]any{
			"notificationType": 4, "purchaseToken": token, "subscriptionId": "app.hejje.pro.monthly",
		},
	})
	envelope := map[string]any{"message": map[string]any{"data": b64std(notification), "messageId": "1"}}
	return postnotify(t, tc.base, "/v1/billing/play/notify", envelope,
		map[string]string{"Authorization": "Bearer " + pf.idtoken(t, pf.goodclaims())})
}

// a slow payment method reports the subscription as pending until it clears.
// link runs while it is pending, so the acknowledgement has to come from the
// notification that says it cleared, or google refunds it on day three.
func TestPlayWebhookAcknowledgesAPurchaseThatClearedAfterLink(t *testing.T) {
	tc, _, _, pf := withstores(t)
	pf.subscription = map[string]any{
		"subscriptionState":          "SUBSCRIPTION_STATE_PENDING",
		"acknowledgementState":       "ACKNOWLEDGEMENT_STATE_PENDING",
		"externalAccountIdentifiers": map[string]any{"obfuscatedExternalAccountId": tc.useruuid},
		"lineItems": []map[string]any{{
			"productId":  "app.hejje.pro.monthly",
			"expiryTime": time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339),
		}},
	}
	code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceplay, "token": "play-token-slow",
	})
	if code != 200 || resp["entitlement"].(map[string]any)["plan"] != "free" {
		t.Fatalf("link while pending: %d %v, want 200 and free", code, resp)
	}
	if len(pf.acked) != 0 {
		t.Fatalf("acknowledged a purchase that had not been paid for")
	}

	pf.subscription["subscriptionState"] = "SUBSCRIPTION_STATE_ACTIVE"
	if code, resp := playpush(t, tc, pf, "play-token-slow"); code != 200 {
		t.Fatalf("push: %d %v", code, resp)
	}
	if len(pf.acked) != 1 {
		t.Fatalf("acknowledged %d times after the payment cleared, want 1", len(pf.acked))
	}
	if code, resp := tc.do("GET", "/v1/billing/entitlement", nil); code != 200 ||
		resp["entitlement"].(map[string]any)["plan"] != "pro" {
		t.Fatalf("entitlement: %d %v", code, resp)
	}

	// and a redelivery, now that google has it, acknowledges nothing again
	pf.subscription["acknowledgementState"] = "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED"
	playpush(t, tc, pf, "play-token-slow")
	if len(pf.acked) != 1 {
		t.Fatalf("acknowledged %d times, want still 1", len(pf.acked))
	}
}

// acknowledging promises the entitlement exists; with no account to hold it,
// there is nothing yet to promise.
func TestPlayWebhookLeavesAnUnboundPurchaseUnacknowledged(t *testing.T) {
	tc, _, _, pf := withstores(t)
	pf.subscription = map[string]any{
		"subscriptionState":    "SUBSCRIPTION_STATE_ACTIVE",
		"acknowledgementState": "ACKNOWLEDGEMENT_STATE_PENDING",
		"lineItems": []map[string]any{{
			"productId":  "app.hejje.pro.monthly",
			"expiryTime": time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339),
		}},
	}
	if code, resp := playpush(t, tc, pf, "play-token-nobody"); code != 200 {
		t.Fatalf("push: %d %v", code, resp)
	}
	if len(pf.acked) != 0 {
		t.Fatalf("acknowledged a purchase bound to nobody")
	}
}

// a failed acknowledgement on the webhook path answers 5xx, so pub/sub
// redelivers and the retry acknowledges. logging it would drop the one retry
// queue this path has.
func TestPlayWebhookRetriesAFailedAcknowledge(t *testing.T) {
	tc, _, _, pf := withstores(t)
	pf.subscription = map[string]any{
		"subscriptionState":          "SUBSCRIPTION_STATE_ACTIVE",
		"acknowledgementState":       "ACKNOWLEDGEMENT_STATE_PENDING",
		"externalAccountIdentifiers": map[string]any{"obfuscatedExternalAccountId": tc.useruuid},
		// no product id reaches acknowledge, so it fails
		"lineItems": []map[string]any{{
			"productId":  "",
			"expiryTime": time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339),
		}},
	}
	if code, _ := playpush(t, tc, pf, "play-token-retry"); code/100 != 5 {
		t.Fatalf("push with a failing acknowledge answered %d, want 5xx", code)
	}
}

func applenotification(t *testing.T, f *applefixture, kind string, txn map[string]any) string {
	t.Helper()
	return f.sign(t, map[string]any{
		"notificationType": kind, "subtype": "", "version": "2.0",
		"data": map[string]any{
			"bundleId": "app.hejje.ios", "environment": "Production",
			"signedTransactionInfo": f.sign(t, txn),
		},
	})
}

func postnotify(t *testing.T, base, path string, body any, header map[string]string) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", base+path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// an unverifiable notification must be dropped before any database read.
func TestAppleWebhookRejectsAForeignSignature(t *testing.T) {
	tc, _, af, _ := withstores(t)
	other := newapplefixture(t)
	txn := af.transaction(time.Now().Add(720*time.Hour).UnixMilli(), "")

	code, resp := postnotify(t, tc.base, "/v1/billing/apple/notify", map[string]any{
		"signedPayload": applenotification(t, other, "DID_RENEW", txn),
	}, nil)
	if code != 401 || resp["error"] != "badsignature" {
		t.Fatalf("foreign notification: %d %v, want 401", code, resp)
	}
}

// the processing rule: a notification is a wake-up, state is re-fetched. so a
// duplicate, and one arriving late and out of order, both land on the same
// correct answer with no dedup table.
func TestAppleWebhookIsIdempotentAndOrderIndependent(t *testing.T) {
	tc, c, af, _ := withstores(t)
	expires := time.Now().Add(720 * time.Hour).UnixMilli()

	// the account stamps itself into the purchase, which is what lets a
	// notification bind it even though link never ran
	token := appleaccounttoken(tc.useruuid)
	txn := af.transaction(expires, token)
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)

	payload := applenotification(t, af, "SUBSCRIBED", txn)
	for i := range 3 {
		if code, resp := postnotify(t, tc.base, "/v1/billing/apple/notify",
			map[string]any{"signedPayload": payload}, nil); code != 200 {
			t.Fatalf("notification %d: %d %v", i, code, resp)
		}
	}

	// bound from the stamp alone, exactly once
	var count int
	var owner string
	c.db.QueryRow(`SELECT COUNT(*) FROM purchases`).Scan(&count)
	c.db.QueryRow(`SELECT useruuid FROM purchases WHERE id = ?`, "10000001").Scan(&owner)
	if count != 1 || owner != tc.useruuid {
		t.Fatalf("after three deliveries: %d rows, owner %q want %q", count, owner, tc.useruuid)
	}
	if code, resp := tc.do("GET", "/v1/billing/entitlement", nil); code != 200 ||
		resp["entitlement"].(map[string]any)["plan"] != "pro" {
		t.Fatalf("entitlement: %d %v", code, resp)
	}

	// now an old DID_RENEW arrives after the subscription has actually
	// expired. the handler re-reads rather than applying the notification, so
	// the stale one cannot resurrect pro.
	af.body = af.subscriptionbody(t, af.transaction(time.Now().Add(-time.Hour).UnixMilli(), token),
		applestatusexpired, 0)
	if code, resp := postnotify(t, tc.base, "/v1/billing/apple/notify",
		map[string]any{"signedPayload": payload}, nil); code != 200 {
		t.Fatalf("late notification: %d %v", code, resp)
	}
	code, resp := tc.do("GET", "/v1/billing/entitlement", nil)
	if code != 200 || resp["entitlement"].(map[string]any)["plan"] != "free" {
		t.Fatalf("a stale notification kept pro alive: %d %v", code, resp)
	}
}

// apple's console sends this to prove the endpoint works; there is no
// transaction behind it.
func TestAppleWebhookAnswersTheTestNotification(t *testing.T) {
	tc, _, af, _ := withstores(t)
	payload := af.sign(t, map[string]any{
		"notificationType": "TEST", "version": "2.0", "data": map[string]any{},
	})
	if code, resp := postnotify(t, tc.base, "/v1/billing/apple/notify",
		map[string]any{"signedPayload": payload}, nil); code != 200 {
		t.Fatalf("test notification: %d %v", code, resp)
	}
}

func TestPlayWebhookRejectsAnUnauthenticatedPush(t *testing.T) {
	tc, _, _, pf := withstores(t)
	envelope := map[string]any{"message": map[string]any{"data": "e30="}}
	if code, resp := postnotify(t, tc.base, "/v1/billing/play/notify", envelope, nil); code != 401 {
		t.Fatalf("unauthenticated push: %d %v, want 401", code, resp)
	}
	_ = pf
}

func TestPlayWebhookRefreshesFromTheStore(t *testing.T) {
	tc, c, _, pf := withstores(t)
	// the account stamps itself into the purchase at purchase time
	pf.subscription = map[string]any{
		"subscriptionState":          "SUBSCRIPTION_STATE_ACTIVE",
		"acknowledgementState":       "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED",
		"externalAccountIdentifiers": map[string]any{"obfuscatedExternalAccountId": tc.useruuid},
		"lineItems": []map[string]any{{
			"productId":        "app.hejje.pro.monthly",
			"expiryTime":       time.Now().Add(720 * time.Hour).UTC().Format(time.RFC3339),
			"autoRenewingPlan": map[string]any{"autoRenewEnabled": true},
		}},
	}
	notification, _ := json.Marshal(map[string]any{
		"version": "1.0", "packageName": "app.hejje",
		"subscriptionNotification": map[string]any{
			"notificationType": 4, "purchaseToken": "play-token-9", "subscriptionId": "app.hejje.pro.monthly",
		},
	})
	envelope := map[string]any{"message": map[string]any{
		"data": b64std(notification), "messageId": "1",
	}}
	code, resp := postnotify(t, tc.base, "/v1/billing/play/notify", envelope,
		map[string]string{"Authorization": "Bearer " + pf.idtoken(t, pf.goodclaims())})
	if code != 200 {
		t.Fatalf("play push: %d %v", code, resp)
	}
	var owner string
	if err := c.db.QueryRow(`SELECT useruuid FROM purchases WHERE id = ?`, "play-token-9").
		Scan(&owner); err != nil || owner != tc.useruuid {
		t.Fatalf("play purchase bound to %q want %q (%v)", owner, tc.useruuid, err)
	}
	if code, resp := tc.do("GET", "/v1/billing/entitlement", nil); code != 200 ||
		resp["entitlement"].(map[string]any)["plan"] != "pro" {
		t.Fatalf("entitlement: %d %v", code, resp)
	}
}

// ─── the entitlement a purchase produces ────────────────────────────────────

// a grant and a purchase together: recompute takes whichever runs later, so a
// claimant who subscribes in month two simply has pro, and cancelling does not
// lose the claim's remaining weeks.
func TestPurchaseAndClaimTakeTheLaterExpiry(t *testing.T) {
	tc, c, af, _ := withstores(t)
	now := time.Now()
	if err := c.grant(tc.useruuid, ptr(now.Add(30*24*time.Hour)), "tester", now); err != nil {
		t.Fatalf("grant: %v", err)
	}
	// a purchase running out sooner than the grant must not shorten pro
	txn := af.transaction(now.Add(24*time.Hour).UnixMilli(), "")
	af.body = af.subscriptionbody(t, txn, applestatusactive, 1)
	if code, resp := dojson(tc, "POST", "/v1/billing/link", map[string]any{
		"source": sourceappstore, "jws": af.sign(t, txn),
	}); code != 200 {
		t.Fatalf("link: %d %v", code, resp)
	}
	e, err := c.entitlementfor(tc.useruuid, now)
	if err != nil {
		t.Fatalf("entitlementfor: %v", err)
	}
	if e.Plan != planpro || e.Source != "grant" {
		t.Fatalf("entitlement: %+v, want the grant's later expiry to win", e)
	}
}

func ptr[T any](v T) *T { return &v }
