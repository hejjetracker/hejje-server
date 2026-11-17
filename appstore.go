// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// the app store half of hejje pro: verifying what apple signs, and asking the
// app store server api what a subscription's state actually is. see BILLING.md.
//
// two rules shape this file. the signature is the authentication — nothing
// apple sends carries hejje credentials, so a payload that does not verify
// against the pinned root never reaches the database. and a notification is
// only a wake-up: its contents are never trusted, the originalTransactionId is
// pulled out and current state is re-fetched from the api. that is what makes
// duplicate and out-of-order delivery harmless without a dedup table.

// apple root ca - g3 signs the chain on every JWS apple produces. pinned in
// the binary rather than trusted from the host: the system pool would let any
// public ca mint a leaf that satisfies this check. the certificate is apple's
// own, as published at https://www.apple.com/certificateauthority/.
//
//go:embed appledata/AppleRootCA-G3.pem
var applerootpem []byte

const (
	appleprodapi    = "https://api.storekit.itunes.apple.com"
	applesandboxapi = "https://api.storekit-sandbox.itunes.apple.com"

	// the app store server api's fixed audience, per apple's spec.
	appleaudience = "appstoreconnect-v1"
)

type applestore struct {
	keyid    string
	issuerid string
	bundleid string
	key      *ecdsa.PrivateKey
	// which api host to try first. the other is still tried on a 404, so a
	// sandbox purchase reaching the production server is resolved rather than
	// dropped — which is exactly what a testflight build produces.
	primary  string
	fallback string
	roots    *x509.CertPool
	client   *http.Client
}

// missingenv returns the names in have whose value is empty, sorted, so a
// "not configured" log line can say which variables are actually missing
// rather than that one of them is.
func missingenv(have map[string]string) []string {
	var missing []string
	for name, value := range have {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

// applefromenv builds the app store client, or nil when it is not configured.
// nil means every apple billing path answers 503 and everything else keeps
// working, which is what a local dev run and every test wants. mirrors
// r2fromenv.
func applefromenv(client *http.Client) *applestore {
	path := os.Getenv("HEJJE_APPLE_KEY")
	keyid := os.Getenv("HEJJE_APPLE_KEY_ID")
	issuerid := os.Getenv("HEJJE_APPLE_ISSUER_ID")
	bundleid := os.Getenv("HEJJE_APPLE_BUNDLE_ID")
	// named rather than counted. deploy/apple.conf.example has always promised
	// the log says which one is missing, and it did not: four variables are
	// required together and the old guard reported only that one of them was
	// not set, which is the least useful half of the answer at the moment
	// somebody is reading journalctl to find out why /v1/billing/link answers
	// 503.
	if missing := missingenv(map[string]string{
		"HEJJE_APPLE_KEY":       path,
		"HEJJE_APPLE_KEY_ID":    keyid,
		"HEJJE_APPLE_ISSUER_ID": issuerid,
		"HEJJE_APPLE_BUNDLE_ID": bundleid,
	}); len(missing) > 0 {
		log.Printf("appstore: not configured, unset: %s", strings.Join(missing, " "))
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("appstore: cannot read HEJJE_APPLE_KEY %q: %v", path, err)
		return nil
	}
	key, err := parseec(raw)
	if err != nil {
		log.Printf("appstore: bad in-app purchase key in %q: %v", path, err)
		return nil
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(applerootpem) {
		log.Printf("appstore: embedded apple root ca is unusable")
		return nil
	}
	s := &applestore{
		keyid: keyid, issuerid: issuerid, bundleid: bundleid,
		key: key, roots: roots, client: client,
		primary: appleprodapi, fallback: applesandboxapi,
	}
	if strings.EqualFold(os.Getenv("HEJJE_APPLE_ENV"), "sandbox") {
		s.primary, s.fallback = applesandboxapi, appleprodapi
	}
	return s
}

// parseec reads the .p8 apple hands out for an in-app purchase key.
func parseec(pemtext []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemtext)
	if block == nil {
		return nil, errors.New("not pem")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	eckey, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ec key")
	}
	return eckey, nil
}

// ─── verifying what apple signed ────────────────────────────────────────────

var errbadjws = errors.New("badjws")

// verifyjws checks one of apple's signed payloads and returns its body.
//
// the order matters and is the whole security property: the x5c chain is
// verified to the pinned root *before* the payload is parsed, so a forged or
// tampered body is never unmarshalled, let alone acted on.
func (s *applestore) verifyjws(token string, now time.Time) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errbadjws
	}
	headerjson, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errbadjws
	}
	var header struct {
		Alg string   `json:"alg"`
		X5c []string `json:"x5c"`
	}
	if err := json.Unmarshal(headerjson, &header); err != nil {
		return nil, errbadjws
	}
	// ES256 only. accepting "none", or any algorithm named by the very token
	// being checked, is the classic JWT forgery and there is no reason to
	// allow a second algorithm here: apple signs these one way.
	if header.Alg != "ES256" || len(header.X5c) < 2 {
		return nil, errbadjws
	}

	certs := make([]*x509.Certificate, 0, len(header.X5c))
	for _, encoded := range header.X5c {
		der, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, errbadjws
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errbadjws
		}
		certs = append(certs, cert)
	}

	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	leaf := certs[0]
	// ExtKeyUsageAny because these leaves are not tls certificates and carry
	// apple's own purpose oids, checked below. CurrentTime is passed rather
	// than defaulted so a test can pin the clock.
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         s.roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil || !applemarked(chains) {
		return nil, errbadjws
	}

	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errbadjws
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errbadjws
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	sv := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, sv) {
		return nil, errbadjws
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errbadjws
	}
	return payload, nil
}

// apple's markers on the two certificates under the root: one on a leaf it
// issued for signing app store data, one on the intermediate that issues those.
//
// a chain reaching the pinned root is not enough on its own. Apple Root CA - G3
// stands behind more than receipt signing, including intermediates that issue
// certificates to developers, so a chain to the root says only that apple
// issued the leaf to somebody. the markers say what for. apple's own verifier
// (SignedDataVerifier in app-store-server-library) refuses a chain without
// both, on the verified chain rather than the x5c as sent, and so does this.
var (
	appleleafoid         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	appleintermediateoid = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
)

// whether one of the verified chains carries both markers, leaf first.
func applemarked(chains [][]*x509.Certificate) bool {
	for _, chain := range chains {
		if len(chain) >= 3 && hasextension(chain[0], appleleafoid) &&
			hasextension(chain[1], appleintermediateoid) {
			return true
		}
	}
	return false
}

func hasextension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			return true
		}
	}
	return false
}

// the fields of a JWSTransactionDecodedPayload this server reads. dates are
// unix milliseconds, which is what purchases.expiresat stores.
type appletransaction struct {
	TransactionID         string `json:"transactionId"`
	OriginalTransactionID string `json:"originalTransactionId"`
	BundleID              string `json:"bundleId"`
	ProductID             string `json:"productId"`
	ExpiresDate           int64  `json:"expiresDate"`
	RevocationDate        int64  `json:"revocationDate"`
	AppAccountToken       string `json:"appAccountToken"`
	Environment           string `json:"environment"`
}

// the fields of a JWSRenewalInfoDecodedPayload this server reads.
type applerenewal struct {
	AutoRenewStatus        int   `json:"autoRenewStatus"`
	GracePeriodExpiresDate int64 `json:"gracePeriodExpiresDate"`
	IsInBillingRetryPeriod bool  `json:"isInBillingRetryPeriod"`
}

// verifytransaction checks a JWSTransaction and confirms it is ours. the
// bundle id check is not decoration: without it a validly signed transaction
// from any other app on the store would verify here.
func (s *applestore) verifytransaction(token string, now time.Time) (*appletransaction, error) {
	payload, err := s.verifyjws(token, now)
	if err != nil {
		return nil, err
	}
	var t appletransaction
	if err := json.Unmarshal(payload, &t); err != nil {
		return nil, errbadjws
	}
	if t.BundleID != s.bundleid || t.OriginalTransactionID == "" {
		return nil, errbadjws
	}
	return &t, nil
}

// ─── the app store server api ───────────────────────────────────────────────

// apiassertion builds the ES256 JWT the server api authenticates with.
func (s *applestore) apiassertion(now time.Time) (string, error) {
	header, err := json.Marshal(map[string]any{
		"alg": "ES256", "kid": s.keyid, "typ": "JWT",
	})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": s.issuerid,
		"iat": now.Unix(),
		// apple rejects anything over an hour out.
		"exp": now.Add(30 * time.Minute).Unix(),
		"aud": appleaudience,
		"bid": s.bundleid,
	})
	if err != nil {
		return "", err
	}
	signing := b64url(header) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signing))
	r, sv, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", err
	}
	// JWS wants the raw fixed-width pair, not the asn.1 sequence Sign returns
	// through SignASN1. a short big.Int must be left-padded or the signature
	// silently fails to verify against a correct key.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return signing + "." + b64url(sig), nil
}

// the shape of GET /inApps/v1/subscriptions/{originalTransactionId}.
type applesubstatus struct {
	Environment string          `json:"environment"`
	BundleID    string          `json:"bundleId"`
	Data        []applesubgroup `json:"data"`
}

type applesubgroup struct {
	LastTransactions []applelasttransaction `json:"lastTransactions"`
}

// apple's own status code plus the two signed blobs that describe the
// subscription. the blobs are verified before anything in them is believed.
type applelasttransaction struct {
	OriginalTransactionID string `json:"originalTransactionId"`
	Status                int    `json:"status"`
	SignedTransactionInfo string `json:"signedTransactionInfo"`
	SignedRenewalInfo     string `json:"signedRenewalInfo"`
}

// fetch asks the server api for the current state of one subscription, trying
// the configured environment first and the other on a 404.
func (s *applestore) fetch(originalid string, now time.Time) (*applesubstatus, error) {
	var lasterr error
	for _, host := range []string{s.primary, s.fallback} {
		got, err := s.fetchfrom(host, originalid, now)
		if err == nil {
			return got, nil
		}
		lasterr = err
		if !errors.Is(err, errnotfound) {
			return nil, err
		}
	}
	return nil, lasterr
}

func (s *applestore) fetchfrom(host, originalid string, now time.Time) (*applesubstatus, error) {
	assertion, err := s.apiassertion(now)
	if err != nil {
		return nil, err
	}
	url := host + "/inApps/v1/subscriptions/" + originalid
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+assertion)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, errnotfound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("appstore api %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	var out applesubstatus
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ─── normalising ────────────────────────────────────────────────────────────

// apple's subscription status codes, from the server api.
const (
	applestatusactive       = 1
	applestatusexpired      = 2
	applestatusbillingretry = 3
	applestatusgrace        = 4
	applestatusrevoked      = 5
)

// purchasefor turns the server api's answer into the one row this server
// stores. the signed blobs inside the response are verified here too: they
// come over tls from apple, but they are signed for a reason and checking
// costs nothing.
func (s *applestore) purchasefor(status *applesubstatus, now time.Time) (*storepurchase, error) {
	if len(status.Data) == 0 || len(status.Data[0].LastTransactions) == 0 {
		return nil, errnotfound
	}
	last := status.Data[0].LastTransactions[0]
	txn, err := s.verifytransaction(last.SignedTransactionInfo, now)
	if err != nil {
		return nil, err
	}
	var renewal applerenewal
	if last.SignedRenewalInfo != "" {
		payload, err := s.verifyjws(last.SignedRenewalInfo, now)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &renewal); err != nil {
			return nil, errbadjws
		}
	}

	expires := txn.ExpiresDate
	normalised := "expired"
	switch last.Status {
	case applestatusactive:
		// a cancelled subscription is still active and still paid through
		// expiresDate; auto-renew being off is the only thing that says so.
		if renewal.AutoRenewStatus == 0 {
			normalised = "cancelled"
		} else {
			normalised = "active"
		}
	case applestatusgrace:
		normalised = "grace"
		// grace runs past the transaction's own expiry, and the offline gate
		// keys on expiresat, so the later date is the honest one.
		if renewal.GracePeriodExpiresDate > expires {
			expires = renewal.GracePeriodExpiresDate
		}
	case applestatusbillingretry:
		normalised = "onhold"
	case applestatusrevoked:
		normalised = "refunded"
	case applestatusexpired:
		normalised = "expired"
	}
	// a revocation date beats any status: it is a refund, whatever else the
	// subscription looks like.
	if txn.RevocationDate > 0 {
		normalised = "refunded"
	}

	raw, _ := json.Marshal(map[string]any{
		"environment": status.Environment, "status": last.Status,
		"transaction": txn, "renewal": renewal,
	})
	sp := &storepurchase{
		id: txn.OriginalTransactionID, source: sourceappstore,
		productid: txn.ProductID, status: normalised,
		autorenew: renewal.AutoRenewStatus == 1,
		token:     txn.AppAccountToken, raw: string(raw),
	}
	if expires > 0 {
		sp.expiresat = &expires
	}
	return sp, nil
}

// lookup is the whole apple read path: ask the api, normalise the answer.
func (s *applestore) lookup(originalid string, now time.Time) (*storepurchase, error) {
	status, err := s.fetch(originalid, now)
	if err != nil {
		return nil, err
	}
	return s.purchasefor(status, now)
}
