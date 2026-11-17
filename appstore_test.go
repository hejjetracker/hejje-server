// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMissingEnvNamesOnlyWhatIsEmpty(t *testing.T) {
	got := missingenv(map[string]string{
		"B_SET":   "value",
		"A_UNSET": "",
		"C_BLANK": "   ", // whitespace is unset: a systemd line with nothing after the = reads like this
	})
	want := []string{"A_UNSET", "C_BLANK"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("missingenv: got %v, want %v", got, want)
	}
	if left := missingenv(map[string]string{"SET": "x"}); len(left) != 0 {
		t.Fatalf("missingenv with everything set: got %v", left)
	}
}

// a stand-in for apple: a three-certificate chain whose root takes the place
// of the pinned one, plus a server api that answers with payloads signed by
// its leaf. everything the real path does is exercised; only the identity of
// the root differs, which is the one thing a test cannot supply.
type applefixture struct {
	store *applestore
	leaf  *x509.Certificate
	leafk *ecdsa.PrivateKey
	x5c   []string
	srv   *httptest.Server
	// what the stubbed server api returns, swappable per test.
	status int
	body   func() any
}

func newapplefixture(t *testing.T) *applefixture {
	t.Helper()
	return buildapplefixture(t, true, true)
}

// apple's marker extensions carry no payload of their own; asn.1 NULL is what
// apple puts there.
var asn1null = []byte{0x05, 0x00}

// the fixture with apple's markers on the leaf and the intermediate, or
// without either, for the tests that need a chain apple would not have issued.
func buildapplefixture(t *testing.T, leafmarked, intermarked bool) *applefixture {
	t.Helper()
	now := time.Now()

	mkcert := func(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatalf("create certificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse certificate: %v", err)
		}
		return cert
	}
	key := func() *ecdsa.PrivateKey {
		t.Helper()
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return k
	}

	rootk, interk, leafk := key(), key(), key()
	roottmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Apple Root CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root := mkcert(roottmpl, roottmpl, &rootk.PublicKey, rootk)
	intertmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Apple Intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if intermarked {
		intertmpl.ExtraExtensions = []pkix.Extension{{Id: appleintermediateoid, Value: asn1null}}
	}
	inter := mkcert(intertmpl, root, &interk.PublicKey, rootk)
	leaftmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Test Apple Leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
	}
	if leafmarked {
		leaftmpl.ExtraExtensions = []pkix.Extension{{Id: appleleafoid, Value: asn1null}}
	}
	leaf := mkcert(leaftmpl, inter, &leafk.PublicKey, interk)

	roots := x509.NewCertPool()
	roots.AddCert(root)

	f := &applefixture{
		leaf: leaf, leafk: leafk,
		x5c: []string{
			base64.StdEncoding.EncodeToString(leaf.Raw),
			base64.StdEncoding.EncodeToString(inter.Raw),
			base64.StdEncoding.EncodeToString(root.Raw),
		},
		status: http.StatusOK,
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.status != http.StatusOK {
			w.WriteHeader(f.status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(f.body())
	}))
	t.Cleanup(f.srv.Close)

	apikey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate api key: %v", err)
	}
	f.store = &applestore{
		keyid: "TESTKEYID", issuerid: "test-issuer", bundleid: "app.hejje.ios",
		key: apikey, roots: roots, client: f.srv.Client(),
		primary: f.srv.URL, fallback: f.srv.URL,
	}
	return f
}

// sign produces a JWS the way apple does: ES256 over the leaf, with the chain
// in x5c.
func (f *applefixture) sign(t *testing.T, payload any) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "ES256", "x5c": f.x5c})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	claims, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	signing := b64url(header) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, f.leafk, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + b64url(sig)
}

func (f *applefixture) transaction(expires int64, token string) map[string]any {
	return map[string]any{
		"transactionId": "20000001", "originalTransactionId": "10000001",
		"bundleId": "app.hejje.ios", "productId": "app.hejje.ios.pro.monthly",
		"expiresDate": expires, "appAccountToken": token, "environment": "Production",
	}
}

// the whole point of pinning: a payload signed by a chain that does not lead
// to the root in the binary must not verify, however well-formed it is.
func TestAppleRejectsAChainToAnotherRoot(t *testing.T) {
	f, other := newapplefixture(t), newapplefixture(t)
	token := other.sign(t, f.transaction(time.Now().Add(time.Hour).UnixMilli(), ""))
	if _, err := f.store.verifyjws(token, time.Now()); err == nil {
		t.Fatal("a foreign chain verified against the pinned root")
	}
}

// reaching the pinned root is not enough: the root stands behind more than
// receipt signing, so apple marks the leaf and the intermediate it signs app
// store data with, and a chain missing either is somebody else's certificate.
func TestAppleRejectsAChainWithoutTheMarkers(t *testing.T) {
	for _, tc := range []struct {
		name               string
		leaf, intermediate bool
	}{
		{"leaf unmarked", false, true},
		{"intermediate unmarked", true, false},
	} {
		f := buildapplefixture(t, tc.leaf, tc.intermediate)
		token := f.sign(t, f.transaction(time.Now().Add(time.Hour).UnixMilli(), ""))
		if _, err := f.store.verifyjws(token, time.Now()); err == nil {
			t.Fatalf("%s: verified", tc.name)
		}
	}
	// and the same chain marked, the shape apple issues, does
	f := newapplefixture(t)
	if _, err := f.store.verifyjws(f.sign(t, f.transaction(time.Now().Add(time.Hour).UnixMilli(), "")), time.Now()); err != nil {
		t.Fatalf("a marked chain was refused: %v", err)
	}
}

func TestAppleRejectsATamperedPayload(t *testing.T) {
	f := newapplefixture(t)
	token := f.sign(t, f.transaction(time.Now().Add(time.Hour).UnixMilli(), ""))
	parts := strings.Split(token, ".")
	forged, err := json.Marshal(f.transaction(time.Now().Add(9999*time.Hour).UnixMilli(), ""))
	if err != nil {
		t.Fatal(err)
	}
	tampered := parts[0] + "." + b64url(forged) + "." + parts[2]
	if _, err := f.store.verifyjws(tampered, time.Now()); err == nil {
		t.Fatal("a payload swapped under a valid signature verified")
	}
}

// the classic JWT forgery: let the token name its own algorithm.
func TestAppleRejectsAlgNone(t *testing.T) {
	f := newapplefixture(t)
	header, _ := json.Marshal(map[string]any{"alg": "none", "x5c": f.x5c})
	claims, _ := json.Marshal(f.transaction(time.Now().Add(time.Hour).UnixMilli(), ""))
	token := b64url(header) + "." + b64url(claims) + "."
	if _, err := f.store.verifyjws(token, time.Now()); err == nil {
		t.Fatal("alg:none verified")
	}
}

// a validly signed transaction from a different app on the store must not
// become a hejje entitlement.
func TestAppleRejectsAnotherBundle(t *testing.T) {
	f := newapplefixture(t)
	txn := f.transaction(time.Now().Add(time.Hour).UnixMilli(), "")
	txn["bundleId"] = "com.someone.else"
	if _, err := f.store.verifytransaction(f.sign(t, txn), time.Now()); err == nil {
		t.Fatal("a transaction for another bundle verified")
	}
}

func TestAppleRejectsAnExpiredChain(t *testing.T) {
	f := newapplefixture(t)
	token := f.sign(t, f.transaction(time.Now().Add(time.Hour).UnixMilli(), ""))
	// the fixture's certificates are good for a day; look at it a week on.
	if _, err := f.store.verifyjws(token, time.Now().Add(7*24*time.Hour)); err == nil {
		t.Fatal("a chain outside its validity window verified")
	}
}

// the status mapping is the table under Renewal in BILLING.md. cancelled is
// the one that matters most: it still unlocks, to the date already paid for.
func TestAppleStatusMapping(t *testing.T) {
	f := newapplefixture(t)
	expires := time.Now().Add(72 * time.Hour).UnixMilli()
	grace := time.Now().Add(96 * time.Hour).UnixMilli()

	cases := []struct {
		name       string
		status     int
		autorenew  int
		revoked    int64
		want       string
		wantexpiry int64
		unlocks    bool
	}{
		{"active", applestatusactive, 1, 0, "active", expires, true},
		{"cancelled but paid through", applestatusactive, 0, 0, "cancelled", expires, true},
		{"grace takes the later date", applestatusgrace, 1, 0, "grace", grace, true},
		{"billing retry is locked", applestatusbillingretry, 1, 0, "onhold", expires, false},
		{"expired", applestatusexpired, 0, 0, "expired", expires, false},
		{"revoked", applestatusrevoked, 0, 0, "refunded", expires, false},
		{"a refund beats an active status", applestatusactive, 1, 123, "refunded", expires, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			txn := f.transaction(expires, "")
			if tc.revoked > 0 {
				txn["revocationDate"] = tc.revoked
			}
			status := &applesubstatus{
				Environment: "Production",
				Data: []applesubgroup{{LastTransactions: []applelasttransaction{{
					OriginalTransactionID: "10000001", Status: tc.status,
					SignedTransactionInfo: f.sign(t, txn),
					SignedRenewalInfo: f.sign(t, map[string]any{
						"autoRenewStatus": tc.autorenew, "gracePeriodExpiresDate": grace,
					}),
				}}}},
			}

			sp, err := f.store.purchasefor(status, time.Now())
			if err != nil {
				t.Fatalf("purchasefor: %v", err)
			}
			if sp.status != tc.want {
				t.Errorf("status: got %q want %q", sp.status, tc.want)
			}
			if sp.expiresat == nil || *sp.expiresat != tc.wantexpiry {
				t.Errorf("expiresat: got %v want %d", sp.expiresat, tc.wantexpiry)
			}
			if unlockedstatuses[sp.status] != tc.unlocks {
				t.Errorf("%q unlocks: got %v want %v", sp.status, unlockedstatuses[sp.status], tc.unlocks)
			}
		})
	}
}

// the server api jwt has to carry exactly what apple checks, and its signature
// has to be the raw pair rather than the asn.1 sequence Sign returns.
func TestAppleAPIAssertion(t *testing.T) {
	f := newapplefixture(t)
	token, err := f.store.apiassertion(time.Now())
	if err != nil {
		t.Fatalf("apiassertion: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a jws: %q", token)
	}
	var header struct{ Alg, Kid, Typ string }
	raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	json.Unmarshal(raw, &header)
	if header.Alg != "ES256" || header.Kid != "TESTKEYID" || header.Typ != "JWT" {
		t.Errorf("header: %+v", header)
	}
	var claims struct {
		Iss, Aud, Bid string
		Exp, Iat      int64
	}
	raw, _ = base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(raw, &claims)
	if claims.Iss != "test-issuer" || claims.Aud != appleaudience || claims.Bid != "app.hejje.ios" {
		t.Errorf("claims: %+v", claims)
	}
	if claims.Exp <= claims.Iat {
		t.Errorf("expiry not after issue: %+v", claims)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature is %d bytes, want the raw 64", len(sig))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&f.store.key.PublicKey, digest[:], r, s) {
		t.Error("the assertion does not verify against its own key")
	}
}
