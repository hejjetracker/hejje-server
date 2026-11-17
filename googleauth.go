// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

// the google service-account credential path, shared by the two features that
// need one: fcm wake-ups (push.go) and the play developer api (billing).
//
// both do the same three things — read a service-account json, sign an RS256
// assertion, exchange it for an access token and cache that for the hour
// google issues it for. only the oauth scope differs, so the scope is the
// parameter and everything else is this file. it lived inside *pusher first;
// billing needing the identical dance with a different scope is what made it
// worth naming.

const (
	fcmscope  = "https://www.googleapis.com/auth/firebase.messaging"
	playscope = "https://www.googleapis.com/auth/androidpublisher"

	googletokenuri = "https://oauth2.googleapis.com/token"
)

// serviceaccount is the subset of a google service-account json we need: the
// oauth2 assertion is signed with private_key on behalf of client_email.
type serviceaccount struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	PrivateKey  string `json:"private_key"`
	ClientEmail string `json:"client_email"`
	TokenURI    string `json:"token_uri"`
}

// a token source for one service account and one scope.
type googleauth struct {
	email    string
	tokenuri string
	scope    string
	key      *rsa.PrivateKey
	client   *http.Client

	// cached oauth2 access token; google issues these for an hour, and
	// minting one costs an rsa signature plus a round trip
	mu      sync.Mutex
	access  string
	expires time.Time
}

// loadserviceaccount reads the service-account json named by the environment
// variable [env] and returns a token source for [scope], along with the parsed
// account for callers that need project_id.
//
// every failure answers (nil, nil) after logging, including an unset variable.
// that is the same degradation r2fromenv and pushfromenv already use: a
// deployment without the credential simply does not have the feature, and a
// malformed one must not stop the server from starting.
func loadserviceaccount(env, scope string, client *http.Client) (*googleauth, *serviceaccount) {
	path := os.Getenv(env)
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("googleauth: cannot read %s %q: %v", env, path, err)
		return nil, nil
	}
	var sa serviceaccount
	if err := json.Unmarshal(raw, &sa); err != nil {
		log.Printf("googleauth: %q is not a service-account json: %v", path, err)
		return nil, nil
	}
	key, err := parseprivatekey(sa.PrivateKey)
	if err != nil {
		log.Printf("googleauth: bad private_key in %q: %v", path, err)
		return nil, nil
	}
	if sa.ProjectID == "" || sa.ClientEmail == "" {
		log.Printf("googleauth: %q is missing project_id or client_email", path)
		return nil, nil
	}
	tokenuri := sa.TokenURI
	if tokenuri == "" {
		tokenuri = googletokenuri
	}
	return &googleauth{
		email: sa.ClientEmail, tokenuri: tokenuri, scope: scope,
		key: key, client: client,
	}, &sa
}

// token returns a cached oauth2 access token, minting one when it is missing
// or close to expiry. google issues them for an hour; the minute of slack
// keeps a token from expiring mid-flight.
func (g *googleauth) token() (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.access != "" && time.Now().Before(g.expires.Add(-time.Minute)) {
		return g.access, nil
	}
	assertion, err := g.assertion()
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}
	resp, err := g.client.PostForm(g.tokenuri, form)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("oauth2 " + resp.Status)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return "", err
	}
	if tok.AccessToken == "" {
		return "", errors.New("oauth2 returned no access_token")
	}
	g.access = tok.AccessToken
	g.expires = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	return g.access, nil
}

// assertion builds the RS256 JWT google exchanges for an access token.
func (g *googleauth) assertion() (string, error) {
	now := time.Now()
	header := b64url([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iss":   g.email,
		"scope": g.scope,
		"aud":   g.tokenuri,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", err
	}
	signing := header + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64url(sig), nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// service-account keys ship as pkcs#8 pem; older ones are pkcs#1.
func parseprivatekey(pemtext string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemtext))
	if block == nil {
		return nil, errors.New("not pem")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsakey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an rsa key")
		}
		return rsakey, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}
