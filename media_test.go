// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

// the official aws sigv4 presigned-url example ("Authenticating Requests:
// Using Query Parameters", GET test.txt from examplebucket): a fixed key,
// time, and request must reproduce the documented signature exactly.
func TestPresignAWSVector(t *testing.T) {
	c := &r2{
		endpoint: "https://examplebucket.s3.amazonaws.com",
		bucket:   "", // the vector uses virtual-host addressing: key at /
		region:   "us-east-1",
		access:   "AKIAIOSFODNN7EXAMPLE",
		secret:   "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	u, err := c.presignat("GET", "test.txt", 86400*time.Second, -1, "", at)
	if err != nil {
		t.Fatalf("presign: %v", err)
	}
	const want = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatalf("parse presigned url: %v", err)
	}
	if got := parsed.Query().Get("X-Amz-Signature"); got != want {
		t.Fatalf("signature mismatch:\n got %s\nwant %s", got, want)
	}
	if !strings.HasPrefix(u, "https://examplebucket.s3.amazonaws.com/test.txt?") {
		t.Fatalf("unexpected url shape: %s", u)
	}
}

// HEJJE_R2_PREFIX namespaces a shared bucket per deployment. The prefix is a
// storage-layer detail: the caller passes an unprefixed key, and it surfaces
// only in the r2 object path.
func TestPresignPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "dev": "dev/", "/dev": "dev/", "dev/": "dev/", "/dev/": "dev/",
	} {
		if got := normalizeprefix(in); got != want {
			t.Errorf("normalizeprefix(%q) = %q, want %q", in, got, want)
		}
	}

	c := &r2{
		endpoint: "https://acct.r2.cloudflarestorage.com",
		bucket:   "hejje-media",
		region:   "auto",
		access:   "AKIDEXAMPLE",
		secret:   "secretexample",
		prefix:   normalizeprefix("dev"),
	}
	const key = "media/user/table/media" // unprefixed, as media.go builds it
	u, err := c.presign("GET", key, time.Minute, -1)
	if err != nil {
		t.Fatalf("presign: %v", err)
	}
	p, err := url.Parse(u)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if want := "/hejje-media/dev/" + key; p.Path != want {
		t.Fatalf("prefixed path = %q, want %q", p.Path, want)
	}
	// an empty prefix (prod) must leave the path exactly at the bucket root
	c.prefix = ""
	u, _ = c.presign("GET", key, time.Minute, -1)
	p, _ = url.Parse(u)
	if want := "/hejje-media/" + key; p.Path != want {
		t.Fatalf("unprefixed path = %q, want %q", p.Path, want)
	}
}

func TestMediaEndpoints(t *testing.T) {
	base := newserver(t)
	tc := newclient(t, base)
	code, body := tc.bootstrap()
	if code != 200 {
		t.Fatalf("bootstrap: %d %v", code, body)
	}
	tc.cookie = body["cookie"].(string)

	const actuuid = "12121212-3434-5656-7878-909090909090"
	const mediauuid = "abababab-cdcd-efef-abab-cdcdcdcdcdcd"

	ask := func(path string, req any) (int, map[string]any) {
		body, _ := json.Marshal(req)
		return tc.do("POST", path, body)
	}

	// upload url for an encrypted activity image
	code, body = ask("/v1/media/uploadurl", uploadurlreq{
		Kind: "image", TableUUID: actuuid, MediaUUID: mediauuid, Bytes: 5 << 20,
	})
	if code != 200 {
		t.Fatalf("uploadurl: %d %v", code, body)
	}
	wantkey := "media/" + testuser + "/" + actuuid + "/" + mediauuid
	if body["objectkey"] != wantkey {
		t.Fatalf("objectkey = %v, want %s", body["objectkey"], wantkey)
	}
	uploadurl := body["url"].(string)
	if !strings.Contains(uploadurl, wantkey) ||
		!strings.Contains(uploadurl, "X-Amz-Signature=") ||
		!strings.Contains(uploadurl, "content-length%3Bhost") {
		t.Fatalf("upload url missing expected parts: %s", uploadurl)
	}

	// size caps: image over 10MB(+slack) rejected, video allowed to 100MB
	if code, _ := ask("/v1/media/uploadurl", uploadurlreq{
		Kind: "image", TableUUID: actuuid, MediaUUID: mediauuid, Bytes: 11 << 20,
	}); code != 400 {
		t.Fatalf("oversize image accepted: %d", code)
	}
	if code, _ := ask("/v1/media/uploadurl", uploadurlreq{
		Kind: "video", TableUUID: actuuid, MediaUUID: mediauuid, Bytes: 99 << 20,
	}); code != 200 {
		t.Fatalf("99MB video rejected: %d", code)
	}
	if code, _ := ask("/v1/media/uploadurl", uploadurlreq{
		Kind: "video", TableUUID: actuuid, MediaUUID: mediauuid, Bytes: 101 << 20,
	}); code != 400 {
		t.Fatalf("oversize video accepted: %d", code)
	}

	// profile image: plain object under profiles/<useruuid>/
	code, body = ask("/v1/media/uploadurl", uploadurlreq{
		Kind: "profileimage", MediaUUID: mediauuid, Bytes: 1 << 20,
	})
	if code != 200 {
		t.Fatalf("profile uploadurl: %d %v", code, body)
	}
	profilekey := body["objectkey"].(string)
	if profilekey != "profiles/"+testuser+"/"+mediauuid {
		t.Fatalf("profile objectkey = %s", profilekey)
	}

	// download: readable by any authenticated user, own or not. the blob is
	// sealed under its own per-attachment key, so a presign hands back
	// ciphertext and the key only ever travels inside a sealed share.
	if code, _ = ask("/v1/media/downloadurl", objectkeyreq{ObjectKey: wantkey}); code != 200 {
		t.Fatalf("own downloadurl: %d", code)
	}
	foreign := "media/99999999-8888-7777-6666-555555555555/" + actuuid + "/" + mediauuid
	if code, _ = ask("/v1/media/downloadurl", objectkeyreq{ObjectKey: foreign}); code != 200 {
		t.Fatalf("foreign downloadurl: %d, want 200 — a follower reads the owner's prefix", code)
	}
	if code, _ = ask("/v1/media/downloadurl", objectkeyreq{ObjectKey: profilekey}); code != 200 {
		t.Fatalf("profile downloadurl: %d", code)
	}

	// malformed keys never reach the presigner
	for _, bad := range []string{
		"media/../../etc/passwd", "media/" + testuser, "backups/x/y", "",
	} {
		if code, _ = ask("/v1/media/downloadurl", objectkeyreq{ObjectKey: bad}); code != 400 {
			t.Fatalf("bad key %q: %d, want 400", bad, code)
		}
	}

	// delete authz: foreign key forbidden before any r2 call happens
	if code, _ = ask("/v1/media/delete", objectkeyreq{ObjectKey: foreign}); code != 403 {
		t.Fatalf("foreign delete allowed: %d", code)
	}
}

// an upload never passes through this server, but its url is signed for an
// exact byte count, so the budget is charged when the url is asked for: per
// account over a day, and for everybody together over an hour. either refusal
// leaves the item marked local on the phone, to go on the next sync.
func TestMediaUploadsHaveABudget(t *testing.T) {
	t.Setenv("HEJJE_MEDIA_DAILY_MB", "25")
	t.Setenv("HEJJE_MEDIA_HOURLY_MB", "35")
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	upload := func(tc *testclient, i int) (int, map[string]any) {
		body, _ := json.Marshal(uploadurlreq{
			Kind: "image", TableUUID: hexuuid("ac", 1), MediaUUID: hexuuid("ed", i), Bytes: 10 << 20,
		})
		return tc.do("POST", "/v1/media/uploadurl", body)
	}

	// alice's day holds two 10 MB images and not a third
	for i := 0; i < 2; i++ {
		if code, resp := upload(alice, i); code != 200 {
			t.Fatalf("alice upload %d: got %d %v", i, code, resp)
		}
	}
	if code, resp := upload(alice, 2); code != 429 || resp["error"] != "mediaquota" {
		t.Fatalf("alice past her day: got %d %v, want 429 mediaquota", code, resp)
	}
	// bob's day is his own, but the server's hour is shared: 35 less alice's 20
	// leaves room for one more image, and that is all
	if code, resp := upload(bob, 3); code != 200 {
		t.Fatalf("bob's first: got %d %v", code, resp)
	}
	if code, resp := upload(bob, 4); code != 503 || resp["error"] != "mediabusy" {
		t.Fatalf("past the server's hour: got %d %v, want 503 mediabusy", code, resp)
	}
}
