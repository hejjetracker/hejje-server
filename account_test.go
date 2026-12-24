// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// a stand-in for the r2 bucket: enough of ListObjectsV2 and DeleteObject to
// exercise the sweep for real, including its paging.
//
// A fake rather than the live bucket because the sweep is the one piece of the
// deletion with a wire protocol of its own — the prefix it lists under, the
// continuation token it follows, and the namespace it strips back off each key
// are all things a unit test can pin and a live test would only run on request.
type fakebucket struct {
	mu sync.Mutex
	// stored keys, r2-side (i.e. carrying whatever HEJJE_R2_PREFIX is set to)
	objects map[string]bool
	deleted []string
	// how many keys one list page returns, so paging is reachable in a test
	// with a handful of objects
	pagesize int
}

func newfakebucket(pagesize int, keys ...string) *fakebucket {
	b := &fakebucket{objects: map[string]bool{}, pagesize: pagesize}
	for _, k := range keys {
		b.objects[k] = true
	}
	return b
}

func (b *fakebucket) handler(bucket string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()

		// path-style addressing: everything after /<bucket>/ is the key
		trimmed := strings.TrimPrefix(r.URL.Path, "/"+bucket)
		key := strings.TrimPrefix(trimmed, "/")

		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			b.list(w, r)
		case r.Method == http.MethodDelete:
			delete(b.objects, key)
			b.deleted = append(b.deleted, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
}

func (b *fakebucket) list(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	after := r.URL.Query().Get("continuation-token")

	matched := []string{}
	for k := range b.objects {
		if strings.HasPrefix(k, prefix) && k > after {
			matched = append(matched, k)
		}
	}
	sort.Strings(matched)

	var out listbucketresult
	for i, k := range matched {
		if i >= b.pagesize {
			out.IsTruncated = true
			out.NextContinuationToken = matched[b.pagesize-1]
			break
		}
		out.Contents = append(out.Contents, struct {
			Key string `xml:"Key"`
		}{Key: k})
	}
	w.Header().Set("Content-Type", "application/xml")
	xml.NewEncoder(w).Encode(out)
}

func (b *fakebucket) remaining() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []string{}
	for k := range b.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// a server whose media endpoints talk to [bucket], handing back the data dir
// and central db so a test can assert on what deletion left behind.
func newserverbucket(t *testing.T, bucket *fakebucket, keyprefix string) (string, string, *central) {
	t.Helper()
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	r2srv := httptest.NewServer(bucket.handler("hejje-test"))
	t.Cleanup(r2srv.Close)

	testr2 := &r2{
		endpoint: r2srv.URL,
		bucket:   "hejje-test", region: "auto",
		access: "testaccesskey", secret: "testsecretkey",
		prefix: normalizeprefix(keyprefix),
	}
	srv := httptest.NewServer(newmux(c, newstore(dir), testr2, dir))
	t.Cleanup(srv.Close)
	return srv.URL, dir, c
}

// the whole of account deletion: the caller's objects swept out of r2, their
// vault file destroyed, their central record gone in every table it touches —
// and, crucially, nobody else's touched by any of it.
func TestDeleteAccount(t *testing.T) {
	bucket := newfakebucket(
		// two per page against five of alice's keys, so the walk has to follow
		// a continuation token to find them all
		2,
		"media/"+aliceuuid+"/act-1/one",
		"media/"+aliceuuid+"/act-1/two",
		"media/"+aliceuuid+"/act-2/three",
		"media/"+aliceuuid+"/act-2/four",
		"profiles/"+aliceuuid+"/avatar",
		// bob's, which must survive: the prefix is the ownership boundary
		"media/"+bobuuid+"/act-9/his",
		"profiles/"+bobuuid+"/avatar",
	)
	base, dir, c := newserverbucket(t, bucket, "")

	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	second := adddevice(t, alice, seconddevice, "ipad")

	// a sealed row in each direction, so both halves of the mailbox delete are
	// exercised rather than only the one addressed to her
	if code, _ := alice.sharepush([]sharerow{
		alice.sharerowto(bobuuid, hexuuid("dd00", 1), "sealed-out"),
		alice.sharerowto(bobuuid, shareuuid(aliceuuid, bobuuid, "relationships", "removefollower"), "sealed-removal"),
	}); code != 200 {
		t.Fatal("alice -> bob push failed")
	}
	if code, _ := bob.sharepush([]sharerow{
		bob.sharerowto(aliceuuid, hexuuid("dd00", 2), "sealed-in"),
	}); code != 200 {
		t.Fatal("bob -> alice push failed")
	}

	vault := filepath.Join(dir, aliceuuid+".db")
	if _, err := os.Stat(vault); err != nil {
		t.Fatalf("alice's vault should exist before deletion: %v", err)
	}

	code, resp := alice.do("POST", "/v1/account/delete", nil)
	if code != 200 || resp["deleted"] != true {
		t.Fatalf("delete: got %d %v", code, resp)
	}
	if resp["objects"] != float64(5) {
		t.Fatalf("expected 5 objects swept, got %v", resp["objects"])
	}

	// r2: hers gone, his untouched
	want := []string{"media/" + bobuuid + "/act-9/his", "profiles/" + bobuuid + "/avatar"}
	if got := bucket.remaining(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("bucket after delete: got %v, want %v", got, want)
	}

	// the vault file itself, not merely its rows
	if _, err := os.Stat(vault); !os.IsNotExist(err) {
		t.Fatalf("alice's vault survived deletion: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, bobuuid+".db")); err != nil {
		t.Fatalf("bob's vault should be untouched: %v", err)
	}

	// central: the identity row is what no other endpoint could remove
	p, err := c.profilebyuuid(aliceuuid)
	if err != nil || p != nil {
		t.Fatalf("alice's profile survived: %v %v", p, err)
	}
	if devices, _ := c.devices(aliceuuid); len(devices) != 0 {
		t.Fatalf("alice's devices survived: %+v", devices)
	}
	var shares int
	c.db.QueryRow(`SELECT COUNT(*) FROM secureshare WHERE fromuseruuid = ? OR touseruuid = ?`,
		aliceuuid, aliceuuid).Scan(&shares)
	if shares != 1 {
		t.Fatalf("alice's mailbox rows after deletion: %d, want only her removal", shares)
	}
	// and it is still there for bob to read, which is how his phone learns that
	// the follow is over and lets go of what she shared
	_, pulled := bob.do("GET", "/v1/secureshare/pull?after=0", nil)
	rows, _ := pulled["rows"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["data"] != "sealed-removal" {
		t.Fatalf("bob's mailbox after alice left: %v, want only her removal", rows)
	}

	// the handle namespace is free again — the whole point of removing the
	// identity row rather than blanking it
	if taken, err := c.handletaken("alice00001", bobuuid); err != nil || taken {
		t.Fatalf("alice's shortuuid still blocks a claim: taken=%v err=%v", taken, err)
	}

	// every device of hers is told to erase its copy, including the one that
	// did not ask. never unknownuser, which asks for everything back.
	for _, tc := range []*testclient{alice, second} {
		if code, resp := tc.do("GET", "/v1/sync/status", nil); code != 401 || resp["error"] != "wipe" {
			t.Fatalf("device %s after deletion: got %d %v, want 401 wipe", tc.deviceuuid, code, resp)
		}
	}

	// bob is entirely unaffected
	if code, _ := bob.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("bob broken by alice's deletion: %d", code)
	}
}

// a deleted account stays deleted, whichever of its devices still has a copy
// and whatever that device sends.
func TestDeletedAccountCannotBeRegisteredAgain(t *testing.T) {
	base, dir, c := newserverbucket(t, newfakebucket(100), "")
	tc := newclient(t, base)
	code, resp := tc.bootstrap()
	if code != 200 {
		t.Fatalf("bootstrap: %d %v", code, resp)
	}
	tc.cookie = resp["cookie"].(string)
	if code, resp := tc.do("POST", "/v1/account/delete", nil); code != 200 {
		t.Fatalf("delete: %d %v", code, resp)
	}

	tc.cookie = ""
	if code, resp := tc.bootstrap(); code != 410 || resp["error"] != "accountdeleted" {
		t.Fatalf("bootstrap after deletion: got %d %v, want 410 accountdeleted", code, resp)
	}
	if p, _ := c.profilebyuuid(testuser); p != nil {
		t.Fatal("the account came back")
	}
	if _, err := os.Stat(filepath.Join(dir, testuser+".db")); !os.IsNotExist(err) {
		t.Fatalf("a vault was made for a deleted account: %v", err)
	}

	// what is remembered does not say who
	var stored string
	if err := c.db.QueryRow(`SELECT uuidhash FROM deletedaccounts`).Scan(&stored); err != nil {
		t.Fatalf("deletedaccounts: %v", err)
	}
	if strings.Contains(stored, testuser) {
		t.Fatalf("the uuid itself was kept: %s", stored)
	}

	// and an account nobody deleted is still asked to upload itself
	stranger := newclient(t, base)
	stranger.useruuid = bobuuid
	if code, resp := stranger.do("GET", "/v1/sync/status", nil); code != 401 || resp["error"] != "unknownuser" {
		t.Fatalf("an account this server never had: got %d %v, want 401 unknownuser", code, resp)
	}
}

// the moment between destroying the vault and removing the identity row, which
// is also where a deletion that failed halfway stops. another device of theirs
// must not read it as data loss and fill the hole.
func TestHalfDeletedAccountIsNotAskedToUploadAgain(t *testing.T) {
	base, dir, c := newserverbucket(t, newfakebucket(100), "")
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	second := adddevice(t, alice, seconddevice, "ipad")

	if err := c.markdeleted(aliceuuid); err != nil {
		t.Fatalf("markdeleted: %v", err)
	}
	// marked and nothing else done yet: the account still works, so the
	// deletion can be asked for again
	if code, resp := second.do("GET", "/v1/sync/status", nil); code != 200 {
		t.Fatalf("marked but whole: got %d %v, want 200", code, resp)
	}
	if err := newstore(dir).destroy(aliceuuid); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if code, resp := second.do("GET", "/v1/sync/status", nil); code != 401 || resp["error"] != "wipe" {
		t.Fatalf("vault gone: got %d %v, want 401 wipe", code, resp)
	}
	if code, resp := alice.do("POST", "/v1/account/delete", nil); code != 200 {
		t.Fatalf("finishing the deletion: got %d %v", code, resp)
	}
	if p, _ := c.profilebyuuid(aliceuuid); p != nil {
		t.Fatal("the second try did not finish it")
	}
}

// deletion is the caller's own, and only ever the caller's: an unsigned or
// mis-signed request must not be able to erase anybody.
func TestDeleteAccountRequiresAuth(t *testing.T) {
	bucket := newfakebucket(100)
	base, dir, c := newserverbucket(t, bucket, "")
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	// a valid client of a *different* account cannot name someone else: the
	// endpoint takes no target at all, which is the whole of the defence
	body, _ := json.Marshal(map[string]string{"useruuid": aliceuuid})
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	if code, _ := bob.do("POST", "/v1/account/delete", body); code != 200 {
		t.Fatalf("bob's own deletion should succeed: %d", code)
	}
	if p, _ := c.profilebyuuid(aliceuuid); p == nil {
		t.Fatal("bob's request deleted alice")
	}

	// a corrupt signature is refused outright
	alice.badsig = true
	if code, resp := alice.do("POST", "/v1/account/delete", nil); code != 401 {
		t.Fatalf("bad signature: got %d %v, want 401", code, resp)
	}
	alice.badsig = false
	if p, _ := c.profilebyuuid(aliceuuid); p == nil {
		t.Fatal("alice deleted by an unverified request")
	}
	if _, err := os.Stat(filepath.Join(dir, aliceuuid+".db")); err != nil {
		t.Fatalf("alice's vault removed by an unverified request: %v", err)
	}
}

// the dev deployment shares one bucket with production under a key prefix, so
// the sweep must add it to the listing and strip it back off every key it acts
// on — otherwise a dev account's deletion either finds nothing or, worse,
// re-prefixes production's keys on the way to deleting them.
func TestDeleteAccountHonoursKeyPrefix(t *testing.T) {
	bucket := newfakebucket(
		100,
		"dev/media/"+aliceuuid+"/act-1/one",
		"dev/profiles/"+aliceuuid+"/avatar",
		// the same account's production objects, which a dev deployment must
		// not be able to reach
		"media/"+aliceuuid+"/act-1/one",
		"profiles/"+aliceuuid+"/avatar",
	)
	base, _, _ := newserverbucket(t, bucket, "dev")
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	code, resp := alice.do("POST", "/v1/account/delete", nil)
	if code != 200 || resp["objects"] != float64(2) {
		t.Fatalf("delete: got %d %v, want 2 objects", code, resp)
	}
	want := []string{"media/" + aliceuuid + "/act-1/one", "profiles/" + aliceuuid + "/avatar"}
	if got := bucket.remaining(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("bucket after prefixed delete: got %v, want %v", got, want)
	}
}

// r2 unconfigured is a deployment without media, not a deployment that cannot
// close an account.
func TestDeleteAccountWithoutR2(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	srv := httptest.NewServer(newmux(c, newstore(dir), nil, dir))
	t.Cleanup(srv.Close)

	alice := bootstrapuser(t, srv.URL, aliceuuid, "alice00001", alicedevice)
	if code, resp := alice.do("POST", "/v1/account/delete", nil); code != 200 {
		t.Fatalf("delete without r2: got %d %v", code, resp)
	}
	if p, _ := c.profilebyuuid(aliceuuid); p != nil {
		t.Fatal("profile survived a deletion on a media-less deployment")
	}
	if _, err := os.Stat(filepath.Join(dir, aliceuuid+".db")); !os.IsNotExist(err) {
		t.Fatalf("vault survived a deletion on a media-less deployment: %v", err)
	}
}

// a deleted account's uuid is kept only as a hash, so that nothing here lists
// who left. the server's log goes back months and would be that list.
func TestDeletedAccountIsNotNamedInTheLog(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	bucket := newfakebucket(100, "media/"+aliceuuid+"/act-1/one")
	base, _, _ := newserverbucket(t, bucket, "")
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, resp := alice.do("POST", "/v1/account/delete", nil); code != 200 {
		t.Fatalf("delete: got %d %v", code, resp)
	}

	log.SetOutput(os.Stderr) // nothing writes to the buffer past this
	got := logged.String()
	if !strings.Contains(got, "account: deleted") {
		t.Fatalf("logged %q, want a line for the deletion", got)
	}
	if strings.Contains(got, aliceuuid) {
		t.Fatalf("logged %q, which names the account that is gone", got)
	}
}
