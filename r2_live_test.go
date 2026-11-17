// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// end-to-end check of the presigner against the real bucket. runs only when
// the HEJJE_R2_* env vars are present (i.e. deliberately, never in ci):
//
//	HEJJE_R2_ENDPOINT=... HEJJE_R2_BUCKET=... HEJJE_R2_ACCESS_KEY=... \
//	HEJJE_R2_SECRET_KEY=... go test -run TestR2Live -v
func TestR2Live(t *testing.T) {
	c := r2fromenv()
	if c == nil {
		t.Skip("HEJJE_R2_* env vars not set")
	}
	key := fmt.Sprintf("test/live-%d", time.Now().UnixMilli())
	content := "hejje r2 live presign check"

	// upload via presigned PUT with the exact content-length signed in
	puturl, err := c.presign(http.MethodPut, key, time.Minute, int64(len(content)))
	if err != nil {
		t.Fatalf("presign put: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPut, puturl, strings.NewReader(content))
	req.ContentLength = int64(len(content))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("put status %d: %s", resp.StatusCode, body)
	}

	// a wrong content-length must be rejected (the size cap depends on it)
	badreq, _ := http.NewRequest(http.MethodPut, puturl, strings.NewReader(content+"x"))
	badreq.ContentLength = int64(len(content) + 1)
	badresp, err := http.DefaultClient.Do(badreq)
	if err != nil {
		t.Fatalf("bad put: %v", err)
	}
	io.Copy(io.Discard, badresp.Body)
	badresp.Body.Close()
	if badresp.StatusCode == 200 {
		t.Fatalf("put with mismatched content-length was accepted")
	}

	// read it back via presigned GET
	geturl, err := c.presign(http.MethodGet, key, time.Minute, -1)
	if err != nil {
		t.Fatalf("presign get: %v", err)
	}
	resp, err = http.Get(geturl)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != content {
		t.Fatalf("get status %d body %q", resp.StatusCode, body)
	}

	// delete and confirm it is gone
	if err := c.deleteobject(key); err != nil {
		t.Fatalf("delete: %v", err)
	}
	resp, err = http.Get(geturl)
	if err != nil {
		t.Fatalf("get after delete: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("object still readable after delete: %d", resp.StatusCode)
	}
}

// TestR2LivePutCacheControl proves the signed Cache-Control actually reaches
// the bucket and is stored, rather than being quietly dropped.
//
// Worth a live test rather than a unit one because the only thing that can go
// wrong is in the signature: adding a header to the canonical request means an
// exact-match agreement with the far end, and getting it wrong shows up as a
// 403 on the first real publish, not in any local assertion.
//
//	HEJJE_R2_ENDPOINT=... HEJJE_R2_BUCKET=maps HEJJE_R2_ACCESS_KEY=... \
//	HEJJE_R2_SECRET_KEY=... go test -run TestR2LivePutCacheControl -v
func TestR2LivePutCacheControl(t *testing.T) {
	c := r2fromenv()
	if c == nil {
		t.Skip("HEJJE_R2_* env vars not set")
	}
	key := fmt.Sprintf("test/cachecontrol-%d", time.Now().UnixMilli())
	content := "a stand-in for a region cut"

	if err := c.putobject(key, strings.NewReader(content), int64(len(content)), regioncachecontrol); err != nil {
		t.Fatalf("putobject with cache-control: %v", err)
	}
	t.Cleanup(func() {
		if err := c.deleteobject(key); err != nil {
			t.Logf("cleanup of %s failed: %v", key, err)
		}
	})

	// read it back through the presigner and check the header survived
	geturl, err := c.presign(http.MethodGet, key, time.Minute, -1)
	if err != nil {
		t.Fatalf("presign get: %v", err)
	}
	resp, err := http.Get(geturl)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if string(body) != content {
		t.Fatalf("stored %q, uploaded %q", body, content)
	}
	if got := resp.Header.Get("Cache-Control"); got != regioncachecontrol {
		t.Fatalf("cache-control came back %q, want %q", got, regioncachecontrol)
	}
	t.Logf("stored and read back with Cache-Control: %s", regioncachecontrol)

	// and the size probe the publish path relies on must still agree
	n, err := c.objectsize(key)
	if err != nil {
		t.Fatalf("objectsize: %v", err)
	}
	if n != int64(len(content)) {
		t.Fatalf("objectsize says %d, uploaded %d", n, len(content))
	}
}
