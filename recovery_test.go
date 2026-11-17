// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// the anchor endpoint is unauthenticated, so a lookup must never create the
// vault it's probing — otherwise anyone can spray /v1/sync/anchor and litter
// the data dir with empty db files. pullanchor guards on s.exists() first.
func TestAnchorDoesNotCreateVault(t *testing.T) {
	dir := t.TempDir()
	s := newstore(dir)
	uu := "deadbeef-0000-0000-0000-000000000000"
	if _, err := s.pullanchor(uu); err == nil {
		t.Fatal("pullanchor for a nonexistent vault: want error, got nil")
	}
	for _, suffix := range []string{".db", ".db-wal", ".db-shm"} {
		if _, err := os.Stat(filepath.Join(dir, uu+suffix)); !os.IsNotExist(err) {
			t.Fatalf("pullanchor created %s%s for a nonexistent user (stat err: %v)", uu, suffix, err)
		}
	}
}

// the three data-loss recovery cases the client depends on, driven entirely by
// what the server returns when its (profile, device, vault) artifacts fall out
// of sync. see resolvesession + bootstrap.
func TestVaultRecovery(t *testing.T) {
	dir := t.TempDir()
	r2c := &r2{
		endpoint: "https://testaccount.r2.cloudflarestorage.com",
		bucket:   "hejje-test", region: "auto",
		access: "testaccesskey", secret: "testsecretkey",
	}
	// each call is a fresh "process" (new store, empty handle cache) so files
	// removed between them are actually observed as gone
	serve := func() *httptest.Server {
		c, err := opencentral(dir)
		if err != nil {
			t.Fatalf("opencentral: %v", err)
		}
		s := httptest.NewServer(newmux(c, newstore(dir), r2c, dir))
		t.Cleanup(s.Close)
		return s
	}
	rmfiles := func(prefix string) {
		for _, suffix := range []string{".db", ".db-wal", ".db-shm"} {
			os.Remove(filepath.Join(dir, prefix+suffix))
		}
	}

	srv := serve()
	tc := newclient(t, srv.URL)
	code, resp := tc.bootstrap()
	if code != 200 {
		t.Fatalf("bootstrap: got %d %v", code, resp)
	}
	tc.cookie, _ = resp["cookie"].(string)
	if c, r := tc.push(testrow(2, "row-act1", "activities")); c != 200 {
		t.Fatalf("push seq2: got %d %v", c, r)
	}

	// ── case 2: vault gone, central (profile+device) intact ──────────────────
	// an authenticated request detects the missing vault and answers
	// unknownuser — the client bootstraps a clean full re-upload. the
	// central profile (including its keybackup) is preserved so a fresh
	// device can still restore with the recovery key.
	srv.Close()
	rmfiles(testuser) // drop the vault; central.db survives
	srv = serve()
	tc.base = srv.URL

	if c, r := tc.do("GET", "/v1/sync/status", nil); c != 401 || r["error"] != "unknownuser" {
		t.Fatalf("case2 status: got %d %v, want 401 unknownuser", c, r)
	}
	// the vault is still absent, so a second call also returns unknownuser
	// (not because central was wiped — it wasn't — but because the vault
	// still hasn't been recreated)
	if c, r := tc.do("GET", "/v1/sync/status", nil); c != 401 || r["error"] != "unknownuser" {
		t.Fatalf("case2 status (repeat): got %d %v, want 401 unknownuser", c, r)
	}
	// a fresh bootstrap rebuilds profile + device + vault from the client
	tc.cookie = ""
	code, resp = tc.bootstrap()
	if code != 200 || resp["headseq"] != float64(1) {
		t.Fatalf("case2 rebootstrap: got %d %v", code, resp)
	}
	tc.cookie, _ = resp["cookie"].(string)
	if c, r := tc.push(testrow(2, "row-act1", "activities")); c != 200 {
		t.Fatalf("push after rebootstrap: got %d %v", c, r)
	}

	// ── case 3: device gone, vault present ───────────────────────────────────
	// a client whose device is not registered (never was, or central was
	// restored without it) but whose vault survived is told to wipe and restore
	// from that vault via the recovery key.
	ghost := &testclient{
		t: t, base: srv.URL, key: tc.key,
		useruuid:   testuser,
		deviceuuid: "cccccccc-1111-2222-3333-444444444444",
		cookie:     "stale",
	}
	if c, r := ghost.do("GET", "/v1/sync/status", nil); c != 401 || r["error"] != "wipe" {
		t.Fatalf("case3 status: got %d %v, want 401 wipe", c, r)
	}
	// the wipe signal is non-destructive server-side: the real device still works
	if c, r := tc.do("GET", "/v1/sync/status", nil); c != 200 || r["exists"] != true {
		t.Fatalf("registered device after wipe signal: got %d %v", c, r)
	}

	// ── orphan vault: central wiped, vault survived ──────────────────────────
	// bootstrap discards the unreadable orphan and re-establishes the account.
	srv.Close()
	rmfiles("central") // drop central.db, keep the vault file
	srv = serve()
	tc.base, tc.cookie = srv.URL, ""
	code, resp = tc.bootstrap()
	if code != 200 || resp["headseq"] != float64(1) {
		t.Fatalf("orphan-vault bootstrap: got %d %v", code, resp)
	}

	// ── impostor cannot hijack recovery: wrong key on a survived profile ─────
	srv.Close()
	rmfiles(testuser) // vault gone, central present -> case 2 delete on auth...
	srv = serve()
	// ...but an impostor can't authenticate to trigger that delete, and can't
	// bootstrap over the surviving profile either
	imp := newclient(t, srv.URL) // different key, same testuser uuid
	imp.base = srv.URL
	if c, r := imp.bootstrap(); c != 403 || r["error"] != "keymismatch" {
		t.Fatalf("impostor bootstrap: got %d %v, want 403 keymismatch", c, r)
	}
}
