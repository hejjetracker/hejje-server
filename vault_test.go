// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// a server whose store has the given limits, which newserver leaves off
func newlimitedserver(t *testing.T, quota, minfree int64) string {
	t.Helper()
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	s := newstore(dir)
	s.quota, s.minfree = quota, minfree
	srv := httptest.NewServer(newmux(c, s, nil, dir))
	t.Cleanup(srv.Close)
	return srv.URL
}

func blobrow(seq int64, uuid string, size int) row {
	return row{
		Seq: seq, UUID: uuid, UserUUID: aliceuuid, CreatedAt: seq, ModifiedAt: seq,
		TableName: "activities", TableUUID: uuid, Data: strings.Repeat("x", size), Key: "k",
	}
}

// one account cannot take the disk everybody shares. a push past the quota is
// a 507 carrying the head, which every client treats as "stop this cycle and
// keep the rows"; deleting is how a full vault makes room, so a tombstone still
// goes through, and the room it frees is room again.
func TestVaultQuota(t *testing.T) {
	base := newlimitedserver(t, 512<<10, 0)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)

	for seq := int64(2); seq <= 3; seq++ {
		if code, resp := alice.push(blobrow(seq, fmt.Sprintf("r-%d", seq), 200<<10)); code != 200 {
			t.Fatalf("push %d under the quota: got %d %v", seq, code, resp)
		}
	}
	code, resp := alice.push(blobrow(4, "r-4", 200<<10))
	if code != 507 || resp["error"] != "vaultfull" || resp["headseq"] != float64(3) {
		t.Fatalf("push past the quota: got %d %v, want 507 vaultfull at head 3", code, resp)
	}

	tombstone := blobrow(4, "r-2", 0)
	tombstone.Deleted = true
	if code, resp := alice.push(tombstone); code != 200 {
		t.Fatalf("a tombstone into a full vault: got %d %v", code, resp)
	}
	if code, resp := alice.push(blobrow(5, "r-5", 200<<10)); code != 200 {
		t.Fatalf("a push into the room the tombstone made: got %d %v", code, resp)
	}

	// a row marked deleted is not a way around the quota
	stuffed := blobrow(6, "r-6", 400<<10)
	stuffed.Deleted = true
	if code, resp := alice.push(stuffed); code != 507 || resp["error"] != "vaultfull" {
		t.Fatalf("a large row flagged deleted: got %d %v, want 507 vaultfull", code, resp)
	}
}

// a push waits only behind its own account's. the apply lock was one for the
// whole server, so a single account's 32 MiB batch stalled every other
// account's sync for as long as it took to write.
func TestVaultWritesWaitOnlyForTheirOwnAccount(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	s := newstore(dir)
	srv := httptest.NewServer(newmux(c, s, nil, dir))
	t.Cleanup(srv.Close)
	bootstrapuser(t, srv.URL, aliceuuid, "alice00001", alicedevice)
	// somebody whose writes land on a different shard from alice's
	other := ""
	for i := 0; i < 1000 && other == ""; i++ {
		if u := hexuuid("b0", i); s.applylock(u) != s.applylock(aliceuuid) {
			other = u
		}
	}
	if other == "" {
		t.Fatal("a thousand accounts all landed on alice's shard: the lock is one for everybody again")
	}
	bob := bootstrapuser(t, srv.URL, other, "bob0000001", bobdevice)

	held := s.applylock(aliceuuid)
	held.Lock() // alice, halfway through a long batch
	defer held.Unlock()
	done := make(chan int, 1)
	go func() {
		code, _ := bob.push(row{Seq: 2, UUID: "b-2", UserUUID: other,
			TableName: "activities", TableUUID: "t", Data: "x", Key: "k"})
		done <- code
	}()
	select {
	case code := <-done:
		if code != 200 {
			t.Fatalf("bob's push: got %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bob's push waited behind alice's")
	}
}

// vault writes stop short of the disk's reserve, so central.db, the mailbox and
// the backups still have room once vaults have taken the rest. a new account is
// a new vault, so sign-up stops too.
func TestVaultWritesKeepTheDiskReserve(t *testing.T) {
	free := int64(10 << 30)
	diskfree = func(string) (int64, bool) { return free, true }
	t.Cleanup(func() { diskfree = statfsfree })

	base := newlimitedserver(t, 0, 1<<30)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	if code, resp := alice.push(blobrow(2, "r-2", 1<<10)); code != 200 {
		t.Fatalf("push with room to spare: got %d %v", code, resp)
	}

	free = 1<<30 + 4<<10
	code, resp := alice.push(blobrow(3, "r-3", 8<<10))
	if code != 507 || resp["error"] != "diskfull" {
		t.Fatalf("push into the reserve: got %d %v, want 507 diskfull", code, resp)
	}
	tombstone := blobrow(3, "r-2", 0)
	tombstone.Deleted = true
	if code, resp := alice.push(tombstone); code != 200 {
		t.Fatalf("a tombstone at the reserve: got %d %v", code, resp)
	}

	free = 1 << 30
	bob := newclient(t, base)
	bob.useruuid, bob.deviceuuid = bobuuid, bobdevice
	if code, resp := bob.do("POST", "/v1/sync/bootstrap", bootstrapbodyfor(bob, "bob0000001")); code != 507 || resp["error"] != "diskfull" {
		t.Fatalf("sign-up at the reserve: got %d %v, want 507 diskfull", code, resp)
	}
}

// a vault's files are only ever removed while nobody is using them. taking them
// from under an open connection is not merely a failed query: sqlite maps the
// -shm, and a bus error in it ends the process for every account.
func TestDestroyWaitsForTheVaultToBeFree(t *testing.T) {
	s := newstore(t.TempDir())
	if _, err := s.apply(testuser, testrow(1, "row-profile", "profiles")); err != nil {
		t.Fatal(err)
	}
	use := s.uselock(testuser)
	use.RLock()
	done := make(chan error, 1)
	go func() { done <- s.destroy(testuser) }()
	select {
	case err := <-done:
		use.RUnlock()
		t.Fatalf("destroy did not wait for the vault to be free: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if !s.exists(testuser) {
		t.Error("the vault was removed while it was in use")
	}
	use.RUnlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s.exists(testuser) {
		t.Error("the vault outlived destroy")
	}
}

// a sync still running when its account is deleted must not bring the vault
// file back: it would sit there under the uuid of somebody who asked to be gone.
func TestSyncDoesNotRemakeADestroyedVault(t *testing.T) {
	s := newstore(t.TempDir())
	if _, err := s.apply(testuser, testrow(1, "row-profile", "profiles")); err != nil {
		t.Fatal(err)
	}
	if err := s.destroy(testuser); err != nil {
		t.Fatal(err)
	}
	if rows, head, err := s.pull(testuser, 0, 10); err != nil || head != 0 || rows == nil || len(rows) != 0 {
		t.Errorf("pull: got %v, head %d, %v", rows, head, err)
	}
	if head, err := s.head(testuser); err != nil || head != 0 {
		t.Errorf("head: got %d, %v", head, err)
	}
	if _, err := s.pullanchor(testuser); !errors.Is(err, errnovault) {
		t.Errorf("pullanchor: got %v", err)
	}
	if head, err := s.apply(testuser, testrow(2, "row-late", "activities")); !errors.Is(err, errserverbehind) || head != 0 {
		t.Errorf("a late push: got head %d, %v", head, err)
	}
	if s.exists(testuser) {
		t.Error("a late sync made the vault again")
	}
	// a first row still does, which is how an account is set up again
	if head, err := s.apply(testuser, testrow(1, "row-profile", "profiles")); err != nil || head != 1 {
		t.Errorf("a first row: got head %d, %v", head, err)
	}
}
