// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bootstraps a second, distinct user on the same server so mailbox exchanges
// can be exercised end to end. returns a client already carrying its cookie.
func bootstrapuser(t *testing.T, base, useruuid, shortuuid, deviceuuid string) *testclient {
	t.Helper()
	tc := newclient(t, base)
	tc.useruuid = useruuid
	tc.deviceuuid = deviceuuid
	backup := "encrypted-privatekey-backup"
	body, _ := json.Marshal(bootstrapreq{
		Profile: profile{
			UUID: useruuid, ShortUUID: shortuuid,
			FirstName: "User", LastName: shortuuid,
			PublicKey: tc.publickeyb64(), KeyBackup: &backup,
		},
		Device: deviceinfo{UUID: deviceuuid, Name: "dev", Agent: "android"},
		Row: row{
			Seq: 1, UUID: "row-" + shortuuid, UserUUID: useruuid,
			CreatedAt: 1001, ModifiedAt: 1001,
			TableName: "profiles", TableUUID: useruuid,
			Data: "ciphertext", Key: "wrappedkey",
		},
	})
	code, resp := tc.do("POST", "/v1/sync/bootstrap", body)
	if code != 200 {
		t.Fatalf("bootstrap %s: got %d %v", shortuuid, code, resp)
	}
	tc.cookie = resp["cookie"].(string)
	return tc
}

const (
	aliceuuid   = "aaaaaaaa-1111-2222-3333-444444444444"
	alicedevice = "a1a1a1a1-1111-2222-3333-444444444444"
	bobuuid     = "bbbbbbbb-1111-2222-3333-444444444444"
	bobdevice   = "b1b1b1b1-1111-2222-3333-444444444444"
	// somebody with an account of their own and an interest in other people's
	malloryuuid   = "ccccdddd-1111-2222-3333-444444444444"
	mallorydevice = "c2c2c2c2-1111-2222-3333-444444444444"
)

// row uuids must satisfy uuidre (hex and dashes, like the client's uuid v4s
// and sha256-derived ids), so tests mint them from a hex prefix + counter
func hexuuid(prefix string, i int) string {
	return fmt.Sprintf("%s0000-0000-4000-8000-%012d", prefix, i)
}

func (tc *testclient) sharepush(rows []sharerow) (int, map[string]any) {
	body, _ := json.Marshal(sharepushreq{Rows: rows})
	return tc.do("POST", "/v1/secureshare/push", body)
}

func (tc *testclient) sharerowto(to, uuid, data string) sharerow {
	return sharerow{
		UUID: uuid, FromUUID: tc.useruuid, ToUUID: to,
		CreatedAt: 1700000000, ModifiedAt: 1700000000, Data: data,
	}
}

// the full handshake-and-content exchange as the flutter client performs it:
// request row alice->bob, reply row bob->alice (warming the pair), content
// fan-out bob->alice, then an edit re-delivered past alice's cursor.
func TestSharePushPull(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	// alice -> bob: the sealed follow request (cold pair: allowed, quota'd)
	if code, resp := alice.sharepush([]sharerow{
		alice.sharerowto(bobuuid, hexuuid("ee00", 1), "sealed-request"),
	}); code != 200 || resp["accepted"] != float64(1) {
		t.Fatalf("request push: got %d %v", code, resp)
	}

	// bob pulls his mailbox and sees it, envelope intact
	code, resp := bob.do("GET", "/v1/secureshare/pull", nil)
	rows, _ := resp["rows"].([]any)
	if code != 200 || len(rows) != 1 {
		t.Fatalf("bob pull: got %d %v", code, resp)
	}
	first := rows[0].(map[string]any)
	if first["fromuseruuid"] != aliceuuid || first["data"] != "sealed-request" ||
		first["deleted"] != false {
		t.Fatalf("bob row: got %v", first)
	}

	// delivery is at-least-once: nothing is consumed server-side, a re-pull
	// from zero re-serves the row; past the cursor it is quiet
	bobcursor := int64(resp["cursor"].(float64))
	if _, resp := bob.do("GET", "/v1/secureshare/pull", nil); len(resp["rows"].([]any)) != 1 {
		t.Fatalf("re-pull from zero should re-serve: %v", resp)
	}
	if _, resp := bob.do("GET", fmt.Sprintf("/v1/secureshare/pull?after=%d", bobcursor), nil); len(resp["rows"].([]any)) != 0 {
		t.Fatalf("pull past cursor should be empty: %v", resp)
	}

	// bob -> alice: the sealed acceptance. alice already pushed to bob, so
	// this direction is warm from the start
	if code, _ := bob.sharepush([]sharerow{
		bob.sharerowto(aliceuuid, hexuuid("acce", 1), "sealed-accept"),
	}); code != 200 {
		t.Fatalf("accept push failed")
	}

	// bob replied, so alice -> bob is now warm: content beyond the cold
	// quota flows freely
	bulk := make([]sharerow, 8)
	for i := range bulk {
		bulk[i] = bob.sharerowto(aliceuuid, hexuuid("ac00", i), "sealed-activity")
	}
	if code, _ := bob.sharepush(bulk); code != 200 {
		t.Fatalf("bulk push failed")
	}

	code, resp = alice.do("GET", "/v1/secureshare/pull", nil)
	if code != 200 || len(resp["rows"].([]any)) != 9 {
		t.Fatalf("alice pull: got %d %v, want 9 rows", code, resp)
	}
	alicecursor := int64(resp["cursor"].(float64))

	// an edit re-sends the same row uuid: REPLACE gives it a fresh rowid, so
	// it lands past alice's cursor and is re-delivered exactly once
	edited := bob.sharerowto(aliceuuid, hexuuid("ac00", 3), "sealed-activity-v2")
	edited.ModifiedAt = 1700000999
	if code, _ := bob.sharepush([]sharerow{edited}); code != 200 {
		t.Fatalf("edit push failed")
	}
	code, resp = alice.do("GET", fmt.Sprintf("/v1/secureshare/pull?after=%d", alicecursor), nil)
	rows = resp["rows"].([]any)
	if code != 200 || len(rows) != 1 ||
		rows[0].(map[string]any)["data"] != "sealed-activity-v2" {
		t.Fatalf("edit re-delivery: got %d %v", code, resp)
	}

	// a tombstone travels the same way
	dead := bob.sharerowto(aliceuuid, hexuuid("ac00", 3), "sealed-stub")
	dead.Deleted = true
	if code, _ := bob.sharepush([]sharerow{dead}); code != 200 {
		t.Fatalf("tombstone push failed")
	}
	alicecursor = int64(resp["cursor"].(float64))
	_, resp = alice.do("GET", fmt.Sprintf("/v1/secureshare/pull?after=%d", alicecursor), nil)
	rows = resp["rows"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["deleted"] != true {
		t.Fatalf("tombstone delivery: got %v", resp)
	}

	// bob's own pushes never appear in his mailbox
	if _, resp := bob.do("GET", fmt.Sprintf("/v1/secureshare/pull?after=%d", bobcursor), nil); len(resp["rows"].([]any)) != 0 {
		t.Fatalf("bob mailbox should hold only rows addressed to him: %v", resp)
	}
}

// a pair whose recipient never replied holds at most coldpairmax distinct
// rows — enough for a handshake, not for spam. replacements are always
// allowed; a single reply lifts the cap permanently.
func TestShareColdPairQuota(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	rows := make([]sharerow, coldpairmax)
	for i := range rows {
		rows[i] = alice.sharerowto(bobuuid, hexuuid("c01d", i), "sealed")
	}
	if code, _ := alice.sharepush(rows); code != 200 {
		t.Fatalf("push up to quota should pass")
	}

	// one more distinct row breaks the quota
	if code, resp := alice.sharepush([]sharerow{
		alice.sharerowto(bobuuid, hexuuid("c01d", 999), "sealed"),
	}); code != 429 || resp["error"] != "pairquota" {
		t.Fatalf("over quota: got %d %v, want 429 pairquota", code, resp)
	}

	// replacing an existing row is not new volume
	if code, _ := alice.sharepush([]sharerow{
		alice.sharerowto(bobuuid, hexuuid("c01d", 0), "sealed-v2"),
	}); code != 200 {
		t.Fatalf("replacement within quota should pass")
	}

	// bob replies once -> the pair is warm, the cap is gone
	if code, _ := bob.sharepush([]sharerow{
		bob.sharerowto(aliceuuid, hexuuid("ee11", 1), "sealed"),
	}); code != 200 {
		t.Fatalf("bob reply failed")
	}
	if code, _ := alice.sharepush([]sharerow{
		alice.sharerowto(bobuuid, hexuuid("c01d", 999), "sealed"),
	}); code != 200 {
		t.Fatalf("warm pair should be uncapped")
	}
}

// the regression the sweep introduced: warmth must outlive the rows that
// earned it. a one-directional follow puts exactly one row in the alice->bob
// direction ever — the request — so once the sweep collected it, bob's own
// activities started coming back 429 pairquota and his outbox wedged behind
// them. the pair is warm because of what happened, not because of what is
// still stored.
func TestWarmPairSurvivesTheSweep(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	// alice follows bob: one handshake row, which warms bob->alice
	if code, resp := alice.sharepush([]sharerow{
		alice.sharerowto(bobuuid, hexuuid("f0110", 1), "sealed-request"),
	}); code != 200 {
		t.Fatalf("follow request: got %d %v", code, resp)
	}

	// bob reads it and the sweep collects it a fortnight later
	if err := c.recordsharecursor(bobuuid, 1<<30); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	if _, err := c.sweepshares(time.Now().Unix() + 20*day); err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	if n := sharecount(t, c); n != 0 {
		t.Fatalf("remaining=%d, want the request swept", n)
	}

	// bob's next fan-out is well past coldpairmax and must still be accepted
	rows := make([]sharerow, coldpairmax+4)
	for i := range rows {
		rows[i] = bob.sharerowto(aliceuuid, hexuuid("ac71", i), "sealed-activity")
	}
	if code, resp := bob.sharepush(rows); code != 200 {
		t.Fatalf("warm pair after the sweep: got %d %v, want 200", code, resp)
	}
}

// the upgrade itself: a database whose pairs predate sharepair must come up
// with them already recorded, or every established follow on the server goes
// cold the moment this build starts and stays that way until both sides happen
// to exchange something new.
func TestUpgradeSeedsPairsFromTheMailbox(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	for _, uuid := range []string{aliceuuid, bobuuid} {
		if err := c.createprofile(profile{
			UUID: uuid, ShortUUID: uuid[:10], FirstName: "A", LastName: "B", PublicKey: "k",
		}); err != nil {
			t.Fatalf("createprofile: %v", err)
		}
	}
	seedshares(t, c, 3, 1_700_000_000)
	// what a database written by the previous build looks like: the rows are
	// there, the record of the pair is not
	if _, err := c.db.Exec(`DELETE FROM sharepair`); err != nil {
		t.Fatalf("clear sharepair: %v", err)
	}
	c.db.Close()

	reopened, err := opencentral(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	warm, err := reopened.pairreplied(bobuuid, aliceuuid)
	if err != nil {
		t.Fatalf("pairreplied: %v", err)
	}
	if !warm {
		t.Fatal("bob->alice should be warm on upgrade — alice's rows are still in the mailbox")
	}
}

// the gate still has to hold for a pair that never replied, whatever the
// mailbox looks like: a sender whose earlier rows were swept cannot use that
// to buy themselves a fresh quota.
func TestColdPairQuotaCountsPastTheSweep(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	rows := make([]sharerow, coldpairmax)
	for i := range rows {
		rows[i] = alice.sharerowto(bobuuid, hexuuid("c01d", i), "sealed")
	}
	if code, _ := alice.sharepush(rows); code != 200 {
		t.Fatalf("push up to quota should pass")
	}
	if err := c.recordsharecursor(bobuuid, 1<<30); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	if _, err := c.sweepshares(time.Now().Unix() + 20*day); err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	// bob still never replied. the quota counts stored rows, so the sweep does
	// hand back room — what it must not do is make the pair warm.
	over := make([]sharerow, coldpairmax+1)
	for i := range over {
		over[i] = alice.sharerowto(bobuuid, hexuuid("c02d", i), "sealed")
	}
	if code, resp := alice.sharepush(over); code != 429 || resp["error"] != "pairquota" {
		t.Fatalf("over quota after sweep: got %d %v, want 429 pairquota", code, resp)
	}
}

func TestShareValidation(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	// the envelope sender is pinned to the authenticated caller
	forged := alice.sharerowto(bobuuid, hexuuid("f000", 1), "sealed")
	forged.FromUUID = bobuuid
	if code, _ := alice.sharepush([]sharerow{forged}); code != 403 {
		t.Fatalf("forged fromuseruuid: want 403")
	}

	// rows to yourself, unknown recipients, empty payloads
	if code, _ := alice.sharepush([]sharerow{alice.sharerowto(aliceuuid, hexuuid("5000", 1), "sealed")}); code != 400 {
		t.Fatalf("self-share: want 400")
	}
	ghost := "cccccccc-1111-2222-3333-444444444444"
	if code, _ := alice.sharepush([]sharerow{alice.sharerowto(ghost, hexuuid("9000", 1), "sealed")}); code != 404 {
		t.Fatalf("unknown recipient: want 404")
	}
	if code, _ := alice.sharepush([]sharerow{alice.sharerowto(bobuuid, hexuuid("e000", 1), "")}); code != 400 {
		t.Fatalf("empty payload: want 400")
	}

	// meta past its cap: no client sets it, and it must not carry what the data
	// cap below keeps out
	meta := strings.Repeat("m", sharemetamaxbytes+1)
	heavy := alice.sharerowto(bobuuid, hexuuid("b200", 1), "sealed")
	heavy.Meta = &meta
	if code, resp := alice.sharepush([]sharerow{heavy}); code != 400 || resp["error"] != "rowtoolarge" {
		t.Fatalf("oversized meta: got %d %v, want 400 rowtoolarge", code, resp)
	}

	// oversized sealed payload
	big := make([]byte, sharemaxbytes+1)
	for i := range big {
		big[i] = 'x'
	}
	if code, resp := alice.sharepush([]sharerow{
		alice.sharerowto(bobuuid, hexuuid("b100", 1), string(big)),
	}); code != 400 || resp["error"] != "rowtoolarge" {
		t.Fatalf("oversized row: got %d %v, want 400 rowtoolarge", code, resp)
	}

	// a client-derived sha256 row uuid (64 hex chars) is accepted
	hashuuid := "a3f2b8c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1"
	if code, _ := alice.sharepush([]sharerow{alice.sharerowto(bobuuid, hashuuid, "sealed")}); code != 200 {
		t.Fatalf("sha256 uuid should be accepted")
	}
	// but not arbitrary strings
	if code, _ := alice.sharepush([]sharerow{alice.sharerowto(bobuuid, "not a uuid!", "sealed")}); code != 400 {
		t.Fatalf("malformed uuid: want 400")
	}

	// batch size caps, both ends
	if code, _ := alice.sharepush([]sharerow{}); code != 400 {
		t.Fatalf("empty batch: want 400")
	}
	toobig := make([]sharerow, sharebatchmax+1)
	for i := range toobig {
		toobig[i] = alice.sharerowto(bobuuid, hexuuid("b000", i), "sealed")
	}
	if code, _ := alice.sharepush(toobig); code != 400 {
		t.Fatalf("oversized batch: want 400")
	}
}

// a row id belongs to its sender. the handshake channels' ids are sha256 of two
// user uuids, which anybody can look up, so anybody can compute the id of
// somebody else's follow request — and while ids were unique across the whole
// table, pushing a row under one replaced the original. it is now only
// another row, from its real sender, and the original survives it whichever
// way round it comes: parked before, or pushed after.
func TestShareRowIdsAreScopedToTheSender(t *testing.T) {
	base := newserver(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	mallory := bootstrapuser(t, base, malloryuuid, "mallory001", mallorydevice)

	sum := sha256.Sum256([]byte("hejje:share:v1|" + aliceuuid + "|" + bobuuid + "|relationships|-"))
	id := hex.EncodeToString(sum[:])
	for _, step := range []struct {
		who  *testclient
		data string
	}{
		{mallory, "parked ahead"},
		{alice, "follow request"},
		{mallory, "pushed over"},
	} {
		if code, resp := step.who.sharepush([]sharerow{step.who.sharerowto(bobuuid, id, step.data)}); code != 200 {
			t.Fatalf("push %q: got %d %v", step.data, code, resp)
		}
	}

	_, resp := bob.do("GET", "/v1/secureshare/pull?after=0", nil)
	rows, _ := resp["rows"].([]any)
	got := map[string]string{} // sender -> data
	for _, r := range rows {
		m := r.(map[string]any)
		got[m["fromuseruuid"].(string)] = m["data"].(string)
	}
	if got[aliceuuid] != "follow request" {
		t.Fatalf("alice's request did not survive another account reusing its id: bob sees %v", got)
	}
	// a sender still replaces their own row, which every re-send and edit relies on
	if len(rows) != 2 || got[malloryuuid] != "pushed over" {
		t.Fatalf("want one row per sender, mallory's replaced by her second push: got %d rows %v", len(rows), got)
	}
}

// every stranger a push reaches is charged to the sender, and one request may
// reach at most coldburst of them. charged per request, one push reached two
// hundred strangers, each sent a wake. past the cap the answer is pairquota,
// the one the clients take as final for a batch and re-send per recipient;
// inside it, the limiter paces them.
func TestColdFanoutIsChargedPerStranger(t *testing.T) {
	base := newserver(t)
	mallory := bootstrapuser(t, base, malloryuuid, "mallory001", mallorydevice)
	strangers := make([]string, coldburst+1)
	for i := range strangers {
		tc := newclient(t, base)
		tc.useruuid, tc.deviceuuid = hexuuid("dd", i), hexuuid("d1", i)
		tc.forwardedfor = fmt.Sprintf("198.51.100.%d", i+1) // strangers sign up from their own homes
		if code, resp := tc.do("POST", "/v1/sync/bootstrap", bootstrapbodyfor(tc, fmt.Sprintf("r%09d", i))); code != 200 {
			t.Fatalf("stranger %d: got %d %v", i, code, resp)
		}
		strangers[i] = tc.useruuid
	}
	rowsto := func(prefix string, to []string) []sharerow {
		rows := make([]sharerow, len(to))
		for i, u := range to {
			rows[i] = mallory.sharerowto(u, hexuuid(prefix, i), "sealed")
		}
		return rows
	}

	if code, resp := mallory.sharepush(rowsto("e1", strangers)); code != 429 || resp["error"] != "pairquota" {
		t.Fatalf("one more stranger than the burst in one request: got %d %v, want 429 pairquota", code, resp)
	}
	if code, resp := mallory.sharepush(rowsto("e2", strangers[:coldburst])); code != 200 {
		t.Fatalf("the burst itself: got %d %v", code, resp)
	}
	// which spent the bucket: the next stranger waits, even alone
	if code, resp := mallory.sharepush(rowsto("e3", strangers[coldburst:])); code != 429 || resp["error"] != "ratelimited" {
		t.Fatalf("a stranger past the spent burst: got %d %v, want 429 ratelimited", code, resp)
	}
}

// the rebuild that takes a mailbox from the old table-wide key to the
// sender's. rowids are every client's pull cursor, so they come through it
// untouched, and so does every row.
func TestUpgradeScopesShareRowIdsToTheSender(t *testing.T) {
	dir := t.TempDir()
	old, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "central.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// the table as every database before this build has it, with the gaps in
	// its rowids that replaces and the sweep leave behind
	if _, err := old.Exec(`CREATE TABLE secureshare (
		uuid TEXT NOT NULL UNIQUE, fromuseruuid TEXT NOT NULL, touseruuid TEXT NOT NULL,
		createdat INTEGER NOT NULL, modifiedat INTEGER NOT NULL, data TEXT NOT NULL,
		deleted INTEGER NOT NULL DEFAULT 0, meta TEXT)`); err != nil {
		t.Fatalf("old schema: %v", err)
	}
	want := map[int64]string{3: "r-a", 7: "r-b", 12: "r-c"}
	for rowid, uuid := range want {
		if _, err := old.Exec(
			`INSERT INTO secureshare (rowid, uuid, fromuseruuid, touseruuid, createdat, modifiedat, data)
			 VALUES (?, ?, ?, ?, 1, 1, 'sealed')`, rowid, uuid, aliceuuid, bobuuid); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	old.Close()

	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral over the old schema: %v", err)
	}
	rows, err := c.db.Query(`SELECT rowid, uuid FROM secureshare ORDER BY rowid`)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	got := map[int64]string{}
	for rows.Next() {
		var rowid int64
		var uuid string
		rows.Scan(&rowid, &uuid)
		got[rowid] = uuid
	}
	rows.Close()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("rows or rowids changed in the rebuild: got %v, want %v", got, want)
	}

	// the key is the sender's now: bob may use alice's id without touching her row
	if err := c.upsertshares([]sharerow{{
		UUID: "r-b", FromUUID: bobuuid, ToUUID: aliceuuid, CreatedAt: 2, ModifiedAt: 2, Data: "reply",
	}}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if n := sharecount(t, c); n != 4 {
		t.Fatalf("bob's row replaced alice's: %d rows, want 4", n)
	}
	// and a reopen finds nothing left to rebuild
	c.db.Close()
	reopened, err := opencentral(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if n := sharecount(t, reopened); n != 4 {
		t.Fatalf("after reopening: %d rows, want 4", n)
	}
}

// what makes a removal recognizable is an id both ends compute the same way,
// so it is pinned to the clients' own: Kdf.hash of the same string, checked
// here against a value worked out apart from this code
func TestShareUUIDMatchesTheClients(t *testing.T) {
	want := "75866549a689fca383f0f8579a9c36345a2ceb70279f4f91cba063bd7b41e437"
	if got := shareuuid("a", "b", "relationships", "unfollow"); got != want {
		t.Fatalf("shareuuid = %s, want %s", got, want)
	}
}

// both kinds of removal outlive the account that sent them, and nothing else
// it sent does: not the activity beside them, not a removal's id borrowed from
// another pair
func TestShareDeleteUserKeepsOnlyRemovals(t *testing.T) {
	c := sweepcentral(t)
	row := func(uuid, from, to string) sharerow {
		return sharerow{UUID: uuid, FromUUID: from, ToUUID: to, CreatedAt: 1, ModifiedAt: 1, Data: "d"}
	}
	gone := shareuuid(aliceuuid, bobuuid, "relationships", "removefollower")
	left := shareuuid(aliceuuid, bobuuid, "relationships", "unfollow")
	if err := c.upsertshares([]sharerow{
		row(hexuuid("aa00", 1), aliceuuid, bobuuid),
		row(shareuuid(aliceuuid, bobuuid, "relationships", "accept"), aliceuuid, bobuuid),
		row(gone, aliceuuid, bobuuid),
		row(left, aliceuuid, bobuuid),
		row(shareuuid(bobuuid, aliceuuid, "relationships", "unfollow"), aliceuuid, testuser),
		row(hexuuid("bb00", 1), bobuuid, aliceuuid),
		row(hexuuid("bb00", 2), bobuuid, testuser),
	}); err != nil {
		t.Fatalf("upsertshares: %v", err)
	}
	if err := c.deleteuser(aliceuuid); err != nil {
		t.Fatalf("deleteuser: %v", err)
	}
	forbob, _, err := c.pullshares(bobuuid, 0, 100)
	if err != nil || len(forbob) != 2 || forbob[0].UUID != gone || forbob[1].UUID != left {
		t.Fatalf("bob's mailbox: %+v err=%v, want the two removals in order", forbob, err)
	}
	if n := sharecount(t, c); n != 3 {
		t.Fatalf("%d rows left, want the two removals and bob's own message", n)
	}
}

// the newest rows in the mailbox are the likeliest to belong to whoever just
// left, and the recipients' cursors are already past them. whatever is written
// next has to land beyond those cursors or it is never delivered, with nothing
// to show for it on either side.
func TestMailboxNumbersAreNeverReused(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	send := func(uuid, from string) {
		t.Helper()
		if err := c.upsertshares([]sharerow{
			{UUID: uuid, FromUUID: from, ToUUID: bobuuid, CreatedAt: 1, ModifiedAt: 1, Data: "d"},
		}); err != nil {
			t.Fatalf("upsertshares: %v", err)
		}
	}
	next := func(cursor int64, want string) int64 {
		t.Helper()
		rows, after, err := c.pullshares(bobuuid, cursor, 100)
		if err != nil || len(rows) != 1 || rows[0].UUID != want {
			t.Fatalf("past %d: %+v err=%v, want only %s", cursor, rows, err, want)
		}
		return after
	}

	send(hexuuid("aa00", 1), aliceuuid)
	cursor := next(0, hexuuid("aa00", 1))
	if err := c.deleteuser(aliceuuid); err != nil {
		t.Fatalf("deleteuser: %v", err)
	}
	send(hexuuid("cc00", 1), testuser)
	cursor = next(cursor, hexuuid("cc00", 1))

	// and not after a restart either, which finds the mailbox emptied
	if err := c.deleteuser(testuser); err != nil {
		t.Fatalf("deleteuser: %v", err)
	}
	c.db.Close()
	if c, err = opencentral(dir); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	send(hexuuid("cc00", 2), testuser)
	next(cursor, hexuuid("cc00", 2))
}

// the upgrade to a build that counts for itself has to clear what the one before
// it gave out and took back: recipients are past numbers no row has any more,
// and nothing in the mailbox says how far. so has going back to a backup.
func TestMailboxNumbersStartPastEveryCursor(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	seedshares(t, c, 5, time.Now().Unix())
	_, cursor, err := c.pullshares(bobuuid, 0, 100)
	if err != nil || cursor == 0 {
		t.Fatalf("pullshares: cursor %d, err=%v", cursor, err)
	}
	// the newest of them went with an account, under a build without the count
	if _, err := c.db.Exec(`DELETE FROM secureshare WHERE rowid > ?`, cursor-4); err != nil {
		t.Fatal(err)
	}
	if _, err := c.db.Exec(`DROP TABLE sharerowid`); err != nil {
		t.Fatal(err)
	}
	c.db.Close()

	if c, err = opencentral(dir); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	sent := hexuuid("cc00", 1)
	if err := c.upsertshares([]sharerow{
		{UUID: sent, FromUUID: testuser, ToUUID: bobuuid, CreatedAt: 1, ModifiedAt: 1, Data: "d"},
	}); err != nil {
		t.Fatalf("upsertshares: %v", err)
	}
	rows, _, err := c.pullshares(bobuuid, cursor, 100)
	if err != nil || len(rows) != 1 || rows[0].UUID != sent {
		t.Fatalf("past %d: %+v err=%v, want the new message", cursor, rows, err)
	}
}

// the messages ending a deleted account's follows stay in the mailbox for a
// while, and the next start must not take them for proof that its pairs are
// missing: who it knew would then be written down again, and for good.
func TestDeletedAccountsPairsStayGone(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	for _, uuid := range []string{aliceuuid, bobuuid, testuser} {
		if err := c.createprofile(profile{
			UUID: uuid, ShortUUID: uuid[:10], FirstName: "A", LastName: "B", PublicKey: "k",
		}); err != nil {
			t.Fatalf("createprofile: %v", err)
		}
	}
	row := func(uuid, from, to string) sharerow {
		return sharerow{UUID: uuid, FromUUID: from, ToUUID: to, CreatedAt: 1, ModifiedAt: 1, Data: "d"}
	}
	if err := c.upsertshares([]sharerow{
		row(shareuuid(aliceuuid, bobuuid, "relationships", "removefollower"), aliceuuid, bobuuid),
		row(hexuuid("bb00", 1), bobuuid, aliceuuid),
		row(hexuuid("bb00", 2), bobuuid, testuser),
	}); err != nil {
		t.Fatalf("upsertshares: %v", err)
	}
	if err := c.deleteuser(aliceuuid); err != nil {
		t.Fatalf("deleteuser: %v", err)
	}
	c.db.Close()

	if c, err = opencentral(dir); err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if n := sharecount(t, c); n != 2 {
		t.Fatalf("%d rows left, want alice's removal and bob's message", n)
	}
	var hers, all int
	if err := c.db.QueryRow(
		`SELECT COUNT(CASE WHEN fromuseruuid = ? OR touseruuid = ? THEN 1 END), COUNT(*) FROM sharepair`,
		aliceuuid, aliceuuid).Scan(&hers, &all); err != nil {
		t.Fatal(err)
	}
	if hers != 0 || all != 1 {
		t.Fatalf("%d pairs, %d of them alice's, want only bob's other one", all, hers)
	}
}

// with no follows to end, deleting a user clears every mailbox row touching
// them, both directions
func TestShareDeleteUser(t *testing.T) {
	dir := t.TempDir()
	c, err := opencentral(dir)
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	rows := []sharerow{
		{UUID: "r-1", FromUUID: aliceuuid, ToUUID: bobuuid, CreatedAt: 1, ModifiedAt: 1, Data: "d"},
		{UUID: "r-2", FromUUID: bobuuid, ToUUID: aliceuuid, CreatedAt: 1, ModifiedAt: 1, Data: "d"},
	}
	if err := c.upsertshares(rows); err != nil {
		t.Fatalf("upsertshares: %v", err)
	}
	if err := c.deleteuser(aliceuuid); err != nil {
		t.Fatalf("deleteuser: %v", err)
	}
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM secureshare`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("secureshare after deleteuser: n=%d err=%v, want 0", n, err)
	}
}

func itoa(i int) string { return fmt.Sprintf("%d", i) }

// ─── retention ──────────────────────────────────────────────────────────────

// the sweep's contract in one place: rows go only when the recipient has
// provably read them. the three negative cases below are the ones that would
// be silent data loss in production rather than a failing request.

const day = int64(24 * 60 * 60)

func sweepcentral(t *testing.T) *central {
	t.Helper()
	c, err := opencentral(t.TempDir())
	if err != nil {
		t.Fatalf("opencentral: %v", err)
	}
	return c
}

func sharecount(t *testing.T, c *central) int {
	t.Helper()
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM secureshare`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

// seeds n rows alice->bob at [createdat], returning the highest rowid
func seedshares(t *testing.T, c *central, n int, createdat int64) int64 {
	t.Helper()
	rows := make([]sharerow, n)
	for i := range rows {
		rows[i] = sharerow{
			UUID: hexuuid("dddd", i), FromUUID: aliceuuid, ToUUID: bobuuid,
			CreatedAt: createdat, ModifiedAt: createdat, Data: "sealed",
		}
	}
	if err := c.upsertshares(rows); err != nil {
		t.Fatalf("upsertshares: %v", err)
	}
	var max int64
	if err := c.db.QueryRow(`SELECT COALESCE(MAX(rowid), 0) FROM secureshare`).Scan(&max); err != nil {
		t.Fatalf("max rowid: %v", err)
	}
	return max
}

func TestSweepRemovesConsumedRowsPastTheTTL(t *testing.T) {
	c := sweepcentral(t)
	now := int64(1_800_000_000)
	max := seedshares(t, c, 5, now-20*day)

	if err := c.recordsharecursor(bobuuid, max); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	n, err := c.sweepshares(now)
	if err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	if n != 5 || sharecount(t, c) != 0 {
		t.Fatalf("swept=%d remaining=%d, want 5 and 0", n, sharecount(t, c))
	}
}

// the whole reason the sweep is cursor-driven. an unread tombstone or
// removefollower dropped by age alone is silent, permanent divergence.
func TestSweepKeepsRowsTheRecipientNeverRead(t *testing.T) {
	c := sweepcentral(t)
	now := int64(1_800_000_000)
	seedshares(t, c, 5, now-100*day)

	// bob has never pulled, so there is no cursor row for him at all
	n, err := c.sweepshares(now)
	if err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	if n != 0 || sharecount(t, c) != 5 {
		t.Fatalf("swept=%d remaining=%d, want 0 and 5 — undelivered rows must survive any age",
			n, sharecount(t, c))
	}
}

// a client halfway through its mailbox keeps everything past its cursor
func TestSweepStopsAtTheRecipientsCursor(t *testing.T) {
	c := sweepcentral(t)
	now := int64(1_800_000_000)
	seedshares(t, c, 10, now-20*day)

	var third int64
	if err := c.db.QueryRow(`SELECT rowid FROM secureshare ORDER BY rowid LIMIT 1 OFFSET 2`).Scan(&third); err != nil {
		t.Fatalf("third rowid: %v", err)
	}
	if err := c.recordsharecursor(bobuuid, third); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	if _, err := c.sweepshares(now); err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	if got := sharecount(t, c); got != 7 {
		t.Fatalf("remaining=%d, want 7 — only rows at or below the cursor may go", got)
	}
}

// consumed but still inside the grace period: a client re-reading a page it
// failed to commit must still find it
func TestSweepKeepsConsumedRowsInsideTheTTL(t *testing.T) {
	c := sweepcentral(t)
	now := int64(1_800_000_000)
	max := seedshares(t, c, 4, now-2*day)

	if err := c.recordsharecursor(bobuuid, max); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	if _, err := c.sweepshares(now); err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	if got := sharecount(t, c); got != 4 {
		t.Fatalf("remaining=%d, want 4 — the ttl is a grace period on top of the cursor", got)
	}
}

// the backstop: a recipient who never comes back must not pin their senders'
// rows forever, even though nothing was ever delivered
func TestSweepBackstopCollectsAbandonedMailboxes(t *testing.T) {
	c := sweepcentral(t)
	now := int64(1_800_000_000)
	seedshares(t, c, 3, now-200*day)

	n, err := c.sweepshares(now)
	if err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	if n != 3 || sharecount(t, c) != 0 {
		t.Fatalf("swept=%d remaining=%d, want 3 and 0", n, sharecount(t, c))
	}
}

// one silent recipient must not hold anyone else's mailbox open
func TestSweepIsPerRecipient(t *testing.T) {
	c := sweepcentral(t)
	now := int64(1_800_000_000)
	rows := []sharerow{
		{UUID: hexuuid("eeee", 1), FromUUID: aliceuuid, ToUUID: bobuuid,
			CreatedAt: now - 20*day, ModifiedAt: 1, Data: "d"},
		{UUID: hexuuid("eeee", 2), FromUUID: bobuuid, ToUUID: aliceuuid,
			CreatedAt: now - 20*day, ModifiedAt: 1, Data: "d"},
	}
	if err := c.upsertshares(rows); err != nil {
		t.Fatalf("upsertshares: %v", err)
	}
	// only bob has read his mailbox
	var max int64
	c.db.QueryRow(`SELECT MAX(rowid) FROM secureshare`).Scan(&max)
	if err := c.recordsharecursor(bobuuid, max); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	if _, err := c.sweepshares(now); err != nil {
		t.Fatalf("sweepshares: %v", err)
	}
	var to string
	if err := c.db.QueryRow(`SELECT touseruuid FROM secureshare`).Scan(&to); err != nil {
		t.Fatalf("remaining row: %v", err)
	}
	if to != aliceuuid {
		t.Fatalf("remaining row addressed to %s, want alice — bob's read row should have gone", to)
	}
}

// two devices on one account pull independently; the older one resuming must
// not lower the mark and un-deliver rows the other already has
func TestShareCursorOnlyEverRises(t *testing.T) {
	c := sweepcentral(t)
	if err := c.recordsharecursor(bobuuid, 500); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	if err := c.recordsharecursor(bobuuid, 20); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	var delivered int64
	if err := c.db.QueryRow(
		`SELECT delivered FROM sharecursor WHERE useruuid = ?`, bobuuid).Scan(&delivered); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if delivered != 500 {
		t.Fatalf("delivered=%d, want 500", delivered)
	}
}

// a fresh client starting at cursor zero must not write a mark
func TestShareCursorIgnoresTheZeroCursor(t *testing.T) {
	c := sweepcentral(t)
	if err := c.recordsharecursor(bobuuid, 0); err != nil {
		t.Fatalf("recordsharecursor: %v", err)
	}
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM sharecursor`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("sharecursor rows=%d, want 0", n)
	}
}

// the pull handler must record the cursor the *client* reports, not the one it
// hands back — a page the client crashes halfway through is not delivered
func TestPullRecordsTheReportedCursor(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	if code, resp := bob.sharepush([]sharerow{
		bob.sharerowto(aliceuuid, hexuuid("ffff", 1), "sealed"),
		bob.sharerowto(aliceuuid, hexuuid("ffff", 2), "sealed"),
	}); code != 200 {
		t.Fatalf("push: got %d %v", code, resp)
	}

	// alice reads the mailbox from scratch. she reports cursor 0, so despite
	// being handed two rows nothing is yet provably hers.
	if code, resp := alice.do("GET", "/v1/secureshare/pull?after=0", nil); code != 200 {
		t.Fatalf("first pull: got %d %v", code, resp)
	}
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM sharecursor`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("sharecursor rows=%d after a cursor-zero pull, want 0 — handing rows out is not delivery", n)
	}

	// next poll, she comes back having committed the page
	var max int64
	if err := c.db.QueryRow(`SELECT MAX(rowid) FROM secureshare`).Scan(&max); err != nil {
		t.Fatalf("max rowid: %v", err)
	}
	if code, resp := alice.do("GET", "/v1/secureshare/pull?after="+itoa(int(max)), nil); code != 200 {
		t.Fatalf("second pull: got %d %v", code, resp)
	}
	var delivered int64
	if err := c.db.QueryRow(
		`SELECT delivered FROM sharecursor WHERE useruuid = ?`, aliceuuid).Scan(&delivered); err != nil {
		t.Fatalf("read cursor: %v", err)
	}
	if delivered != max {
		t.Fatalf("delivered=%d, want %d", delivered, max)
	}

	// and only now will the sweep collect those rows. relative to now, since a
	// pushed row is dated by the server's clock (see sharecreatedat).
	if got, err := c.sweepshares(time.Now().Unix() + 20*day); err != nil || got != 2 {
		t.Fatalf("sweepshares: swept=%d err=%v, want 2", got, err)
	}
}

// the sweep reads createdat, so the sender does not get to choose it: a row
// dated years ahead would never be old enough to sweep, and one dated 1970 would
// be swept before its recipient could pull it.
func TestPushedRowsAreDatedByTheServer(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)
	now := time.Now().Unix()

	rows := []sharerow{
		alice.sharerowto(bobuuid, hexuuid("da7e", 1), "from the future"),
		alice.sharerowto(bobuuid, hexuuid("da7e", 2), "from 1970"),
		alice.sharerowto(bobuuid, hexuuid("da7e", 3), "an honest clock, a minute slow"),
	}
	rows[0].CreatedAt = now + 10*365*day
	rows[1].CreatedAt = 1
	rows[2].CreatedAt = now - 60
	if code, resp := alice.sharepush(rows); code != 200 {
		t.Fatalf("push: got %d %v", code, resp)
	}
	for _, tc := range []struct {
		uuid      string
		lo, hi    int64
		described string
	}{
		{hexuuid("da7e", 1), now - 5, time.Now().Unix() + 5, "a row from the future"},
		{hexuuid("da7e", 2), now - 5, time.Now().Unix() + 5, "a row from 1970"},
		{hexuuid("da7e", 3), now - 60, now - 60, "an honest clock"},
	} {
		var createdat int64
		if err := c.db.QueryRow(`SELECT createdat FROM secureshare WHERE uuid = ?`, tc.uuid).Scan(&createdat); err != nil {
			t.Fatalf("read back: %v", err)
		}
		if createdat < tc.lo || createdat > tc.hi {
			t.Errorf("%s was stored at %d, want within [%d, %d]", tc.described, createdat, tc.lo, tc.hi)
		}
	}
}

// a peeking reader (the windows client) applies nothing, so however far its
// cursor gets it must never count as delivery, or the sweep would take rows
// no phone of the account has applied
func TestPeekingPullIsNotDelivery(t *testing.T) {
	base, c := newservercentral(t)
	alice := bootstrapuser(t, base, aliceuuid, "alice00001", alicedevice)
	bob := bootstrapuser(t, base, bobuuid, "bob0000001", bobdevice)

	if code, resp := bob.sharepush([]sharerow{
		bob.sharerowto(aliceuuid, hexuuid("ffff", 1), "sealed"),
		bob.sharerowto(aliceuuid, hexuuid("ffff", 2), "sealed"),
	}); code != 200 {
		t.Fatalf("push: got %d %v", code, resp)
	}
	var max int64
	if err := c.db.QueryRow(`SELECT MAX(rowid) FROM secureshare`).Scan(&max); err != nil {
		t.Fatalf("max rowid: %v", err)
	}

	code, resp := alice.do("GET", "/v1/secureshare/pull?after="+itoa(int(max))+"&peek=1", nil)
	if code != 200 {
		t.Fatalf("peek pull: got %d %v", code, resp)
	}
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM sharecursor`).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Fatalf("sharecursor rows=%d after a peek, want 0", n)
	}
	// past the consumed-row ttl, well inside the abandoned-mailbox backstop
	if got, err := c.sweepshares(time.Now().Unix() + 30*day); err != nil || got != 0 {
		t.Fatalf("sweepshares: swept=%d err=%v, want 0 — nothing was delivered", got, err)
	}

	// a peek still reads like any pull
	if code, resp := alice.do("GET", "/v1/secureshare/pull?after=0&peek=1", nil); code != 200 {
		t.Fatalf("peek from zero: got %d %v", code, resp)
	} else if rows, _ := resp["rows"].([]any); len(rows) != 2 {
		t.Fatalf("peek from zero: rows=%d, want 2", len(rows))
	}
}
