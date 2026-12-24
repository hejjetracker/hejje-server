// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// the central database holds the minimum the server must read to operate:
// the plaintext profile subset (feed/lookup + auth publickey + encrypted key
// backup) and the device registry. everything else lives encrypted in the
// per-user vaults.
const centralddl = `
CREATE TABLE IF NOT EXISTS profiles (
	uuid TEXT NOT NULL UNIQUE,
	shortuuid TEXT NOT NULL UNIQUE,
	-- the user-chosen @handle. a lookup shortcut and nothing more: no other
	-- table references one, so it can be given up and re-claimed by somebody
	-- else without leaving a dangling pointer anywhere. null until claimed,
	-- always lowercase, unique among handles and against every shortuuid.
	-- see handle.go.
	handle TEXT,
	handleupdatedat INTEGER,
	firstname TEXT NOT NULL,
	lastname TEXT NOT NULL,
	publickey TEXT NOT NULL,
	-- the account's x-wing key and the identity key's signature over it, both
	-- null until a client that can open what is sealed to it publishes them.
	-- see pqkey.go.
	pqkey TEXT,
	pqkeysig TEXT,
	keybackup TEXT,
	profileimage TEXT,
	bannerimage TEXT,
	followingcount INTEGER NOT NULL DEFAULT 0,
	followercount INTEGER NOT NULL DEFAULT 0,
	meta TEXT,
	createdat INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
	uuid TEXT NOT NULL UNIQUE,
	useruuid TEXT NOT NULL,
	name TEXT NOT NULL,
	agent TEXT NOT NULL,
	-- 'active' or 'revoked'. a revoked row is a tombstone rather than a
	-- deletion so the device manager can still show "signed out" for a phone
	-- that has not connected since, and so the uuid cannot be re-registered
	-- silently; sweepdevices drops it once it is long past useful.
	status TEXT NOT NULL,
	cookiehash TEXT NOT NULL,
	createdat INTEGER NOT NULL,
	lastseenat INTEGER NOT NULL,
	-- the build the app is running *now*, as the client reports it on every
	-- request (see appversion in auth.go). deliberately not part of agent,
	-- which is the os and is fixed at registration: this one moves with every
	-- update, and "who is still on the build with the bug" is the question it
	-- exists to answer. null until a client old enough to predate the header
	-- updates itself.
	appversion TEXT,
	-- when the user signed this device out from another one. null while active.
	revokedat INTEGER,
	-- push wake-ups. null until the device reports a token, and null again
	-- once the provider rejects it: a device without one simply never gets
	-- woken and falls back to polling the mailbox on foreground.
	pushtoken TEXT,
	pushplatform TEXT,
	pushupdatedat INTEGER,
	-- the newest request-signature version this device has used. null, read as
	-- 1, until it signs a request with version 2, after which version 1 from it
	-- is refused (see verifydevice in auth.go).
	sigversion INTEGER,
	-- what this device can do with a message sealed to the account's x-wing
	-- key (see pqkey.go): 1 can open it, 0 never opens one, null has not said.
	pqready INTEGER
);
CREATE TABLE IF NOT EXISTS secureshare ` + securesharetable + `;
CREATE INDEX IF NOT EXISTS secureshare_to ON secureshare(touseruuid);
CREATE INDEX IF NOT EXISTS secureshare_createdat ON secureshare(createdat);
-- how far each recipient has provably consumed their mailbox, so the sweep
-- can drop delivered rows without ever dropping undelivered ones. written
-- from the cursor the client itself sends back, never from what was handed
-- out — see recordsharecursor.
CREATE TABLE IF NOT EXISTS sharecursor (
	useruuid TEXT NOT NULL UNIQUE,
	delivered INTEGER NOT NULL,
	updatedat INTEGER NOT NULL
);
-- every (sender, recipient) pair that has ever pushed, which is what the
-- cold-pair gate reads (see pairreplied). a standing record rather than a
-- question asked of the mailbox itself: warmth used to be inferred from rows
-- being present, which quietly stopped being true once the sweep started
-- removing delivered ones — fifteen days after a follow request was consumed,
-- the pair the request had warmed went cold again and the quota began
-- rejecting the accepter's own content.
--
-- the cost is that the server now keeps who-messaged-whom after the messages
-- themselves are gone. it sees both uuids on every push regardless, so this
-- reveals nothing new about a live pair, but it does outlive the traffic, and
-- deleteuser is what bounds it.
CREATE TABLE IF NOT EXISTS sharepair (
	fromuseruuid TEXT NOT NULL,
	touseruuid TEXT NOT NULL,
	firstat INTEGER NOT NULL,
	PRIMARY KEY (fromuseruuid, touseruuid)
);
-- the highest rowid the mailbox has ever given out. a rowid is every
-- recipient's pull cursor, and sqlite's own choice of the next one is the
-- highest present plus one: take away the newest rows, as deleting an account
-- does, and it hands the same numbers out again, to messages whose recipients
-- have already read past them and will never ask. one row, moved on by every
-- start: see sharerowidgap.
CREATE TABLE IF NOT EXISTS sharerowid (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	last INTEGER NOT NULL
);
-- accounts whose owner deleted them, so that a second device still signed in
-- to one is told to erase its copy. without this it would be told the account
-- is unknown, which is how a server that lost data asks for a re-upload, and
-- it would bring the whole account back. a hash of the uuid and never the uuid
-- itself: the question is only ever "is this one gone", and the table should
-- not be a list of who was. kept for good, since a phone can spend years in a
-- drawer. see account.go.
CREATE TABLE IF NOT EXISTS deletedaccounts (
	uuidhash TEXT NOT NULL UNIQUE,
	deletedat INTEGER NOT NULL
);
-- pre-release leftovers of the plaintext follow/keys handshake, replaced
-- wholesale by the E2E secureshare mailbox
DROP TABLE IF EXISTS follows;
DROP TABLE IF EXISTS keys;`

// the mailbox table's columns, shared by the ddl above and by the rebuild in
// migrate that brings an older database up to them.
//
// a row uuid is unique per *sender*, not across the table. the clients derive
// it as sha256(from|to|table|object), so no honest sender ever collides with
// another — but the handshake channels' ids are built from nothing but two
// user uuids, which any profile lookup returns, and with a table-wide key the
// INSERT OR REPLACE in upsertshares let any account compute one and replace
// somebody else's follow request, acceptance or removal with a row of its own.
// scoped to the sender, a reused id is simply another row from its actual
// sender: it can neither replace the original nor be parked ahead of it to
// block it.
const securesharetable = `(
	uuid TEXT NOT NULL,
	fromuseruuid TEXT NOT NULL,
	touseruuid TEXT NOT NULL,
	createdat INTEGER NOT NULL,
	modifiedat INTEGER NOT NULL,
	data TEXT NOT NULL,
	deleted INTEGER NOT NULL DEFAULT 0,
	meta TEXT,
	UNIQUE (fromuseruuid, uuid)
)`

type profile struct {
	UUID      string `json:"uuid"`
	ShortUUID string `json:"shortuuid"`
	// null until claimed. read-only on this struct: both createprofile and
	// updateprofile ignore it, so the only way to set one is the validated
	// claim path in handle.go.
	Handle *string `json:"handle"`

	FirstName string  `json:"firstname"`
	LastName  string  `json:"lastname"`
	PublicKey string  `json:"publickey"`
	KeyBackup *string `json:"keybackup"`

	// the x-wing key others seal share keys to, and the identity key's
	// signature over it. nil while any device the account is using could not
	// open such a message. read-only on this struct, like the handle: the only
	// way to set one is the checked path in pqkey.go.
	PQKey    *string `json:"-"`
	PQKeySig *string `json:"-"`

	// images are opaque client-encoded strings (base64 bytes today)
	ProfileImage *string `json:"profileimage"`
	BannerImage  *string `json:"bannerimage"`

	// client-reported: the E2E relationships table on the client is the
	// authoritative graph (the handshake travels encrypted through the
	// secureshare mailbox), so the server can only mirror counts for display
	FollowingCount int64 `json:"followingcount"`
	FollowerCount  int64 `json:"followercount"`

	// free-form json for future plaintext profile extras
	Meta *string `json:"meta"`
}

// caps on the plaintext profile, which the server stores verbatim and hands to
// every user who looks it up. each is far past anything real — the longest
// name stored is 14 bytes, every image is an r2: pointer of about 110, and
// meta and keybackup have never been set — so only a body that is not a
// profile can reach one. the image cap leaves room for a legacy inline base64
// thumbnail, which the clients still know how to read.
const (
	maxnamebytes      = 512
	maximagebytes     = 256 << 10
	maxmetabytes      = 16 << 10
	maxkeybackupbytes = 16 << 10
)

// the first field of [p] past its cap, or "" when none is
func (p *profile) oversize() string {
	switch {
	case len(p.FirstName) > maxnamebytes:
		return "firstname"
	case len(p.LastName) > maxnamebytes:
		return "lastname"
	case p.ProfileImage != nil && len(*p.ProfileImage) > maximagebytes:
		return "profileimage"
	case p.BannerImage != nil && len(*p.BannerImage) > maximagebytes:
		return "bannerimage"
	case p.Meta != nil && len(*p.Meta) > maxmetabytes:
		return "meta"
	case p.KeyBackup != nil && len(*p.KeyBackup) > maxkeybackupbytes:
		return "keybackup"
	}
	return ""
}

// the subset served to other users: everything except the keybackup — only
// its owner can decrypt it, but there is no reason to hand the ciphertext out
func (p *profile) publicview() map[string]any {
	return map[string]any{
		"uuid":           p.UUID,
		"shortuuid":      p.ShortUUID,
		"handle":         p.Handle,
		"firstname":      p.FirstName,
		"lastname":       p.LastName,
		"publickey":      p.PublicKey,
		"pqkey":          p.PQKey,
		"pqkeysig":       p.PQKeySig,
		"profileimage":   p.ProfileImage,
		"bannerimage":    p.BannerImage,
		"followingcount": p.FollowingCount,
		"followercount":  p.FollowerCount,
		"meta":           p.Meta,
	}
}

type deviceinfo struct {
	UUID  string `json:"uuid"`
	Name  string `json:"name"`
	Agent string `json:"agent"`
}

type central struct {
	db *sql.DB
	// per-sender token bucket for secureshare pushes into cold pairs (see
	// securesharepush); authenticated but otherwise ungated, so it needs one
	coldlimit *ratelimiter
	// contentless wake-ups for mailbox recipients. nil when unconfigured —
	// every method on it tolerates that, so callers never check.
	push *pusher
	// the pro launch claim window. nil when unconfigured, which means there is
	// no offer and every claim answers nooffer. see billing.go.
	claim *claimconfig
	// the two stores. nil when their credentials are unset, which makes the
	// store billing endpoints answer 503 and leaves every other endpoint —
	// including the entitlement read and the launch claim — working. that is
	// every local dev run and every test. see BILLING.md.
	apple *applestore
	play  *playstore
}

func opencentral(dir string) (*central, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)",
		filepath.Join(dir, "central.db"))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(centralddl); err != nil {
		db.Close()
		return nil, err
	}
	// separate only so billing.go can hold its own tables. all three are new,
	// so CREATE TABLE IF NOT EXISTS reaches a deployed database without migrate.
	if _, err := db.Exec(billingddl); err != nil {
		db.Close()
		return nil, err
	}
	// likewise codes.go, and for the same reason: both its tables are new.
	if _, err := db.Exec(codesddl); err != nil {
		db.Close()
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	return &central{db: db, coldlimit: newratelimiter(coldburst, coldrefill)}, nil
}

// the ddl above only shapes a *fresh* database — CREATE TABLE IF NOT EXISTS
// silently skips a table that already exists, so a column added after the
// first release never reaches a deployed db through it. sqlite also has no
// ADD COLUMN IF NOT EXISTS, so each addition is guarded by the live schema
// rather than a version counter: idempotent, order-independent, and it stays
// correct whichever release a given deployment is coming from.
func migrate(db *sql.DB) error {
	for _, m := range []struct{ table, column, decl string }{
		{"devices", "pushtoken", "TEXT"},
		{"devices", "pushplatform", "TEXT"},
		{"devices", "pushupdatedat", "INTEGER"},
		{"devices", "revokedat", "INTEGER"},
		{"devices", "appversion", "TEXT"},
		{"devices", "sigversion", "INTEGER"},
		{"devices", "pqready", "INTEGER"},
		{"profiles", "pqkey", "TEXT"},
		{"profiles", "pqkeysig", "TEXT"},
		{"profiles", "handle", "TEXT"},
		{"profiles", "handleupdatedat", "INTEGER"},
	} {
		has, err := hascolumn(db, m.table, m.column)
		if err != nil {
			return err
		}
		if has {
			continue
		}
		// table and column are compile-time constants from the list above,
		// never request data, so the interpolation cannot be injected into
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s",
			m.table, m.column, m.decl)); err != nil {
			return err
		}
	}
	// dropped columns, same shape and the same guard. devices.ipaddress was
	// written on every authenticated request and read by nothing: the last
	// address of a mobile client is a carrier address that changes hourly, so
	// it was never a signal worth showing anyone — while being the one
	// plaintext location trace this server kept about its users. it goes.
	for _, m := range []struct{ table, column string }{
		{"devices", "ipaddress"},
	} {
		has, err := hascolumn(db, m.table, m.column)
		if err != nil {
			return err
		}
		if !has {
			continue
		}
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s DROP COLUMN %s",
			m.table, m.column)); err != nil {
			return err
		}
	}
	if err := scopesharerowids(db); err != nil {
		return err
	}
	// indexes come after the loop rather than living in the ddl block: on a
	// database predating the columns they cover, the ddl runs first and would
	// fail on a column that does not exist yet.
	for _, stmt := range []string{
		// what actually makes a handle claim race-safe — the availability
		// check in front of the write only buys a friendlier error. sqlite
		// treats nulls as distinct, so unclaimed profiles never collide.
		`CREATE UNIQUE INDEX IF NOT EXISTS profiles_handle ON profiles(handle)`,
		// a claim must also be rejected when it matches somebody's shortuuid,
		// which is case-significant base62 while handles are lowercase — so
		// that compare is folded, and needs its own index to stay a lookup
		// rather than a scan of the profile table. deliberately not unique:
		// two real shortuuids may legitimately differ only by case.
		`CREATE INDEX IF NOT EXISTS profiles_shortuuid_fold ON profiles(lower(shortuuid))`,
		// seed sharepair from the mailbox for every pair that predates the
		// table. idempotent and cheap — the mailbox is bounded by the sweep —
		// so it runs on every start rather than once: a pair whose rows were
		// swept before this build shipped is simply not recoverable, and one
		// whose rows are still here must not be treated as cold.
		`INSERT OR IGNORE INTO sharepair (fromuseruuid, touseruuid, firstat)
		 SELECT fromuseruuid, touseruuid, MIN(createdat) FROM secureshare
		 GROUP BY fromuseruuid, touseruuid`,
		// but not for an account that is gone. the messages ending its follows
		// are in the mailbox until the sweep has them (see dropsharesfrom), and
		// the statement above has just read who it knew back out of them.
		`DELETE FROM sharepair
		 WHERE fromuseruuid NOT IN (SELECT uuid FROM profiles)
		    OR touseruuid NOT IN (SELECT uuid FROM profiles)`,
		// where the mailbox's numbering stands: see sharerowidgap.
		fmt.Sprintf(`INSERT INTO sharerowid (id, last)
		 SELECT 1, COALESCE(MAX(rowid), 0) + %[1]d FROM secureshare WHERE true
		 ON CONFLICT(id) DO UPDATE SET last = MAX(last + %[1]d, excluded.last)`, sharerowidgap),
		// an account's devices are read with its profile, so on every request
		// it signs: see pqreadysql.
		`CREATE INDEX IF NOT EXISTS devices_useruuid ON devices(useruuid)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// rebuilds a mailbox made before row uuids were scoped to their sender (see
// securesharetable). sqlite cannot change a table's unique key in place, so
// this is the usual copy, drop and rename, in one transaction, and a no-op on
// every start after the first.
//
// rowids are copied explicitly. they are every client's pull cursor, and a
// rebuild that renumbered them would re-deliver whole mailboxes or skip them.
// the old binary still runs against the new shape — its INSERT OR REPLACE
// conflicts on (fromuseruuid, uuid), which for an honest sender is the same
// row — so rolling back across this needs nothing undone.
func scopesharerowids(db *sql.DB) error {
	var old int
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM (
		   SELECT il.name FROM pragma_index_list('secureshare') AS il
		   JOIN pragma_index_info(il.name) AS ii
		   WHERE il."unique" = 1
		   GROUP BY il.name
		   HAVING COUNT(*) = 1 AND MAX(ii.name) = 'uuid')`).Scan(&old); err != nil || old == 0 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	var rows int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM secureshare`).Scan(&rows); err != nil {
		tx.Rollback()
		return err
	}
	for _, stmt := range []string{
		`CREATE TABLE secureshare_scoped ` + securesharetable,
		`INSERT INTO secureshare_scoped
		   (rowid, uuid, fromuseruuid, touseruuid, createdat, modifiedat, data, deleted, meta)
		 SELECT rowid, uuid, fromuseruuid, touseruuid, createdat, modifiedat, data, deleted, meta
		 FROM secureshare`,
		`DROP TABLE secureshare`,
		`ALTER TABLE secureshare_scoped RENAME TO secureshare`,
		`CREATE INDEX IF NOT EXISTS secureshare_to ON secureshare(touseruuid)`,
		`CREATE INDEX IF NOT EXISTS secureshare_createdat ON secureshare(createdat)`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			tx.Rollback()
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// once per database, so worth seeing in the startup log of the deploy
	// that does it
	log.Printf("secureshare: row uuids scoped to their sender, %d rows rebuilt", rows)
	return nil
}

func hascolumn(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		// cid, name, type, notnull, dflt_value, pk
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (c *central) profilebyuuid(uuid string) (*profile, error) {
	return c.profilewhere("uuid", uuid)
}

func (c *central) profilebyshortuuid(shortuuid string) (*profile, error) {
	return c.profilewhere("shortuuid", shortuuid)
}

// handles are stored lowercase, so the caller's casing never matters here.
func (c *central) profilebyhandle(handle string) (*profile, error) {
	return c.profilewhere("handle", strings.ToLower(handle))
}

// resolves the single string that comes out of a profile link or the search
// box: shortuuid first, then handle. the order matters — a shortuuid is
// permanent and printed onto things, a handle is not — and it is safe to
// depend on because no handle equal to a shortuuid can ever be claimed
// (see handletaken). [value] must arrive with its case intact.
func (c *central) profilebylookup(value string) (*profile, error) {
	if p, err := c.profilebyshortuuid(value); err != nil || p != nil {
		return p, err
	}
	return c.profilebyhandle(value)
}

func (c *central) profilewhere(column, value string) (*profile, error) {
	var p profile
	var ready bool
	err := c.db.QueryRow(
		`SELECT uuid, shortuuid, handle, firstname, lastname, publickey, keybackup,
		        profileimage, bannerimage, followingcount, followercount, meta,
		        pqkey, pqkeysig, `+pqreadysql+`
		 FROM profiles WHERE `+column+` = ?`, time.Now().Add(-pqdevicewindow).UnixMilli(), value).
		Scan(&p.UUID, &p.ShortUUID, &p.Handle, &p.FirstName, &p.LastName, &p.PublicKey, &p.KeyBackup,
			&p.ProfileImage, &p.BannerImage, &p.FollowingCount, &p.FollowerCount, &p.Meta,
			&p.PQKey, &p.PQKeySig, &ready)
	if !ready {
		p.PQKey, p.PQKeySig = nil, nil
	}
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// any handle in [p] is ignored: a handle is only ever granted by the
// validated claim path in handle.go, never by trust-on-first-use.
// no handle can be shadowed by the shortuuid arriving here, however new it is:
// handles are refused the ten-character alphanumeric space a folded shortuuid
// occupies (see handleshapeerror), and bootstrap refuses a shortuuid that is
// not exactly that shape. the two namespaces are disjoint by construction, so
// there is nothing for this to reconcile.
func (c *central) createprofile(p profile) error {
	_, err := c.db.Exec(
		`INSERT INTO profiles (uuid, shortuuid, firstname, lastname, publickey, keybackup,
		                       profileimage, bannerimage, followingcount, followercount, meta, createdat)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.UUID, p.ShortUUID, p.FirstName, p.LastName, p.PublicKey, p.KeyBackup,
		p.ProfileImage, p.BannerImage, p.FollowingCount, p.FollowerCount, p.Meta,
		time.Now().UnixMilli())
	return err
}

// replaces the mutable plaintext subset of a profile. identity fields
// (uuid, shortuuid, publickey) and the keybackup are deliberately not
// touched here — they are fixed at bootstrap.
func (c *central) updateprofile(p profile) error {
	_, err := c.db.Exec(
		`UPDATE profiles SET firstname = ?, lastname = ?, profileimage = ?,
		        bannerimage = ?, followingcount = ?, followercount = ?, meta = ?
		 WHERE uuid = ?`,
		p.FirstName, p.LastName, p.ProfileImage, p.BannerImage,
		p.FollowingCount, p.FollowerCount, p.Meta, p.UUID)
	return err
}

// whether [handle] is unavailable to [uuid]. two ways to be taken: another
// profile already holds it, or — the load-bearing half — it matches anyone's
// shortuuid once case is folded.
//
// the second half is a backstop rather than the rule. handleshapeerror already
// refuses every string a folded shortuuid could be, so it should never fire —
// it stays because it costs nothing (same query, same index) and is what would
// still catch a collision if that shape rule were ever loosened.
func (c *central) handletaken(handle, uuid string) (bool, error) {
	var one int
	err := c.db.QueryRow(
		`SELECT 1 FROM profiles
		 WHERE uuid != ? AND (handle = ? OR lower(shortuuid) = ?) LIMIT 1`,
		uuid, handle, handle).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// claims [handle] for [uuid], reporting whether the row was actually
// updated. the NOT EXISTS guard and the unique index on profiles(handle) are
// what make a concurrent claim safe; handletaken in front of this is for the
// error message, not the race. an existing handle is simply overwritten —
// there is no history table, so the old one is free from this moment.
func (c *central) sethandle(uuid, handle string) (bool, error) {
	res, err := c.db.Exec(
		`UPDATE profiles SET handle = ?, handleupdatedat = ?
		 WHERE uuid = ? AND NOT EXISTS (
		     SELECT 1 FROM profiles WHERE uuid != ? AND lower(shortuuid) = ?)`,
		handle, time.Now().UnixMilli(), uuid, uuid, handle)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// the caller's current handle and when it last changed, for the change
// cooldown. both are zero-valued until a first claim.
func (c *central) handlestate(uuid string) (string, int64, error) {
	var handle sql.NullString
	var updatedat sql.NullInt64
	err := c.db.QueryRow(
		`SELECT handle, handleupdatedat FROM profiles WHERE uuid = ?`, uuid).
		Scan(&handle, &updatedat)
	if err != nil {
		return "", 0, err
	}
	return handle.String, updatedat.Int64, nil
}

// registers a device and returns its cookie, idempotently on the device uuid.
// the plaintext cookie exists only in this response; the server keeps a sha256
// so a central-db leak yields nothing signable.
//
// an upsert rather than an insert because three callers need it to be one:
// bootstrap's vault-recovery path, where central (and possibly this very
// device row) survived a wipe that dropped the per-user vault; a restore onto
// a device whose row is a revoked tombstone; and the plain first registration.
// all three end in the same place — this device, armed with a fresh cookie —
// and every one of them has already proved possession of the account key, so
// there is nothing for a separate insert-only path to protect. createdat is
// deliberately not overwritten: it is when this device was first added, which
// is what the device manager shows.
//
// the update only ever lands on a row this account already owns. possession of
// one account's key proves nothing about another account's devices, and the
// conflict used to rewrite useruuid: naming somebody else's device uuid — at a
// bootstrap self-signed with a key minted for the purpose, or a registerdevice
// on any account — moved their device onto the caller's account, and their
// next sync was told to wipe. no honest client arrives with another account's
// uuid: every one mints a fresh device uuid on a fresh install, after a wipe and
// after deleting an account. errdevicetaken is the refusal, answered as
// deviceexists, which the windows client already recovers from by minting a
// new uuid.
//
// version is the reported build, "" from a client that does not send one; it
// is stored as null rather than the empty string so a registration from an
// older build leaves whatever was already known in place instead of erasing it.
func (c *central) resetdevice(d deviceinfo, useruuid, version string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	cookie := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now().UnixMilli()
	d = cleandevice(d)
	res, err := c.db.Exec(
		`INSERT INTO devices (uuid, useruuid, name, agent, status, cookiehash, createdat, lastseenat, appversion)
		 VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
		 ON CONFLICT(uuid) DO UPDATE SET
		   name=excluded.name, agent=excluded.agent,
		   status='active', revokedat=NULL,
		   cookiehash=excluded.cookiehash, lastseenat=excluded.lastseenat,
		   pqready=NULL,
		   appversion=COALESCE(excluded.appversion, devices.appversion)
		 WHERE devices.useruuid = excluded.useruuid`,
		d.UUID, useruuid, d.Name, d.Agent, hashcookie(cookie), now, now, nullstring(version))
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil {
		return "", err
	} else if n == 0 {
		return "", errdevicetaken
	}
	return cookie, nil
}

// errdevicetaken: the device uuid is registered to a different account.
var errdevicetaken = errors.New("deviceexists")

// the account a device uuid is registered to, or "" when it is not registered.
// lets bootstrap refuse another account's device before writing anything.
func (c *central) deviceowner(deviceuuid string) (string, error) {
	var owner string
	err := c.db.QueryRow(`SELECT useruuid FROM devices WHERE uuid = ?`, deviceuuid).Scan(&owner)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return owner, err
}

// how long a device name or agent may be once stored. these are the client's
// own words for itself, shown back in the device manager and the admin roster;
// the longest stored today is 39 bytes.
const maxdevicelabel = 128

// a device's name and agent made fit to store: control characters out, and cut
// to maxdevicelabel characters. cut rather than refused, as the app version
// is, because failing a registration over a label would be the wrong trade.
func cleandevice(d deviceinfo) deviceinfo {
	d.Name = cleanlabel(d.Name)
	d.Agent = cleanlabel(d.Agent)
	return d
}

func cleanlabel(raw string) string {
	var b strings.Builder
	n := 0
	for _, ch := range strings.TrimSpace(raw) {
		if ch == utf8.RuneError || unicode.IsControl(ch) {
			continue
		}
		if n == maxdevicelabel {
			break
		}
		b.WriteRune(ch)
		n++
	}
	return strings.TrimSpace(b.String())
}

func (c *central) device(useruuid, deviceuuid string) (status, cookiehash string, err error) {
	err = c.db.QueryRow(
		`SELECT status, cookiehash FROM devices WHERE uuid = ? AND useruuid = ?`,
		deviceuuid, useruuid).Scan(&status, &cookiehash)
	return status, cookiehash, err
}

// what authenticating a request needs of its device, in one read.
type devicestate struct {
	status     string
	cookiehash string
	// the oldest request-signature version this device may still send: 1, or
	// 2 once it has signed with 2 (see verifydevice in auth.go)
	sigfloor int
}

func (c *central) deviceauth(useruuid, deviceuuid string) (devicestate, error) {
	var d devicestate
	err := c.db.QueryRow(
		`SELECT status, cookiehash, COALESCE(sigversion, 1) FROM devices WHERE uuid = ? AND useruuid = ?`,
		deviceuuid, useruuid).Scan(&d.status, &d.cookiehash, &d.sigfloor)
	return d, err
}

// one row of the device manager. no address: see the drop in migrate.
type devicerow struct {
	UUID      string `json:"uuid"`
	Name      string `json:"name"`
	Agent     string `json:"agent"`
	Status    string `json:"status"`
	CreatedAt int64  `json:"createdat"`
	LastSeen  int64  `json:"lastseenat"`
	RevokedAt *int64 `json:"revokedat"`
	// the app build last reported from this device; "" when it has never
	// reported one, so a client can decide on its own whether to show a line
	// for it rather than having to tell null from absent.
	AppVersion string `json:"appversion"`
	// whether this is the device asking. computed per request, not stored.
	Current bool `json:"current"`
}

// every device of one user, active first and most recently used first within
// each group — which puts the phone in the user's hand at the top and the
// tombstones at the bottom, in the order the list is read.
func (c *central) devices(useruuid string) ([]devicerow, error) {
	rows, err := c.db.Query(
		`SELECT uuid, name, agent, status, createdat, lastseenat, revokedat,
		        COALESCE(appversion, '')
		 FROM devices WHERE useruuid = ?
		 ORDER BY status = 'active' DESC, lastseenat DESC`, useruuid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []devicerow{}
	for rows.Next() {
		var d devicerow
		if err := rows.Scan(&d.UUID, &d.Name, &d.Agent, &d.Status,
			&d.CreatedAt, &d.LastSeen, &d.RevokedAt, &d.AppVersion); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// signs a device out, reporting whether a row of [useruuid]'s was actually
// changed — the ownership check is the WHERE clause, so a uuid belonging to
// somebody else is indistinguishable from one that does not exist.
//
// a tombstone, not a delete: the row is what lets the manager report "signed
// out" for a device that has not connected since, and the next request that
// device makes resolves to the wipe directive off its status (see
// resolvesession). the push token is cleared in the same statement — a
// revoked device is already excluded from pushtargets, but the token
// identifies a delivery endpoint that another install may legitimately claim
// later, so nothing should still be holding it.
//
// revoking twice is not an error and does not move revokedat: the guard is on
// status, so the first one is the one that counts.
func (c *central) markrevoked(useruuid, deviceuuid string) (bool, error) {
	res, err := c.db.Exec(
		`UPDATE devices
		 SET status = 'revoked', revokedat = ?,
		     pushtoken = NULL, pushplatform = NULL, pushupdatedat = NULL
		 WHERE uuid = ? AND useruuid = ? AND status = 'active'`,
		time.Now().UnixMilli(), deviceuuid, useruuid)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// drops revoked rows long past the point of telling anyone anything.
//
// they do not clear themselves: a revoked device wipes its local state and
// comes back — if it comes back at all — under a *fresh* device uuid, because
// the wipe takes the stored one with it. so without this every sign-out
// leaves a row on the account forever.
func (c *central) sweepdevices(now int64) (int64, error) {
	res, err := c.db.Exec(
		`DELETE FROM devices WHERE status = 'revoked' AND revokedat < ?`,
		now-devicettlmilliseconds)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// per-request audit trail: when each device was last heard from, and what it
// was running when it was. version is "" from a client that reports none.
//
// rate-limited to one write per [touchinterval] in the statement itself,
// rather than read-then-write: this runs on every authenticated request of
// every user, and a sync cycle alone is a handful of them back to back. the
// list it feeds says "2 hours ago", so a minute of staleness is invisible.
//
// a changed version overrides that floor — it is the second half of the WHERE
// — because an update is the one thing here that must not wait a minute to be
// recorded, and it happens once per release rather than once per request. an
// empty version never writes: a build that does not report one must leave the
// last known value alone, not erase it.
//
// a newer signature version overrides it too, for the same reason, and only
// ever raises the column: this write is what pins a device to version 2 from
// its first version 2 request (see verifydevice in auth.go).
func (c *central) touchdevice(deviceuuid, version string, sigversion int) {
	now := time.Now().UnixMilli()
	c.db.Exec(
		`UPDATE devices
		 SET lastseenat = ?, appversion = COALESCE(NULLIF(?, ''), appversion),
		     sigversion = MAX(COALESCE(sigversion, 1), ?)
		 WHERE uuid = ?
		   AND (lastseenat < ? OR (? <> '' AND COALESCE(appversion, '') <> ?)
		        OR COALESCE(sigversion, 1) < ?)`,
		now, version, sigversion, deviceuuid, now-touchinterval, version, version, sigversion)
}

// "" as a real sql null, so a column can tell "not reported" from a reported
// empty string rather than storing both the same way.
func nullstring(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// a device to wake, as stored. platform decides the payload shape — fcm takes
// a data-only message, apns needs a visible alert (see push.go).
type pushtarget struct {
	deviceuuid string
	token      string
	platform   string
}

// settoken records a push token against one device, replacing whatever it had.
//
// the token is first cleared from every *other* device row. push providers
// hand the same token to whatever install currently owns it, and an install
// that is restored onto a new device row — or handed to another account —
// would otherwise leave the old row pointing at it, so one user's wake-ups
// would land on somebody else's phone. the token is the identity of a
// delivery endpoint, not of a device, so it must be unique across the table.
// an empty token clears the device's registration instead (sign-out).
func (c *central) settoken(useruuid, deviceuuid, token, platform string) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	// null, not "": pushtargets skips both, but a real null keeps "has no
	// token" a single representable state
	var stored, storedplatform any
	if token != "" {
		stored, storedplatform = token, platform
		if _, err := tx.Exec(
			`UPDATE devices SET pushtoken = NULL, pushplatform = NULL, pushupdatedat = NULL
			 WHERE pushtoken = ? AND uuid <> ?`, token, deviceuuid); err != nil {
			tx.Rollback()
			return err
		}
	}
	if _, err := tx.Exec(
		`UPDATE devices SET pushtoken = ?, pushplatform = ?, pushupdatedat = ?
		 WHERE uuid = ? AND useruuid = ?`,
		stored, storedplatform, time.Now().UnixMilli(), deviceuuid, useruuid); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// pushtargets lists the wakeable devices of one user: active, with a token.
// a user with none is not an error — it just means nobody to wake.
func (c *central) pushtargets(useruuid string) ([]pushtarget, error) {
	rows, err := c.db.Query(
		`SELECT uuid, pushtoken, pushplatform FROM devices
		 WHERE useruuid = ? AND status = 'active'
		   AND pushtoken IS NOT NULL AND pushtoken <> ''`, useruuid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pushtarget
	for rows.Next() {
		var t pushtarget
		var platform *string
		if err := rows.Scan(&t.deviceuuid, &t.token, &platform); err != nil {
			return nil, err
		}
		if platform != nil {
			t.platform = *platform
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// cleartoken drops a token the provider reported as dead (uninstalled app,
// expired registration). matched on the token rather than the device so a
// token that has since moved elsewhere is never collaterally cleared.
func (c *central) cleartoken(deviceuuid, token string) error {
	_, err := c.db.Exec(
		`UPDATE devices SET pushtoken = NULL, pushplatform = NULL, pushupdatedat = NULL
		 WHERE uuid = ? AND pushtoken = ?`, deviceuuid, token)
	return err
}

// the name an account goes by in deletedaccounts
func deletedhash(uuid string) string {
	sum := sha256.Sum256([]byte("hejje:deletedaccount:v1|" + uuid))
	return hex.EncodeToString(sum[:])
}

// markdeleted records that [uuid]'s owner asked for the account to stop
// existing. asking again is not an error: a deletion that died halfway is
// finished by sending it once more.
func (c *central) markdeleted(uuid string) error {
	_, err := c.db.Exec(
		`INSERT OR IGNORE INTO deletedaccounts (uuidhash, deletedat) VALUES (?, ?)`,
		deletedhash(uuid), time.Now().Unix())
	return err
}

// isdeleted reports whether [uuid] is an account its owner deleted, as opposed
// to one this server never had or has lost.
func (c *central) isdeleted(uuid string) (bool, error) {
	var n int
	err := c.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM deletedaccounts WHERE uuidhash = ?)`,
		deletedhash(uuid)).Scan(&n)
	return n > 0, err
}

// wipes a user's central footprint: profile, devices, mailbox and billing
// links. callers must have authenticated first — this is destructive.
//
// one thing of theirs is left in the mailbox on purpose: the messages ending
// their follows. see dropsharesfrom.
func (c *central) deleteuser(uuid string) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`DELETE FROM devices WHERE useruuid = ?`, []any{uuid}},
		{`DELETE FROM profiles WHERE uuid = ?`, []any{uuid}},
		{`DELETE FROM secureshare WHERE touseruuid = ?`, []any{uuid}},
		{`DELETE FROM sharecursor WHERE useruuid = ?`, []any{uuid}},
		{`DELETE FROM sharepair WHERE fromuseruuid = ? OR touseruuid = ?`, []any{uuid, uuid}},
		// billing. purchases are unbound, never deleted: the store keeps
		// charging that person and support needs the record, and a delete here
		// would let delete-and-recreate clear a binding meant to be permanent.
		// grants and the derived entitlement carry no such obligation.
		{`UPDATE purchases SET useruuid = NULL, unboundat = ? WHERE useruuid = ?`,
			[]any{time.Now().UnixMilli(), uuid}},
		{`DELETE FROM grants WHERE useruuid = ?`, []any{uuid}},
		{`DELETE FROM entitlements WHERE useruuid = ?`, []any{uuid}},
		// a redemption is only a link between a code and a person, so it goes
		// with the person. the code stays spent either way: what records that
		// is codes.uses, which no deletion touches. see codes.go.
		{`DELETE FROM redemptions WHERE useruuid = ?`, []any{uuid}},
	} {
		if _, err := tx.Exec(stmt.q, stmt.args...); err != nil {
			tx.Rollback()
			return err
		}
	}
	// last, because it reads before it writes: a transaction that opens with a
	// read is refused its first write if anybody else got one in between, and
	// by now this one already holds the lock
	if err := dropsharesfrom(tx, uuid); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func hashcookie(cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(sum[:])
}
