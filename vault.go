// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// one securetable row. mirrors the client schema plus the protocol columns:
// seq (replication position, assigned head+1 by the accepting push) and
// deleted (tombstone — deletion is a mutation, or replicas would diverge
// invisibly). the client-local issynced column is not part of the replica.
type row struct {
	Seq        int64   `json:"seq"`
	UUID       string  `json:"uuid"`
	UserUUID   string  `json:"useruuid"`
	CreatedAt  int64   `json:"createdat"`
	ModifiedAt int64   `json:"modifiedat"`
	TableName  string  `json:"tablename"`
	TableUUID  string  `json:"tableuuid"`
	Data       string  `json:"data"`
	Key        string  `json:"key"`
	Deleted    bool    `json:"deleted"`
	Meta       *string `json:"meta"`
}

const vaultddl = `CREATE TABLE IF NOT EXISTS securetable (
	seq INTEGER NOT NULL UNIQUE,
	uuid TEXT NOT NULL UNIQUE,
	useruuid TEXT NOT NULL,
	createdat INTEGER NOT NULL,
	modifiedat INTEGER NOT NULL,
	tablename TEXT NOT NULL,
	tableuuid TEXT NOT NULL,
	data TEXT NOT NULL,
	key TEXT NOT NULL,
	deleted INTEGER NOT NULL DEFAULT 0,
	meta TEXT
);`

var (
	errserverbehind = errors.New("serverbehind") // pushed seq skips ahead of head+1
	errserverahead  = errors.New("serverahead")  // pushed seq already applied
	errnovault      = errors.New("novault")      // no vault file for this user
	errvaultfull    = errors.New("vaultfull")    // this vault is at its quota
	errdiskfull     = errors.New("diskfull")     // the data disk is down to its reserve
)

// one sqlite vault file per user, created on first use. applymu serializes
// the compare-and-set in apply() per user (see applylock); everything else is
// ordinary sqlite WAL.
type store struct {
	dir string
	// how large one vault may grow, in bytes of live pages, and how much of
	// the data disk every vault write must leave free. 0 turns either check
	// off, which is what newstore gives tests and tools; main sets both from
	// the environment (vaultlimitsfromenv).
	quota   int64
	minfree int64

	mu      sync.Mutex
	applymu [64]sync.Mutex
	usemu   [64]sync.RWMutex
	dbs     map[string]*sql.DB
}

// the lock one user's compare-and-set runs under. it was one lock for every
// account, so a single 32 MiB batch held every other account's sync up behind
// it; the cas only ever needs one vault's writes in order, so users are spread
// over a fixed set of shards instead. a user always lands on the same one.
func (s *store) applylock(useruuid string) *sync.Mutex {
	return &s.applymu[shard(useruuid, len(s.applymu))]
}

// held shared by everything that reads or writes a vault, from before it opens
// the file until it is done with it, and alone by destroy. sqlite must never
// have a file taken from under it: a second open of the same path resets the
// -shm the first still has mapped, and touching that mapping is a bus error,
// which ends the process for every account and not just this one.
//
// taken before applylock and mu, and never twice by one caller: a waiting
// destroy blocks new readers, so a nested hold would wait for itself.
func (s *store) uselock(useruuid string) *sync.RWMutex {
	return &s.usemu[shard(useruuid, len(s.usemu))]
}

func shard(useruuid string, n int) uint32 {
	h := fnv.New32a()
	h.Write([]byte(useruuid))
	return h.Sum32() % uint32(n)
}

// the defaults are deliberately loose. the largest vault on the server is under
// a hundred megabytes, so a two gigabyte quota is no limit on anybody real: it
// is there so one account cannot take the disk every other account shares. the
// reserve keeps central.db, the mailbox and the backups writable once vaults
// have taken everything else, which is when they are most needed.
const (
	defaultvaultquotamb = 2048
	defaultminfreemb    = 1024

	// a tombstone this small is allowed through a full vault or onto a full
	// disk, since deleting is how a full vault makes room. the cap is what
	// stops a row marked deleted from being a way around the quota.
	tombstonemaxbytes = 4 << 10

	// how long a vault's connection may sit idle before it is closed
	vaultidle = 2 * time.Minute
)

// HEJJE_VAULT_QUOTA_MB and HEJJE_MIN_FREE_MB, each falling back to its default
// when unset or unreadable; 0 switches that check off.
func vaultlimitsfromenv() (quota, minfree int64) {
	return envmb("HEJJE_VAULT_QUOTA_MB", defaultvaultquotamb), envmb("HEJJE_MIN_FREE_MB", defaultminfreemb)
}

func envmb(name string, def int64) int64 {
	raw := os.Getenv(name)
	if raw == "" {
		return def << 20
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		// loud rather than fatal, like the other optional settings: a typo
		// must not take sync down, nor quietly remove the limit
		log.Printf("ignoring %s=%q, using %d", name, raw, def)
		return def << 20
	}
	return n << 20
}

// free bytes on the filesystem holding a directory, and whether that could be
// told. a variable so a test can run out of disk without filling one.
var diskfree = statfsfree

// also guards against path traversal: the user uuid becomes a filename, so
// only plain hex-and-dash identifiers are accepted
var uuidre = regexp.MustCompile(`^[0-9a-fA-F-]{8,64}$`)

func newstore(dir string) *store {
	return &store{dir: dir, dbs: map[string]*sql.DB{}}
}

// reports whether the user's vault file exists without creating it
func (s *store) exists(useruuid string) bool {
	if !uuidre.MatchString(useruuid) {
		return false
	}
	_, err := os.Stat(filepath.Join(s.dir, useruuid+".db"))
	return err == nil
}

// removes a user's vault entirely (closing any open handle first). used by
// bootstrap to discard an orphan vault — one whose central profile was wiped —
// before rebuilding the account from the client's data.
func (s *store) destroy(useruuid string) error {
	if !uuidre.MatchString(useruuid) {
		return fmt.Errorf("invalid user uuid")
	}
	use := s.uselock(useruuid)
	use.Lock()
	defer use.Unlock()
	s.mu.Lock()
	if db, ok := s.dbs[useruuid]; ok {
		db.Close()
		delete(s.dbs, useruuid)
	}
	s.mu.Unlock()
	for _, suffix := range []string{".db", ".db-wal", ".db-shm"} {
		if err := os.Remove(filepath.Join(s.dir, useruuid+suffix)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// the caller holds uselock for as long as it uses the handle. creates the
// vault when there is none, so anything but a first write asks exists() first.
func (s *store) db(useruuid string) (*sql.DB, error) {
	if !uuidre.MatchString(useruuid) {
		return nil, fmt.Errorf("invalid user uuid")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if db, ok := s.dbs[useruuid]; ok {
		return db, nil
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)",
		filepath.Join(s.dir, useruuid+".db"))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(vaultddl); err != nil {
		db.Close()
		return nil, err
	}
	// a vault is busy for the few seconds of one sync and then idle for hours,
	// and every open connection holds its own page cache and file handles —
	// kept for every account the process has ever seen, that was memory
	// growing with the account count. one idle connection at most, closed
	// once it has sat unused; the *sql.DB stays here and reopens on demand.
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(vaultidle)
	s.dbs[useruuid] = db
	return db, nil
}

// whether a write of [incoming] bytes would take the data disk below its
// reserve. checked by every vault write, and by bootstrap before a new vault
// is created.
func (s *store) diskok(incoming int64) error {
	if s.minfree <= 0 {
		return nil
	}
	if free, ok := diskfree(s.dir); ok && free-incoming < s.minfree {
		return errdiskfull
	}
	return nil
}

// whether a vault may take [rows]: within its quota, and with the disk above
// its reserve afterwards. a batch of nothing but small tombstones always may,
// since deleting is how a full vault gets back under.
func (s *store) room(db *sql.DB, rows []row) error {
	var incoming int64
	removing := true
	for _, r := range rows {
		n := int64(len(r.UUID) + len(r.TableName) + len(r.TableUUID) + len(r.Data) + len(r.Key))
		if r.Meta != nil {
			n += int64(len(*r.Meta))
		}
		incoming += n
		if !r.Deleted || n > tombstonemaxbytes {
			removing = false
		}
	}
	if removing {
		return nil
	}
	if err := s.diskok(incoming); err != nil {
		return err
	}
	if s.quota <= 0 {
		return nil
	}
	used, err := livebytes(db)
	if err != nil {
		return err
	}
	if used+incoming > s.quota {
		return errvaultfull
	}
	return nil
}

// bytes held by a vault's live pages. unlike the file size, this goes back down
// when rows are deleted or blanked: freed pages move to the freelist rather
// than shrinking the file, and a quota measured on the file would refuse a user
// forever once they had reached it.
func livebytes(db *sql.DB) (int64, error) {
	var pages, free, size int64
	if err := db.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, err
	}
	if err := db.QueryRow(`PRAGMA freelist_count`).Scan(&free); err != nil {
		return 0, err
	}
	if err := db.QueryRow(`PRAGMA page_size`).Scan(&size); err != nil {
		return 0, err
	}
	return (pages - free) * size, nil
}

func (s *store) head(useruuid string) (int64, error) {
	use := s.uselock(useruuid)
	use.RLock()
	defer use.RUnlock()
	if !s.exists(useruuid) {
		return 0, nil
	}
	db, err := s.db(useruuid)
	if err != nil {
		return 0, err
	}
	var head int64
	err = db.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM securetable`).Scan(&head)
	return head, err
}

const upsertsql = `INSERT INTO securetable
		(seq, uuid, useruuid, createdat, modifiedat, tablename, tableuuid, data, key, deleted, meta)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(uuid) DO UPDATE SET
		seq        = excluded.seq,
		modifiedat = excluded.modifiedat,
		tablename  = excluded.tablename,
		tableuuid  = excluded.tableuuid,
		data       = excluded.data,
		key        = excluded.key,
		deleted    = excluded.deleted,
		meta       = excluded.meta`

// the compare-and-set at the heart of the protocol: the row is applied only
// when its seq is exactly head+1. an edit of an existing row uuid moves that
// row to the new seq (upsert + seq bump), leaving a gap at its old position.
// returns the head after the call either way.
func (s *store) apply(useruuid string, r row) (int64, error) {
	return s.applybatch(useruuid, []row{r})
}

// batch variant with the same CAS semantics: the first row's seq must be
// exactly head+1 (the caller guarantees the rest are contiguous), and the
// whole batch lands in one transaction — a partial batch never becomes
// visible, so a mid-batch failure leaves the head where it was.
func (s *store) applybatch(useruuid string, rows []row) (int64, error) {
	use := s.uselock(useruuid)
	use.RLock()
	defer use.RUnlock()
	// only a first row makes a vault. any other is told the vault is empty
	// without one being made: a sync that arrives while its account is being
	// deleted would otherwise leave a file behind that nobody owns.
	if rows[0].Seq > 1 && !s.exists(useruuid) {
		return 0, errserverbehind
	}
	db, err := s.db(useruuid)
	if err != nil {
		return 0, err
	}
	lock := s.applylock(useruuid)
	lock.Lock()
	defer lock.Unlock()

	var head int64
	if err := db.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM securetable`).Scan(&head); err != nil {
		return 0, err
	}
	if rows[0].Seq <= head {
		return head, errserverahead
	}
	if rows[0].Seq > head+1 {
		return head, errserverbehind
	}
	// after the seq checks, so a client that is out of step still hears about
	// it first and converges; a full vault is only news to one that is not.
	if err := s.room(db, rows); err != nil {
		return head, err
	}
	tx, err := db.Begin()
	if err != nil {
		return head, err
	}
	for _, r := range rows {
		if r.Seq == 1 && r.TableName != "profiles" {
			tx.Rollback()
			return head, fmt.Errorf("firstrowmustbeprofile")
		}
		if _, err := tx.Exec(upsertsql,
			r.Seq, r.UUID, r.UserUUID, r.CreatedAt, r.ModifiedAt,
			r.TableName, r.TableUUID, r.Data, r.Key, r.Deleted, r.Meta); err != nil {
			tx.Rollback()
			return head, err
		}
	}
	if err := tx.Commit(); err != nil {
		return head, err
	}
	return rows[len(rows)-1].Seq, nil
}

// returns the profile row without requiring authentication. the row is
// masterkey-encrypted — serving it reveals nothing to an attacker.
// what a restore starts from: see "Restoring from the recovery key" in the README.
//
// the profile is the recovery anchor (key = masterkey-wrapped vaultkey, data =
// vaultkey-encrypted profile). it lands at seq 1 on bootstrap, but editing the
// profile — e.g. a new avatar — re-pushes it at head+1 (every mutation gets a
// fresh seq so other devices see the update), which leaves a permanent gap at
// seq 1. so the anchor must be found by identity, not position: there is exactly
// one profile row per vault, take the live one at whatever seq it now occupies.
func (s *store) pullanchor(useruuid string) (row, error) {
	use := s.uselock(useruuid)
	use.RLock()
	defer use.RUnlock()
	// this endpoint is unauthenticated, so never let a lookup materialise a
	// vault: s.db() would run CREATE TABLE and leave an empty file behind,
	// letting anyone spray /v1/sync/anchor to litter the data dir (and worse,
	// flip a lost-vault user from a clean re-bootstrap into a wipe→restore
	// loop, since s.exists() would then report a vault that has no anchor row).
	if !s.exists(useruuid) {
		return row{}, errnovault
	}
	db, err := s.db(useruuid)
	if err != nil {
		return row{}, err
	}
	var r row
	err = db.QueryRow(
		`SELECT seq, uuid, useruuid, createdat, modifiedat,
			tablename, tableuuid, data, key, deleted, meta
		 FROM securetable
		 WHERE tablename = 'profiles' AND deleted = 0
		 ORDER BY seq DESC LIMIT 1`).Scan(
		&r.Seq, &r.UUID, &r.UserUUID, &r.CreatedAt, &r.ModifiedAt,
		&r.TableName, &r.TableUUID, &r.Data, &r.Key, &r.Deleted, &r.Meta)
	if err != nil {
		return row{}, err
	}
	return r, nil
}

// rows with seq > after", ascending, plus the current head. a client that
// keeps pulling until it reaches head converges to an exact replica.
func (s *store) pull(useruuid string, after int64, limit int) ([]row, int64, error) {
	use := s.uselock(useruuid)
	use.RLock()
	defer use.RUnlock()
	if !s.exists(useruuid) {
		return []row{}, 0, nil
	}
	db, err := s.db(useruuid)
	if err != nil {
		return nil, 0, err
	}
	var head int64
	if err := db.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM securetable`).Scan(&head); err != nil {
		return nil, 0, err
	}
	rs, err := db.Query(`SELECT seq, uuid, useruuid, createdat, modifiedat,
			tablename, tableuuid, data, key, deleted, meta
		FROM securetable WHERE seq > ? ORDER BY seq LIMIT ?`, after, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()

	out := []row{}
	for rs.Next() {
		var r row
		if err := rs.Scan(&r.Seq, &r.UUID, &r.UserUUID, &r.CreatedAt, &r.ModifiedAt,
			&r.TableName, &r.TableUUID, &r.Data, &r.Key, &r.Deleted, &r.Meta); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, head, rs.Err()
}
