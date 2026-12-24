// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"
)

// the secureshare mailbox: end-to-end encrypted rows one user addresses to
// another — the follow handshake and all shared content travel through it.
// the server stores and routes opaque blobs; it can read the (from, to)
// envelope but never the payload. the one kind of row it can tell apart is the
// message that ends a follow, whose id is predictable, and it looks for that
// only when an account is deleted: see dropsharesfrom.
//
// protocol (same shape as the sync log's pull side): the client owns a pull
// cursor over the server rowid and nothing is ever marked consumed
// server-side, so delivery is at-least-once — a lost response or a crash
// mid-page re-reads the page, and client handlers are idempotent. row uuids
// are deterministic per (from, to, object) on the client, so a re-send or an
// edit arrives as INSERT OR REPLACE and the fresh rowid re-delivers it past
// every recipient cursor.
const (
	sharebatchmax = 200        // rows per push, same cap as sync/pushbatch
	sharemaxbytes = 100 * 1024 // per-row sealed payload cap (mirrors config.dart)
	coldpairmax   = 4          // distinct rows toward a user who never replied

	// strangers one sender may reach: coldburst at once, and in any one request,
	// then one more every 1/coldrefill seconds. charged per stranger rather
	// than per request — per request, one push could address two hundred
	// strangers, and every one of them is sent a wake, a banner with a sound on
	// ios. a person following people one tap at a time never meets it.
	coldburst  = 10
	coldrefill = 0.1

	// meta rides beside the sealed payload and no client has ever set it — it
	// is null on every row the server holds. capped so it cannot carry what
	// sharemaxbytes keeps out of data.
	sharemetamaxbytes = 4 << 10

	// retention. the mailbox was append-only until now: nothing was ever
	// removed, and a row survived being read because the server has no idea
	// whether it was. that was affordable while a row was a sealed summary;
	// once traces and sets travel too it is not.
	//
	// deliberately *not* a plain age cutoff. the mailbox is the only delivery
	// channel and nothing is ever re-pushed, so dropping rows by age alone
	// silently breaks three things for anyone offline past the window: a
	// tombstone never arrives and the recipient keeps a deleted activity
	// forever; a removefollower never arrives, so the removed follower keeps
	// both the sharekey and everything it decrypted; an acceptance never
	// arrives, leaving one side active and the other pending. so the sweep
	// only ever removes what a recipient has provably already consumed.
	sharettlseconds = 15 * 24 * 60 * 60

	// the backstop for rows no one will ever consume: an abandoned account, or
	// a mailbox addressed to a user whose device never came back. without it a
	// recipient that stops polling pins their senders' rows forever. long
	// enough that reaching it means the relationship is over in fact.
	sharehardttlseconds = 180 * 24 * 60 * 60

	sweepinterval = 6 * time.Hour

	// how many mailbox numbers every start skips. the newest row here is not
	// proof of how far the numbers got: a build that did not count gave the
	// ones it took away to somebody else, and a database put back from a backup
	// has never heard of what was sent since. either way there are recipients
	// whose cursor is past everything in the table, and a message numbered at
	// or below that cursor is one they never ask for. far more than go missing
	// in either case, and nothing next to the 64 bits there are.
	sharerowidgap = 1_000_000
)

type sharerow struct {
	UUID       string  `json:"uuid"`
	FromUUID   string  `json:"fromuseruuid"`
	ToUUID     string  `json:"touseruuid"`
	CreatedAt  int64   `json:"createdat"`
	ModifiedAt int64   `json:"modifiedat"`
	Data       string  `json:"data"`
	Deleted    bool    `json:"deleted"`
	Meta       *string `json:"meta"`
}

type sharepushreq struct {
	Rows []sharerow `json:"rows"`
}

// POST /v1/secureshare/push — upload up to 200 mailbox rows addressed to
// other users, idempotent on uuid. the server cannot verify who a sealed
// payload is really from — recipients check the inner signature against the
// sender's pinned key — but it does pin the envelope: fromuseruuid must be
// the authenticated caller.
//
// anti-abuse in place of the old activefollow gate (follow state is now
// end-to-end encrypted, so the server no longer knows it): a "cold" pair —
// one whose recipient has never pushed a row back to the sender — may hold
// only coldpairmax distinct rows (enough for the handshake), and every
// stranger a push reaches is charged to a per-sender rate limit, at most
// coldburst of them in one request. any reply warms the pair permanently.
func securesharepush(c *central, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, databody)
	if !ok {
		return
	}
	var req sharepushreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if len(req.Rows) == 0 || len(req.Rows) > sharebatchmax {
		jsonerror(w, http.StatusBadRequest, "badbatchsize")
		return
	}
	for _, sr := range req.Rows {
		if sr.FromUUID != auth.useruuid {
			jsonerror(w, http.StatusForbidden, "uuidmismatch")
			return
		}
		// row uuids become sqlite keys and the client derives them as sha256
		// hex, which uuidre accepts; touuid is a routing key, same rules
		if !uuidre.MatchString(sr.UUID) || !uuidre.MatchString(sr.ToUUID) ||
			sr.ToUUID == auth.useruuid || sr.Data == "" {
			jsonerror(w, http.StatusBadRequest, "badrow")
			return
		}
		if len(sr.Data) > sharemaxbytes || (sr.Meta != nil && len(*sr.Meta) > sharemetamaxbytes) {
			jsonerror(w, http.StatusBadRequest, "rowtoolarge")
			return
		}
	}
	// per-recipient gates, once per distinct touseruuid
	checked := map[string]bool{}
	cold := 0
	for _, sr := range req.Rows {
		if checked[sr.ToUUID] {
			continue
		}
		target, err := c.profilebyuuid(sr.ToUUID)
		if err != nil {
			jsonerror(w, http.StatusInternalServerError, "storage")
			return
		}
		if target == nil {
			jsonerror(w, http.StatusNotFound, "unknownprofile")
			return
		}
		warm, err := c.pairreplied(auth.useruuid, sr.ToUUID)
		if err != nil {
			jsonerror(w, http.StatusInternalServerError, "storage")
			return
		}
		if !warm {
			// past coldburst strangers the request can never pass the limiter
			// below, so it is refused as pairquota: the answer both clients
			// treat as final for a batch, which they then re-send one recipient
			// at a time, paced by the limiter. a retryable answer here would
			// leave an honest outbox stuck behind a batch that cannot go.
			if cold++; cold > coldburst {
				jsonerror(w, http.StatusTooManyRequests, "pairquota")
				return
			}
			existing, err := c.pairuuids(auth.useruuid, sr.ToUUID)
			if err != nil {
				jsonerror(w, http.StatusInternalServerError, "storage")
				return
			}
			for _, batchrow := range req.Rows {
				if batchrow.ToUUID == sr.ToUUID {
					existing[batchrow.UUID] = true
				}
			}
			if len(existing) > coldpairmax {
				jsonerror(w, http.StatusTooManyRequests, "pairquota")
				return
			}
		}
		checked[sr.ToUUID] = true
	}
	if cold > 0 && !c.coldlimit.allown(auth.useruuid, cold) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	now := time.Now().Unix()
	for i := range req.Rows {
		req.Rows[i].CreatedAt = sharecreatedat(req.Rows[i].CreatedAt, now)
	}
	if err := c.upsertshares(req.Rows); err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	// wake each distinct recipient, once, after the rows are durable. this is
	// fire-and-forget by design: a wake-up carries no information (the server
	// cannot read what it just stored), so failing to send one costs latency
	// and nothing else — the recipient still finds every row on its next
	// foreground poll. it must never delay or fail this response.
	for touuid := range checked {
		c.push.wake(touuid)
	}
	writejson(w, map[string]any{"accepted": len(req.Rows)})
}

// GET /v1/secureshare/pull?after=&limit=&peek= — the caller's mailbox rows past
// the rowid cursor `after`, oldest first, plus the cursor to resume from.
func securesharepull(c *central, w http.ResponseWriter, r *http.Request) {
	auth, err := authenticate(c, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			jsonerror(w, http.StatusBadRequest, "badlimit")
			return
		}
		limit = n
	}
	after := int64(0)
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			jsonerror(w, http.StatusBadRequest, "badcursor")
			return
		}
		after = n
	}
	// the cursor the client sends back is the retention signal, and it is the
	// *only* trustworthy one. it advances client-side only after a whole page
	// has been applied and committed, so `after=N` is proof that everything up
	// to N is durably on their device. recording what we handed out instead
	// would count a page the client crashed halfway through as delivered.
	//
	// advisory, so a failure here must not fail the pull: the worst case is
	// that rows stay a little longer.
	//
	// peek=1 is a device that reads the mailbox but applies none of it: the
	// read-only windows client, which shows shared activities and leaves every
	// handshake to the phones. its cursor proves nothing about the account, so
	// recording it would let the sweep take an acceptance or a removal that no
	// phone has applied yet.
	if r.URL.Query().Get("peek") != "1" {
		if err := c.recordsharecursor(auth.useruuid, after); err != nil {
			log.Printf("secureshare: could not record cursor for %s: %v", auth.useruuid, err)
		}
	}
	rows, cursor, err := c.pullshares(auth.useruuid, after, limit)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	if rows == nil {
		rows = []sharerow{}
	}
	writejson(w, map[string]any{
		"rows": rows, "cursor": cursor, "more": len(rows) == limit,
	})
}

// upsertshares stores a batch in one transaction. INSERT OR REPLACE rather
// than an upsert on purpose: a replaced row gets a fresh rowid, so an edit or
// re-send is re-delivered past every recipient's pull cursor (see pullshares).
// what it replaces is the sender's own row and nobody else's: the unique key
// is (fromuseruuid, uuid), see securesharetable.
func (c *central) upsertshares(rows []sharerow) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	// numbers for the whole batch, never one that was given out before: see
	// sharerowid in central.go
	var last int64
	if err := tx.QueryRow(
		`UPDATE sharerowid SET last = last + ? WHERE id = 1 RETURNING last`,
		len(rows)).Scan(&last); err != nil {
		tx.Rollback()
		return err
	}
	rowid := last - int64(len(rows))
	now := time.Now().Unix()
	for _, sr := range rows {
		rowid++
		if _, err := tx.Exec(
			`INSERT OR REPLACE INTO secureshare
			   (rowid, uuid, fromuseruuid, touseruuid, createdat, modifiedat, data, deleted, meta)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rowid, sr.UUID, sr.FromUUID, sr.ToUUID, sr.CreatedAt, sr.ModifiedAt,
			sr.Data, sr.Deleted, sr.Meta); err != nil {
			tx.Rollback()
			return err
		}
		// in the same transaction as the row it records: the pair is what the
		// cold-pair gate reads, and a pair remembered without the row it came
		// from is harmless while a row accepted without its pair is not — it
		// would leave the sender's own replies gated once the sweep catches up.
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO sharepair (fromuseruuid, touseruuid, firstat) VALUES (?, ?, ?)`,
			sr.FromUUID, sr.ToUUID, now); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// the mailbox channels on which a client says a relationship is over: it no
// longer follows the recipient, or no longer lets them follow it. fixed names,
// the same in every client that has ever sent one.
var removalchannels = []string{"unfollow", "removefollower"}

// shareuuid is the id a client gives the mailbox row for one object on its way
// from one account to another. a removal's is built from nothing but the two
// accounts and a fixed name, which is what lets the server know one when it
// sees it. an activity's has the activity's own uuid in it, which the server
// has never been told.
func shareuuid(from, to, table, object string) string {
	sum := sha256.Sum256([]byte("hejje:share:v1|" + from + "|" + to + "|" + table + "|" + object))
	return hex.EncodeToString(sum[:])
}

// dropsharesfrom removes what a departing account sent, except the messages
// that end its follows.
//
// a client deleting its account sends those seconds before it asks for the
// deletion, and taking them along with everything else meant no follower ever
// read one: their phone kept the follow, the share key and every activity it
// had opened, when the person had just been told it would not. they stay until
// the sweep takes them like any delivered row, and the account's activities,
// which would otherwise arrive on the same poll only to be thrown away again,
// do not.
func dropsharesfrom(tx *sql.Tx, uuid string) error {
	rows, err := tx.Query(`SELECT DISTINCT touseruuid FROM secureshare WHERE fromuseruuid = ?`, uuid)
	if err != nil {
		return err
	}
	var recipients []string
	for rows.Next() {
		var to string
		if err := rows.Scan(&to); err != nil {
			rows.Close()
			return err
		}
		recipients = append(recipients, to)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, to := range recipients {
		args := []any{uuid, to}
		for _, channel := range removalchannels {
			args = append(args, shareuuid(uuid, to, "relationships", channel))
		}
		if _, err := tx.Exec(
			`DELETE FROM secureshare WHERE fromuseruuid = ? AND touseruuid = ? AND uuid NOT IN (?, ?)`,
			args...); err != nil {
			return err
		}
	}
	return nil
}

// the createdat a pushed row is stored with. both sweeps read it and it is the
// sender's word, so a row dated years ahead was never old enough for either and
// stayed for ever, and one dated 1970 by a phone whose clock had reset was swept
// before its recipient could pull it. anything more than a day either side of
// the server's clock is taken as now: every honest clock is well inside that,
// and nothing acts on the field but the sweep — the clients date a message by
// the createdat sealed inside it, never by this one.
func sharecreatedat(createdat, now int64) int64 {
	const day = 24 * 60 * 60
	if createdat > now+day || createdat < now-day {
		return now
	}
	return createdat
}

// pullshares returns mailbox rows for [me] past the rowid cursor [after],
// oldest first, plus the cursor of the last row returned. nothing is marked
// consumed server-side — the client owns the cursor.
func (c *central) pullshares(me string, after int64, limit int) ([]sharerow, int64, error) {
	rows, err := c.db.Query(
		`SELECT rowid, uuid, fromuseruuid, touseruuid, createdat, modifiedat, data, deleted, meta
		 FROM secureshare WHERE touseruuid=? AND rowid>? ORDER BY rowid LIMIT ?`,
		me, after, limit)
	if err != nil {
		return nil, after, err
	}
	defer rows.Close()

	var out []sharerow
	cursor := after
	for rows.Next() {
		var r sharerow
		if err := rows.Scan(&cursor, &r.UUID, &r.FromUUID, &r.ToUUID,
			&r.CreatedAt, &r.ModifiedAt, &r.Data, &r.Deleted, &r.Meta); err != nil {
			return nil, after, err
		}
		out = append(out, r)
	}
	return out, cursor, rows.Err()
}

// recordsharecursor raises [me]'s delivered high-water mark to [cursor].
// monotonic — MAX rather than assignment — because pulls can arrive out of
// order from two devices on the same account, and a device resuming from an
// older cursor must never lower the mark and un-deliver rows the other one
// already has.
func (c *central) recordsharecursor(me string, cursor int64) error {
	if cursor <= 0 {
		return nil
	}
	_, err := c.db.Exec(
		`INSERT INTO sharecursor (useruuid, delivered, updatedat) VALUES (?, ?, ?)
		 ON CONFLICT(useruuid) DO UPDATE SET
		   delivered = MAX(delivered, excluded.delivered),
		   updatedat = excluded.updatedat`,
		me, cursor, time.Now().Unix())
	return err
}

// sweepshares removes mailbox rows that have outlived their purpose, and
// reports how many went.
//
// two rules, and the first is the one that matters. a row is removable when
// its recipient's own cursor has passed it *and* it is older than the ttl —
// consumed, in other words, with a grace period on top so a client that has
// to re-read a page still finds it. the age check alone would be a data-loss
// bug; the cursor check alone would let a stalled recipient pin rows forever,
// which the hard backstop then catches.
//
// the join is on touseruuid, so one user falling silent only ever holds their
// own mailbox open, never anyone else's.
func (c *central) sweepshares(now int64) (int64, error) {
	res, err := c.db.Exec(
		`DELETE FROM secureshare
		 WHERE createdat < ?
		   AND rowid <= COALESCE(
		         (SELECT delivered FROM sharecursor WHERE useruuid = secureshare.touseruuid), 0)`,
		now-sharettlseconds)
	if err != nil {
		return 0, err
	}
	consumed, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}

	res, err = c.db.Exec(`DELETE FROM secureshare WHERE createdat < ?`, now-sharehardttlseconds)
	if err != nil {
		return consumed, err
	}
	abandoned, err := res.RowsAffected()
	if err != nil {
		return consumed, err
	}
	return consumed + abandoned, nil
}

// sweeploop runs the sweep on startup and every sweepinterval thereafter.
// meant to be started in its own goroutine and to outlive nothing: there is no
// shutdown path because the process has none, and an interrupted sweep is
// simply repeated.
func (c *central) sweeploop() {
	for {
		n, err := c.sweepshares(time.Now().Unix())
		switch {
		case err != nil:
			log.Printf("secureshare: sweep failed: %v", err)
		case n > 0:
			log.Printf("secureshare: swept %d delivered mailbox rows", n)
		}
		time.Sleep(sweepinterval)
	}
}

// pairreplied reports whether [to] has ever pushed a row back to [from] —
// the server-visible signal that the pair is a real conversation, not spam.
//
// read from sharepair, never from the mailbox: a reply warms a pair
// permanently, and rows are not permanent. asking the mailbox meant the answer
// changed under the sweep, so an accepted follow went cold fifteen days after
// the request that opened it was consumed and the quota started rejecting the
// accepter's own activities.
func (c *central) pairreplied(from, to string) (bool, error) {
	var n int
	err := c.db.QueryRow(
		`SELECT EXISTS(SELECT 1 FROM sharepair WHERE fromuseruuid=? AND touseruuid=?)`,
		to, from).Scan(&n)
	return n > 0, err
}

// pairuuids returns the distinct row uuids currently stored from -> to; only
// consulted for cold pairs, where the count is bounded by coldpairmax.
func (c *central) pairuuids(from, to string) (map[string]bool, error) {
	rows, err := c.db.Query(
		`SELECT uuid FROM secureshare WHERE fromuseruuid=? AND touseruuid=?`,
		from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out[u] = true
	}
	return out, rows.Err()
}
