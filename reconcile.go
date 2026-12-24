// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"database/sql"
	"log"
	"time"
)

// the backstop behind the store notifications: once a day, every purchase that
// is still giving somebody premium is read from its store again. see "Reconcile
// sweep" in BILLING.md.
//
// notifications get dropped and endpoints have outages. on a monthly plan the
// damage is bounded, because the paid period runs out within weeks and the row
// locks by itself. on a yearly one it is not: a refund whose notification never
// arrived would leave premium on for up to a year. reading each live purchase
// daily bounds every lost notification to a day, whichever store, whichever
// kind, with no list of which kinds are worth checking for.

const (
	reconcileinterval = 24 * time.Hour

	// a purchase read this recently, by a notification or by an earlier pass,
	// waits for the next one. shorter than the interval so a pass never skips
	// what the last one read, and long enough that a day of restarts is still
	// one read each.
	reconcilefresh = 20 * time.Hour

	// how long past the end of its paid period a purchase is still worth asking
	// about. both stores give up on a failed payment within sixty days, so past
	// this the store has nothing left to say.
	reconcileoverdue = 90 * 24 * time.Hour

	// between two reads, so a pass is a trickle rather than a burst against an
	// api quota that link and the webhooks share.
	reconcilespacing = 200 * time.Millisecond
)

// what one pass came to. changed counts the purchases whose store said
// something the row did not, which is a notification that never landed.
type reconciled struct {
	read, changed, failed int
}

// reconcileloop runs a pass on startup and every reconcileinterval after it.
// started in its own goroutine, like the mailbox sweep, and with no shutdown
// path for the same reason.
func (c *central) reconcileloop() {
	for {
		r, err := c.reconcile(time.Now(), reconcilespacing)
		switch {
		case err != nil:
			log.Printf("billing: reconcile failed: %v", err)
		case r.read > 0:
			log.Printf("billing: reconciled %d purchases, %d had changed, %d could not be read",
				r.read, r.changed, r.failed)
		}
		time.Sleep(reconcileinterval)
	}
}

// reconcile re-reads every bound purchase that has not finished and has not
// been read lately. one that cannot be read is counted and left for the next
// pass; it never stops the ones after it.
//
// unbound rows are left alone: they give nobody premium, and most of them
// belonged to an account that has been deleted.
func (c *central) reconcile(now time.Time, spacing time.Duration) (reconciled, error) {
	type due struct {
		source, id, status string
		expires            int64
	}
	rows, err := c.db.Query(
		`SELECT source, id, status, COALESCE(expiresat, 0) FROM purchases
		 WHERE COALESCE(useruuid, '') <> ''
		   AND status NOT IN ('expired', 'refunded')
		   AND updatedat <= ?
		   AND (expiresat IS NULL OR expiresat > ?)
		 ORDER BY updatedat`,
		now.Add(-reconcilefresh).UnixMilli(), now.Add(-reconcileoverdue).UnixMilli())
	if err != nil {
		return reconciled{}, err
	}
	var all []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.source, &d.id, &d.status, &d.expires); err != nil {
			rows.Close()
			return reconciled{}, err
		}
		// a store this deployment has no credentials for cannot be asked, and
		// that is a setting rather than a failure.
		if (d.source == sourceplay && c.play == nil) || (d.source == sourceappstore && c.apple == nil) {
			continue
		}
		all = append(all, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return reconciled{}, err
	}

	var out reconciled
	for i, d := range all {
		if i > 0 && spacing > 0 {
			time.Sleep(spacing)
		}
		out.read++
		// the same path a notification takes, so the pass also binds, and
		// acknowledges, whatever a lost one would have.
		if err := c.refreshpurchase(d.source, d.id, "", now); err != nil {
			out.failed++
			// the source and not the id: a purchase token is a credential of
			// sorts, and the log is not where it belongs.
			log.Printf("billing: reconcile could not read a %s purchase: %v", d.source, err)
			continue
		}
		var status string
		var expires int64
		err := c.db.QueryRow(
			`SELECT status, COALESCE(expiresat, 0) FROM purchases WHERE source = ? AND id = ?`,
			d.source, d.id).Scan(&status, &expires)
		if err != nil && err != sql.ErrNoRows {
			return out, err
		}
		if err == nil && (status != d.status || expires != d.expires) {
			out.changed++
		}
	}
	return out, nil
}
