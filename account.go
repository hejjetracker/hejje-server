// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"log"
	"net/http"
)

// account deletion: the half a client cannot do for itself.
//
// The clients already dismantle everything they can reach through the ordinary
// endpoints — they end every relationship (which revokes each follower's share
// key), delete their own attachments through /v1/media/delete, blank the
// plaintext profile through /v1/profile/set, revoke every device, and erase the
// local keychain and vault. What none of that can touch is the two artifacts no
// other endpoint writes: the per-user vault file, and the identity row that
// holds the uuid, shortuuid, publickey and @handle. This closes both.
//
// It is deliberately not a variant of the recovery paths that also wipe central
// state. Those exist to reconcile a server that lost data with a client that
// still has it; this is a user saying the account should stop existing, and the
// difference matters in one specific way — after this, the @handle is free for
// somebody else and the uuid can never be re-bootstrapped, because the recovery
// key that derives it is gone with the client's keychain.

// POST /v1/account/delete — erases everything this server holds for the caller.
//
// POST rather than DELETE only because every client's signed transport speaks
// GET and POST; the signature covers the body either way, so nothing about the
// authorization changes.
//
// ### Why the order is the order
//
// R2 first, then the vault, then central. Central is last on purpose: while its
// profile row stands, the caller can still authenticate, so a run that dies
// halfway can simply be asked for again. Delete it first and a half-finished
// deletion becomes unfinishable — the next request answers `unknownuser` and
// the objects and vault left behind have no owner to ask for them.
//
// Only the central delete is allowed to fail the request. The other two are
// logged and pressed through, because what they leave behind is inert: an
// orphan vault is ciphertext under a vaultkey only the destroyed recovery key
// could rebuild, and a leftover R2 object is addressed by a key naming a user
// who no longer exists. Refusing to finish over either would leave the account
// alive, which is the one outcome a deletion must not have.
func deleteaccount(c *central, s *store, r2c *r2, w http.ResponseWriter, r *http.Request) {
	auth, _, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}

	objects := 0
	if r2c != nil {
		// Both prefixes: encrypted attachments and the two plain profile
		// pictures. See the key layout in media.go — the prefix *is* the
		// ownership boundary, which is what makes a sweep by prefix exactly as
		// authorized as the per-object delete the client would have made.
		for _, prefix := range []string{
			"media/" + auth.useruuid + "/",
			"profiles/" + auth.useruuid + "/",
		} {
			n, err := r2c.deleteprefix(prefix)
			objects += n
			if err != nil {
				log.Printf("account: r2 sweep of %s incomplete after %d objects: %v", prefix, n, err)
			}
		}
	}

	// Destroy rather than truncate: the file is the user's entire encrypted
	// history, and there is nothing left that could ever read it.
	if err := s.destroy(auth.useruuid); err != nil {
		log.Printf("account: could not destroy vault for %s: %v", auth.useruuid, err)
	}

	// The identity row, the device registry, the mailbox in both directions and
	// the share cursor — see deleteuser. This is the statement that the account
	// is gone, so it is the only step whose failure is reported.
	if err := c.deleteuser(auth.useruuid); err != nil {
		log.Printf("account: could not delete central record for %s: %v", auth.useruuid, err)
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}

	log.Printf("account: deleted %s (%d objects)", auth.useruuid, objects)
	writejson(w, map[string]any{"deleted": true, "objects": objects})
}
