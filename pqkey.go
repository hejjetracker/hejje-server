// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// the hybrid half of an account's public keys: an x-wing key (x25519 with
// ml-kem-768), which is what other people's phones seal a share key to.
//
// a share key is sealed to a public key once and then opens everything that is
// ever shared under it. sealed with x25519 alone, a copy of that one message
// kept today could be opened by a quantum computer later. see "Key agreement"
// in README.md.
//
// it is a field of its own rather than a longer publickey, whose 64 bytes
// every client and parsepublickey check. the server never seals or opens
// anything with it: it keeps the key, the owner's signature over it, and
// which devices can use it.
const (
	mlkempublen = mlkem.EncapsulationKeySize768
	xwingpublen = mlkempublen + 32
)

// a device counts against its account for this long after it was last seen. a
// tablet in a drawer should not hold an account back for ever.
const pqdevicewindow = 30 * 24 * time.Hour

// whether what is sealed to a profile's x-wing key can be opened by every
// device the account takes such a message on: one has said it can, and none seen
// inside the window is yet to say anything. an app from before the key existed
// would skip a message it cannot open, and the share key inside would be lost
// to it.
//
// a device that said it never opens one (pqready 0) is left out of both halves.
//
// takes one argument, the start of the window in unix milliseconds.
const pqreadysql = `(pqkey IS NOT NULL
	 AND EXISTS (SELECT 1 FROM devices d
	             WHERE d.useruuid = profiles.uuid AND d.status = 'active' AND d.pqready = 1)
	 AND NOT EXISTS (SELECT 1 FROM devices d
	                 WHERE d.useruuid = profiles.uuid AND d.status = 'active'
	                   AND d.pqready IS NULL AND d.lastseenat > ?))`

// the string the identity key signs over its x-wing key. the clients check it
// too, against the key they pinned, so this server cannot hand out one of its
// own instead.
func pqkeymessage(useruuid, pqkey string) string {
	return "hejje:pqkey:v1|" + useruuid + "|" + pqkey
}

// a well-formed x-wing public key. the ml-kem half is checked as the standard
// asks (every coefficient reduced), so nothing stored here can fail in
// somebody else's app when they seal to it.
func validpqkey(b64 string) bool {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != xwingpublen {
		return false
	}
	if _, err := mlkem.NewEncapsulationKey768(raw[:mlkempublen]); err != nil {
		return false
	}
	_, err = ecdh.X25519().NewPublicKey(raw[mlkempublen:])
	return err == nil
}

type pqkeyreq struct {
	PQKey     string `json:"pqkey"`
	Signature string `json:"signature"`
	// false from a device that leaves every message sealed to the key to the
	// account's other ones, as the windows app does. absent means true.
	Opens *bool `json:"opens,omitempty"`
}

// POST /v1/profile/pqkey — publishes the caller's x-wing key and records what
// the calling device can do with a message sealed to it. every device of the
// account sends the same key, derived from the same seed, so a second one
// changes nothing but its own mark.
//
// fixed once set, like the publickey: a different key later is a client that
// derives it wrongly, and refusing it (409 keymismatch) leaves that device
// unmarked, which takes the account back to x25519 rather than breaking it.
func setpqkey(c *central, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req pqkeyreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if !validpqkey(req.PQKey) {
		jsonerror(w, http.StatusBadRequest, "invalidpqkey")
		return
	}
	p, err := c.profilebyuuid(auth.useruuid)
	if err != nil || p == nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	pub, err := parsepublickey(p.PublicKey)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || !ed25519.Verify(pub, []byte(pqkeymessage(auth.useruuid, req.PQKey)), sig) {
		jsonerror(w, http.StatusBadRequest, "badkeysignature")
		return
	}
	opens := req.Opens == nil || *req.Opens
	switch err := c.setpqkey(auth.useruuid, auth.deviceuuid, req.PQKey, req.Signature, opens); {
	case errors.Is(err, errpqkeymismatch):
		jsonerror(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	writejson(w, map[string]any{"ok": true})
}

var errpqkeymismatch = errors.New("keymismatch")

func (c *central) setpqkey(useruuid, deviceuuid, pqkey, signature string, opens bool) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(
		`UPDATE profiles SET pqkey = ?, pqkeysig = ?
		 WHERE uuid = ? AND (pqkey IS NULL OR pqkey = ?)`,
		pqkey, signature, useruuid, pqkey)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errpqkeymismatch
	}
	if _, err := tx.Exec(
		`UPDATE devices SET pqready = ? WHERE uuid = ? AND useruuid = ?`,
		opens, deviceuuid, useruuid); err != nil {
		return err
	}
	return tx.Commit()
}
