// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"
)

// the device manager: the list a user sees under Settings, and the sign-out
// that acts on it.
//
// what a sign-out is, exactly. every request is signed with the *account's*
// ed25519 key, which every device of that account holds — a device cookie
// binds a request to a registered device but is not itself the credential. so
// revoking a device does not, and cannot, cryptographically lock out whoever
// holds the phone: a hostile build could mint a new device uuid and register
// it back, which is precisely what an honest client already does when it
// loses its cookie (see registerdevice). what a sign-out does do is withdraw
// the row this device authenticates against, so an honest client — which is
// what a sold phone, a work tablet or a borrowed laptop is running — resolves
// its next request to the wipe directive, erases its local vault and lands
// back on the register/restore screen.
//
// that is the promise the UI must make, and no more: "this device loses
// access, and Hejje erases its copy of your data the next time it connects".
// locking out a device whose owner is hostile needs identity-key rotation,
// which is a different feature (see the TODO in README.md).
const (
	// how long a revoked row is kept. it is a tombstone for the user's
	// benefit — "signed out, waiting to be wiped" is a state they can only see
	// if the row survives the revoke — and long enough that a phone left in a
	// drawer for a season still finds it and wipes itself.
	devicettlmilliseconds = 90 * 24 * 60 * 60 * 1000

	// the floor on lastseenat writes; see touchdevice.
	touchinterval = int64(60 * 1000)

	devicesweepinterval = 24 * time.Hour
)

// GET /v1/devices — every device registered to the caller.
//
// the caller's own row is flagged rather than filtered: the manager shows it
// first, as "this device", and the client would otherwise have to know its own
// device uuid a second time to find it.
func listdevices(c *central, w http.ResponseWriter, r *http.Request) {
	auth, err := authenticate(c, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	writedevices(c, w, auth)
}

type revokedevicereq struct {
	UUID string `json:"uuid"`
}

// POST /v1/devices/revoke — signs one of the caller's devices out.
//
// scoped to the caller in the WHERE clause, so another user's device uuid is
// answered exactly as an unknown one is: this endpoint must not report whether
// a device uuid exists on some other account.
//
// revoking the calling device is allowed. it is a legitimate "sign out here",
// and refusing it would only mean the one device a user definitely holds is
// the one they cannot sign out; the clients keep the action off the current
// row anyway, so it cannot be a mis-tap.
func revokedevice(c *central, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req revokedevicereq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if !uuidre.MatchString(req.UUID) {
		jsonerror(w, http.StatusBadRequest, "invaliduuid")
		return
	}
	// existence is checked separately from the update so that revoking a
	// device that is already revoked is a no-op success rather than a 404:
	// the user's intent is satisfied, and a retry after a dropped response
	// must not read as a failure.
	if _, _, err := c.device(auth.useruuid, req.UUID); err != nil {
		jsonerror(w, http.StatusNotFound, "unknowndevice")
		return
	}
	if _, err := c.markrevoked(auth.useruuid, req.UUID); err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	// the refreshed list, so the manager repaints from the server's answer
	// rather than from what it assumed the revoke did
	writedevices(c, w, auth)
}

func writedevices(c *central, w http.ResponseWriter, auth *authinfo) {
	devices, err := c.devices(auth.useruuid)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	for i := range devices {
		devices[i].Current = devices[i].UUID == auth.deviceuuid
	}
	writejson(w, map[string]any{"devices": devices})
}

// sweepdeviceloop runs the revoked-row sweep on startup and daily after.
// separate from sweeploop only in cadence: mailbox retention is measured in
// days and device retention in months, so there is nothing to gain from
// waking them together.
func (c *central) sweepdeviceloop() {
	for {
		n, err := c.sweepdevices(time.Now().UnixMilli())
		switch {
		case err != nil:
			log.Printf("devices: sweep failed: %v", err)
		case n > 0:
			log.Printf("devices: swept %d revoked device rows", n)
		}
		time.Sleep(devicesweepinterval)
	}
}
