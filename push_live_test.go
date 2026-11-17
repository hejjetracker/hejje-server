// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"testing"
)

// end-to-end check of the sender against real google infrastructure: mints an
// oauth2 access token from the service account and delivers one contentless
// wake-up to a real device. runs only when both env vars are present (i.e.
// deliberately, never in ci), mirroring TestR2Live:
//
//	HEJJE_FCM_CREDENTIALS=/path/sa.json HEJJE_PUSH_TEST_TOKEN=<device token> \
//	  go test -run TestPushLive -v
//
// the device token comes from the devices table:
//
//	sqlite3 data/central.db "SELECT pushtoken FROM devices WHERE name='...'"
//
// what a pass proves that the unit tests cannot: the service-account key is
// valid, this host can reach oauth2.googleapis.com and fcm.googleapis.com, the
// project id resolves, and the message shape is one fcm accepts.
func TestPushLive(t *testing.T) {
	token := os.Getenv("HEJJE_PUSH_TEST_TOKEN")
	if token == "" {
		t.Skip("HEJJE_PUSH_TEST_TOKEN not set")
	}
	_, c := newservercentral(t)
	p := pushfromenv(c)
	if p == nil {
		t.Skip("HEJJE_FCM_CREDENTIALS not set or unusable")
	}
	t.Logf("firebase project %s, sender %s", p.projectid, p.auth.email)

	access, err := p.auth.token()
	if err != nil {
		t.Fatalf("oauth2 token exchange failed: %v", err)
	}
	t.Logf("minted access token (%d chars)", len(access))

	// deviceuuid is only used to clear a dead token, and this central db is a
	// throwaway, so a placeholder is fine — a rejected token simply logs.
	if err := p.send(pushtarget{deviceuuid: "live-test", token: token, platform: pushfcm}); err != nil {
		t.Fatalf("send: %v", err)
	}
	t.Log("wake-up accepted by fcm")
}
