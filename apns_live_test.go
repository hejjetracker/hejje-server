// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"strings"
	"testing"
)

// end-to-end check of the ios sender against apple's real infrastructure.
// runs only when the HEJJE_APNS_* vars are present (i.e. deliberately, never
// in ci), mirroring TestPushLive and TestR2Live.
//
// unlike the fcm one this is useful *before* any ios client exists, because
// apple validates the provider token before it looks at the device token. so
// there are two modes:
//
// credentials only — no device needed, nothing installed anywhere:
//
//	HEJJE_APNS_KEY=AuthKey_XXXXXXXXXX.p8 HEJJE_APNS_KEYID=XXXXXXXXXX \
//	HEJJE_APNS_TEAMID=XXXXXXXXXX HEJJE_APNS_TOPIC=app.hejje.ios \
//	HEJJE_APNS_ENV=sandbox go test -run TestAPNSLive -v
//
// real delivery, once a device has registered one:
//
//	... HEJJE_APNS_TEST_TOKEN=<device token> go test -run TestAPNSLive -v
//
// the device token comes from the devices table of the deployment the app was
// pointed at:
//
//	sqlite3 data/central.db \
//	  "SELECT pushtoken FROM devices WHERE pushplatform='apns'"
//
// what a pass proves that the unit tests cannot: the .p8 parses and is the
// key apple has, the key id and team id match it, the topic is a bundle id
// this team owns, and this host can reach the chosen apns host. those are
// exactly the five things that are wrong when ios push "just doesn't work",
// and none of them are visible from a successful build.
func TestAPNSLive(t *testing.T) {
	a := apnsfromenv()
	if a == nil {
		t.Skip("HEJJE_APNS_* not set or unusable")
	}
	t.Logf("apns host %s, topic %s, team %s, key %s", a.host, a.topic, a.teamid, a.keyid)

	if _, err := a.bearer(); err != nil {
		t.Fatalf("could not sign a provider token: %v", err)
	}

	if token := os.Getenv("HEJJE_APNS_TEST_TOKEN"); token != "" {
		// deviceuuid is only used to clear a dead token and nothing here
		// touches a database, so a placeholder is fine
		if err := a.send(pushtarget{deviceuuid: "live-test", token: token, platform: pushapns}); err != nil {
			t.Fatalf("send: %v", err)
		}
		t.Log("wake-up accepted by apns — the banner should be on the device")
		return
	}

	// no device token, so aim at one that cannot exist. apple checks the
	// provider token first, which means the *reason* it rejects this tells us
	// whether the credentials are good: BadDeviceToken (mapped to
	// errunregistered) means everything except the device token was accepted,
	// which is the whole configuration under test here.
	err := a.send(pushtarget{
		deviceuuid: "live-test", platform: pushapns,
		token: strings.Repeat("0", 64),
	})
	switch {
	case err == errunregistered:
		t.Log("credentials accepted: apple rejected only the placeholder device token")
		t.Log("set HEJJE_APNS_TEST_TOKEN to a real one to check delivery end to end")
	case err == nil:
		// apple should never accept a token of 64 zeroes; if it does, the
		// assumption this mode rests on is wrong and the pass means nothing
		t.Fatal("apns accepted a placeholder device token, which it must not — " +
			"do not read this as a working configuration")
	default:
		// TopicDisallowed / MissingTopic: the topic is not a bundle id this
		// team owns, or is not enabled for push.
		if strings.Contains(err.Error(), "InvalidProviderToken") {
			// the key id is not in the file, so nothing but apple can tell
			// you it is wrong — and the commonest way to get here is pasting
			// the placeholder out of the readme instead of the ten characters
			// in the .p8 filename, which looks like a real key id and is not
			t.Fatalf("credentials rejected: %v\n"+
				"HEJJE_APNS_KEYID is %q — is that the ten characters from the "+
				"AuthKey_<keyid>.p8 filename? team id and key must also be from "+
				"the same apple team.", err, a.keyid)
		}
		t.Fatalf("credentials rejected: %v", err)
	}
}
