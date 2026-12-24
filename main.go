// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

// starts the operator's pages, or nil in a build without them. admin.go sets
// it, and is not part of the published source.
var startadmin func(c *central, s *store)

// hejje sync server: log-shipping replication of each user's securetable
// into a per-user sqlite vault. rows are end-to-end encrypted by the client
// (data with a per-activity symmetric key, keys wrapped via the vaultkey /
// user publickey), so the server only ever stores opaque blobs.
//
// protocol: every vault mutation carries a seq. the server accepts a push
// only when seq == head+1 (compare-and-set); otherwise it answers
// serverahead / serverbehind and the client pulls or re-pushes. equal heads
// imply identical replicas.
func main() {
	addr := flag.String("addr", ":8080", "listen address")
	datadir := flag.String("data", "./data", "directory holding central.db and one vault db per user")
	grantuser := flag.String("grant", "", "give this useruuid a manual pro grant, then exit")
	ungrantuser := flag.String("ungrant", "", "revoke this useruuid's manual pro grant, then exit")
	until := flag.String("until", "", "with -grant: rfc3339 expiry; omit for a grant that never lapses")
	note := flag.String("note", "", "with -grant: why, for whoever reads the row later")
	mkcodes := flag.Int("mkcodes", 0, "mint this many single-use premium codes, print them, then exit")
	codedays := flag.Int("codedays", 0, "with -mkcodes: days of premium each code gives; 0 means for good")
	codeuntil := flag.String("codeuntil", "", "with -mkcodes: rfc3339 date the codes stop being redeemable")
	listcodes := flag.Bool("codes", false, "print every minted code and who redeemed it, then exit")
	revoke := flag.String("revokecode", "", "stop this code being redeemed, then exit")
	flag.Parse()

	if err := os.MkdirAll(*datadir, 0o700); err != nil {
		log.Fatalf("could not create data dir: %v", err)
	}
	c, err := opencentral(*datadir)
	if err != nil {
		log.Fatalf("could not open central db: %v", err)
	}

	// operator commands run against the same central.db the live server has
	// open and exit; sqlite's busy timeout serialises them with it
	if *grantuser != "" || *ungrantuser != "" {
		os.Exit(rungrantcommand(c, *grantuser, *ungrantuser, *until, *note))
	}
	if *mkcodes > 0 || *listcodes || *revoke != "" {
		os.Exit(runcodecommand(c, *mkcodes, *note, *codedays, *codeuntil, *listcodes, *revoke))
	}

	// version 1 request signatures are bound to no endpoint (see auth.go).
	// they stay accepted until every client in use signs version 2; this is
	// the switch that then turns them off for good.
	if os.Getenv("HEJJE_SIGV1") == "off" {
		sigv1allowed = false
		log.Printf("version 1 request signatures refused (HEJJE_SIGV1=off)")
	}

	s := newstore(*datadir)
	s.quota, s.minfree = vaultlimitsfromenv()
	log.Printf("vaults capped at %d MB each; vault writes refused below %d MB free",
		s.quota>>20, s.minfree>>20)

	c.claim = claimfromenv()
	if c.claim == nil {
		log.Printf("pro launch claim not configured (HEJJE_CLAIM_CUTOFF/UNTIL unset) — no offer")
	} else {
		log.Printf("pro launch claim open until %s for accounts created before %s, %d days",
			c.claim.until.Format(time.RFC3339), c.claim.cutoff.Format(time.RFC3339), c.claim.days)
	}

	// the two stores. a deployment without credentials simply cannot sell
	// anything: the store endpoints answer 503 and every client falls back to
	// free, which is the right behaviour for a dev run and for every test.
	billingclient := &http.Client{Timeout: 20 * time.Second}
	c.apple = applefromenv(billingclient)
	if c.apple == nil {
		log.Printf("app store billing not configured (HEJJE_APPLE_* unset) — /v1/billing/link and the apple webhook answer 503")
	} else {
		log.Printf("app store billing enabled for %s", c.apple.bundleid)
	}
	c.play = playfromenv(billingclient)
	if c.play == nil {
		log.Printf("play billing not configured (HEJJE_PLAY_* unset) — /v1/billing/link and the play webhook answer 503")
	} else {
		log.Printf("play billing enabled for %s", c.play.pkg)
	}

	r2c := r2fromenv()
	switch {
	case r2c == nil:
		log.Printf("r2 not configured (HEJJE_R2_* env vars missing) — media endpoints disabled")
	case r2c.prefix != "":
		log.Printf("r2 media enabled, bucket %s, key prefix %q", r2c.bucket, r2c.prefix)
	default:
		log.Printf("r2 media enabled, bucket %s (no key prefix)", r2c.bucket)
	}

	// push wake-ups for the secureshare mailbox; unconfigured means clients
	// fall back to polling on foreground, which they do regardless
	c.push = pushfromenv(c)
	if c.push == nil {
		log.Printf("push not configured (HEJJE_FCM_CREDENTIALS and HEJJE_APNS_* unset) — no wake-ups, clients poll")
	} else {
		if c.push.auth != nil {
			log.Printf("push enabled for android, firebase project %s", c.push.projectid)
		} else {
			log.Printf("push disabled for android (HEJJE_FCM_CREDENTIALS unset) — those clients poll")
		}
		// the host is worth printing rather than assumed: a deployment
		// pointed at the wrong apns environment still starts, still accepts
		// tokens, and fails only as every ios send coming back BadDeviceToken
		// — which looks exactly like nobody having registered.
		if c.push.apns != nil {
			log.Printf("push enabled for ios, apns topic %s via %s", c.push.apns.topic, c.push.apns.host)
		} else {
			log.Printf("push disabled for ios (HEJJE_APNS_* unset) — those clients poll")
		}
	}

	// mailbox and revoked-device retention. both run in the background rather
	// than on a request path because they are whole-table scans and no user
	// should ever pay for one.
	go c.sweeploop()
	go c.sweepdeviceloop()

	// the backstop behind the store notifications: every live purchase, read
	// from its store again once a day (reconcile.go)
	go c.reconcileloop()

	// the operator's pages, on a loopback listener of their own and never on
	// the public mux, in a build that has them (admin.go)
	if startadmin != nil {
		startadmin(c, s)
	}

	log.Printf("hejje sync server listening on %s, data in %s", *addr, *datadir)
	// a header timeout because nothing else bounds a connection that opens and
	// then trickles: apache's own limits cover clients, but anything on the box
	// reaching the port directly is not behind them. no read or write timeout —
	// a 32 MiB batch over a phone link, or a forty megabyte map region, is
	// slow on purpose.
	srv := &http.Server{
		Addr:              *addr,
		Handler:           newmux(c, s, r2c, *datadir),
		ReadHeaderTimeout: 20 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Fatal(srv.ListenAndServe())
}

func newmux(c *central, s *store, r2c *r2, datadir string) *http.ServeMux {
	// /v1/sync/anchor is unauthenticated: the row is masterkey-encrypted so
	// serving it reveals nothing. rate-limited so the useruuid space cannot
	// be probed (burst 10, ~6/min refill)
	anchorlimit := newratelimiter(10, 0.1)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /v1/sync/anchor", func(w http.ResponseWriter, r *http.Request) {
		if !anchorlimit.allow(clientip(r)) {
			jsonerror(w, http.StatusTooManyRequests, "ratelimited")
			return
		}
		anchor(s, w, r)
	})
	// account creation is the one write a stranger can make: it is self-signed
	// by a key minted for the purpose, so nothing is known about the caller but
	// their address. limited per address, before the body is read (burst 10,
	// then one every five minutes): a household signing up together, not a
	// script filling the disk with accounts.
	signuplimit := newratelimiter(10, 1.0/300)
	mux.HandleFunc("POST /v1/sync/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		if !signuplimit.allow(clientip(r)) {
			jsonerror(w, http.StatusTooManyRequests, "ratelimited")
			return
		}
		bootstrap(c, s, w, r)
	})
	// registering takes the account key, so this one is counted per account,
	// after the signature (burst 10, one a minute): a restore that retries, and
	// the windows client's one retry on deviceexists, with room to spare.
	registerlimit := newratelimiter(10, 1.0/60)
	mux.HandleFunc("POST /v1/sync/registerdevice", func(w http.ResponseWriter, r *http.Request) {
		registerdevice(c, s, registerlimit, w, r)
	})
	mux.HandleFunc("POST /v1/sync/push", func(w http.ResponseWriter, r *http.Request) { push(c, s, w, r) })
	mux.HandleFunc("POST /v1/sync/pushbatch", func(w http.ResponseWriter, r *http.Request) { pushbatch(c, s, w, r) })
	mux.HandleFunc("GET /v1/sync/pull", func(w http.ResponseWriter, r *http.Request) { pull(c, s, w, r) })
	mux.HandleFunc("GET /v1/sync/status", func(w http.ResponseWriter, r *http.Request) { status(c, s, w, r) })
	// the handle picker polls availability while the user types, so the limit
	// is per user and generous in burst — enough for a debounced field, not
	// enough to walk the namespace (burst 20, ~30/min refill). a profile lookup
	// by handle or shortuuid asks the same question with the profile attached,
	// so it spends from the same bucket.
	handlelimit := newratelimiter(20, 0.5)
	mux.HandleFunc("POST /v1/profile/set", func(w http.ResponseWriter, r *http.Request) { setprofile(c, w, r) })
	mux.HandleFunc("GET /v1/profile/get", func(w http.ResponseWriter, r *http.Request) {
		getprofile(c, handlelimit, w, r)
	})
	mux.HandleFunc("POST /v1/profile/pqkey", func(w http.ResponseWriter, r *http.Request) { setpqkey(c, w, r) })
	mux.HandleFunc("POST /v1/profile/handle", func(w http.ResponseWriter, r *http.Request) { claimhandle(c, w, r) })
	mux.HandleFunc("GET /v1/profile/handle/available", func(w http.ResponseWriter, r *http.Request) {
		handleavailable(c, handlelimit, w, r)
	})
	// social: the E2E secureshare mailbox — follow handshake and shared
	// content alike travel as sealed rows the server only routes
	mux.HandleFunc("POST /v1/secureshare/push", func(w http.ResponseWriter, r *http.Request) { securesharepush(c, w, r) })
	mux.HandleFunc("GET /v1/secureshare/pull", func(w http.ResponseWriter, r *http.Request) { securesharepull(c, w, r) })
	// contentless wake-ups so a mailbox row is noticed without waiting for the
	// recipient to next open the app
	mux.HandleFunc("POST /v1/push/token", func(w http.ResponseWriter, r *http.Request) { setpushtoken(c, w, r) })
	// the device manager under Settings: what is signed in, and signing one out
	mux.HandleFunc("GET /v1/devices", func(w http.ResponseWriter, r *http.Request) { listdevices(c, w, r) })
	mux.HandleFunc("POST /v1/devices/revoke", func(w http.ResponseWriter, r *http.Request) { revokedevice(c, w, r) })
	// signing a computer in by scanning its code with a phone: a dead drop
	// for a blob sealed to the computer, which the server cannot open. see
	// link.go. offers are limited per account (burst 5, ~6/min refill);
	// collecting is per ip and sized for a poll every two seconds (burst 30,
	// one a second). the computer leaves an x-wing key once per code, every
	// two minutes (per ip, burst 10, one per 10 s), and the phone fetches it
	// once per scan (per account, burst 10, one per 5 s).
	links := newlinkdrop()
	linkofferlimit := newratelimiter(5, 0.1)
	linkclaimlimit := newratelimiter(30, 1)
	linkkeylimit := newratelimiter(10, 0.1)
	linkfetchlimit := newratelimiter(10, 0.2)
	mux.HandleFunc("POST /v1/link/offer", func(w http.ResponseWriter, r *http.Request) {
		linkofferhandler(c, links, linkofferlimit, w, r)
	})
	mux.HandleFunc("GET /v1/link/claim", func(w http.ResponseWriter, r *http.Request) {
		linkclaimhandler(links, linkclaimlimit, w, r)
	})
	mux.HandleFunc("POST /v1/link/key", func(w http.ResponseWriter, r *http.Request) {
		linkkeyhandler(links, linkkeylimit, w, r)
	})
	mux.HandleFunc("GET /v1/link/key", func(w http.ResponseWriter, r *http.Request) {
		linkkeygethandler(c, links, linkfetchlimit, w, r)
	})
	// account deletion: the vault file, the identity row and the r2 prefixes,
	// none of which any other endpoint can remove. r2c may be nil — the sweep
	// is skipped rather than the deletion refused (see deleteaccount)
	mux.HandleFunc("POST /v1/account/delete", func(w http.ResponseWriter, r *http.Request) {
		deleteaccount(c, s, r2c, w, r)
	})
	// weather for a finished activity, fetched from open-meteo on the client's
	// behalf so the vendor never sees a user's ip. one activity is one lookup,
	// so the bucket only binds on something that is not recording activities
	// (burst 20, ~6/min refill). see weather.go for what this must not log.
	weatherlimit := newratelimiter(20, 0.1)
	wp := newweatherproxy()
	mux.HandleFunc("GET /v1/weather", func(w http.ResponseWriter, r *http.Request) {
		weatherlookup(c, wp, weatherlimit, w, r)
	})

	// offline basemap regions. searching is cheap and reads no account data, so
	// it is unauthenticated: a download screen that will not admit a city exists
	// until you are signed in is a worse screen. the limiter is what stops it
	// being a free geocoder for somebody else.
	//
	// downloads are rarer and far more expensive. the first request for a place
	// cuts it out of the protomaps planet, which is fifteen to twenty seconds;
	// after that it is a file on disk. see maps.go.
	mapsearchlimit := newratelimiter(30, 0.5)
	mapdownloadlimit := newratelimiter(6, 0.02)
	mapc, maperr := newmapcache(mapcachedir(datadir), mapsbucketfromenv(), mapsorigin())
	if maperr == nil {
		maperr = pmtilesready()
	}
	if maperr != nil {
		log.Printf("maps: offline maps disabled: %v", maperr)
	} else {
		mux.HandleFunc("GET /v1/maps/search", func(w http.ResponseWriter, r *http.Request) {
			searchmaps(mapc, mapsearchlimit, w, r)
		})
		mux.HandleFunc("GET /v1/maps/nearest", func(w http.ResponseWriter, r *http.Request) {
			nearestmaps(mapc, mapsearchlimit, w, r)
		})
		mux.HandleFunc("GET /v1/maps/region/{id}", func(w http.ResponseWriter, r *http.Request) {
			downloadmap(mapc, mapdownloadlimit, w, r)
		})
		// warming is the only one of these that spends anything, so it is the
		// only one that asks who is calling. see warmmap for why it then
		// forgets. the limiter is its own: a phone opening activities is a
		// different shape of traffic from somebody choosing a city to keep,
		// and neither should be able to exhaust the other's budget.
		mapwarmlimit := newratelimiter(10, 0.05)
		mux.HandleFunc("POST /v1/maps/warm", func(w http.ResponseWriter, r *http.Request) {
			warmmap(c, mapc, mapwarmlimit, w, r)
		})
	}
	// media endpoints exist only when r2 is configured; a build without
	// credentials cleanly reports the feature as unavailable
	media := func(h func(*central, *r2, http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r2c == nil {
				jsonerror(w, http.StatusServiceUnavailable, "mediadisabled")
				return
			}
			h(c, r2c, w, r)
		}
	}
	// hejje pro. the paywall may poll the entitlement, so it is limited per
	// user like the handle picker (burst 20, ~30/min); the claim shares the
	// bucket, since nothing legitimate calls it more than once. see billing.go.
	billinglimit := newratelimiter(20, 0.5)
	mux.HandleFunc("GET /v1/billing/entitlement", func(w http.ResponseWriter, r *http.Request) {
		getentitlement(c, billinglimit, w, r)
	})
	mux.HandleFunc("POST /v1/billing/claim", func(w http.ResponseWriter, r *http.Request) {
		claimhandler(c, billinglimit, w, r)
	})
	mux.HandleFunc("POST /v1/billing/link", func(w http.ResponseWriter, r *http.Request) {
		linkhandler(c, billinglimit, w, r)
	})
	// redemption codes get a bucket of their own, and a mean one: this is the
	// only authenticated endpoint where guessing the body is worth anything, so
	// a wrong code has to cost as much as a right one. 5 tries, then one back
	// every two minutes. see codes.go.
	redeemlimit := newratelimiter(5, 1.0/120)
	mux.HandleFunc("POST /v1/billing/redeem", func(w http.ResponseWriter, r *http.Request) {
		redeemhandler(c, redeemlimit, w, r)
	})
	// the two store-to-store webhooks. no hejje credentials reach these and
	// none are expected: apple and google are the callers, and the signature
	// on what they send is the authentication. unrated-limited on purpose —
	// throttling a provider's retries would only delay correctness.
	mux.HandleFunc("POST /v1/billing/apple/notify", func(w http.ResponseWriter, r *http.Request) {
		applenotify(c, w, r)
	})
	mux.HandleFunc("POST /v1/billing/play/notify", func(w http.ResponseWriter, r *http.Request) {
		playnotify(c, w, r)
	})
	mediabudget := mediabudgetfromenv()
	mux.HandleFunc("POST /v1/media/uploadurl", media(func(c *central, r2c *r2, w http.ResponseWriter, r *http.Request) {
		uploadurl(c, r2c, mediabudget, w, r)
	}))
	mux.HandleFunc("POST /v1/media/downloadurl", media(downloadurl))
	mux.HandleFunc("POST /v1/media/delete", media(deletemedia))
	// the operator's roster and billing readout are deliberately absent: they
	// have a loopback listener of their own (admin.go, which the published
	// source leaves out), so nothing reaching this mux through apache can ask
	// for them.
	return mux
}

type bootstrapreq struct {
	Profile profile    `json:"profile"`
	Device  deviceinfo `json:"device"`
	Row     row        `json:"row"`
}

// POST /v1/sync/bootstrap — sync state 1 (server has no vault).
// self-signed with the publickey enclosed in the body (proof of possession);
// trust-on-first-use: the uuid/shortuuid are claimed forever, a second
// bootstrap for either is rejected and the publickey is immutable from here.
func bootstrap(c *central, s *store, w http.ResponseWriter, r *http.Request) {
	body, ok := readbody(w, r, bootstrapbody)
	if !ok {
		return
	}
	var req bootstrapreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	auth, err := verifyheaders(r, body, req.Profile.PublicKey, nocookie)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	if auth.useruuid != req.Profile.UUID || req.Row.UserUUID != req.Profile.UUID ||
		auth.deviceuuid != req.Device.UUID {
		jsonerror(w, http.StatusForbidden, "uuidmismatch")
		return
	}
	if req.Row.Seq != 1 || req.Row.TableName != "profiles" {
		jsonerror(w, http.StatusBadRequest, "firstrowmustbeprofile")
		return
	}
	// the shortuuid is claimed forever from here, so its shape is checked
	// before it is: handles are refused the ten-character alphanumeric space
	// precisely so no shortuuid can shadow one, and that separation is only
	// real if a shortuuid cannot be an arbitrary string. see isshortuuid.
	if !isshortuuid(req.Profile.ShortUUID) {
		jsonerror(w, http.StatusBadRequest, "invalidshortuuid")
		return
	}
	if field := req.Profile.oversize(); field != "" {
		writejsonstatus(w, http.StatusBadRequest, map[string]any{"error": "fieldtoolarge", "field": field})
		return
	}
	// an account its owner deleted does not come back, whichever of their
	// devices still has a copy. its status call already answers wipe, so only a
	// request that was on its way during the deletion gets this far.
	if deleted, err := c.isdeleted(req.Profile.UUID); err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	} else if deleted {
		jsonerror(w, http.StatusGone, "accountdeleted")
		return
	}
	// a new account is a new vault file; nothing gets created on a disk that is
	// down to its reserve
	if err := s.diskok(int64(len(body))); err != nil {
		jsonerror(w, http.StatusInsufficientStorage, err.Error())
		return
	}
	// before anything is written: the request is self-signed by whatever key it
	// carries, which proves nothing about any device already registered, so a
	// device uuid held by another account is refused here rather than taken
	// over (see resetdevice, which refuses it again for a racing write).
	if owner, err := c.deviceowner(req.Device.UUID); err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	} else if owner != "" && owner != req.Profile.UUID {
		jsonerror(w, http.StatusConflict, "deviceexists")
		return
	}
	existing, err := c.profilebyuuid(req.Profile.UUID)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	if s.exists(req.Profile.UUID) {
		if existing != nil {
			// a fully present account: this is a genuine duplicate bootstrap
			// (tofu — the uuid is claimed). the legitimate re-bootstrap paths
			// all run with the vault already gone.
			jsonerror(w, http.StatusConflict, "alreadyexists")
			return
		}
		// an orphan vault with no central profile — a stale leftover from a
		// central-only wipe. discard it; this bootstrap re-establishes the
		// account from the client's own data.
		if err := s.destroy(req.Profile.UUID); err != nil {
			jsonerror(w, http.StatusInternalServerError, "storage")
			return
		}
	}
	if existing != nil {
		// the profile survived but its vault is gone (a partial deletion, or
		// the P1/D0/V0 residual after a device dropped): upsert the mutable
		// subset, gated on proof of ownership. the request is self-signed with
		// the publickey in its body, so demanding it equal the pinned one is
		// what stops anyone else re-registering the uuid.
		if existing.PublicKey != req.Profile.PublicKey {
			jsonerror(w, http.StatusForbidden, "keymismatch")
			return
		}
		if err := c.updateprofile(req.Profile); err != nil {
			jsonerror(w, http.StatusInternalServerError, "storage")
			return
		}
	} else if err := c.createprofile(req.Profile); err != nil {
		// unique constraint on shortuuid lands here too
		jsonerror(w, http.StatusConflict, "alreadyexists")
		return
	}
	// an upsert: on recovery this very device row may have survived in
	// central, and it must be re-armed with a fresh cookie
	cookie, err := c.resetdevice(req.Device, req.Profile.UUID, appversion(r))
	if errors.Is(err, errdevicetaken) {
		jsonerror(w, http.StatusConflict, "deviceexists")
		return
	}
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	head, err := s.apply(req.Profile.UUID, req.Row)
	if errors.Is(err, errvaultfull) || errors.Is(err, errdiskfull) {
		jsonerror(w, http.StatusInsufficientStorage, err.Error())
		return
	}
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	writejson(w, map[string]any{"cookie": cookie, "headseq": head})
}

type registerdevicereq struct {
	Device deviceinfo `json:"device"`
}

// POST /v1/sync/registerdevice — sync state 3 (restore) and future multi-
// device. signed with the user's registered key (recovered from the vault's
// anchor row for a restore), no cookie yet. returns a fresh device cookie.
func registerdevice(c *central, s *store, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	// the account and the clock first, so a request that cannot verify is
	// refused before its body is read
	p, err := c.profilebyuuid(r.Header.Get("X-User-UUID"))
	if err != nil || p == nil {
		jsonerror(w, http.StatusUnauthorized, "unknownuser")
		return
	}
	if _, err := freshtimestamp(r); err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	body, ok := readbody(w, r, smallbody)
	if !ok {
		return
	}
	var req registerdevicereq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	auth, err := verifyheaders(r, body, p.PublicKey, nocookie)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	if !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	if auth.deviceuuid != req.Device.UUID {
		jsonerror(w, http.StatusForbidden, "uuidmismatch")
		return
	}
	// only an *active* row is a conflict. a revoked one is re-armed instead:
	// the device uuid outlives a reinstall on iOS (a keychain item survives
	// app deletion), so a phone signed out while it was offline, then wiped
	// and restored with the recovery key, arrives here under the uuid of its
	// own tombstone. refusing that would strand it with no way back, and would
	// buy nothing — this request has already proved possession of the account
	// key, which is all registering any device has ever taken.
	if status, _, err := c.device(auth.useruuid, req.Device.UUID); err == nil && status == "active" {
		jsonerror(w, http.StatusConflict, "deviceexists")
		return
	}
	// a uuid registered to a different account answers the same: holding this
	// account's key says nothing about anybody else's devices. resetdevice is
	// what refuses it, inside the write itself.
	cookie, err := c.resetdevice(req.Device, auth.useruuid, appversion(r))
	if errors.Is(err, errdevicetaken) {
		jsonerror(w, http.StatusConflict, "deviceexists")
		return
	}
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	head := int64(0)
	if s.exists(auth.useruuid) {
		if head, err = s.head(auth.useruuid); err != nil {
			jsonerror(w, http.StatusInternalServerError, "storage")
			return
		}
	}
	writejson(w, map[string]any{"cookie": cookie, "headseq": head})
}

// POST /v1/sync/push — sync state 2 (server behind). body is one securetable
// row whose seq must be exactly head+1; anything else is rejected so the
// replicas can never interleave. issynced is client-local and not part of
// the wire format.
func push(c *central, s *store, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readsession(c, s, w, r, databody)
	if !ok {
		return
	}
	var rw row
	if err := json.Unmarshal(body, &rw); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if rw.UserUUID != auth.useruuid {
		jsonerror(w, http.StatusForbidden, "uuidmismatch")
		return
	}
	if rw.UUID == "" || rw.Seq <= 0 {
		jsonerror(w, http.StatusBadRequest, "missinguuidorseq")
		return
	}
	head, err := s.apply(auth.useruuid, rw)
	writeapplied(w, head, err)
}

// the answer to a push or a batch, shared because the two must never drift:
// the clients run one conflict path for both.
func writeapplied(w http.ResponseWriter, head int64, err error) {
	switch {
	case errors.Is(err, errserverbehind):
		writejsonstatus(w, http.StatusConflict, map[string]any{"error": "serverbehind", "headseq": head})
	case errors.Is(err, errserverahead):
		writejsonstatus(w, http.StatusConflict, map[string]any{"error": "serverahead", "headseq": head})
	case errors.Is(err, errvaultfull), errors.Is(err, errdiskfull):
		// 507 rather than 413: nothing is wrong with the request itself. every
		// client treats a non-200 that is not a 409 as "stop this cycle", and
		// keeps the rows to push again on the next one, so nothing is lost
		// while there is no room for it.
		writejsonstatus(w, http.StatusInsufficientStorage, map[string]any{"error": err.Error(), "headseq": head})
	case err != nil:
		jsonerror(w, http.StatusInternalServerError, "storage")
	default:
		writejson(w, map[string]any{"headseq": head})
	}
}

type pushbatchreq struct {
	Rows []row `json:"rows"`
}

// POST /v1/sync/pushbatch — bulk variant of push for imports and restores:
// up to 200 rows with contiguous seqs, the first exactly head+1, applied in
// one transaction (one round-trip instead of one per row). identical CAS
// semantics and conflict answers as push.
func pushbatch(c *central, s *store, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readsession(c, s, w, r, databody)
	if !ok {
		return
	}
	var req pushbatchreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if len(req.Rows) == 0 || len(req.Rows) > 200 {
		jsonerror(w, http.StatusBadRequest, "badbatchsize")
		return
	}
	for i, rw := range req.Rows {
		if rw.UserUUID != auth.useruuid {
			jsonerror(w, http.StatusForbidden, "uuidmismatch")
			return
		}
		if rw.UUID == "" || rw.Seq <= 0 {
			jsonerror(w, http.StatusBadRequest, "missinguuidorseq")
			return
		}
		if i > 0 && rw.Seq != req.Rows[i-1].Seq+1 {
			jsonerror(w, http.StatusBadRequest, "noncontiguousseq")
			return
		}
	}
	head, err := s.applybatch(auth.useruuid, req.Rows)
	writeapplied(w, head, err)
}

// GET /v1/sync/pull?after=<seq>&limit=<n> — sync states 3 and 4. rows with
// seq > after, ascending. seq gaps are normal: they are superseded versions
// of rows that were later mutated.
func pull(c *central, s *store, w http.ResponseWriter, r *http.Request) {
	auth, rec, err := resolvesession(c, s, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	if rec != nil {
		writerecovery(w, rec)
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, head, err := s.pull(auth.useruuid, after, limit)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	writejson(w, map[string]any{"rows": rows, "headseq": head, "more": len(rows) == limit})
}

// GET /v1/sync/status — cheap state detection: the client compares headseq
// with its own last-synced seq to pick bootstrap / push / pull.
func status(c *central, s *store, w http.ResponseWriter, r *http.Request) {
	auth, rec, err := resolvesession(c, s, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	if rec != nil {
		writerecovery(w, rec)
		return
	}
	// on the ok path resolvesession has guaranteed the vault exists
	head, err := s.head(auth.useruuid)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	out := map[string]any{"exists": true, "headseq": head}
	// the entitlement rides here so the app learns about a purchase, lapse or
	// claim on the schedule it already syncs on. a failed lookup leaves the
	// field out rather than failing the status: sync is what everything else
	// depends on, and a client with no answer keeps the one it cached.
	now := time.Now()
	if e, err := c.entitlementfor(auth.useruuid, now); err != nil {
		log.Printf("billing: entitlement lookup for %s failed: %v", auth.useruuid, err)
	} else {
		out["entitlement"] = e
		if offer := c.offerfor(auth.useruuid, now); offer != nil {
			out["offer"] = offer
		}
	}
	writejson(w, out)
}

// -grant / -ungrant. returns the process exit code.
func rungrantcommand(c *central, grantuser, ungrantuser, until, note string) int {
	now := time.Now()
	if ungrantuser != "" {
		if err := c.ungrant(ungrantuser, now); err != nil {
			log.Printf("ungrant %s: %v", ungrantuser, err)
			return 1
		}
		e, _ := c.entitlementfor(ungrantuser, now)
		log.Printf("ungranted %s, now %s/%s", ungrantuser, e.Plan, e.Status)
		return 0
	}
	var expires *time.Time
	if until != "" {
		t, err := time.Parse(time.RFC3339, until)
		if err != nil {
			log.Printf("-until must be rfc3339, e.g. 2026-12-31T23:59:59Z: %v", err)
			return 2
		}
		if !t.After(now) {
			log.Printf("-until %s is already in the past", until)
			return 2
		}
		expires = &t
	}
	if err := c.grant(grantuser, expires, note, now); err != nil {
		log.Printf("grant %s: %v", grantuser, err)
		return 1
	}
	e, _ := c.entitlementfor(grantuser, now)
	log.Printf("granted %s, now %s/%s via %s", grantuser, e.Plan, e.Status, e.Source)
	return 0
}

// POST /v1/profile/set — replaces the mutable plaintext subset of the
// caller's own central profile (name, images, counts, meta). the client
// calls this whenever the local profile row changes, so the central db —
// what other users see — tracks the E2E vault copy. the body is a full
// snapshot, not a patch; identity fields in it are ignored.
func setprofile(c *central, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req profile
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if req.FollowingCount < 0 || req.FollowerCount < 0 {
		jsonerror(w, http.StatusBadRequest, "badcount")
		return
	}
	if field := req.oversize(); field != "" {
		writejsonstatus(w, http.StatusBadRequest, map[string]any{"error": "fieldtoolarge", "field": field})
		return
	}
	req.UUID = auth.useruuid // never trust the body for identity
	if err := c.updateprofile(req); err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	writeprofile(c, w, auth.useruuid)
}

// GET /v1/profile/get?uuid=<id>|shortuuid=<id>|handle=<id> — the plaintext
// subset of any profile (feed/social lookups); no params returns the caller's
// own. authenticated so the profile directory cannot be scraped anonymously.
//
// handle= is the one to reach for from a profile link or the search box: it
// takes whatever single string the user has and resolves shortuuid before
// handle, so the caller neither has to know which kind it holds nor pay two
// round trips to find out.
func getprofile(c *central, limit *ratelimiter, w http.ResponseWriter, r *http.Request) {
	auth, err := authenticate(c, r, nil)
	if err != nil {
		jsonerror(w, http.StatusUnauthorized, err.Error())
		return
	}
	var p *profile
	q := r.URL.Query()
	// a handle or a shortuuid is something a person types or scans, so asking
	// by one is a question about the namespace — exactly what the handle
	// picker's limiter exists to ration, and this answers it with the uuid and
	// the whole profile attached. a uuid is not typed: it is how the apps
	// refresh people they already know, many at a time, and stays unlimited.
	if (q.Get("shortuuid") != "" || q.Get("handle") != "") && !limit.allow(auth.useruuid) {
		jsonerror(w, http.StatusTooManyRequests, "ratelimited")
		return
	}
	switch {
	case q.Get("shortuuid") != "":
		p, err = c.profilebyshortuuid(q.Get("shortuuid"))
	case q.Get("handle") != "":
		// case survives the trim on purpose — profilebylookup tries the
		// case-significant shortuuid first and folds only for the handle
		p, err = c.profilebylookup(trimhandle(q.Get("handle")))
	case q.Get("uuid") != "":
		p, err = c.profilebyuuid(q.Get("uuid"))
	default:
		p, err = c.profilebyuuid(auth.useruuid)
	}
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	if p == nil {
		jsonerror(w, http.StatusNotFound, "unknownprofile")
		return
	}
	writejson(w, p.publicview())
}

// GET /v1/sync/anchor?useruuid=<id> — restore entry point, deliberately
// unauthenticated: a fresh install has no key yet. the profile row's key is
// masterkey-encrypted, so serving it reveals nothing; newmux rate-limits it per
// address. no central db hit — the anchor is the vault itself.
func anchor(s *store, w http.ResponseWriter, r *http.Request) {
	useruuid := r.URL.Query().Get("useruuid")
	if !uuidre.MatchString(useruuid) {
		jsonerror(w, http.StatusBadRequest, "invaliduuid")
		return
	}
	row, err := s.pullanchor(useruuid)
	if err != nil {
		jsonerror(w, http.StatusNotFound, "nobackup")
		return
	}
	writejson(w, map[string]any{
		"seq":       row.Seq,
		"uuid":      row.UUID,
		"tablename": row.TableName,
		"tableuuid": row.TableUUID,
		"data":      row.Data,
		"key":       row.Key,
		"meta":      row.Meta,
	})
}

// request body ceilings, per route. the whole body is read into memory before
// a signature over it can be checked, so the ceiling is also what one request
// can make the server hold; only the routes that carry a user's data get a
// large one.
const (
	// every signed route not named below: ids, tokens, a device, a profile.
	// the largest any client sends is a few kilobytes.
	smallbody = 1 << 20
	// vault rows (one or a batch) and mailbox batches (200 rows of up to
	// 100 KB): the bodies that are a user's data rather than a description
	// of it.
	databody = 32 << 20
	// account creation: the profile row and the plaintext profile. the only
	// large body a stranger can send, which is why it is behind the sign-up
	// limiter and smaller than the data routes.
	bootstrapbody = 8 << 20
)

func readbody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		jsonerror(w, http.StatusRequestEntityTooLarge, "bodytoolarge")
		return nil, false
	}
	return body, true
}

func writejson(w http.ResponseWriter, v any) {
	writejsonstatus(w, http.StatusOK, v)
}

func writejsonstatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func jsonerror(w http.ResponseWriter, code int, msg string) {
	writejsonstatus(w, code, map[string]string{"error": msg})
}

// a recovery directive from resolvesession: an auth-level "who are you again"
// the client acts on (unknownuser -> bootstrap, wipe -> restore).
func writerecovery(w http.ResponseWriter, rec *recovery) {
	jsonerror(w, http.StatusUnauthorized, rec.flag)
}
