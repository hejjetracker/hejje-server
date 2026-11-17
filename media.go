// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// media endpoints: activity attachments (images / small videos) live in r2
// as client-encrypted blobs under the activity's data key — the server and
// cloudflare only ever see ciphertext. profile/banner images are the one
// deliberate exception: they are public-facing and stored plain. either way
// bytes flow client<->r2 directly; these handlers only authorize and presign.
//
// object key layout (the key is the authz boundary — prefix = owner).
// tableuuid is the parent object of an encrypted attachment — an activity
// today, any securetable parent (e.g. food) later:
//
//	media/<useruuid>/<tableuuid>/<mediauuid>   encrypted attachment
//	profiles/<useruuid>/<mediauuid>            plain profile/banner image
const (
	// caps on the media payload itself; config.dart holds the same numbers.
	// uploads carry the client-encrypted blob, which is slightly larger
	// (framing + per-chunk nonce/mac), so the slack covers the envelope.
	imagemaxbytes   = 10 << 20
	videomaxbytes   = 100 << 20
	encryptionslack = 64 << 10

	uploadurlttl   = 15 * time.Minute
	downloadurlttl = time.Hour

	// what may be presigned for upload: per account over a rolling day, and
	// for everybody together over a rolling hour (HEJJE_MEDIA_DAILY_MB,
	// HEJJE_MEDIA_HOURLY_MB). see mediabudget.
	defaultmediadailymb  = 4096
	defaultmediahourlymb = 20480
)

// the media budget. an upload never touches this server, so it cannot be
// metered as it happens — but every one needs a url, and the url is signed
// for an exact byte count, so the bytes are known the moment one is asked
// for. without a budget there was nothing between one account and as much
// r2 storage as its connection could fill, and the bill is this server's.
//
// two buckets of bytes. the account's refills over a day and is far past what
// a person uploads — four gigabytes is forty full-length videos or a few
// thousand photos. the shared one refills over an hour and is the circuit
// breaker: the most the whole server will authorize however many accounts are
// asking, which is what caps a run of new accounts. either refusal leaves the
// item where it was: both clients keep a refused upload marked local and try
// it again on the next sync.
type mediabudget struct {
	accounts *ratelimiter // bytes, keyed by useruuid
	everyone *ratelimiter // bytes, one key

	mu     sync.Mutex
	logged time.Time // when the breaker's refusal was last logged
}

func newmediabudget(daily, hourly int64) *mediabudget {
	return &mediabudget{
		accounts: newratelimiter(float64(daily), float64(daily)/(24*60*60)),
		everyone: newratelimiter(float64(hourly), float64(hourly)/(60*60)),
	}
}

func mediabudgetfromenv() *mediabudget {
	return newmediabudget(
		envmb("HEJJE_MEDIA_DAILY_MB", defaultmediadailymb),
		envmb("HEJJE_MEDIA_HOURLY_MB", defaultmediahourlymb))
}

// spend charges [bytes] to [useruuid] and to the server, answering the error
// string to refuse with, or "" when the url may be signed.
func (b *mediabudget) spend(useruuid string, bytes int64) string {
	if !b.accounts.allown(useruuid, int(bytes)) {
		return "mediaquota"
	}
	if !b.everyone.allown("", int(bytes)) {
		// worth seeing, since it means something is uploading far past normal;
		// once a minute is enough to see it
		b.mu.Lock()
		if time.Since(b.logged) > time.Minute {
			b.logged = time.Now()
			log.Printf("media: hourly upload budget spent, refusing upload urls")
		}
		b.mu.Unlock()
		return "mediabusy"
	}
	return ""
}

// object keys are built exclusively from validated uuids, and any client-
// supplied key (download/delete) must match this shape as well
var objectkeyre = regexp.MustCompile(`^(media|profiles)/[0-9a-fA-F-]{8,64}(/[0-9a-fA-F-]{8,64}){1,2}$`)

type uploadurlreq struct {
	Kind      string `json:"kind"` // image | video | profileimage | bannerimage
	TableUUID string `json:"tableuuid"`
	MediaUUID string `json:"mediauuid"`
	Bytes     int64  `json:"bytes"` // exact blob size; signed into the url
}

// POST /v1/media/uploadurl — presigned PUT for one blob. the url is bound to
// the exact byte count, so the size caps hold even though the upload itself
// never touches this server, and the budget can charge for it up front.
func uploadurl(c *central, r2c *r2, budget *mediabudget, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req uploadurlreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if !uuidre.MatchString(req.MediaUUID) {
		jsonerror(w, http.StatusBadRequest, "invalidmediauuid")
		return
	}

	var key string
	var cap int64
	switch req.Kind {
	case "image", "video":
		if !uuidre.MatchString(req.TableUUID) {
			jsonerror(w, http.StatusBadRequest, "invalidtableuuid")
			return
		}
		key = "media/" + auth.useruuid + "/" + req.TableUUID + "/" + req.MediaUUID
		cap = imagemaxbytes + encryptionslack
		if req.Kind == "video" {
			cap = videomaxbytes + encryptionslack
		}
	case "profileimage", "bannerimage":
		// stored plain (public-facing), so the cap is the image cap exactly
		key = "profiles/" + auth.useruuid + "/" + req.MediaUUID
		cap = imagemaxbytes
	default:
		jsonerror(w, http.StatusBadRequest, "invalidkind")
		return
	}
	if req.Bytes <= 0 || req.Bytes > cap {
		jsonerror(w, http.StatusBadRequest, "toolarge")
		return
	}
	switch budget.spend(auth.useruuid, req.Bytes) {
	case "mediaquota":
		jsonerror(w, http.StatusTooManyRequests, "mediaquota")
		return
	case "mediabusy":
		w.Header().Set("Retry-After", "600")
		jsonerror(w, http.StatusServiceUnavailable, "mediabusy")
		return
	}

	u, err := r2c.presign(http.MethodPut, key, uploadurlttl, req.Bytes)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "presign")
		return
	}
	writejson(w, map[string]any{"url": u, "objectkey": key})
}

type objectkeyreq struct {
	ObjectKey string `json:"objectkey"`
}

// POST /v1/media/downloadurl — presigned GET for any authenticated user.
//
// this is deliberately not owner-scoped, and does not need to be. every
// attachment blob is sealed under a key of its own (media.key, wrapped with
// the owner's vaultkey), so what a presign hands back is ciphertext and
// nothing else — the key travels only inside a sealed share, to the followers
// the owner chose. an object key is three uuids and is never published, so
// there is nothing here to enumerate either.
//
// the alternative was a grant table in central, checked per download and kept
// in step with every share and retraction. it would have bought no
// confidentiality the per-blob keys don't already provide, at the cost of the
// server tracking who may read what — which is the thing this design exists to
// avoid. upload and delete stay strictly owner-only: those write.
//
// profile images stay readable too, as before — they are the plaintext face of
// a profile, same visibility as /v1/profile/get.
func downloadurl(c *central, r2c *r2, w http.ResponseWriter, r *http.Request) {
	// authenticated, but the identity is deliberately not consulted: see above.
	_, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req objectkeyreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if !objectkeyre.MatchString(req.ObjectKey) {
		jsonerror(w, http.StatusBadRequest, "invalidkey")
		return
	}
	u, err := r2c.presign(http.MethodGet, req.ObjectKey, downloadurlttl, -1)
	if err != nil {
		jsonerror(w, http.StatusInternalServerError, "presign")
		return
	}
	writejson(w, map[string]any{"url": u})
}

// POST /v1/media/delete — removes one blob; strictly owner-only, and the
// server performs the delete itself (no presigned DELETE ever leaves here)
func deletemedia(c *central, r2c *r2, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req objectkeyreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if !objectkeyre.MatchString(req.ObjectKey) {
		jsonerror(w, http.StatusBadRequest, "invalidkey")
		return
	}
	if !strings.HasPrefix(req.ObjectKey, "media/"+auth.useruuid+"/") &&
		!strings.HasPrefix(req.ObjectKey, "profiles/"+auth.useruuid+"/") {
		jsonerror(w, http.StatusForbidden, "notyours")
		return
	}
	if err := r2c.deleteobject(req.ObjectKey); err != nil {
		jsonerror(w, http.StatusBadGateway, "deletefailed")
		return
	}
	writejson(w, map[string]any{"deleted": true})
}
