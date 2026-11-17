// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// r2 caps a ListObjectsV2 page at 1000 keys, so this bounds one prefix
	// sweep at a million objects — orders of magnitude past any account, and
	// low enough that a server that never advances its continuation token
	// stops rather than spinning.
	listmaxpages = 1000

	// a 1000-key page of s3 list xml is tens of kilobytes; this is the ceiling
	// on what a compromised or malfunctioning endpoint can make us buffer.
	listmaxbytes = 8 << 20
)

// for the small requests this file makes itself: a delete, a list page, a
// head. http.DefaultClient has no timeout, and an r2 that stopped answering
// would hold an account deletion open for ever.
var r2client = &http.Client{Timeout: time.Minute}

// minimal aws sigv4 presigner for cloudflare r2 (s3-compatible object
// storage). media blobs never transit the vps: this server only authorizes —
// it hands the client a short-lived presigned url and the client talks to r2
// directly. hand-rolled because the aws sdk would be the project's largest
// dependency for what is ~100 lines of hmac.
type r2 struct {
	endpoint string // https://<accountid>.r2.cloudflarestorage.com
	bucket   string
	region   string // r2 uses the pseudo-region "auto"
	access   string
	secret   string
	prefix   string // optional object-key namespace, e.g. "dev/" (see r2fromenv)
}

// reads the r2 config from the environment. nil when unconfigured — the
// media endpoints then answer 503 mediadisabled and everything else keeps
// working (dev, tests, a deployment without media).
func r2fromenv() *r2 {
	c := &r2{
		endpoint: strings.TrimSuffix(os.Getenv("HEJJE_R2_ENDPOINT"), "/"),
		bucket:   os.Getenv("HEJJE_R2_BUCKET"),
		region:   "auto",
		access:   os.Getenv("HEJJE_R2_ACCESS_KEY"),
		secret:   os.Getenv("HEJJE_R2_SECRET_KEY"),
		// optional key namespace: one bucket can back several deployments, so
		// the dev instance sets HEJJE_R2_PREFIX=dev to keep its objects
		// (media/…, profiles/…) from colliding with production's at the root.
		// purely a storage-layer detail — keys on the wire and in the authz
		// checks stay unprefixed; only the r2 path carries it (see presignat).
		prefix: normalizeprefix(os.Getenv("HEJJE_R2_PREFIX")),
	}
	if c.endpoint == "" || c.bucket == "" || c.access == "" || c.secret == "" {
		return nil
	}
	return c
}

// trims stray slashes and guarantees a single trailing one, so "dev", "/dev",
// and "dev/" all become "dev/", while "" stays "" (root — the prod default).
func normalizeprefix(p string) string {
	if p = strings.Trim(p, "/"); p == "" {
		return ""
	}
	return p + "/"
}

// presigns [method] on [key] for [expires]. contentlength >= 0 additionally
// signs the Content-Length header, so an upload url minted for n bytes only
// accepts exactly n bytes — that is how the server-side size cap is enforced
// even though the upload itself bypasses the server.
func (c *r2) presign(method, key string, expires time.Duration, contentlength int64) (string, error) {
	return c.presignat(method, key, expires, contentlength, "", time.Now().UTC())
}

// deterministic core of [presign], time injected for the sigv4 test vector
func (c *r2) presignat(
	method, key string,
	expires time.Duration,
	contentlength int64,
	cachecontrol string,
	now time.Time,
) (string, error) {
	// namespace the key for this deployment (empty in prod); done here at the
	// one path every r2 object flows through, so callers and the media authz
	// checks keep working with unprefixed keys
	return c.presignpath(method, c.objectpath(c.prefix+key), nil, expires, contentlength, cachecontrol, now)
}

// path-style addressing on the account endpoint: /<bucket>/<key>, or /<key>
// when no bucket is configured.
func (c *r2) objectpath(key string) string {
	if c.bucket == "" {
		return "/" + key
	}
	return "/" + c.bucket + "/" + key
}

// the bucket itself, which is what a list is addressed to rather than any
// object in it.
func (c *r2) bucketpath() string {
	if c.bucket == "" {
		return "/"
	}
	return "/" + c.bucket
}

// the sigv4 presigner proper. [path] is already the fully addressed resource
// (see [objectpath] / [bucketpath]) and [extra] carries any operation
// parameters that must be signed alongside the X-Amz-* set — list-type and
// prefix for a listing, nothing at all for a plain object request.
func (c *r2) presignpath(
	method, path string,
	extra map[string]string,
	expires time.Duration,
	contentlength int64,
	cachecontrol string,
	now time.Time,
) (string, error) {
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return "", err
	}

	amzdate := now.Format("20060102T150405Z")
	datestamp := now.Format("20060102")
	scope := datestamp + "/" + c.region + "/s3/aws4_request"

	// the canonical header block: lowercase names, sorted, and exactly what
	// the request will send. anything the caller adds beyond these travels
	// unsigned — fine for a header s3 ignores, but not for one that becomes
	// stored object metadata, which is why cache-control is signed here rather
	// than merely set on the request.
	headers := map[string]string{"host": u.Host}
	if contentlength >= 0 {
		headers["content-length"] = strconv.FormatInt(contentlength, 10)
	}
	if cachecontrol != "" {
		headers["cache-control"] = cachecontrol
	}
	names := make([]string, 0, len(headers))
	for n := range headers {
		names = append(names, n)
	}
	sort.Strings(names)
	var hb strings.Builder
	for _, n := range names {
		hb.WriteString(n + ":" + headers[n] + "\n")
	}
	signedheaders := strings.Join(names, ";")
	canonicalheaders := hb.String()

	params := map[string]string{
		"X-Amz-Algorithm":     "AWS4-HMAC-SHA256",
		"X-Amz-Credential":    c.access + "/" + scope,
		"X-Amz-Date":          amzdate,
		"X-Amz-Expires":       strconv.Itoa(int(expires.Seconds())),
		"X-Amz-SignedHeaders": signedheaders,
	}
	for k, v := range extra {
		params[k] = v
	}
	canonicalquery := encodequery(params)

	// canonicalheaders already carries its trailing \n, so the join yields
	// the blank line the canonical request format requires after the headers
	canonicalrequest := strings.Join([]string{
		method,
		awsencode(path, false),
		canonicalquery,
		canonicalheaders,
		signedheaders,
		"UNSIGNED-PAYLOAD",
	}, "\n")

	reqhash := sha256.Sum256([]byte(canonicalrequest))
	stringtosign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzdate,
		scope,
		hex.EncodeToString(reqhash[:]),
	}, "\n")

	key4 := []byte("AWS4" + c.secret)
	for _, step := range []string{datestamp, c.region, "s3", "aws4_request"} {
		key4 = hmacsha256(key4, step)
	}
	signature := hex.EncodeToString(hmacsha256(key4, stringtosign))

	return c.endpoint + awsencode(path, false) + "?" + canonicalquery +
		"&X-Amz-Signature=" + signature, nil
}

// deletes one object, called when the owner removes an attachment. r2
// answers 204 for deleted and for never-existed alike, so this is idempotent.
func (c *r2) deleteobject(key string) error {
	u, err := c.presign(http.MethodDelete, key, time.Minute, -1)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	resp, err := r2client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("r2 delete %s: status %d", key, resp.StatusCode)
	}
	return nil
}

// uploads one object, used for the basemap region cuts in maps.go. the body is
// streamed rather than buffered: a cut can be forty megabytes and this box has
// better uses for the memory.
//
// content-length is signed, so the url only accepts a body of exactly this
// size — the same guard the media upload urls rely on. the timeout is generous
// because this runs on the vps's uplink, not a client's.
//
// [cachecontrol] is stored as object metadata and is what the cdn in front of
// the bucket reads. r2 sends no cache-control of its own, so without this an
// object is served every time from storage.
func (c *r2) putobject(key string, body io.Reader, size int64, cachecontrol string) error {
	u, err := c.presignat(http.MethodPut, key, 15*time.Minute, size, cachecontrol, time.Now().UTC())
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPut, u, body)
	if err != nil {
		return err
	}
	// both required: ContentLength puts the header on the wire, and the
	// signature above covers it, so a mismatch is rejected as a bad signature
	// rather than silently storing a truncated object.
	req.ContentLength = size
	if cachecontrol != "" {
		req.Header.Set("Cache-Control", cachecontrol)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("r2 put %s: status %d", key, resp.StatusCode)
	}
	return nil
}

// size of one object, or -1 when it is not there.
//
// a HEAD rather than a list because the caller asks about one known key: a
// listing would page through a prefix to answer the same question.
func (c *r2) objectsize(key string) (int64, error) {
	u, err := c.presign(http.MethodHead, key, time.Minute, -1)
	if err != nil {
		return -1, err
	}
	req, err := http.NewRequest(http.MethodHead, u, nil)
	if err != nil {
		return -1, err
	}
	resp, err := r2client.Do(req)
	if err != nil {
		return -1, err
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return -1, nil
	case resp.StatusCode >= 300:
		return -1, fmt.Errorf("r2 head %s: status %d", key, resp.StatusCode)
	}
	return resp.ContentLength, nil
}

// what ListObjectsV2 answers with, cut down to the three fields that drive the
// walk. the s3 api is xml only, so this is parsed rather than decoded as json.
type listbucketresult struct {
	Contents []struct {
		Key string `xml:"Key"`
	} `xml:"Contents"`
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
}

// every object key under [prefix], paged to exhaustion.
//
// keys come back and go out *unprefixed* by the deployment namespace: this
// adds `c.prefix` to the query and strips it off each result, so a caller
// keeps working in the same key space [presign] and [deleteobject] take. A
// result outside the namespace is dropped rather than returned unchanged —
// r2 should never send one, and handing back a key that a later deleteobject
// would re-prefix is how a dev deployment would reach into production's keys.
func (c *r2) listprefix(prefix string) ([]string, error) {
	var out []string
	token := ""
	// bounded rather than `for {}`: a truncated response that never advances
	// its continuation token would otherwise spin here forever, and 1000 keys
	// a page is far past any single account's attachments.
	for page := 0; page < listmaxpages; page++ {
		query := map[string]string{"list-type": "2", "prefix": c.prefix + prefix}
		if token != "" {
			query["continuation-token"] = token
		}
		u, err := c.presignpath(http.MethodGet, c.bucketpath(), query, time.Minute, -1, "", time.Now().UTC())
		if err != nil {
			return out, err
		}
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return out, err
		}
		resp, err := r2client.Do(req)
		if err != nil {
			return out, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, listmaxbytes))
		resp.Body.Close()
		if err != nil {
			return out, err
		}
		if resp.StatusCode >= 300 {
			return out, fmt.Errorf("r2 list %s: status %d", prefix, resp.StatusCode)
		}
		var parsed listbucketresult
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return out, fmt.Errorf("r2 list %s: %w", prefix, err)
		}
		for _, item := range parsed.Contents {
			if !strings.HasPrefix(item.Key, c.prefix) {
				continue
			}
			out = append(out, strings.TrimPrefix(item.Key, c.prefix))
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			return out, nil
		}
		token = parsed.NextContinuationToken
	}
	return out, fmt.Errorf("r2 list %s: more than %d pages", prefix, listmaxpages)
}

// removes every object under [prefix], reporting how many went and the first
// thing that went wrong.
//
// one DELETE per object rather than the batch DeleteObjects call: batching
// needs a signed request body, and this presigner signs UNSIGNED-PAYLOAD by
// design so that nothing here ever has to hold a blob. An account holds tens
// to hundreds of objects, so the round trips are affordable and the code that
// stays out of the crypto is worth more.
//
// A failure does not stop the walk. This is called from account deletion,
// where every object that *can* go should go — one that could not is an
// orphan nobody can address (its key names a user who no longer exists),
// which is a smaller harm than stopping halfway through the sweep.
func (c *r2) deleteprefix(prefix string) (int, error) {
	keys, err := c.listprefix(prefix)
	if err != nil && len(keys) == 0 {
		return 0, err
	}
	deleted := 0
	firsterr := err
	for _, key := range keys {
		if derr := c.deleteobject(key); derr != nil {
			if firsterr == nil {
				firsterr = derr
			}
			continue
		}
		deleted++
	}
	return deleted, firsterr
}

func hmacsha256(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

// aws-style uri encoding: unreserved characters pass through, everything
// else becomes uppercase percent escapes; '/' is kept in paths but encoded
// in query values (e.g. inside the credential scope)
func awsencode(s string, encodeslash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9',
			ch == '-', ch == '.', ch == '_', ch == '~':
			b.WriteByte(ch)
		case ch == '/' && !encodeslash:
			b.WriteByte(ch)
		default:
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

func encodequery(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, awsencode(k, true)+"="+awsencode(params[k], true))
	}
	return strings.Join(pairs, "&")
}
