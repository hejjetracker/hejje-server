// Copyright (C) 2026 The Hejje Authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"
)

// push wake-ups for the secureshare mailbox.
//
// the mailbox is end-to-end encrypted: the server routes sealed blobs and
// cannot read a payload, not even its type. so a notification's *text* can
// only ever be composed on the recipient's device, and what is sent here is
// deliberately contentless — a "you have mail, go look" signal. the device
// wakes, pulls the mailbox, decrypts, and raises its own local notification.
//
// that is not only a privacy property but the only correct design: putting
// the sender's name in the payload would hand the social graph to the push
// provider, which is exactly what the e2e mailbox exists to avoid. keep the
// payload empty.
//
// this file is the fcm half, where "contentless" is literal — android gets a
// data-only message and composes every notification itself after decrypting.
// apns.go is the ios half, where apple's refusal to reliably deliver silent
// pushes forces a *visible* alert; it carries a generic body that names
// nobody, which keeps the invariant above while still putting something on
// screen. the routing between the two is deliver.
//
// delivery is best-effort throughout. every client already polls the mailbox
// on foreground, which is the actual guarantee; push only makes it prompt.
// nothing in here may fail, block, or slow down the request that triggered it.
const (
	pushfcm  = "fcm"
	pushapns = "apns"

	fcmendpoint = "https://fcm.googleapis.com/v1/projects/%s/messages:send"

	// the wake-up says nothing about what arrived, so one in flight makes any
	// other redundant: a device that is about to pull the mailbox will see
	// every row waiting for it. the queue is small on purpose and overflow is
	// dropped rather than blocking a caller (see enqueue).
	pushqueuesize = 512
	pushworkers   = 4

	// the most often one recipient is woken, however many senders or rows
	// there are. see wake.
	wakeinterval = time.Minute
)

type pusher struct {
	projectid string
	// fully resolved send url; a field rather than a const so tests can point
	// the whole send path at a stand-in for fcm
	endpoint string
	// the fcm-scoped token source, nil when HEJJE_FCM_CREDENTIALS is unset.
	// nil is the "no android half" signal throughout; see deliver.
	auth   *googleauth
	client *http.Client
	c      *central

	// the ios sender, nil when HEJJE_APNS_* is unset. the two providers are
	// configured independently and either may be absent: a deployment with
	// only one of them wakes that platform and leaves the other polling,
	// which is the behaviour ios had before apns.go existed.
	apns *apnssender

	queue chan string // useruuids to wake

	// the shortest gap between two wakes of one recipient; 0 wakes on every
	// call, which is what a pusher built by hand in a test gets. pushfromenv
	// sets wakeinterval. see wake.
	wakewindow time.Duration
	wakemu     sync.Mutex
	lastwake   map[string]time.Time // recipient -> when last woken
	held       map[string]bool      // recipient -> a wake is held to the window's end
}

// pushfromenv builds the sender from whichever providers are configured.
// neither configured means push is simply off: the server runs fine without
// it and clients fall back to polling, which is what every test and every
// local dev run wants. mirrors r2fromenv.
func pushfromenv(c *central) *pusher {
	p := &pusher{
		client:     &http.Client{Timeout: 15 * time.Second},
		c:          c,
		queue:      make(chan string, pushqueuesize),
		wakewindow: wakeinterval,
	}
	p.loadfcm()
	p.apns = apnsfromenv()
	// a nil pusher is the "push is off" signal every caller already handles,
	// so it has to mean *both* providers are missing rather than just fcm
	if p.auth == nil && p.apns == nil {
		return nil
	}
	for i := 0; i < pushworkers; i++ {
		go p.work()
	}
	return p
}

// loadfcm fills in the android half from HEJJE_FCM_CREDENTIALS, the path to a
// firebase service-account json. leaving auth nil is a supported outcome and
// means android targets are skipped; see work.
func (p *pusher) loadfcm() {
	auth, sa := loadserviceaccount("HEJJE_FCM_CREDENTIALS", fcmscope, p.client)
	if auth == nil {
		return
	}
	p.auth = auth
	p.projectid = sa.ProjectID
	p.endpoint = fmt.Sprintf(fcmendpoint, url.PathEscape(sa.ProjectID))
}

// wake asks for every device of [useruuid] to be woken, without blocking.
// safe on a nil pusher so callers never have to check whether push is
// configured.
//
// at most once per wakewindow for any one recipient, however many senders and
// rows there are. a wake carries nothing, so a second one inside the window
// tells the device nothing the first did not — and on ios each one is a banner
// with a sound, which made every account able to ring anybody's phone as often
// as it could push. a wake asked for inside the window is held to its end
// rather than dropped, so the last row of a burst is never left waiting for
// the app to be opened.
func (p *pusher) wake(useruuid string) {
	if p == nil || useruuid == "" {
		return
	}
	if p.wakewindow > 0 && !p.due(useruuid) {
		return
	}
	p.enqueue(useruuid)
}

// due reports whether [useruuid] may be woken now. when not, it makes sure one
// wake is held for the end of the window — one, however many arrive meanwhile.
func (p *pusher) due(useruuid string) bool {
	p.wakemu.Lock()
	defer p.wakemu.Unlock()
	now := time.Now()
	if p.lastwake == nil {
		p.lastwake, p.held = map[string]time.Time{}, map[string]bool{}
	}
	if last, ok := p.lastwake[useruuid]; ok && now.Sub(last) < p.wakewindow {
		if !p.held[useruuid] {
			p.held[useruuid] = true
			time.AfterFunc(p.wakewindow-now.Sub(last), func() { p.release(useruuid) })
		}
		return false
	}
	// opportunistic gc, as the rate limiter does: a recipient woken longer ago
	// than the window carries no state worth keeping
	if len(p.lastwake) >= 10000 {
		for u, at := range p.lastwake {
			if now.Sub(at) >= p.wakewindow && !p.held[u] {
				delete(p.lastwake, u)
			}
		}
	}
	p.lastwake[useruuid] = now
	return true
}

// release sends a wake that was held to the end of its window, and starts the
// next window from it.
func (p *pusher) release(useruuid string) {
	p.wakemu.Lock()
	delete(p.held, useruuid)
	p.lastwake[useruuid] = time.Now()
	p.wakemu.Unlock()
	p.enqueue(useruuid)
}

func (p *pusher) enqueue(useruuid string) {
	select {
	case p.queue <- useruuid:
	default:
		// the queue is full, meaning the provider is slow or down. dropping is
		// correct here: the wake-up carries no information, so a lost one costs
		// only latency — the recipient still sees everything on its next
		// foreground poll. blocking would push that stall into a mailbox write.
		log.Printf("push: queue full, dropped wake for %s", useruuid)
	}
}

func (p *pusher) work() {
	for useruuid := range p.queue {
		targets, err := p.c.pushtargets(useruuid)
		if err != nil {
			log.Printf("push: cannot list devices for %s: %v", useruuid, err)
			continue
		}
		for _, t := range targets {
			if err := p.deliver(t); err != nil {
				log.Printf("push: send to device %s failed: %v", t.deviceuuid, err)
			}
		}
	}
}

// deliver routes one target to the provider that owns its platform.
//
// a device whose platform this deployment has no credentials for is skipped
// rather than failed: running with only one provider configured is supported,
// and such a device keeps finding its mailbox on the next foreground poll,
// exactly as it did before push existed. an unset platform is fcm — the
// column predates the ios client and old android rows left it null.
func (p *pusher) deliver(t pushtarget) error {
	switch t.platform {
	case pushapns:
		if p.apns == nil {
			return nil
		}
		return p.sendapns(t)
	default:
		if p.auth == nil {
			return nil
		}
		return p.send(t)
	}
}

// errunregistered marks a token the provider has permanently rejected.
var errunregistered = errors.New("unregistered")

// sendapns delivers one ios wake-up and drops the token when apple reports it
// permanently dead. the clearing lives here rather than in apns.go so that
// file stays free of the database and can be tested on its own; the fcm send
// reaches for cleartoken inline only because it already had to parse google's
// error envelope to find the reason.
func (p *pusher) sendapns(t pushtarget) error {
	err := p.apns.send(t)
	if err == errunregistered {
		if cerr := p.c.cleartoken(t.deviceuuid, t.token); cerr != nil {
			log.Printf("push: cannot clear dead token for %s: %v", t.deviceuuid, cerr)
		}
	}
	return err
}

// send delivers one contentless data message. any payload added here leaks to
// the push provider in plaintext — fcm is not end-to-end encrypted — so it
// stays empty by design; see the file comment.
func (p *pusher) send(t pushtarget) error {
	access, err := p.auth.token()
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"message": map[string]any{
			"token": t.token,
			// data-only: a "notification" block would make android render it
			// itself while backgrounded, and the app would never run to decrypt
			// what actually arrived
			"data": map[string]string{"kind": "share", "v": "1"},
			"android": map[string]any{
				"priority": "high",
			},
		},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
			Details []struct {
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&e)
	code := e.Error.Status
	for _, d := range e.Error.Details {
		if d.ErrorCode != "" {
			code = d.ErrorCode
		}
	}
	// the app was uninstalled or the registration expired. drop the token so
	// this device stops being retried on every future mailbox write.
	if code == "UNREGISTERED" || code == "NOT_FOUND" || code == "INVALID_ARGUMENT" {
		if err := p.c.cleartoken(t.deviceuuid, t.token); err != nil {
			log.Printf("push: cannot clear dead token for %s: %v", t.deviceuuid, err)
		}
		return errunregistered
	}
	return errors.New("fcm " + resp.Status + " " + code + " " + e.Error.Message)
}

// ─── handler ────────────────────────────────────────────────────────────────

type pushtokenreq struct {
	Token    string `json:"token"`
	Platform string `json:"platform"`
}

// a device token as apple issues it, in hex. 32 bytes today; apple says the
// length may change, so this allows room either way.
var apnstokenre = regexp.MustCompile(`^[0-9a-fA-F]{16,256}$`)

// POST /v1/push/token — records the calling device's push token.
//
// separate from registerdevice on purpose: the provider hands the app its
// token asynchronously and rotates it at will, so the token is rarely known
// at registration time and must be updatable for the life of the device. an
// empty token clears the row, which is what a client does on sign-out.
func setpushtoken(c *central, w http.ResponseWriter, r *http.Request) {
	auth, body, ok := readauthenticated(c, w, r, smallbody)
	if !ok {
		return
	}
	var req pushtokenreq
	if err := json.Unmarshal(body, &req); err != nil {
		jsonerror(w, http.StatusBadRequest, "invalidjson")
		return
	}
	if req.Token == "" {
		if err := c.settoken(auth.useruuid, auth.deviceuuid, "", ""); err != nil {
			jsonerror(w, http.StatusInternalServerError, "storage")
			return
		}
		writejson(w, map[string]any{"cleared": true})
		return
	}
	if req.Platform != pushfcm && req.Platform != pushapns {
		jsonerror(w, http.StatusBadRequest, "badplatform")
		return
	}
	// fcm tokens run ~160 chars and apns 64 hex; the cap is only there so a
	// device cannot park unbounded data in the central db
	if len(req.Token) > 1024 {
		jsonerror(w, http.StatusBadRequest, "badtoken")
		return
	}
	// an apns token goes into the request path at apple (see apns.go), so it
	// is held to what one is: hex, which is how the ios client sends it. an
	// fcm token only ever travels inside a json body.
	if req.Platform == pushapns && !apnstokenre.MatchString(req.Token) {
		jsonerror(w, http.StatusBadRequest, "badtoken")
		return
	}
	if err := c.settoken(auth.useruuid, auth.deviceuuid, req.Token, req.Platform); err != nil {
		jsonerror(w, http.StatusInternalServerError, "storage")
		return
	}
	writejson(w, map[string]any{"ok": true})
}
