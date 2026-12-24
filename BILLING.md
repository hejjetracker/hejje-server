# Hejje Premium (subscriptions)

Purchases happen **only inside the iOS and Android apps**, through Apple and
Google. There is no web checkout and there will not be one: a card form needs
an account system to attach to, and Hejje deliberately has none — identity is
a keypair derived from the recovery key, with no email, no password and no
server-side login. Selling on the web would mean building all of that first.

Locked decisions:

| | |
| --- | --- |
| Channels | App Store + Google Play only |
| Billing period | Monthly and yearly. No other terms. Yearly since 2026-12-21; see The yearly plan |
| Prices | India ₹149 a month, ₹999 a year. Elsewhere $2.99 and $24.99, converted by each store |
| Free trial | 14 days, on the yearly plan only, once per store account. No other offer |
| Existing users | One-time 3 months of Pro, claimed from the app. See Launch claim |
| Early testers | Manual `grant` entitlements, case by case |
| Entitlement store | `central.db`, keyed on useruuid |
| Vault | Holds no billing data whatsoever |
| Authority | The server. A client never decides it is Pro |
| Cross-account re-bind | Refused automatically; support can do it by hand |
| Third-party billing (RevenueCat) | Not used |

### The yearly plan

Premium launched monthly only, because a yearly plan and a trial could both be
added later without touching the schema below, and on 2026-12-21 they were:
Play has a second base plan on the same product, Apple a second product in the
same group. The server treats both the same. A plan's length only ever reaches
it as an expiry date, and a trial's expiry is the day the trial ends, which the
first charge then moves on by a year.

The trial is the only introductory offer. Apple allows each Apple Account one
per subscription group, ever, so a launch discount would have used it up.

What a year changes is how long a mistake lasts:

- **Cancelling refunds nothing.** Premium runs to the end of the year already
  paid for, on both stores, and `cancelled` covers it as it stands.
- **A refund ends Premium at once, if we hear about it.** Google may refund on
  its own within 48 hours, and after that it is the developer's decision, made
  in Play Console. There, "refund" alone leaves the subscription running;
  "refund and revoke" is what ends it. Apple decides every refund itself. Both
  stores send a notification, and losing one would have left Premium on for the
  rest of the year, which is what the Reconcile sweep is for.
- **`alreadybound` can last a year.** Somebody who has lost a recovery key cannot
  buy again on a new account until the old subscription runs out, so support
  should expect to refund or re-bind by hand rather than ask them to wait.

## Why the server is authoritative

The obvious cheap implementation — ask StoreKit / Play Billing on device and
believe the answer — cannot work here, for one reason: **a subscription bought
on Android must unlock the same user's iPhone.** Apple and Google know nothing
about each other, so the only thing that can bridge them is a record of our
own, and the only stable name we have for a person across both is the
`useruuid`. Everything else follows from that.

Entitlement is plaintext, and belongs in `central.db` next to `profiles` for
exactly the reason that table exists: it is the minimum the server must be
able to *read*. It must never enter a vault. A vault is opaque ciphertext the
server cannot inspect, so an entitlement stored there could not gate anything
server-side, could not be corrected after a refund, and would be lost by the
very `wipe` recovery path a signed-out device runs.

## Schema

Added to `centralddl` in `central.go`, and to `migrate` (which is what actually
reaches a deployed database — see the note above `migrate`).

```sql
-- what apple and google actually sold. one row per purchase, and the
-- authoritative record: entitlements below is a derived view over this.
CREATE TABLE IF NOT EXISTS purchases (
	-- play: the purchase token. apple: originalTransactionId.
	-- the stable per-subscription identity in each store, which is what makes
	-- (source, id) the natural idempotency key for every path below.
	id            TEXT NOT NULL,
	source        TEXT NOT NULL,   -- 'play' | 'appstore'
	-- the owning account. NULL once the account is deleted: the store keeps
	-- billing that person, so the row must outlive the user it pointed at.
	useruuid      TEXT,
	productid     TEXT NOT NULL,
	-- normalised store state; see the mapping table under Renewal.
	status        TEXT NOT NULL,
	-- unix MILLIseconds, matching profiles.createdat. every other timestamp
	-- the stores hand us is milliseconds too, so nothing is converted twice.
	expiresat     INTEGER,
	autorenew     INTEGER NOT NULL DEFAULT 1,
	-- the uuid stamped into the store transaction at purchase time
	-- (appAccountToken / obfuscatedAccountId). see Binding at purchase time.
	accounttoken  TEXT,
	boundat       INTEGER NOT NULL,
	unboundat     INTEGER,
	-- last verified store payload, verbatim. exists for support: a user with
	-- no email address is findable only through what the store knows.
	raw           TEXT,
	updatedat     INTEGER NOT NULL,
	PRIMARY KEY (source, id)
);
CREATE INDEX IF NOT EXISTS purchases_user ON purchases(useruuid);
CREATE INDEX IF NOT EXISTS purchases_expiry ON purchases(expiresat);

-- Pro given without a purchase: a support gesture, a tester, or the launch
-- claim. one row per (useruuid, kind), so the claim can only ever be made once:
-- revoking sets revokedat and leaves the row, which is what stops a second claim.
CREATE TABLE IF NOT EXISTS grants (
	useruuid  TEXT NOT NULL,
	kind      TEXT NOT NULL,      -- 'manual' | 'launchclaim'
	-- unix milliseconds. NULL never expires, which only a manual grant may be.
	expiresat INTEGER,
	-- why a human granted this, so a later reader knows whether to revoke it
	note      TEXT,
	createdat INTEGER NOT NULL,
	revokedat INTEGER,
	PRIMARY KEY (useruuid, kind)
);

-- the answer to "what may this user do right now". derived, never written by
-- hand, and safe to rebuild from purchases and grants at any time.
CREATE TABLE IF NOT EXISTS entitlements (
	useruuid  TEXT NOT NULL UNIQUE,
	plan      TEXT NOT NULL,      -- 'free' | 'pro'
	status    TEXT NOT NULL,      -- see Renewal
	source    TEXT NOT NULL,      -- 'play' | 'appstore' | 'grant' | 'launchclaim' | 'code'
	expiresat INTEGER,            -- NULL = never expires (manual grants, most codes)
	note      TEXT,               -- copied from the grant that won, if one did
	updatedat INTEGER NOT NULL
);
```

Two more tables, `codes` and `redemptions`, live in `codes.go` with the feature
that owns them. They feed this shape rather than extending it: redeeming writes
a `grants` row like any other, so everything below applies to a code unchanged.
See [Redemption codes](#redemption-codes).

### Why three tables and not one

Because they answer different questions and change for different reasons. A
purchase is a fact about a store transaction; a grant is a fact about a
decision somebody made; an entitlement is the conclusion about a person.
Collapsing them looks tidy until the first user holds two purchases (bought on
Android, reinstalled, bought again on iPhone before noticing), or a refund has
to strip access without erasing the record of what was sold, or a tester with a
two-month grant subscribes in week three. Each of those is a one-line insert or
a recompute against this shape, and a schema migration against the collapsed
one.

Grants got their own table rather than living as an `entitlements` row with
`source='grant'`, which is what an earlier draft of this document said. That
draft had a hole: `recomputeentitlement` is the only writer of `entitlements`,
so a store notification for the same user would overwrite the grant row, and
when that purchase lapsed the grant would be gone with nothing left to
recompute it from.

`recomputeentitlement(useruuid)` is therefore the only writer of
`entitlements`: it takes the best of that user's bound purchases and unrevoked
grants that currently unlock — an unbounded grant first, otherwise the furthest
`expiresat` — and writes the result. When nothing unlocks, it keeps the most
recent lapsed candidate so the client can still say when Pro ended; when there
is nothing at all, it deletes the row. Every path below ends by calling it.

### Why `expiresat` and never a boolean

`ispro = true` cannot express a cancelled subscription that is paid through to
the 14th, a card that is failing but inside its retry window, a refund, or a
trial. All of those are ordinary states the stores will send in the first
month of being live. `status` plus `expiresat` expresses each of them without
a schema change, and it is what makes adding a free trial later a store-side
change only.

## Endpoints

```
POST /v1/billing/link          bind a verified purchase to the caller
GET  /v1/billing/entitlement   the caller's entitlement, for the paywall
POST /v1/billing/claim         take the one-time launch claim (see Launch claim)
POST /v1/billing/apple/notify  App Store Server Notifications V2
POST /v1/billing/play/notify   Play RTDN via Pub/Sub push
```

`/v1/billing/entitlement`, and the `/v1/sync/status` field below, answer:

```json
{
  "entitlement": {"plan": "pro", "status": "active", "source": "launchclaim", "expiresat": 1768000000000},
  "offer": {"kind": "launchclaim", "days": 90, "claimuntil": 1765000000000}
}
```

`plan` is decided at read time, not trusted from the stored row: a row whose
`expiresat` has passed reads as `plan: "free"`, `status: "expired"`, with the
date kept so the app can say when it ended. A user with no row reads as
`{"plan":"free","status":"none","source":"none"}`. `offer` is present only
while this caller may still claim.

The first two are signed exactly like every other endpoint (`X-User-UUID`,
`X-Device-UUID`, `X-Timestamp`, `X-Signature`, `X-Signature-Version` — see Auth
in the README), so
the caller is the authenticated account and nothing in the body may say
otherwise. The two notify endpoints are server-to-server and are covered
under Webhooks.

`link` rather than `verify`: verification is the precondition, but the effect
— and the thing that can only happen once — is binding the purchase to an
account. Endpoints here are named for their effect (`/sync/bootstrap`,
`/devices/revoke`), and `verify` would read as an idempotent check.

### Entitlement rides on `/v1/sync/status`

The clients already call `/v1/sync/status` every sync cycle. Its response
gains the `entitlement` object, and `offer` when one applies, so refresh costs
no extra round trip and arrives on exactly the schedule the app is already
awake for.
`GET /v1/billing/entitlement` exists for the paywall's explicit refresh and
for a client that has not synced yet — it is not the routine path.

## Binding at purchase time

Both stores let the purchase itself carry an account identifier, and Hejje
sets it on every purchase:

- **Play** — `BillingFlowParams.setObfuscatedAccountId(useruuid)`. The limit
  is 64 characters and a `useruuid` is 64 hex characters, so it fits exactly,
  unmodified.
- **Apple** — `Product.PurchaseOption.appAccountToken(UUID)`. This one must be
  a real `UUID`, and a `useruuid` is a 32-byte SHA-256 hex string, so it does
  not fit. Derive the token from the first 16 bytes of the `useruuid` and
  store it in `purchases.accounttoken` for the reverse lookup. The derivation
  is deterministic, so the same account always produces the same token.

This matters more than it looks. The stamp makes the store's own record
self-describing: Apple echoes `appAccountToken` in every notification about
that subscription, so a purchase can be bound **even if the client never
successfully called `/v1/billing/link`** — the first `SUBSCRIBED` notification
carries everything needed. It also lets a refused restore say *which* account
holds the subscription without trusting the caller for anything.

## Purchase flow — iOS

```
paywall            StoreKit 2                server              App Store API
  │ Product.products(for:)  ──► prices, localised, offline-capable
  │ purchase(options: [.appAccountToken(t)])
  │                        ──► user pays ──►
  │                        ◄── VerificationResult<Transaction>
  │ POST /v1/billing/link {source:"appstore", jws: <jwsRepresentation>}
  │                                    │ verify JWS signature
  │                                    │ GET /inApps/v1/subscriptions/{id} ──►
  │                                    │ upsert purchases, recompute
  │                        ◄────────── {plan,status,expiresat}
  │ transaction.finish()   ◄── only now
  │ unlock
```

Two rules that are easy to get wrong:

- **Do not call `transaction.finish()` until the server has bound the
  purchase.** An unfinished transaction is re-delivered by StoreKit through
  `Transaction.updates` on the next launch, which gives retry-after-failure
  for free and with no queue of our own. Finishing first throws that away and
  strands a purchase the server never heard about.
- **Start the `Transaction.updates` listener at app launch, before any UI.**
  It is where renewals, interrupted purchases and Ask-to-Buy approvals arrive.
  A listener attached only when the paywall opens misses all of them.

`Transaction.currentEntitlements` is read only as the offline fallback
described below — never as the entitlement itself.

## Purchase flow — Android

```
paywall          Play Billing              server           Play Developer API
  │ queryProductDetailsAsync(SUBS) ──► prices
  │ launchBillingFlow(setObfuscatedAccountId(useruuid))
  │                        ──► user pays ──►
  │                        ◄── Purchase{purchaseToken}
  │ POST /v1/billing/link {source:"play", token}
  │                                    │ subscriptionsv2.get(pkg, token) ──►
  │                                    │ upsert purchases, recompute
  │                                    │ purchases.subscriptions.acknowledge ──►
  │                        ◄────────── {plan,status,expiresat}
  │ unlock
```

**Acknowledgement happens on the server, after binding.** Google auto-refunds
any purchase left unacknowledged for three days, so acknowledgement is a
promise that we have delivered the goods — and we have not delivered anything
until the entitlement exists. Doing it client-side via
`BillingClient.acknowledgePurchase` would acknowledge purchases the server
never recorded, converting a recoverable failure into a silent one.

Use the Play Billing major version Google currently requires for new uploads;
the requirement moves roughly annually and a stale library eventually blocks
releases.

## When `link` cannot reach the server

Offline, or the VPS is down, and the user has just been charged. Both clients:

1. Persist the token/JWS in a small pending-purchase store, outside the vault
   (it must survive a `wipe`).
2. Retry on every foreground and every sync cycle until the server takes it.
3. **Grant a provisional local entitlement immediately** from the store SDK's
   own on-device state (`Transaction.currentEntitlements` /
   `queryPurchasesAsync`), marked provisional and replaced by the server's
   answer the moment one arrives.

Somebody who has just paid must never see the paywall again, and on that one
device the store SDK is genuinely authoritative about whether they paid.

## Restore

The paywall carries a **Restore Purchases** control. Apple requires one and it
is the only route back after a reinstall.

Restore asks the store for the account's purchases and posts each to
`/v1/billing/link`. Three outcomes:

| Situation | Result |
| --- | --- |
| Purchase unbound, or bound to the caller | 200, entitlement refreshed |
| Same user, new device | Nothing to restore — entitlement arrives with sync |
| Purchase bound to a **different** useruuid | 409 `alreadybound` |

The second row is the payoff of server-side entitlement: restoring the
recovery key restores the account, and the subscription is simply already
there.

The write is what decides the first and third rows, not the read before it:
the upsert binds only an unbound row, and the binding is read back after it.
Two accounts linking one unbound purchase at the same instant both read it
unbound, and while the write could replace a binding, both were recomputed into
Premium on one subscription. Now one wins and the other is `alreadybound`.

### `alreadybound` is refused, deliberately

**One subscription belongs to one Hejje account, permanently.** The recovery
key is the identity; making a store purchase able to move an entitlement onto
a freshly created account would turn billing into a side door around account
recovery, which is the one thing the whole key-derived identity design exists
to prevent.

The cost is real and must be handled rather than hidden. Someone who loses
their recovery key and creates a new account is in a genuinely stuck state:

```
lost recovery key → new account B
   │
   ├─ Restore  → 409 alreadybound (our policy)
   └─ Subscribe → refused BY THE STORE, not by us:
                  Play  → ITEM_ALREADY_OWNED
                  Apple → "You're currently subscribed", no charge taken
```

Neither store will sell a second copy of an active auto-renewable to the same
store account, so B cannot buy its way out either — not until the old
subscription is cancelled *and* its paid period runs out, which is up to 30
days on the monthly plan and up to a year on the yearly one. Meanwhile the
charge continues.

So the 409 must render as an explanation and a way out, never as a bare
failure:

> This subscription is linked to a different Hejje account, and it's still
> being charged. Manage or cancel it in the App Store / Play Store →
> [deep link]. If you've lost access to that account, contact support with the
> code below.

with the caller's `shortuuid` shown for the support mail, since there is no
email address to search on.

**Transfers are manual.** Support resolves the store order id to a `useruuid`
through the admin lookup, verifies whatever it can, and re-binds by hand. A
human in the loop keeps the principle intact while making sure a paying
customer is never told nothing can be done.

## Renewal, cancellation, refund

Store states are normalised on the way in. Everything down to `cancelled` is
**unlocked**; everything below it is locked.

| Hejje | Play `subscriptionState` | Apple | Unlocked |
| --- | --- | --- | --- |
| `active` | `ACTIVE` | `SUBSCRIBED`, `DID_RENEW` | yes |
| `grace` | `IN_GRACE_PERIOD` | `DID_FAIL_TO_RENEW` + `GRACE_PERIOD` | yes |
| `cancelled` | `CANCELED` (still paid through) | `AUTO_RENEW_DISABLED` | yes, to `expiresat` |
| `paused` | `PAUSED` | — | no |
| `onhold` | `ON_HOLD` | `DID_FAIL_TO_RENEW` (no subtype) | no |
| `expired` | `EXPIRED` | `EXPIRED`, `GRACE_PERIOD_EXPIRED` | no |
| `refunded` | voided purchase | `REFUND`, `REVOKE` | no |

`cancelled` is not `expired`. A user who cancels on the 3rd has paid through
the end of the period and keeps Premium until then; auto-renew is off, which is
what `autorenew` records.

`paused` is locked (changed 2026-09-18; it used to unlock to `expiresat`).
Google gives a paused subscriber no access, and the `expiryTime` it reports
during a pause is not a date to decide access by. A pause the user has only
scheduled is still `ACTIVE` until it starts, so the paid period before it is
unaffected. The apps say "Free while Premium is paused", since it resumes on
its own.

**Configure Play's grace period short on monthly: three days.** Play permits
up to thirty, which on a monthly subscription is an entire free period. Yearly
takes Play's own suggestion of fourteen, a small part of a year against losing
the whole renewal to an expired card. Nothing here depends on either number,
since the expiry Play reports already includes it. Account hold
stays at its default, since a held subscription is already locked.

Refunds are the one state a notification alone should not be trusted for: a
missed renewal is noticed by the person it locks out, and a missed refund by
nobody. The reconcile sweep is what catches one, on either store.

## Webhooks

```
POST /v1/billing/apple/notify    {"signedPayload": "<JWS>"}
POST /v1/billing/play/notify     Pub/Sub push envelope, base64 in message.data
```

Neither carries Hejje credentials — they are Apple and Google calling us — so
**the signature verification is the authentication**, and it runs before
anything else touches the database.

- **Apple.** Decode the JWS header, take the `x5c` chain, verify it against
  the Apple Root CA G3 certificate pinned in the binary, check the leaf's
  validity, require Apple's marker extensions on the verified chain
  (`1.2.840.113635.100.6.11.1` on the leaf, `1.2.840.113635.100.6.2.1` on the
  intermediate), then verify the payload signature with the leaf key. Only
  then read `notificationType`, `subtype`, `data.signedTransactionInfo` and
  `data.signedRenewalInfo` — each themselves signed and each verified the
  same way. The markers are what Apple's own `SignedDataVerifier` checks: the
  root stands behind more than receipt signing, including certificates issued
  to developers, so reaching it says only that Apple issued the leaf to
  somebody.
- **Play.** Verify the OIDC token in the `Authorization` header against
  Google's public keys, and check both the `aud` we configured and the
  service-account `email` in the claims. An unverified body is discarded
  without a database read. A `kid` Google has not listed triggers at most one
  refetch of its keys a minute: the endpoint is open to anybody, and the
  `kid` is whatever the caller wrote.

### The processing rule

**Never trust the notification's contents; re-fetch state from the store API
and recompute.** The notification is a wake-up saying *this purchase changed*,
nothing more.

This is what makes the whole pipeline robust without a dedup table. Pub/Sub
does not guarantee ordering and both providers deliver at least once, so
notifications will arrive duplicated and out of order — but a handler that
always re-reads current state and recomputes is naturally idempotent and
order-independent. An older notification arriving late produces the same
correct answer as a fresh one.

Processing is inline, one store API call, and the endpoint answers 200 only on
success. A transient failure returns 5xx and both providers retry with backoff
— Apple over roughly three days, Pub/Sub over seven. That is a better retry
queue than one we would write, so there is no fan-out worker here (unlike
`push.go`, where the work is best-effort and must never fail the request that
triggered it — the opposite of the requirement).

### Reconcile sweep

`reconcile.go`. Once daily, every purchase bound to an account and not yet
`expired` or `refunded` is re-fetched from its store API and recomputed, through
the same `refreshpurchase` a notification runs. Notifications get dropped,
endpoints have outages, and this is the backstop that makes any of those a
latency problem, of at most a day, rather than a correctness one.

An earlier draft read only purchases due to expire within 48 hours, and pulled
`purchases.voidedpurchases.list` from Play for refunds. That was enough while
every period was a month. On a yearly plan it would have left a lost Apple
refund standing until the year was nearly over, and re-reading everything live
covers both stores and every kind of lost message with one rule and no list. It
costs one API call per subscriber per day.

A purchase read in the last twenty hours is skipped, so restarts are cheap; one
that cannot be read is counted, logged by store and tried again the next day;
and a purchase more than ninety days past its paid period is dropped, since both
stores have given up on a failed payment by then. The log line says how many had
changed, which should be none: a number there means notifications are being lost.

## Offline behaviour

The entitlement is cached on device in plain preferences — **not** in the
vault, so it survives a `wipe` — and gated on its own expiry rather than on
how old the cache is:

```
now < cached.expiresat                → unlocked, however stale the cache
now ≥ cached.expiresat, server down   → 72h unreachable grace,
                                        then the store SDK's local state,
                                        then locked
```

Anchoring to `expiresat` is self-limiting in both directions. Somebody who
cancels cannot extend Pro past the date the store actually sold them, no
matter how long they stay offline; and a subscriber cannot be locked out
because our VPS was down across their renewal. A fixed cache-age window (the
obvious first design) fails the first of those — on a monthly cycle a
two-week window is half a free period.

**Fail open on ambiguity.** A paying user wrongly locked out writes a one-star
review; a lapsed user wrongly unlocked for another day costs nothing.

## Launch claim

Everybody who had an account before the free limits went live may take
**three months of Pro, once**, by tapping a button. Decided 2026-09-14,
replacing the earlier "existing users stay Free" line.

### Why a claim, and why not permanent grandfathering

The objection to grandfathering still stands, and this is not grandfathering.
Pro forever for everyone present at launch would put the most engaged part of
the user base permanently outside the revenue model. Three months ends.

What it buys is the launch day itself. Without it, someone who built three
plans while the app was free opens it to find two of them read only. With it,
they get a quarter to see what Pro is before any limit touches them.

A tap rather than an automatic grant, for two reasons. The three months start
when the person is looking, not on a launch date they may not open the app
for. And the moment of claiming is the one place Pro gets explained to someone
who never asked about it.

### Rules

- **Eligible:** `profiles.createdat < HEJJE_CLAIM_CUTOFF`. `createdat` is
  stamped by the server (`central.go`, `createprofile`), not asserted by the
  client, so the cutoff cannot be forged.
- **Window:** claimable until `HEJJE_CLAIM_UNTIL`. After that `offer` stops
  appearing and `claim` refuses.
- **Length:** `HEJJE_CLAIM_DAYS` from the moment of claiming, default 90.
- **Once:** the `grants` primary key is `(useruuid, kind)`. A second claim, or a
  claim after support revoked the first, answers 409 `alreadyclaimed`.
- **Alongside a purchase:** nothing special. `recomputeentitlement` takes
  whichever runs later, so a claimant who subscribes in month two simply has
  Pro, and the claim's remaining weeks are not lost if they cancel.
- **Unset:** with either time variable missing the offer does not exist, and
  `claim` answers 404 `nooffer`. That is every dev run and every test that does
  not set them.

```
POST /v1/billing/claim   (signed, empty body)
200  {"entitlement": {...}}
404  {"error": "nooffer"}         no claim window configured, or it has closed
403  {"error": "noteligible"}     account created on or after the cutoff
409  {"error": "alreadyclaimed"}
```

The clients remind the user seven days before the claim ends. At the end
nothing is deleted; the free limits apply, which for plans and routines means
read only until the user deletes down to the allowance.

### Known edge

`deleteuser` also runs on the vault-gone recovery path, where the same
`useruuid` bootstraps again with a new `createdat`. That erases an active claim
and makes the account ineligible to claim again. The path is rare enough to
leave to support, who can restore it with a manual grant.

## Manual grants

For early testers, support gestures and comps:

```
hejje-server -data <dir> -grant <useruuid> [-until <rfc3339>] -note "beta tester"
hejje-server -data <dir> -ungrant <useruuid>
```

A `grants` row with `kind='manual'` and no purchase behind it; `expiresat` NULL
means it never lapses. Granting again replaces the previous manual grant.
`-ungrant` revokes the manual grant only, never a launch claim. Both run
against the same `central.db` the live server has open; sqlite's busy timeout
serialises them.

### Admin lookup

Support has no email address to search on, so the reverse path from a store
order to an account has to exist:

```
hejje-server -whois <play order id | apple originalTransactionId | useruuid>
```

resolving through `purchases` and printing the bound `useruuid`, its
`shortuuid`, the status and the last stored `raw` payload. This is also the
tool that performs a manual transfer.

## Redemption codes

A string the operator mints and hands to somebody, which turns their account
Premium when they type it into the app. What gets given away is usually
lifetime: a code with no length on it produces a grant with `expiresat` NULL,
and nothing in the app ever asks that account for money again.

```
hejje-server -data <dir> -mkcodes 20 -note "friends and family"
hejje-server -data <dir> -mkcodes 5 -codedays 90 -codeuntil 2026-12-31T23:59:59Z
hejje-server -data <dir> -codes
hejje-server -data <dir> -revokecode ABCD-EFGH-JKMN
```

`-mkcodes` prints the batch to stdout, one formatted code per line, so it can
be piped straight into whatever the codes are going to be handed out from. The
log line beside it says how many were written and what they give. `-codes`
lists every code with its length, state, batch note and, once used, the account
that used it. `-revokecode` stops an unredeemed code working; redemptions
already made are untouched, because taking back what somebody was given is a
different decision and `-ungrant` is where it lives.

### It is a third kind of grant, not a second kind of Premium

Redeeming writes one row into `grants` with `kind='code'`, and from there
`recomputeentitlement` decides what the account may do exactly as it does for a
purchase or a launch claim. The entitlement read, `/v1/sync/status` and both
clients needed no concept of codes at all: a code shows up as
`source: "code"`, and an unexpiring one as `expiresat: null`, which every layer
already understood to mean Premium with no end. `later()` already ranks a null
expiry above any dated subscription, so a lifetime code survives a subscription
lapsing underneath it.

### Rules

- **Single use.** `codes.maxuses` is 1 for everything `-mkcodes` writes. The
  gate is the conditional `UPDATE codes SET uses = uses + 1 WHERE uses <
  maxuses`, not the `SELECT` above it: everyone racing for the last use reads
  `uses < maxuses`, and only one of them changes a row.
- **One code per account, ever.** Checked against `redemptions` before anything
  is spent, so a second code typed by somebody who already has Premium is
  refused intact and can still be given to somebody else. The bar is the
  redemption row rather than the grant, because a revoked grant must not hand
  out another go.
- **A revoked code reads as one that never existed.** It was withdrawn, and
  saying so would only tell whoever is holding it that it was once real.
- **Codes may have their own window.** `-codeuntil` sets a date the code stops
  being redeemable, which is separate from how long the Premium it gives lasts.
- **No money moves through this.** The codes give access away. Selling one
  outside the store is what would put the app on the wrong side of Play's
  payments policy, so they are only ever handed out.

### Format

Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), 12 characters, printed
in groups of four: `ABCD-EFGH-JKMN`. I, L, O and U are not in the alphabet, so
no code can be misread aloud or spell anything. What somebody types is folded
onto that before it is looked up: upper cased, separators dropped, and I, L and
O mapped to the digits they look like. There is therefore no way to fail by
typing a real code in a reasonable way, and the only refusal that comes back is
a real one about the code itself.

### `POST /v1/billing/redeem`

Body is `{"code": "..."}` and nothing else: the account is the authenticated
caller and the length comes from the stored row, as with `claim`. Answers
`{"entitlement": {...}}`, or:

| Status | `error`           | Means                                     |
|--------|-------------------|-------------------------------------------|
| 404    | `unknowncode`     | No such code, or revoked                  |
| 410    | `codeexpired`     | Real, past its `-codeuntil`               |
| 409    | `codeused`        | Real, somebody already used it            |
| 409    | `alreadyredeemed` | This account has redeemed a code before   |
| 429    | `ratelimited`     | 5 tries, then one back every two minutes  |

This is the only authenticated endpoint where guessing the body is worth
anything, so it has a limiter of its own and a wrong code costs exactly as much
as a right one. 60 bits of code is not the defence on its own, but it does mean
a code cannot be arrived at by typing near one that worked.

## Account deletion

`POST /v1/account/delete` (`account.go`) currently erases everything keyed to
the user. Billing is the deliberate exception:

- `purchases` rows are **unbound, not deleted** — `useruuid = NULL`,
  `unboundat = now`. The store is still billing that person and support will
  need the record. Deleting it would also let a delete-and-recreate cycle
  clear a binding that is meant to be permanent.
- The `entitlements` row is deleted; it is derived and its user no longer
  exists. So are the user's `grants`: they carry no store obligation, and a
  new account made afterwards has a new `useruuid` and a new `createdat`, so
  deleting them cannot reopen the launch claim.
- `deleteuser` in `central.go` gains the `UPDATE`, and must **not** gain a
  `DELETE FROM purchases`.

The confirmation step in both clients has to say so plainly:

> Deleting your Hejje account does not cancel your subscription. Cancel it in
> the App Store / Play Store first, or you will keep being charged.

## Store configuration

### Apple

- **Paid Apps agreement, banking and tax details.** This gates everything and
  can take days to clear. Start here.
- One subscription group, two auto-renewable products inside it,
  `app.hejje.premium.monthly` and `app.hejje.premium.yearly`, both at **level 1**
  since they unlock the same thing. The yearly one has a free-trial introductory
  offer of two weeks.
- Localised display name, description, and a review screenshot per product —
  missing ones fail review before a human sees the app.
- An **In-App Purchase key** (`.p8`) for the App Store Server API, plus the
  issuer id and key id. The Server API JWT is ES256 with `aud`
  `appstoreconnect-v1` and the bundle id in `bid`.
- App Store Server Notifications **V2**, with production and sandbox URLs set
  separately — which maps exactly onto `hejje.app` and `dev.hejje.app`.
- Review requirements the paywall must satisfy: price and billing period
  visible before purchase, a link to Terms (the standard Apple EULA link is
  accepted), a link to the existing privacy policy, and a Restore Purchases
  control.

### Google

- Subscription product `hejje.premium` with two auto-renewing base plans,
  `monthly` and `yearly`; grace period three days on monthly and fourteen on yearly. The
  yearly plan has one offer, `trial14`, a free trial of 14 days for new customers. The app finds it by its
  shape rather than its id: one free phase, then the full price. It will not
  show any other kind of offer, because the paywall has no words for one.
- RTDN enabled against a Pub/Sub topic with a **push** subscription pointed at
  `/v1/billing/play/notify`.
- A service account with the `androidpublisher` scope, granted order and
  financial permissions in Play Console.
- Licence testers for end-to-end testing: real purchase flow, no charge, and
  accelerated renewals (monthly renews every five minutes, yearly every thirty,
  and a trial lasts three).
  Play has no separate sandbox — testing runs against the live app entry,
  which is why the dev instance must tolerate test purchase tokens.

### Reusing the existing Google credential path

`push.go` already mints a service-account JWT and exchanges it for an access
token, and the Play Developer API needs the same thing with a different scope.
`assertion()` currently hardcodes `fcmscope` and hangs off `*pusher`; lifting
the assertion, the token cache and `parseprivatekey` into a small
scope-parameterised `googleauth` type lets both callers share it. That is the
only refactor of existing code this feature needs.

```
HEJJE_PLAY_CREDENTIALS   /opt/hejje/play-sa.json    service-account json
HEJJE_PLAY_PACKAGE       app.hejje
HEJJE_PLAY_PUBSUB_AUD    the push subscription's configured audience
HEJJE_PLAY_PUBSUB_EMAIL  the service account google pushes as
HEJJE_APPLE_KEY          /opt/hejje/appstore.p8     in-app purchase key
HEJJE_APPLE_KEY_ID       …
HEJJE_APPLE_ISSUER_ID    …
HEJJE_APPLE_BUNDLE_ID    app.hejje.ios
HEJJE_APPLE_ENV          production | sandbox
```

Unset means billing is off and every billing endpoint answers 503, mirroring
how `r2.go` and `push.go` already degrade. Every other endpoint keeps working
and every client falls back to Free, which is the correct behaviour for a
local dev run and every test.

## Security and idempotency rules

1. **A client never asserts entitlement.** `/v1/billing/link` accepts a store
   token and nothing else; `plan`, `status` and `expiresat` are outputs.
2. **The purchase is bound to the authenticated caller**, taken from the
   verified `X-User-UUID`, never from the request body. A purchase whose
   stamp (`obfuscatedExternalAccountId` / `appAccountToken`) names a different
   account is refused `alreadybound` even if nobody has bound it yet, because
   Restore answers per store account and would otherwise hand account A's
   purchase to account B. The stamp is compared with the caller, not looked up,
   so the answer does not depend on whether the stamped account exists.
3. **`link` is idempotent on `(source, id)`.** Re-linking the same purchase to
   the same user is a 200 no-op — restore runs it on every launch.
4. **Webhooks are idempotent by construction**, because they re-fetch and
   recompute rather than applying a delta. No dedup table, and out-of-order
   delivery is harmless.
5. **Signature verification precedes every database access** on both notify
   endpoints, and an unverifiable body is dropped without a lookup.
6. **Billing endpoints must not be a membership oracle.** A purchase bound to
   an unknown account and one bound to a known account answer identically, in
   the same spirit as `/v1/devices/revoke` refusing to say whether another
   user's device uuid exists.
7. **Acknowledge (Play) only after binding**, so an acknowledged purchase is
   always a recorded one. Both `link` and the RTDN path acknowledge: a purchase
   that was still `PENDING` when link ran (a slow payment method) is paid for
   later, and the notification saying so is the only thing that arrives then.
   On the RTDN path a failed acknowledgement answers 5xx so Pub/Sub redelivers.
8. **`purchases.raw` holds store payloads, not user content** — product ids,
   dates, order ids. No fitness data goes near this table, and nothing here is
   readable from a vault.
9. **`/v1/billing/entitlement` is rate limited per user** (burst 20, ~30/min,
   as `/v1/profile/handle/available`), so a paywall may poll it and nothing
   may hammer the store APIs through it.

## Clients

Only `android-native` and `ios-native` get billing. The Flutter client is
deprecated and is not the binary on either store — `app.hejje` versionCode 13
is the Kotlin app, and the shipped iOS app is `ios-native` — so it has no
users to be inconsistent with. If it were ever shipped again it would need the
same gating; it will not be.

## What Pro unlocks

Decided 2026-09-14. The numbers live in one place per client
(`android-native/.../billing/ProAccess.kt`); this list is for reference.

| | Free | Pro |
| --- | --- | --- |
| Plans | 1 | Unlimited |
| Routines | 5 | Unlimited |
| Duplicate a plan or routine | No | Yes |
| Photos and videos per activity | 2 | 5 |
| Offline map regions | 1 | 3 |
| Activity replay, and sharing it as a video (on any activity, a followed user's included; the fullscreen map itself stays free) | No | Yes |
| The 3D muscle body, on a workout's page and in the Today page's Strength tab (the flat front and back stays free) | No | Yes |
| Advanced analytics (lift progress, muscle balance, comparisons, year in review) | No | Yes |
| Kaya recaps ("how was my week", every domain in one answer) | No | Yes |

Over a limit is read only, never deleted: plans and routines can be used and
deleted but not edited or added to, and editing returns once the count is back
within the allowance. Never behind Pro: recording, activity detail, full
history on the basic analytics, Health Connect import, export, backup and sync,
following and sharing, safety features.

The media, plan/routine and offline-map limits are enforced on the device only.
Attachment manifests are end-to-end encrypted, so the server cannot count them;
and a cut map region is a public file on `maps.hejje.app` that anyone can fetch,
so an account check on `/v1/maps/region` would guard nothing. Offline maps count
the places the app keeps automatically too, which only ever replaces its own and
never deletes a place for no room gained; streaming a place stays free and
uncapped. Over the map limit after a lapse, every kept place still works
offline and none can be added.

## What is built

Server, as of 2026-09-28:

| | |
| --- | --- |
| `GET /v1/billing/entitlement`, `POST /v1/billing/claim`, grants | done |
| `POST /v1/billing/link`, both stores | done |
| `POST /v1/billing/apple/notify`, `POST /v1/billing/play/notify` | done, both live |
| Apple JWS verification against the pinned root, Server API client | done |
| Play Developer API, acknowledgement, RTDN over Pub/Sub | done |
| Reconcile sweep, `reconcile.go` | done, live on dev and prod 2026-12-21 |
| `-grant` / `-ungrant` admin commands | done |
| `-whois` admin command | not started |
| `POST /v1/billing/redeem`, `-mkcodes` / `-codes` / `-revokecode` | done, both clients |

Clients: both have the entitlement cache, the free limits, the gating and the
launch claim.

**Android has Play Billing** (2026-09-18, Play Billing Library 9.1.0), all of
it under `billing/`: `PlayBilling.kt` is the only file that imports the
library; `ProPurchases.kt` stamps each purchase with the useruuid, links it,
keeps a ledger of purchases the server has not answered for (retried on every
foreground), restores silently once per process and explicitly from the
paywall, and unlocks provisionally for up to three days while a paid purchase
waits for the server. The paywall states the Play price, the period, that it
renews and how to cancel, and has Restore, a privacy link, Manage subscription
for subscribers and the `alreadybound` explanation with the support code.
Delete account warns while a store subscription still renews. Play Console
has product `hejje.premium` ("Hejje Premium", created 2026-09-18, 174
countries, USD 2.99 default, INR 149 in India) with base plan `monthly`
(`PlayBilling.PRODUCT_ID` / `MONTHLY_PLAN_ID`). A release build enforces the
free limits only with `-PhejjeProEnforced=true` until the default is flipped,
which is the launch.

**Both paywalls sell both plans** (2026-12-21, first in Android release 40).
Yearly comes first, picked and marked "Best value", with its full price as the
largest thing in the row and what it saves worked out from the store's own two
prices. The terms over the button follow the picked plan, and for a trial say how
long it is free, what it turns into and how not to be charged. A plan the store
does not list is left out, so either app can be released before the yearly plan
exists in its console and goes on selling monthly. The plan logic is in
`StorePlans.kt` and `StorePlans.swift`. Nobody can switch plans inside the
Android app: a monthly subscriber lets the month run out and then picks yearly.
On iPhone, Apple's own subscriptions page offers the switch.

**iOS has StoreKit 2** (2026-09-24), all of it under `Billing/`:
`AppStoreBilling.swift` is the only file that imports StoreKit;
`ProPurchases.swift` stamps each purchase with the `appAccountToken` derived
the way `appleaccounttoken` derives it, links it, finishes a transaction only
once the server has answered for it, listens on `Transaction.updates` from
`HejjeApp.init` and drains `Transaction.unfinished` on every foreground, sweeps
`currentEntitlements` once per process, and unlocks provisionally for up to
three days while a paid purchase waits for the server. There is no ledger: an
unfinished transaction is the retry. The paywall states the store price, the
period, that it renews and how to cancel, and has Restore, Terms of Use, a
privacy link, Manage subscription for subscribers, the `alreadybound`
explanation with the support code, and "I have a code" for redemption.
`Hejje.storekit` drives a local store from the Run scheme and from
`AppStoreBillingTests`, so the flow is exercised in the simulator with no App
Store Connect record.

App Store Connect has subscription `app.hejje.premium.monthly` ("Hejje
Premium", 1 month, all countries) in group "Hejje Premium", created
2026-09-25, submitted with **1.0.5** on 2026-09-28 and Waiting for Review. It
cannot ship alone: Apple requires a first auto-renewable subscription to be
submitted with a new app version and with its group.

The yearly plan has its own record beside it, created 2026-12-23 (Apple ID
6851060035), and needs 1.1.1 or later, since 1.1.0 only ever asks for monthly.
Its settings:

- Product `app.hejje.premium.yearly`, reference name "Yearly", 1 year, in the
  existing group "Hejje Premium" at **level 1** beside monthly.
- Billed as **1 Year Upfront** only. Monthly with a 12-Month Commitment stays off:
  the paywall and its terms describe one payment for the year.
- USD 24.99, with India set to INR 999 by hand. All countries, Family Sharing off.
- Introductory offer: free, 2 weeks, all countries, no end date.
- The same display name and description as monthly, and
  `marketing/ios/review/paywall.png` as the review screenshot.
- Submit it with the new version, and paste the Premium paragraphs from
  `marketing/store-listing.md` into that version's description.

Family Sharing and Multiseat are both **off**, and have to stay off. One
purchase binds to one Hejje account for good, so a shared or extra seat is
charged and then refused as `alreadybound` — the sheet's "This subscription
belongs to another Hejje account". Available for Purchase From is the App
Store only, not Apple Business or School Manager, for the same reason.

`ProLimits.enforced` on iOS is now a plain `true`, as of 1.0.5. What forced it
is not the limits but the paywall: every route to `ProSheet` is behind that
flag or behind a limit being hit, so a release with it off has no reachable
in-app purchase and App Review cannot approve a subscription it cannot find.
**Android's `-PhejjeProEnforced` default belongs in the same window** and is
still off; until it flips, one account is limited on iPhone and not on
Android.

`HEJJE_APPLE_*` is **configured on both instances** as of 2026-09-28. The key
is at `/opt/hejje/appstore-key.p8` (`hejje:hejje`, 600), prod takes it through
a systemd drop-in and dev through its `EnvironmentFile`; see
`deploy/apple.conf.example` and `deploy/dev.env.example`. Prod deliberately
leaves `HEJJE_APPLE_ENV` unset so it tries the production Server API first and
falls back to sandbox on a 404, which is what makes a reviewer's sandbox
purchase against the production app resolve; dev sets it to `sandbox`.

Verified rather than assumed: a real test notification was requested from the
App Store Server API (`POST /inApps/v1/notifications/test`) against both
hosts, and both came back `SUCCESS` with the server logging `billing: apple
test notification received`. That one check covers the assertion Apple accepts
(so key id, issuer id and bundle id are right), reachability of both webhook
URLs, and our JWS verification against the pinned root. It also settles the
notification version: that endpoint is V2 only, and App Store Connect no
longer offers a V1/V2 choice to an app that never configured V1.

**Still unverified: `/v1/billing/link` with a real transaction.** The test
notification does not exercise it. Until a sandbox purchase from a TestFlight
build is seen binding in the log, a failure there would be masked for three
days by the provisional unlock rather than surfacing.

## TODO

- [x] Decide the Pro feature set
- [ ] Price points per market
- [ ] Terms page, or confirm the standard Apple EULA link is what we use
- [ ] Retention policy for `purchases.raw` (store payloads outlive the
      subscription and are the one billing-shaped record we keep)
- [ ] Whether a lapsed subscriber's synced data stays on the server
      indefinitely, and what the vault-size story is if so
