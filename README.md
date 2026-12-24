# Hejje sync server

The server behind [Hejje](https://hejje.app), an end-to-end encrypted fitness
tracker for Android, iPhone and Windows. Activities, routes, workouts, meals
and weights are encrypted on the device before they sync. This server stores
and replicates the ciphertext, and holds no key that can open it.

It is one Go binary on SQLite: a database per user, one central database, and
no other services. It is the code that runs at hejje.app, less the two parts
named under [What is not in this repository](#what-is-not-in-this-repository).

## What the server can and cannot see

It cannot read what any record says, nor any key that would. It stores, in a
form it can read:

- a profile's public part: display name, handle, public keys, follower and
  following counts, and the profile and banner pictures if they are set;
- the device registry: each device's name, OS, app version and last-seen time,
  and the push token that wakes it;
- the social graph: who sends sealed messages to whom, which is who follows
  whom, and pending requests;
- for each encrypted row, which part of the app it belongs to (an activity, a
  weight, a meal), when it was written and how large it is, and for each
  encrypted photo or video, which row it hangs on;
- for an account with Premium, what gives it: a code or a grant, or the store's
  record of the purchase, with its identifiers, product, dates and status and,
  from Google Play, the billing country. Never a name, an email address or a
  payment detail;
- for a deleted account, a one-way hash of its id and the date.

It is also told two things that it uses to answer and does not write down:

- **a position**, from the Android app only: for the weather on an activity, for
  the city map to keep offline, and for a map of a place that has none yet. The
  app rounds each one to about a kilometre. Versions before 1.1.0 (41) send the
  phone's last known position for the city map, unrounded. Weather answers are
  cached in memory by rounded place and hour, with no account beside them;
- **the address a request comes from**, which limits how fast anybody can guess
  at things such as account recovery.

The design notes below explain why each is needed, and the
[privacy policy](https://hejje.app/privacy.html) is what the hosted service
promises about them.

**Backups.** Hejje runs on a single rented server (a VPS), so for now its
databases are also backed up to a personal Windows computer belonging to the
developer. This is temporary: proper backup storage is on the roadmap. The
copies hold the encrypted vaults, which nobody can read without their owners'
keys, and the information listed above that is not end-to-end encrypted. They
are updated every hour and kept for up to a month, and the server keeps its own
nightly copies for two weeks (`deploy/pull-backups.sh`, `deploy/backup.sh`).

## What is not in this repository

- **The apps.** Encryption happens on the device, so this repository alone
  does not prove the end-to-end claim. What it shows is what the server
  stores, and everything it can do with it.
- **The operator's admin pages.** The hosted build also contains a private,
  read-only page for the operator: a roster of accounts and, for each account,
  the sync metadata listed above (each row's type and time, never its
  contents). It listens on a loopback address and is left out of this
  repository. The hook it plugs into is `startadmin` in `main.go`.
- **A feature that is not out yet.** The hosted build also has the server side
  of something no released app offers. It stores one thing, a public listing of
  people who ask to be in it, and is held back until it is released.

Apart from those two, the hosted server is this code.

Paths in the notes below such as `android-native/…`, `ios-native/…` and
`flutter/…` refer to the apps, which are not published.

## Running it

```sh
go build -o hejje-server .
./hejje-server -addr :8080 -data ./data
go test ./...
```

Media storage on R2, push wake-ups, and App Store and Google Play billing each
switch on from environment variables and stay off without them. Offline map
cuts need the `pmtiles` command installed. See `deploy/` and the notes below.
The released apps talk only to hejje.app, so a server of your own needs a
client build pointed at it.

## Security

Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md), rather than in a public issue.

## License

Copyright (C) 2026 The Hejje Authors

Licensed under the [GNU Affero General Public License v3.0](LICENSE). If you
run a modified version of this server for other people, the AGPL asks you to
offer them its source.

The city list in `mapdata/` is GeoNames data under CC BY 4.0, and the Apple
root certificate in `appledata/` is Apple's; see [NOTICE](NOTICE).

Issues are welcome. Pull requests are not being accepted for now.

---

# Design notes

Log-shipping replication of each user's `securetable` into a per-user sqlite
vault (`data/<useruuid>.db`). Rows are end-to-end encrypted by the client
(envelope encryption: one random symmetric key per activity, wrapped via the
vaultkey / user publickey), so the server only ever stores opaque blobs.

The central database (`data/central.db`) holds the minimum the server must
read: `profiles` (plaintext subset: uuid, shortuuid, handle, names, public keys)
and `devices` (registry + cookie hashes + last-seen times + the app build each
one is running). The mailbox, billing and deleted accounts have tables there
too, each described in its own section or in `BILLING.md`. `profiles.keybackup`
is a leftover from an earlier recovery design: `bootstrap` still accepts one, no
app sends it, and nothing serves it. What a restore needs is in the vault.

## Protocol

Every vault mutation carries a `seq`. A push is accepted only when
`seq == head+1` (compare-and-set); otherwise the server answers 409
`serverahead` / `serverbehind` with its `headseq`, and the client pulls or
re-pushes. Equal heads imply identical replicas. Edits move a row to a new
seq (upsert + seq bump — gaps are superseded versions). Deletes are
tombstone mutations (`deleted: true`), never physical. The client-local
`issynced` column is not part of the wire format.

Client sync states:

1. **No vault on server** → `POST /v1/sync/bootstrap` (profile securetable
   row at seq 1 + plaintext profile subset + device info; self-signed with
   the enclosed publickey; TOFU — uuid/shortuuid claimed forever, publickey
   immutable). The shortuuid must be ten base62 characters or the bootstrap is
   rejected `invalidshortuuid` — see Handles. Returns the device cookie.
2. **Server behind** → `POST /v1/sync/pushbatch` (`{rows: [...]}`, ≤200 rows
   with contiguous seqs, first = head+1, applied in one transaction) — or
   `POST /v1/sync/push` for a single row. Same CAS answers either way.
3. **Fresh install, vault on server** → `GET /v1/sync/anchor?useruuid=` (no
   auth; see Restoring from the recovery key) → `POST /v1/sync/registerdevice`
   (signed with the recovered key) → pull from 0.
4. **Server ahead** (multi-device) → `GET /v1/sync/pull?after=<localhead>`,
   merge (last-writer-wins per tableuuid on modifiedat), re-push pending.

`GET /v1/sync/status` → `{exists, headseq}` for cheap state detection.

### Restoring from the recovery key

The recovery key is 128 random bits, and a new device starts from nothing else.
It works out the rest itself:

    masterkey = sha256("hejje:v1:masterkey" || recovery key)
    useruuid  = hex(sha256("hejje:v1:vault_pointer:" || base64(masterkey)))

`GET /v1/sync/anchor?useruuid=` then returns the vault's profile row, `{seq, uuid,
tablename, tableuuid, data, key, meta}`. `key` is the vaultkey sealed with the
masterkey, and `data` is the profile sealed with the vaultkey. Inside the profile
is the account's private key, sealed with the masterkey once more. That key signs
`registerdevice`, and from there the device syncs like any other.

- It takes no signature, because a fresh install has no key to sign with yet.
  Anybody who knows a useruuid can fetch that row, and without the recovery key
  it is no use to them.
- `404 nobackup` when there is no vault, `400 invaliduuid`, and `429 ratelimited`
  per address (burst 10, ~6/min). A lookup never creates a vault.
- The row is at seq 1 after `bootstrap` and moves to a new seq each time the
  profile is edited, so it is found by its table and never by its position.
- The vault is the only place the sealed keys are kept. If this server loses it, a
  new device cannot restore until one that still has the data uploads it again.

## Auth (zero-trust)

Headers on every sync request:

```
X-User-UUID          user uuid
X-Device-UUID        device uuid
X-Timestamp          unix seconds (rejected outside ±60s)
X-Signature          base64 ed25519 signature over the message below
X-Signature-Version  "2"; absent means version 1
```

The version 2 message:

```
v2|method|target|useruuid|deviceuuid|cookiehash|timestamp|sha256hex(body)
```

`method` is the request method as sent and `target` the request-target off the
request line: the escaped path, then `?` and the raw query when there is one
(`r.URL.RequestURI()`), e.g. `/v1/sync/pull?after=1200&limit=500`. A client
signs the target of the request it has actually built rather than the string
it built it from, so its own escaping is what gets signed. That holds through
the proxy because Apache passes a query through as it came and every API path
is plain ascii.

Version 1, `useruuid|deviceuuid|cookiehash|timestamp|sha256hex(body)`, named no
endpoint: a request captured on its way out could be replayed inside its minute
at any route that takes the same body, and `POST /v1/account/delete` takes any
body. It is still accepted from builds that predate version 2, with two limits:

- a device is held to version 2 from its first verified version 2 request
  (`devices.sigversion`). A version 1 request from it after that is refused
  with `401 sigversion`, so an updated phone is protected at once rather than
  on the day the last old build goes away.
- `HEJJE_SIGV1=off` refuses version 1 from everyone, for when every client in
  use signs version 2.

An `X-Signature-Version` this server does not know is refused with
`401 sigversion` rather than read as 1.

`testdata/signature_vectors.json` holds vectors this server makes
(`HEJJE_WRITE_VECTORS=1 go test -run TestSignatureVectors`). Android and iOS keep
byte-identical copies, Windows links Android's, and
`TestSignatureVectorCopiesMatch` fails when a copy drifts.

One further header is optional and carries no authority:

```
X-App-Version  the build the client is running, e.g. "1.0.0 (27)"
```

It is recorded on the device row (`devices.appversion`) and read back by the
device manager and the operator's pages. Deliberately outside the signature: it is
a diagnostic, and nothing is ever authorised by it. It is
still attacker-controlled text on its way to an html page, so the server
filters it to printable ascii and truncates it to 32 characters on read. Sent
by the native Android client; iOS and the Flutter client do not send it yet,
and a device that reports nothing keeps whatever version was last known rather
than losing it.

`cookiehash` = sha256hex of the device cookie ("-" for bootstrap /
registerdevice). The server stores only cookie hashes. `publickey` is
base64 of 64 bytes — ed25519 pub (32) ‖ x25519 pub (32) — matching the
flutter client (lib/services/crypto.dart); the server verifies with the
ed25519 half, the x25519 half is for clients wrapping shared activity keys.

A body has to be read before the signature over it can be checked, so every
signed POST runs the checks that need no body first — the user exists, this
device is registered to them and active, the timestamp is fresh — and only
then reads it (`readauthenticated`, and `readsession` on the vault routes,
which answer their recovery directives from the headers alone). A request
that does not name a real, active device is refused without a byte of its
body being buffered. See Limits for the per-route ceilings.

## Devices

A `devices` row is created in exactly two places, and both are signed
cookielessly against the account key:

- **`/v1/sync/bootstrap`** — account creation, and any re-bootstrap after
  server-side data loss.
- **`/v1/sync/registerdevice`** — a restore onto a device the account does not
  know, and the client's own self-heal when it has lost its cookie.

Both land in `resetdevice`, an upsert keyed on the device uuid that mints a
fresh cookie. `registerdevice` refuses a device uuid that is already **active**
(`deviceexists`) — that device holds a working cookie and must not have a
second one issued behind its back — but re-arms a **revoked** one, because the
device uuid outlives a reinstall on iOS (a keychain item survives app
deletion), so a phone signed out while offline can arrive holding the uuid of
its own tombstone.

A device uuid never moves between accounts. The upsert only updates a row the
calling account already owns, and both endpoints answer `409 deviceexists` for
a uuid registered to anyone else — bootstrap before it writes anything. Holding
one account's key proves nothing about another account's devices, and the
conflict used to rewrite the owner: naming somebody's device uuid moved it onto
your account and told theirs to wipe. No honest client presents another
account's uuid — every client mints a fresh one on a fresh install, after a
wipe and after deleting an account — and the Windows client already answers
`deviceexists` by minting a new uuid and retrying.

### The device manager

- `GET /v1/devices` → `{devices: [{uuid, name, agent, status, createdat,
  lastseenat, revokedat, appversion, current}]}`, active first and most
  recently used first within each group. `agent` is the OS and is fixed at
  registration; `appversion` is the build currently installed, re-reported on
  every request, and `""` from a device that has never reported one. The caller's own row is flagged `current` rather than
  filtered out — the manager shows it first, as "this device".
- `POST /v1/devices/revoke` → `{uuid}`, answering with the refreshed list.
  Scoped to the caller in the WHERE clause, so another user's device uuid reads
  exactly as an unknown one (404 `unknowndevice`) — this endpoint must not
  report whether a uuid exists on some other account. Revoking twice is a no-op
  success. Revoking the calling device is allowed (a legitimate "sign out
  here"); the clients keep the action off the current row.

A sign-out sets `status='revoked'` and clears the push token. It is a tombstone
rather than a delete for two reasons: the manager can report "signed out" for a
phone that has not connected since, and the uuid cannot be re-registered
silently. `sweepdevices` drops revoked rows after 90 days — they never clear
themselves, because a wiped device comes back (if at all) under a fresh uuid.

### What a sign-out actually does

A revoked device resolves to the **`wipe`** recovery directive on its next sync
request — deliberately the same answer a device whose row is missing entirely
gets, not a status of its own. `wipe` is the exact behaviour wanted (discard
the local vault, land back on register/restore) and **every client already in
the field understands it**, so a sign-out reaches builds that predate this
endpoint. A new error string would leave those silently offline still holding
all their data, which is the one outcome a sign-out must not have.

What it is *not* is a cryptographic lockout. Every request is signed with the
**account's** ed25519 key, which every device of that account holds — the
device cookie binds a request to a registered device but is not itself the
credential. A hostile build could mint a new device uuid and register it back;
that is exactly what an honest client does when it loses its cookie. So the
promise the UI may make is "this device loses access, and Hejje erases its copy
of your data the next time it connects", and no more. Locking out a device
whose *holder* is hostile needs identity-key rotation — see the TODO.

### What deleting the account does to the other devices

`POST /v1/account/delete` (`account.go`) erases the vault, the identity row, the
devices and the R2 objects. Two small things stay, because without them the
deletion would not hold:

- **A hash of the uuid** (`deletedaccounts`). The account's other devices each
  have the key and a full copy of the vault. A server that answers them
  `unknownuser` is asking for a re-upload, which is right after data loss and
  brought deleted accounts back whole. They are answered `wipe` instead, like a
  signed-out device, and a bootstrap for a deleted uuid is refused with
  `410 accountdeleted`. Restoring from the recovery key finds no vault, as before.
  The log line for a finished deletion leaves the uuid out, since the log would
  otherwise be the list this hash avoids.
- **The messages that end its follows.** The client parks a sealed `unfollow` or
  `removefollower` for everybody seconds before it asks for the deletion, and
  they are the only way a follower's phone learns to let go of what was shared.
  Their row ids are built from the two uuids and a fixed name, so they can be
  told from the rest of what the account sent, which goes. The ordinary sweep
  takes them once they are read, or after 180 days.

### No address is stored

`devices.ipaddress` was written on every authenticated request and read by
nothing. The last address of a mobile client is a carrier address that changes
hourly, so it was never a signal worth showing anyone, while being the one
plaintext location trace this server kept about its users. `migrate` drops the
column, which deletes every stored address with it. `lastseenat` is now the
whole audit trail, and is written at most once a minute per device (a single
sync cycle is a handful of requests back to back). `appversion` is written in
the same statement, but a *changed* build overrides that floor — an update is
the one thing here that must not wait a minute to be recorded, and it happens
once per release rather than once per request.

Nor does the web server in front write one down, or anything after the `?`,
where the Android app puts a position (`/v1/weather`, `/v1/maps/nearest`).
`deploy/apache-log.conf` is the whole of what Apache logs for hejje.app and
dev.hejje.app, error log included. The system log, which holds this server's
own output, keeps 14 days (`deploy/journald-retention.conf`). Sections 5 and 14
of the privacy policy rest on both.

## Public profile

What other people see of an account is a readable copy, in `central.db`, of a few
fields from the profile in its vault. The client sends it again whenever they
change.

- `POST /v1/profile/set` takes `{firstname, lastname, profileimage, bannerimage,
  followingcount, followercount, meta}`, signed. The body is the whole of it and
  not a patch: a field left out is cleared. Nothing in it can change who the
  account is, so `uuid`, `shortuuid`, `handle` and `publickey` are ignored (a
  handle has its own endpoint, below). The two counts are the client's own word,
  since a follow is sealed and this server cannot count them. Returns the profile
  as `profile/get` does. `400 invalidjson`, `badcount` for a negative count, or
  `fieldtoolarge` with the `field` (see Limits).
- `GET /v1/profile/get`, signed, returns one: by `uuid`, `shortuuid` or `handle`,
  or the caller's own when none is given. See Handles. `404 unknownprofile`.

An image is an `r2:` pointer to an object uploaded through Media, and is not
encrypted, because anybody who looks the profile up is shown it.

## Handles (@names)

Two identifiers point at a profile, and the difference is the whole design:

- **`shortuuid`** — permanent. Derived from the master key, claimed TOFU at
  bootstrap, never editable. This is what profile links and QR codes carry
  (`hejje.app/profile/<shortuuid>`), so a code printed a year ago always
  resolves to the same person.
- **`handle`** — the user-chosen `@name`. Null until claimed, lowercase
  `[a-z0-9._]`, 3–30 chars, no leading/trailing/doubled separator, small
  reserved list. **A lookup shortcut and nothing else**: no other table or
  payload references a handle — everything downstream keys on `useruuid` —
  which is what lets one be released and re-claimed by somebody else without
  leaving a dangling pointer.

### Keeping the two namespaces disjoint

A handle must never shadow a shortuuid, or a claim could redirect an
already-printed QR code at whoever claimed the string. This is enforced by
**shape**, not by lookup:

- Handles are lowercase `[a-z0-9._]`; a case-folded shortuuid is exactly ten
  of `[a-z0-9]`. So the only strings the two namespaces can share are the
  **ten-character alphanumeric** ones.
- A handle of that shape is refused (`handleprofilecode`) whether or not
  anybody holds it. That costs one length class out of 28 — `runner2026` is
  out, `runner_2026` and `runner.26` are fine.
- Bootstrap enforces `^[0-9A-Za-z]{10}$` on the shortuuid
  (`invalidshortuuid`). Without this the rule above means nothing: a client
  could claim `runner` as its shortuuid and shadow `@runner`, since lookups
  resolve shortuuids first.

Checking the shape rather than the database is what makes this hold for
shortuuids that **don't exist yet** — a later registration can never collide
with a handle already claimed, so nothing downstream has to reconcile one.
Recomputing `shortHandle(useruuid)` server-side would look stronger but proves
nothing: the `useruuid` is client-asserted too and the derivation inverts
trivially. Confining the value to a shape handles are refused is the part that
does the work.

`handletaken` still folds case against the `shortuuid` column. That is now a
backstop, not the rule — it costs nothing and is what would still catch a
collision if the shape rule were ever loosened.

### Endpoints

- `POST /v1/profile/handle` — `{handle}`. 400 with a specific reason
  (`handlelength` / `handlecharset` / `handleseparator` / `handleprofilecode` /
  `handlereserved`), 409 `handletaken`, 429 `handlecooldown` + `retryafterms`.
  Availability is checked *before* the cooldown: "that name is taken" is the
  more actionable answer, and if it is taken the wait is beside the point.
  Re-claiming your current handle is a no-op 200. Returns the profile.
- `GET /v1/profile/handle/available?handle=` — `{handle, available, reason?}`
  for the picker. A bad shape answers 200 `available:false` with a reason,
  since that is something to render under the field, not a failed request.
  Per-user rate limited (burst 20, ~30/min): it is a membership oracle over
  the profile namespace, so a picker may poll it but nobody may walk it.
- `GET /v1/profile/get?handle=` — resolves one string from a link or the
  search box, shortuuid first then handle, so a client needs neither to know
  which kind it holds nor two round trips to find out. `?shortuuid=` and
  `?uuid=` are unchanged. A lookup by `handle` or `shortuuid` spends from the
  availability check's bucket: it is the same membership oracle with the
  profile attached, and left unlimited it walked the namespace the picker's
  limit was there to protect. By `uuid` is how the apps refresh the people
  they already know, and stays unlimited.

Changing a handle frees the old one **immediately** — there is no history
table, by design. The 30-day change cooldown is what keeps release-and-grab
from being playable at speed. Old *text* links to a changed handle can
therefore land on a different profile; old QR codes cannot, because they
carry the shortuuid. Clients must not resolve a handle from a stale local
cache for the same reason — cached handles are safe to display, not to
resolve.

`/v1/profile/set` and bootstrap both ignore a `handle` in the body: the
validated claim endpoint is the only way to get one.

## Secureshare (E2E social mailbox)

All social traffic — the follow handshake and shared content alike — travels
as sealed rows in the central `secureshare` table. The server reads only the
routing envelope (`fromuseruuid`/`touseruuid`, pinned to the authenticated
caller); payload and payload *type* are ciphertext. First-contact rows are
sealed to the recipient's public key and carry an inner signature the recipient
verifies against the sender's pinned key; once a follow is accepted the payloads
switch to the per-relationship symmetric key delivered inside the acceptance.
Which public key is the next section.

- `POST /v1/secureshare/push` — `{rows: [...]}`, ≤200, idempotent on the
  sender's `(fromuseruuid, uuid)` (INSERT OR REPLACE; the fresh rowid
  re-delivers edits past every cursor). Row uuids are unique per sender, not
  across the table: the handshake channels' ids are hashes of two public user
  uuids, so with a table-wide key anyone could compute one and replace another
  pair's follow request, acceptance or removal. A reused id is now just another
  row from its real sender. `data` ≤ 100 KB, `meta` ≤ 4 KB (no client sets it).
  A row's `createdat` more than a day off the server's clock is stored as now:
  both sweeps read it, so a row dated years ahead was never swept and one dated
  1970 was swept undelivered. Clients date messages by the `createdat` sealed
  inside them, never this one.
  Anti-abuse: a "cold" pair (recipient never pushed a row back) may hold only
  a handful of distinct rows, and every stranger a push reaches is charged to
  the sender: 10 at once, then one every ten seconds. A request reaching more
  than 10 strangers is refused `pairquota`, which both clients treat as final
  for a batch and re-send one recipient at a time; it used to be one charge
  per request, so a single push could reach 200 strangers. Any reply warms the
  pair permanently.
- `GET /v1/secureshare/pull?after=<rowid>&limit=` — rows addressed to the
  caller past the cursor, oldest first. Nothing is marked consumed
  server-side; each client device owns its cursor, so delivery is
  at-least-once and handlers are idempotent.
- A rowid is never given out twice (`sharerowid`). SQLite's own choice is the
  highest present plus one, so deleting the newest rows, as deleting an account
  does, hands their numbers to messages whose recipients have read past them and
  never ask. Every start skips a million more: after a database put back from a
  backup, or a spell on a build from before this, the newest row here no longer
  says how far anybody has read.

## Key agreement

The share key inside an acceptance opens everything shared for as long as the
follow lasts. Sealed with x25519 alone, a copy of that one message kept today is
something a quantum computer could open later. So an account has a second public
key, X-Wing (x25519 and ML-KEM-768 hashed into one secret,
draft-connolly-cfrg-xwing-kem), and share keys are sealed to that where it can be
used. Linking a computer seals the account's masterkey to a throwaway X-Wing key
the same way (below). Vault rows need nothing new: they are AES-256, under keys
that are themselves sealed with AES-256.

What still rests on x25519 alone:

- a share key for a follower whose account cannot take an X-Wing message yet, and
  the masterkey when a computer is linked by or with an app that predates this, or
  by an iPhone below iOS 26. Both are below;
- the messages that ask for a follow or end one. They hold no key, only who, what
  and when, which the routing envelope shows this server anyway;
- a Wear OS watch and its phone, which seal recordings and the day's figures to
  each other. None of it passes through this server;
- TLS, for a client whose platform offers nothing better. hejje.app accepts
  X25519MLKEM768, but the apps take whatever their platform negotiates, and not
  every Android version offers a hybrid. A recorded connection opened later would
  show what this server can read, positions included, and still not what is
  sealed.

Signatures are still Ed25519, which a quantum computer could forge but only from
the day it exists, so there is nothing to collect ahead of time.

The key is derived from the identity seed (`sha256("hejje:v1:xwing" || seed)` is
X-Wing's own seed), so every device of an account has the same one and there is
nothing new to back up. It is a field of its own, not a longer `publickey`, whose
64 bytes every client checks.

- `POST /v1/profile/pqkey` — `{pqkey, signature, opens}`, the first two base64.
  The signature is the account's Ed25519 key over
  `hejje:pqkey:v1|<useruuid>|<pqkey>`; clients check it against the key they
  pinned, so this server cannot hand out one of its own. `opens` is what the
  calling device does with a message sealed to the key: true, or left out, it
  opens them; false, it leaves them to the account's other devices, as the
  Windows app does. Every client sends this once per launch and sign-in. The key
  is fixed once set: a different one is `409 keymismatch`. `400 invalidpqkey` and
  `badkeysignature` otherwise.
- `profile/get` and the other profile answers carry `pqkey` and `pqkeysig` only
  while every device the account takes such a message on can open it: at least
  one active device has said it can, and none seen in the last 30 days is yet to
  say anything. An app from before this, or an iPhone below iOS 26, would skip
  the message and lose the share key in it, so one of those keeps the whole
  account on x25519. A device that said `opens: false` is left out of both halves.

So the key can be taken back, when somebody signs in on an old phone, and clients
seal to it only as it is served now. They ask again before using one they hold
(the Android app takes an answer up to ten minutes old) and fall back on the held
one only when the server cannot be reached. An account without one gets its share
key under x25519, and a replacement once it has one.

The sealed envelope is the ECIES one with `"kem": "xwing"` and the 1120-byte
encapsulation under `epk`. The AES key is `sha256(secret || "hejje:v1:pqseal" ||
sha256(encapsulation) || sha256(recipient key))`.

A share key delivered under x25519, as every one from before this was, is
replaced by the client: a message `{action: "rekey", createdat, sharekey}` on its
own channel, signed over
`hejje:rekey:v1|<from>|<to>|<createdat>|sha256hex(sharekey)` and accepted only
under X-Wing. The new key is derived from the owner's vault key and the old share
key, because each of their devices does this on its own and they have to agree.
The message is pushed on its own, once nothing else waits in the outbox for that
follower, and the new key is used only after the server has taken it: the vault
carries the key to the owner's other devices whether or not the outbox got
through, and they must not seal with one the follower was never sent. The
follower keeps the old key beside the new one for the 180 days a row can wait in
the mailbox. What was sealed before the replacement stays as exposed as it was.

All of this is end to end. The server stores the key, the signature and one mark
per device, and cannot tell a replacement from any other mailbox row.
`android-native/core/src/test/resources/pqseal_vectors.json` and
`xwing_vectors.json` hold every client to the same bytes.

Deploy the server before a client that has this: against an older server the
clients get a 404, stay on x25519 and ask again on the next launch.

### Linking a computer

A computer signs in by showing a code that the user scans with a phone already
signed in. The phone answers with the account's masterkey, which opens
everything and never changes, sealed to a throwaway key the computer minted for
the code. This server only relays it:

    hejje://link?v=1&s=<session>&k=<x25519 key>&x=<X-Wing key hash>&t=<secret>&n=<name>&h=<host>

- `POST /v1/link/key` — `{session, key}`, unsigned, since the computer has no
  account yet, and limited per address. The computer's 1216-byte X-Wing key,
  base64: too long for a code that scans well, so the code carries only its
  SHA-256 (`x`). The computer leaves it before showing the code and shows no
  code whose key was refused. The first key a session gets is the one it keeps
  (`409 sessiontaken`), for three minutes.
- `GET /v1/link/key?session=` — signed, limited per account: `{key}`, or `204`.
  The phone checks the key against `x`, so this server cannot hand over one of
  its own.
- `POST /v1/link/offer` — `{session, sealed}`, signed: the phone's answer, up to
  4096 bytes. The first answer wins (`409`).
- `GET /v1/link/claim?session=` — unsigned: the computer collects the answer,
  which is handed out once.

All of it is held in memory and gone after three minutes or a restart.

The phone seals `{masterkey, t, v}` to the X-Wing key. This server could seal to
that key too, since it relays it, so the computer accepts an X-Wing answer only
with the code's `t`, 16 random bytes that reach the phone through the camera
alone. Without that, this server could sign the computer in to an account of its
own choosing. A phone that sees `x` never answers with x25519, even when the key
can't be fetched. A code without `x`, from an older computer, is answered with
ECIES to `k`, and so is every code by a phone that predates this (on iPhone, up to
1.1.1) or has no X-Wing (below iOS 26); the computer still opens that.

The computer shows no code at all against a server without `/v1/link/key`, so
this server goes out before the Windows build that has it.

## Push wake-ups

A mailbox push wakes the recipient's devices so a follow request is noticed
without waiting for them to next open the app. The payload is **contentless**
by design — the server cannot read the sealed row it is announcing, not even
its type, so the notification text can only be composed on the recipient's
device after decrypting. Putting a name in the payload would also hand the
social graph to the push provider in plaintext, which is the whole thing the
E2E mailbox exists to avoid.

Delivery is best-effort throughout: every client already polls the mailbox on
foreground, which is the actual guarantee, and a dropped wake-up costs latency
only. The fan-out runs off the request path and can never fail a
`/v1/secureshare/push`.

One recipient is woken at most once a minute, however many senders and rows
reach them. A wake carries nothing, so a second one inside the minute tells
the device nothing new, and on iOS every wake is a banner with a sound. A wake
asked for inside the minute is held to its end rather than dropped, so the
last row of a burst still wakes the device.

- `POST /v1/push/token` — `{token, platform}`, records the calling device's
  registration. `platform` is `fcm` or `apns`; an empty `token` clears it
  (sign-out). An `apns` token must be hex, which is how iOS sends it: it
  becomes a path segment of the request to Apple. Separate from `registerdevice` because the provider hands the
  app its token asynchronously and rotates it at will. A token is unique
  across the `devices` table — it identifies a delivery endpoint, not a
  device, so claiming one clears it wherever else it sat, or a reinstall would
  deliver one user's wake-ups to another's phone.

Android gets a data-only FCM message, which the app decrypts before composing
any notification itself. iOS cannot work that way: Apple throttles silent
`content-available` pushes and does not guarantee delivery, so `apns.go` sends
a *visible* alert carrying a deliberately generic body (`You have a new
notification.`) plus `mutable-content`, which lets a Notification Service
Extension replace that text once the device has decrypted the row. Until that
extension ships, the generic banner is what users see. It is a working
notification and still names nobody, so the privacy invariant is identical on
both platforms.

Two consequences of the visible-alert model worth knowing:

- **All iOS wake-ups share one `apns-collapse-id`.** Otherwise N mailbox rows
  stack N identical generic banners. The server *cannot* do better: a
  per-sender collapse id would be exactly the leak this design avoids. So iOS
  shows one aggregated banner, even once an extension can name a sender.
- **APNs environment is per deployment, not global.** A token minted by a
  development-signed build is only valid against the sandbox host; a
  TestFlight or App Store build only against production. `dev.hejje.app` wants
  `sandbox` and `hejje.app` wants `production`. This is unlike the FCM
  service account, which both deployments deliberately share. Get it wrong and
  every iOS send comes back `BadDeviceToken`, which looks exactly like nobody
  having registered — hence the host is printed in the startup log.

Each provider is configured independently and either may be absent; a
deployment with only one wakes that platform and leaves the other polling.
Unset means no wake-ups and clients poll, which they do regardless:

```
HEJJE_FCM_CREDENTIALS  /opt/hejje/fcm-sa.json     firebase service-account json
HEJJE_APNS_KEY         /opt/hejje/apns-key.p8     apple .p8 auth key (p-256)
HEJJE_APNS_KEYID       ABC1234567                 the key id shown at download
HEJJE_APNS_TEAMID      936S343RG2                 apple developer team id
HEJJE_APNS_TOPIC       app.hejje.ios              the app bundle id
HEJJE_APNS_ENV         production | sandbox       default production
```

The four `HEJJE_APNS_*` required vars must be set together: a half-filled
configuration is logged and ignored rather than started up silently degraded.

`TestAPNSLive` checks the Apple side for real, and is worth running *before*
deploying anything, because Apple validates the provider token before it looks
at a device token. With no `HEJJE_APNS_TEST_TOKEN` it aims at a placeholder
device token and passes only when Apple's complaint is `BadDeviceToken` — which
means the `.p8`, key id, team id and topic were all accepted. That needs no
device, no iOS build and no deployment:

```sh
# HEJJE_APNS_KEYID is the ten characters in the filename, not a literal:
# AuthKey_ABCD123456.p8 means HEJJE_APNS_KEYID=ABCD123456.
HEJJE_APNS_KEY=/path/to/AuthKey_ABCD123456.p8 HEJJE_APNS_KEYID=ABCD123456 \
HEJJE_APNS_TEAMID=936S343RG2 HEJJE_APNS_TOPIC=app.hejje.ios \
HEJJE_APNS_ENV=sandbox go test -run TestAPNSLive -v
```

Add `HEJJE_APNS_TEST_TOKEN=<device token>` once a device has registered one to
check delivery end to end.

The iOS client half — registering a token, and the signing constraints that
make it awkward — is written up in `ios-native/PUSH.md`.

The oauth2 assertion, the FCM v1 send and the APNs ES256 provider token are
hand-rolled against stdlib (`push.go`, `apns.go`), the same choice as SigV4 in
`r2.go` — the Firebase Admin SDK would pull grpc and the whole google-api tree
for two HTTP calls, and every Go APNs library is a thin wrapper over one
`net/http` request.

## Hejje Premium (subscriptions)

Entitlement is decided here and nowhere else, because a subscription bought on
Android has to unlock the same user's iPhone and the `useruuid` is the only
name both stores' records can be joined on. The design, the schema and the
store-console setup are in [`BILLING.md`](BILLING.md); `billing.go` implements
the entitlement read, the launch claim and the binding, `appstore.go` and
`play.go` the two stores.

```
POST /v1/billing/link          bind a verified purchase to the caller
GET  /v1/billing/entitlement   the caller's entitlement, for the paywall
POST /v1/billing/claim         the one-time launch claim
POST /v1/billing/apple/notify  App Store Server Notifications V2
POST /v1/billing/play/notify   Play RTDN via Pub/Sub push
```

The entitlement also rides on every `/v1/sync/status`, so the routine refresh
costs no extra round trip.

The two webhooks carry no Hejje credentials — Apple and Google are the callers
— so **the signature is the authentication**, and it is verified before
anything touches the database: Apple's JWS against the Apple Root CA G3 pinned
in the binary (`appledata/`), Google's Pub/Sub push against the OIDC token in
its `Authorization` header. Neither handler trusts what it was sent: it takes
the purchase identifier, re-fetches current state from the store API and
recomputes. That is what makes duplicate and out-of-order delivery harmless
without a dedup table.

Config via environment. The store variables unset means those endpoints answer
503 while the entitlement read, the launch claim and every other endpoint keep
working — which is every local dev run and every test:

```
HEJJE_APPLE_KEY          /opt/hejje/appstore.p8   in-app purchase key (.p8, ES256)
HEJJE_APPLE_KEY_ID       ABC1234567               the key id shown at download
HEJJE_APPLE_ISSUER_ID    …                        from App Store Connect
HEJJE_APPLE_BUNDLE_ID    app.hejje.ios            checked against every transaction
HEJJE_APPLE_ENV          production | sandbox     which api host to try first
HEJJE_PLAY_CREDENTIALS   /opt/hejje/play-sa.json  service-account json
HEJJE_PLAY_PACKAGE       app.hejje
HEJJE_PLAY_PUBSUB_AUD    the push subscription's configured audience
HEJJE_PLAY_PUBSUB_EMAIL  the service account Google pushes as
HEJJE_CLAIM_CUTOFF       RFC3339, accounts created before this may claim
HEJJE_CLAIM_UNTIL        RFC3339, the claim window closes
HEJJE_CLAIM_DAYS         90
```

`HEJJE_APPLE_ENV` picks which host is tried first, not the only one tried: a
404 falls through to the other, so a sandbox purchase from a TestFlight build
still resolves against the production server rather than being dropped.

`HEJJE_APPLE_BUNDLE_ID` is `app.hejje.ios` and not `app.hejje` — the latter is
the *Android* application id. It goes into the Server API JWT's `bid` claim and
is checked against every transaction, so the Android value fails both.

The Google credential path (`googleauth.go`) is shared with FCM: the same
assertion, token exchange and hour-long cache, with the scope as the parameter.

## Media (Cloudflare R2)

Activity attachments (photos / small videos) are client-encrypted blobs in
R2 under the activity's data key; profile/banner images are the deliberate
exception (public-facing, stored plain). Bytes flow client↔R2 directly via
short-lived presigned urls (hand-rolled SigV4, `r2.go`) — the server only
authorizes. Object keys are the authz boundary:

```
media/<useruuid>/<tableuuid>/<mediauuid>      encrypted attachment (owner-only)
profiles/<useruuid>/<mediauuid>               plain profile image (any authed user)
```

Endpoints (all signed like sync): `POST /v1/media/uploadurl`
(`{kind, tableuuid, mediauuid, bytes}` — the PUT url is bound to the
exact byte count, enforcing the size caps in `media.go` ≡ client
`config.dart`), `POST /v1/media/downloadurl`, `POST /v1/media/delete`
(server-side delete, owner-only).

Because the url is signed for an exact byte count, the bytes are known the
moment one is asked for, so uploads are budgeted there: 4 GiB per account over
a rolling day (`429 mediaquota`), and 20 GiB for everybody together over a
rolling hour, the circuit breaker (`503 mediabusy`). Before this nothing stood
between one account and as much R2 storage as its connection could fill. Both
clients keep a refused item marked local and try it again on the next sync.

Config via environment — unset means the media endpoints answer 503 and
everything else works:

```
HEJJE_R2_ENDPOINT     https://<accountid>.r2.cloudflarestorage.com
HEJJE_R2_BUCKET       bucket name
HEJJE_R2_ACCESS_KEY   r2 api token key id
HEJJE_R2_SECRET_KEY   r2 api token secret
HEJJE_R2_PREFIX       optional key namespace, e.g. "dev" (unset = bucket root)
```

One bucket can back several deployments: set `HEJJE_R2_PREFIX=dev` on the dev
instance and its objects land under `dev/media/…` and `dev/profiles/…`,
isolated from production at the root. The prefix is applied at the single
presign choke point (`r2.go`) — object keys on the wire, the objectkeys the
client stores, and the media authz checks are all unprefixed.

Never commit credentials; on the VPS set them via the instance env file
(`/opt/hejje/<instance>.env`, see below) or a systemd drop-in. `TestR2Live`
does a real PUT/GET/DELETE round-trip when those vars are exported and is
skipped otherwise.

## Weather (Open-Meteo proxy)

`GET /v1/weather?lat=&lon=&at=` (signed like sync) answers the normalized
reading the clients store verbatim in `activities.weatherconditions`:

```json
{"tempc":4.5,"feelsc":2.5,"humidity":72,"windmps":3.4,"winddeg":210,
 "code":61,"observedat":1705327200,"source":"open-meteo"}
```

The hop exists for one reason: a direct client call hands Open-Meteo the
user's IP on every finished activity, which next to a position and a timestamp
is an approximate home and a training schedule. Proxied, the vendor sees this
server only. `0` is a real humidity, bearing and WMO code, so those fields are
pointers — absent and zero stay distinct end to end.

That guarantee only holds if this server is not itself the leak, so `weather.go`
logs, stores and derives **nothing** from a coordinate: the useruuid gates the
rate limiter and never goes near the position, and the in-memory cache is keyed
by coarse position and hour with no identity attached. Coordinates are
re-coarsened to 2dp on arrival, so a client that forgets to (an old build, a
third-party one) cannot forward precision the protocol says it never sends.
Clients deliberately have **no fallback** to a direct call — failing closed
costs a weather chip, failing open would quietly restore the exposure.

Needs no credentials, so it is always on. Both endpoints are overridable, which
is what lets the tests point at a stand-in:

```
HEJJE_WEATHER_FORECAST_URL   default https://api.open-meteo.com/v1/forecast
HEJJE_WEATHER_ARCHIVE_URL    default https://archive-api.open-meteo.com/v1/archive
```

## Offline maps

A phone can keep the map of a city and draw it with no network. This server cuts
that city out of the Protomaps daily planet, by range request, the first time
somebody asks for it. That takes from a few seconds to a few tens of them, and the planet
itself (128 GB) is never stored here. A region is one PMTiles archive, up to zoom
14, of a box around one of 34,080 GeoNames cities, wider for a bigger city.

Search, nearest and warm all answer `{"regions": [...]}`, with rows like this:

```json
{"id":"mysuru-in","name":"Mysuru","country":"India",
 "bounds":[76.499,12.158,76.779,12.438],"bytes":3900000,"estimated":false,
 "url":"https://maps.example.com/regions/2026-12/mysuru-in.pmtiles"}
```

`bounds` is west, south, east, north. `bytes` is a guess until the city has been
cut, and `estimated` says which. `url` is there only when the archive is published
and can be streamed now. Without one the client draws its global map, which is
not an error.

- `GET /v1/maps/search?q=` finds up to 25 cities by name, from two letters. It
  never checks the bucket, so a `url` can be missing for a city that has one.
- `GET /v1/maps/nearest?lat=&lon=` returns the one city to keep for a place: the
  biggest whose box holds it, or else the closest within about 150 km, or none.
  `400 badcoordinates`.
- `GET /v1/maps/region/{id}` is the archive, cut first if need be. With a bucket
  it is a `302` to the published file, and otherwise the file itself. `404
  nosuchregion`, `503 busy` with `Retry-After` (see Map cuts under Limits), `502
  cutfailed`.
- `POST /v1/maps/warm` takes `{lat, lon}` and asks for the city there to be ready
  for next time, which is how a followed person's city gets a detailed map. `200`
  when it is published already, when there is no bucket, or with no rows when no
  city is near. `202` with `warming` when it isn't published yet: true if a cut
  has started, false if both warming slots are taken or the month's cuts have
  reached 20 GB. The client asks again the next time it needs the place.

The three `GET`s take no signature. They read nothing about an account, and the
request names none. Warming spends CPU and storage, so it has to be signed, but
the identity is checked and then dropped: tied to a place, it would say whose
activity somebody was looking at. No position is stored or logged.

All four are limited per address (`429 ratelimited`): search and nearest share 30
at once, then one every two seconds; a download gets 6, then one every 50
seconds; warming gets 10, then one every 20 seconds.

The routes exist only when the `pmtiles` command is installed, and are a plain
`404` without it. A bucket is optional: its cuts are published once a month under
`regions/<yyyy-mm>/`, and a lifecycle rule on the bucket has to delete the old
ones.

```
HEJJE_PMTILES_BIN           default /usr/local/bin/pmtiles
HEJJE_MAPS_DIR              default <data>/basemaps; scratch space with a bucket
HEJJE_MAPS_R2_ENDPOINT      these four and the origin turn publishing on
HEJJE_MAPS_R2_BUCKET
HEJJE_MAPS_R2_ACCESS_KEY
HEJJE_MAPS_R2_SECRET_KEY
HEJJE_MAPS_ORIGIN           public address the bucket is read from
```

The map data is OpenStreetMap's, and the city list is GeoNames' (`NOTICE`).

## Limits

What any one caller can make the server hold or do. Every cap is far past what
real clients send — measured against production on 2026-10-28: longest name 14
bytes, longest device label 39, every profile image an `r2:` pointer of about
110, mailbox `meta` never set, largest vault under 100 MB.

- **Sign-up**: `bootstrap` is limited per address before its body is read —
  burst 10, then one every five minutes (`429 ratelimited`). It is the one write
  a stranger can make. `registerdevice` is limited per account after its
  signature — burst 10, one a minute.
- **Body ceilings** (`413 bodytoolarge`): 32 MiB for vault pushes and mailbox
  batches, 8 MiB for `bootstrap`, 1 MiB for every other route.
- **Profile fields** (`400 fieldtoolarge`, with `field`): names 512 bytes each,
  each image 256 KB (room for a legacy inline thumbnail), `meta` and
  `keybackup` 16 KB each — on `profile/set` and `bootstrap` alike.
- **Device labels**: name and agent lose control characters and are cut to 128
  characters, never refused.
- **Vaults** (`507 vaultfull` / `507 diskfull`, with `headseq`): one vault may
  hold 2 GiB of live pages (`HEJJE_VAULT_QUOTA_MB`), and no vault write or
  sign-up may take the data disk below 1 GiB free (`HEJJE_MIN_FREE_MB`); `0`
  turns either off. Live pages rather than file size, so deleting rows makes
  room again, and a batch of small tombstones (≤ 4 KB each) always goes through.
  Every client treats a 507 like any non-409 failure: it stops the cycle and
  keeps its rows for the next one, so nothing is lost while there is no room.
  An append-only log cannot skip ahead, though, so a vault that is truly full
  stays stuck until its limit is raised.
- **Mailbox strangers**: 10 at once per sender, then one every ten seconds;
  more than 10 in one request is `pairquota` (see Secureshare). One recipient is
  woken at most once a minute (see Push wake-ups).
- **Handle lookups**: by handle or shortuuid, 20 at once per user, then one
  every two seconds, shared with the availability check.
- **Media**: 4 GiB of upload urls per account per day (`HEJJE_MEDIA_DAILY_MB`),
  20 GiB for everybody per hour (`HEJJE_MEDIA_HOURLY_MB`); see Media.
- **Map cuts**: at most 3 `pmtiles` extracts at once, whoever asked. A download
  that finds them all busy waits up to 45 seconds behind at most 6 others, and
  past either is `503 busy` with `Retry-After`. Warming may hold 2 of the 3, so
  a download always has one to wait for. Downloads are unauthenticated, and used
  to start as many extracts side by side as there were cold cities asked for.

## Run / test

```sh
go test ./...
go build -o hejje-server .
./hejje-server -addr :8080 -data ./data
```

## Deploy sketch (VPS, hejje.app)

- `bash deploy/deploy-server.sh` (from WSL, on an address ufw allows): tests,
  cross-compiles static linux/amd64, uploads beside the live binary, then stops
  the service, swaps, starts, and checks `/health` — a running executable is
  busy, so the swap has to be a rename rather than an upload. The previous
  binary is left as `.prev`, which is the whole rollback. `TARGET=dev` aims it
  at the dev instance.
- Permissions: every database is readable by the `hejje` user and root only.
  The units run with `UMask=0077` (prod via `deploy/hardening.conf.example`),
  `pull-snapshot.sh` keeps `/opt/hejje/data` at 700 every hour, and `backup.sh`
  keeps its own tree closed. Files made before that keep their mode, so close
  them once: `chmod 700` and `chmod -R go-rwx` over `/opt/hejje/data`,
  `/opt/hejje/dev/data` and `/var/backups/hejje`.
- Apache in front: static site at /, `ProxyPass /v1/ http://127.0.0.1:8080/v1/`,
  TLS via certbot. The app trusts the *last* X-Forwarded-For entry (appended
  by mod_proxy) for client IPs, and only when the connection is loopback.
- Logs: every hejje vhost includes `deploy/apache-log.conf`, and
  `deploy/journald-retention.conf` holds the system log to 14 days. See "No
  address is stored".
- Backups: nightly WAL-safe snapshots via `deploy/backup.sh` (`VACUUM INTO`
  per db, gzip, 14-day retention) driven by a systemd timer — see `deploy/`.
  (Litestream doesn't fit: vault dbs are created dynamically per user and it
  needs a static db list.)
- Off-site copies: `deploy/pull-backups.sh` runs hourly on the Windows box
  (Task Scheduler → WSL, installed by `deploy/install-backup-task.ps1`). It
  has the VPS re-snapshot into `/var/tmp/hejje-pull` via
  `deploy/pull-snapshot.sh`, then rsyncs the result to `D:\Server Backup\hejje`
  — 48 hourly generations plus 30 daily ones. Root must not do the sqlite
  reads: a root-owned `-wal`/`-shm` left in `data/` would lock the server out
  of that vault, so the snapshot script drops to the `hejje` user first.
- **The mailbox rebuild runs once, on the first start of a build that has it.**
  `migrate` copies `secureshare` into the sender-scoped table, rowids and all,
  so no client's cursor moves. It is not a rollback hazard: an older binary
  runs fine against the new table, since its INSERT OR REPLACE now conflicts on
  `(fromuseruuid, uuid)`, which for an honest sender is the same row.
- **The `devices.ipaddress` drop is one-way.** `migrate` runs it at startup, and
  a binary predating it inserts into that column — so rolling back across this
  release fails every `bootstrap` and `registerdevice` until it is rolled
  forward again. Restoring the pre-deploy snapshot is the way back, not the old
  binary.

### Dev vs prod on one box

Two independent services that share nothing — prod tracks the released build,
dev tracks the development branch:

| service                    | binary                       | addr            | data dir              | R2 prefix |
| -------------------------- | ---------------------------- | --------------- | --------------------- | --------- |
| `hejje-server.service`     | `/opt/hejje/hejje-server`     | 127.0.0.1:8080  | `/opt/hejje/data`     | (none)    |
| `hejje-server-dev.service` | `/opt/hejje/hejje-server-dev` | 127.0.0.1:8081  | `/opt/hejje/dev/data` | `dev/`    |

`central.db` holds every device cookie, profile, and pinned key, so the two
data dirs are fully independent identity spaces — a dev install is a distinct
account, not a view onto prod. Separate binaries mean deploying to dev never
disturbs prod, and prod adopts new code only through its own deliberate deploy.

- Dev unit + env file: `deploy/hejje-server-dev.service`,
  `deploy/dev.env.example` (reuse prod's four `HEJJE_R2_*` values, add
  `HEJJE_R2_PREFIX=dev`). Enable with
  `systemctl enable --now hejje-server-dev`.
- Second Apache vhost `dev.hejje.app` → `127.0.0.1:8081`
  (`deploy/apache-dev.conf.example`); needs a DNS A record and its own certbot
  cert before it can serve.
- The Flutter client picks the server at build time (`flutter/lib/base.dart`):
  release builds hit `hejje.app`, debug/profile builds default to
  `dev.hejje.app`. Override either with
  `flutter run --dart-define=HEJJE_SERVER_URL=https://…`.
- Backups glob `/opt/hejje/data/*.db` only — the dev vaults under
  `/opt/hejje/dev/data` are deliberately not snapshotted.

## TODO

- [ ] Secureshare retention GC (~90 days; per-device cursors rule out ack-deletion)
- [ ] Vault head hash in /status for corruption detection
- [ ] Key rotation endpoint (gated on masterkey proof, not just old-key
      signature). Also what would turn a device sign-out into a real lockout
      rather than a withdrawal an honest client honours — see Devices.
- [ ] Device rename (`UIDevice.name` is a generic "iPhone" without the
      entitlement, so two iPhones on one account are told apart only by their
      OS version and the date they were added)
