#!/usr/bin/env bash
# Deploy the sync server binary to the hejje VPS. Run from WSL:
#   bash server/deploy/deploy-server.sh                  # prod
#   TARGET=dev bash server/deploy/deploy-server.sh       # dev instance
#
# Requires: SSH access to the VPS (you must be on an IP allowed by ufw, e.g.
# home) and the service already installed as hejje-server.service.
#
# Prod only. The dev instance is a separate service and a separate binary that
# share nothing with this one — deploy there with TARGET=dev, which is the
# whole point of the split: dev can take a build the moment it compiles, prod
# adopts it only through a deliberate run of this script.
set -euo pipefail

KEY="${HEJJE_SSH_KEY:-$HOME/.ssh/id_ed25519}"
HOST="${HEJJE_HOST:-root@your-server}"
TARGET="${TARGET:-prod}"

case "$TARGET" in
  prod) SERVICE=hejje-server;     REMOTE=/opt/hejje/hejje-server;     PORT=8080; SITE=hejje.app ;;
  dev)  SERVICE=hejje-server-dev; REMOTE=/opt/hejje/hejje-server-dev; PORT=8081; SITE=dev.hejje.app ;;
  *)    echo "TARGET must be prod or dev, got '$TARGET'" >&2; exit 2 ;;
esac

# /health is checked on the box, not through the vhost. Apache proxies /v1/
# and nothing else, so https://$SITE/health is served by the static site and
# 404s however healthy the server is — which is exactly the false alarm this
# comment exists to stop someone re-introducing. The public check therefore
# uses a /v1/ path, and asks for something the server refuses: a bad uuid
# answered 400 by the sync server proves the whole chain, TLS and proxy
# included, without touching an account.
LOCAL_HEALTH="http://127.0.0.1:$PORT/health"
PUBLIC_PROBE="https://$SITE/v1/sync/anchor?useruuid=nope"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD="$(mktemp -d)/hejje-server"
trap 'rm -rf "$(dirname "$BUILD")"' EXIT

# The tests are the gate, not a courtesy: this binary serves every client's
# only copy of their data, and there is no staging step between here and them.
echo "==> testing"
(cd "$SRC_DIR" && go test ./...)

# CGO off because modernc.org/sqlite is pure Go — the result is static and
# does not care what libc the VPS ships. -trimpath keeps local paths out of it.
echo "==> building for linux/amd64"
(cd "$SRC_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD" .)
sha256sum "$BUILD"

ssh_vps() { ssh -i "$KEY" "$HOST" "$@"; }

# Uploaded beside the live binary rather than over it: a running executable is
# busy, and scp onto it fails with ETXTBSY *after* it has already truncated
# nothing — but the swap wants to be a rename either way, so the window where
# no binary exists is a single atomic mv rather than the length of an upload.
# Streamed through ssh and gzipped rather than scp'd. Two reasons: the binary
# halves on the wire (a Go binary is very compressible), and scp against this
# box has been seen crawling at 7 kB/s where a plain ssh stream of the same
# bytes runs at a megabyte — 45 minutes against 17 seconds. gunzip writes
# straight to .new, so the swap below is still a rename.
echo "==> uploading to $HOST:$REMOTE.new"
gzip -9 -c "$BUILD" | ssh -i "$KEY" "$HOST" "gunzip -c > '$REMOTE.new'"

# gunzip exiting 0 does not prove the whole binary arrived: a truncated stream
# still decompresses to a truncated file. Compare sizes before anything is
# stopped, since the swap is the point of no return.
expected=$(stat -c %s "$BUILD")
actual=$(ssh_vps "stat -c %s '$REMOTE.new'")
if [ "$expected" != "$actual" ]; then
  echo "FAILED: uploaded $actual bytes, expected $expected" >&2
  ssh_vps "rm -f '$REMOTE.new'"
  exit 1
fi


# The previous binary is kept as .prev, which is the whole rollback: stop, mv
# it back, start. Worth knowing before you need it — see the note in
# ../README.md about the one migration that rollback cannot cross.
echo "==> swapping in and restarting $SERVICE"
ssh_vps "set -e
  chmod 755 '$REMOTE.new'
  systemctl stop '$SERVICE'
  if [ -f '$REMOTE' ]; then cp -p '$REMOTE' '$REMOTE.prev'; fi
  mv '$REMOTE.new' '$REMOTE'
  systemctl start '$SERVICE'"

# systemd reports "active" the moment the process is up, which says nothing
# about whether it opened its databases. The health checks are what do.
echo "==> verifying"
ssh_vps "systemctl is-active '$SERVICE'"

fail() {
  echo "FAILED: $1" >&2
  ssh_vps "journalctl -u '$SERVICE' -n 40 --no-pager -o cat" >&2
  echo "Roll back with: ssh $HOST \"systemctl stop $SERVICE && mv $REMOTE.prev $REMOTE && systemctl start $SERVICE\"" >&2
  exit 1
}

local_code=$(ssh_vps "curl -sS -m 10 -o /dev/null -w '%{http_code}' '$LOCAL_HEALTH' || true")
echo "$LOCAL_HEALTH -> HTTP $local_code"
[ "$local_code" = "200" ] || fail "the server is not answering on the box"

public_code=$(curl -sS -m 15 -o /dev/null -w "%{http_code}" "$PUBLIC_PROBE" || true)
echo "$PUBLIC_PROBE -> HTTP $public_code"
# 400 is the healthy answer here: the server reached the request and rejected
# the uuid. A 404 means apache is not routing /v1/ to it, and a 5xx means it
# is routing to something that cannot answer.
[ "$public_code" = "400" ] || fail "the vhost is not reaching the server (want 400, got $public_code)"

# The startup lines say which optional subsystems actually came up (R2, push,
# the stores). A deploy that "worked" while quietly disabling one of them
# looks identical from the health check, so print them and read them.
echo "==> startup log"
ssh_vps "journalctl -u '$SERVICE' -n 15 --no-pager -o cat"
