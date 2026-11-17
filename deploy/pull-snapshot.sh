#!/bin/sh
# WAL-safe snapshot of every hejje sqlite db, staged for an off-site pull.
#
# Copied to the VPS as /opt/hejje/pull-snapshot.sh and run as root over ssh by
# deploy/pull-backups.sh (hourly, from the Windows box). It is *not* the nightly
# on-box backup -- that is backup.sh, driven by hejje-backup.timer.
#
# Two passes: the root pass fixes up directories, then re-execs itself as the
# hejje user for the sqlite work. Reading a db can make sqlite create its -wal
# and -shm siblings, and root-owned siblings would lock the server out of its
# own vault, so the reads must not happen as root.
set -eu

src=/opt/hejje/data
stage=/var/tmp/hejje-pull

if [ "${1:-}" = "--snapshot" ]; then
  # drop snapshots whose source db is gone (deleted account) so the pull side
  # doesn't carry a stale vault forward for ever
  for snap in "$stage"/*.db.gz; do
    [ -e "$snap" ] || continue
    [ -e "$src/$(basename "$snap" .gz)" ] || rm -f "$snap"
  done

  n=0
  for db in "$src"/*.db; do
    [ -e "$db" ] || continue
    out="$stage/$(basename "$db")"
    rm -f "$out"
    # VACUUM INTO reads through the WAL, so the snapshot is consistent even
    # while the server is mid-write. -n keeps gzip output byte-identical for an
    # unchanged db, which is what lets the pull transfer only what moved.
    sqlite3 "$db" "VACUUM INTO '$out'"
    gzip -n -f "$out"
    n=$((n + 1))
  done
  echo "staged $n databases in $stage"
  exit 0
fi

# root pass
#
# 700, not 755: this directory holds central.db and every vault, and sqlite
# writes its files 644 under the default umask, so an open directory let any
# account on the box read all of them — www-data included. Only the hejje user
# (the server, the backups, the --snapshot pass below) and root need in. This
# script used to set 755 every hour, undoing the server's own 0700.
mkdir -p "$src"
chown hejje:hejje "$src"
chmod 700 "$src"

mkdir -p "$stage"
chown hejje:hejje "$stage"
chmod 700 "$stage"

# run through `sh` rather than the script bit, so the copy scp leaves behind
# works whether or not it landed executable
exec su -s /bin/sh hejje -c "sh $0 --snapshot"
