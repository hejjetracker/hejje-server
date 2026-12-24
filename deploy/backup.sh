#!/bin/sh
# nightly WAL-safe snapshots of every hejje sqlite db (central + per-user
# vaults). VACUUM INTO reads through the WAL, so a snapshot is consistent
# even while the server is writing. keeps 14 daily generations.
#
# installed on the VPS as /opt/hejje/backup.sh, run by hejje-backup.timer
# as the hejje user. snapshots land on the same disk, so they do not survive
# losing it: keep a copy somewhere else as well.
set -eu

# every snapshot is a full copy of a database, so nobody but the hejje user
# reads one: new directories 700 and files 600 from here on, and the tree
# itself closed in case it was made before this line was
umask 077

src=/opt/hejje/data
root=/var/backups/hejje
dest="$root/$(date +%Y%m%d)"
mkdir -p "$dest"
chmod -R go-rwx "$root" || echo "backup: could not close $root to other users" >&2

for db in "$src"/*.db; do
  [ -e "$db" ] || continue
  out="$dest/$(basename "$db")"
  rm -f "$out" "$out.gz"
  sqlite3 "$db" "VACUUM INTO '$out'"
  gzip -f "$out"
done

find "$root" -mindepth 1 -maxdepth 1 -type d -mtime +14 -exec rm -rf {} +
