#!/usr/bin/env bash
# Hourly off-site pull of every hejje sqlite db from the VPS onto this Windows
# box. The nightly snapshots taken by hejje-backup.timer never leave the VPS
# disk; this is the copy that does.
#
# Runs *inside WSL* -- the ssh key and the VPS's ufw whitelist both live there.
# Windows Task Scheduler fires it once an hour:
#   wsl.exe -d Ubuntu-22.04 -e bash /mnt/d/Projects/hejje/server/deploy/pull-backups.sh
#
# Layout under $dest:
#   latest/                 mirror of the newest snapshot set (rsync target)
#   hourly/<UTC stamp>/     one directory per run, newest $hourly_keep kept
#   daily/<UTC date>/       first run of each day, kept $daily_keep days
#   pull.log                appended, trimmed to the last 2000 lines
#
# Every db arrives gzipped: `gunzip -c <uuid>.db.gz > out.db` to open one.
set -euo pipefail

host=${HEJJE_BACKUP_HOST:-root@your-server}
key=${HEJJE_BACKUP_KEY:-$HOME/.ssh/id_ed25519}
dest=${HEJJE_BACKUP_DEST:-/mnt/d/Server Backup/hejje}
hourly_keep=${HEJJE_BACKUP_HOURLY_KEEP:-48}
daily_keep=${HEJJE_BACKUP_DAILY_KEEP:-30}
stage=/var/tmp/hejje-pull

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ssh_opts=(-i "$key" -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=15)

mkdir -p "$dest/latest" "$dest/hourly" "$dest/daily"
log=$dest/pull.log
# trimmed before the redirect, not after: once tee holds the fd, replacing the
# file underneath it would send the rest of this run's output to a dead inode
[ -f "$log" ] && { tail -n 2000 "$log" > "$log.trim" && mv "$log.trim" "$log"; }
exec > >(tee -a "$log") 2>&1
say() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }

# One run at a time -- the trigger is hourly, a pull over a slow link is not
# guaranteed to be. The lock lives on the Linux side; flock on /mnt/d is not
# something to depend on.
exec 9>/tmp/hejje-pull.lock
if ! flock -n 9; then
  say "another pull still running, skipping this hour"
  exit 0
fi

stamp=$(date -u +%Y%m%dT%H%M%SZ)
final=$dest/hourly/$stamp

say "snapshotting on $host"
scp "${ssh_opts[@]}" -q "$here/pull-snapshot.sh" "$host:/opt/hejje/pull-snapshot.sh"
ssh "${ssh_opts[@]}" "$host" "sh /opt/hejje/pull-snapshot.sh"

# -c compares checksums instead of size+mtime: every snapshot is a fresh file
# with a fresh mtime, but an untouched db gzips to the same bytes, so this is
# what keeps the hourly transfer down to the vaults that actually changed.
# The --no-* flags stop rsync trying to carry unix ownership onto NTFS.
say "syncing into latest/"
rsync -rc --no-perms --no-owner --no-group --delete \
  -e "ssh ${ssh_opts[*]}" "$host:$stage/" "$dest/latest/"

count=$(find "$dest/latest" -maxdepth 1 -name '*.db.gz' | wc -l)
if [ "$count" -eq 0 ]; then
  say "no databases in the sync, leaving previous generations alone"
  exit 1
fi

# Build the generation off to one side and rename it in, so an interrupted run
# never leaves a half-copy looking like a good backup.
incoming=$dest/hourly/.incoming-$stamp
rm -rf "$incoming"
trap 'rm -rf "$incoming"' EXIT
mkdir -p "$incoming"
# --preserve=timestamps rather than -a: there is no unix ownership to carry
# across on an NTFS mount, and asking for it only earns chown errors
cp -r --preserve=timestamps "$dest/latest/." "$incoming/"
rm -rf "$final"
mv "$incoming" "$final"
trap - EXIT
say "kept $count databases in hourly/$stamp ($(du -sh "$final" | cut -f1))"

day=${stamp%T*}
if [ ! -d "$dest/daily/$day" ]; then
  cp -r --preserve=timestamps "$final" "$dest/daily/$day"
  say "promoted to daily/$day"
fi

# Retention. Generation names are timestamps, so a lexical sort is a
# chronological one, and nothing here has to survive the space in "Server
# Backup" being word-split.
find "$dest/hourly" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' |
  sort | head -n "-$hourly_keep" |
  while read -r old; do
    rm -rf "$dest/hourly/$old"
    say "pruned hourly/$old"
  done
find "$dest/daily" -mindepth 1 -maxdepth 1 -type d -mtime +"$daily_keep" |
  while read -r old; do
    rm -rf "$old"
    say "pruned daily/$(basename "$old")"
  done
