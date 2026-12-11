#!/bin/bash
# use ipset w/iptables to block countries
# should be safe to run from cron once a day.
#
# v2 design notes:
#   - every remote list is downloaded to a temp file, validated (format +
#     minimum entry count), and loaded into a fresh *_tmp ipset which is then
#     atomically swapped over the live set. A failed/empty/truncated download
#     leaves the previous set in place instead of silently emptying it.
#   - entries are loaded with a single `ipset restore` per set (one process
#     instead of one `ipset -A` per entry, ~130k of them per run).
#   - iptables rules are checked with `iptables -C` (exact match) and only
#     inserted when missing; no more parsing `iptables -nL` output.
#   - flock prevents overlapping cron runs; stale *_tmp sets left by aborted
#     runs are cleaned up on start and via an EXIT trap.
#   - failures are counted, logged to syslog (tag: countryblock), and the
#     script exits non-zero so cron mails you.
#
# Env overrides (mostly for testing):
#   CB_CHAIN    chain to insert DROP rules into (default INPUT)
#   CB_LOCK     lockfile path (default /run/lock/countryblock.lock)
#   CB_VERBOSE  1 = also echo progress to stdout
#
# Known limitation: sets are IPv4-only (family inet), as are all feeds.

set -u

IPT=$(command -v iptables 2>/dev/null || echo /sbin/iptables)
SET=$(command -v ipset 2>/dev/null || echo /sbin/ipset)
GET=$(command -v wget 2>/dev/null || echo /usr/bin/wget)

CHAIN=${CB_CHAIN:-INPUT}
LOCKFILE=${CB_LOCK:-/run/lock/countryblock.lock}
VERBOSE=${CB_VERBOSE:-0}
LOGTAG=countryblock

MAXELEM=200000              # explicit ceiling; ipset default 65536 is tight
FETCH_TIMEOUT=30            # wget per-source timeout (seconds)
IPDENY_SLEEP=1              # be polite to ipdeny.com between country fetches

URL_FIREHOL="https://iplists.firehol.org/files/firehol_level1.netset"
URL_BLOCKLIST="https://lists.blocklist.de/lists/all.txt"
# the old TorBulkExitList.py CGI (which needed our public IP) is deprecated;
# /torbulkexitlist serves the same list with no parameters
URL_TOR="https://check.torproject.org/torbulkexitlist"
URL_IPDENY="https://www.ipdeny.com/ipblocks/data/countries"

# minimum sane entry counts; below these we assume the feed is broken and
# keep the existing set. (measured 2026-12: firehol ~4.6k, blocklist.de ~25.9k,
# tor ~1.3k, smallest country file (uy) ~92)
MIN_FIREHOL=1000
MIN_BLOCKLIST=5000
MIN_TOR=100
MIN_COUNTRY=10

# Country Codes
CC=(
  ae ar bd br cn ec hk id in iq ir kh kr pe ph pk rs ru sa sg tr tw ua uy vn za
)

# single IPs or netblocks that annoy us
ADHOC=(
 123.45.67.89
)

ALL_SETS=(firehol_level1 blocklist_de tor_exit_nodes adhoc_list)
for _c in "${CC[@]}"; do ALL_SETS+=("${_c}_block"); done
unset _c

FAILURES=0
WORK=""

##############################
# helpers

log() {
  logger -t "$LOGTAG" -- "$*" 2>/dev/null || true
}

vlog() {
  log "$*"
  if (( VERBOSE )); then
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*"
  fi
}

fail() {
  FAILURES=$((FAILURES + 1))
  log "FAIL: $*"
  echo "countryblock: FAIL: $*" >&2
}

die() {
  echo "countryblock: $*" >&2
  exit 1
}

cleanup() {
  local s
  for s in "${ALL_SETS[@]}"; do
    "$SET" destroy "${s}_tmp" >/dev/null 2>&1 || true
  done
  if [[ -n $WORK && -d $WORK ]]; then
    rm -rf "$WORK"
  fi
}

# filter_valid: stdin -> stdout, one valid IPv4 (optionally /prefix) per line.
# Drops comments, blanks, IPv6, garbage, out-of-range octets/prefixes,
# leading-zero forms, and bogon 0.0.0.0/8 + 127.0.0.0/8 sources (the old
# script's grep -Ev '^#|^127|^0' / ':' intent). Normalizes CR/whitespace.
# NOTE: deliberately avoids ? and {n,m} regex quantifiers - some mawk builds
# miscompile them (e.g. [0-9][0-9][0-9]? fails to match a single digit);
# [0-9][0-9]* plus length() bounds behave identically everywhere.
filter_valid() {
  awk '
    {
      line = $0
      sub(/\r$/, "", line)
      if (line == "") next
      ip = line
      plen = ""
      p = index(ip, "/")
      if (p > 0) {
        plen = substr(ip, p + 1)
        ip = substr(ip, 1, p - 1)
        if (plen !~ /^[0-9][0-9]*$/ || length(plen) > 2 || plen + 0 > 32) next
        if (length(plen) > 1 && substr(plen, 1, 1) == "0") next
      }
      n = split(ip, o, ".")
      if (n != 4) next
      ok = 1
      for (i = 1; i <= 4; i++) {
        x = o[i]
        if (x !~ /^[0-9][0-9]*$/ || length(x) > 3) { ok = 0; break }
        if (x + 0 > 255) { ok = 0; break }
        if (length(x) > 1 && substr(x, 1, 1) == "0") { ok = 0; break }
      }
      if (!ok) next
      if (o[1] + 0 == 0 || o[1] + 0 == 127) next
      if (plen != "") print ip "/" plen
      else print ip
    }
  '
}

# load_set NAME TYPE LISTFILE MIN_ENTRIES
# Loads LISTFILE (already validated, one entry per line) into NAME with a
# single `ipset restore`. Existing sets are replaced atomically via swap.
# On any failure the live set is left untouched.
load_set() {
  local name=$1 type=$2 file=$3 min=$4
  local tmp="${name}_tmp"
  local target=$name
  local expected entries rc=0

  expected=$(wc -l < "$file")
  if (( expected < min )); then
    fail "$name: only $expected valid entries (minimum $min) - keeping old set"
    return 1
  fi

  if ! "$SET" list "$name" >/dev/null 2>&1; then
    # first run: no live set yet, build it directly under its final name
    target=$name
  else
    # clear any stale tmp left behind by an aborted previous run
    "$SET" destroy "$tmp" >/dev/null 2>&1 || true
    target=$tmp
  fi

  {
    printf 'create %s %s maxelem %d\n' "$target" "$type" "$MAXELEM"
    sed -E "s|.+|add ${target} &|" "$file"
  } > "$WORK/$name.restore"

  "$SET" restore < "$WORK/$name.restore" || rc=$?
  rm -f "$WORK/$name.restore"
  if (( rc != 0 )); then
    if [[ $target == "$tmp" ]]; then
      "$SET" destroy "$tmp" >/dev/null 2>&1 || true
    fi
    fail "$name: ipset restore failed - keeping old set"
    return 1
  fi

  # verify everything actually landed before promoting
  entries=$("$SET" list "$target" 2>/dev/null | awk '/Number of entries/ { print $NF }')
  if [[ $entries != "$expected" ]]; then
    "$SET" destroy "$target" >/dev/null 2>&1 || true
    fail "$name: loaded $entries of $expected entries - keeping old set"
    return 1
  fi

  if [[ $target == "$tmp" ]]; then
    if ! "$SET" swap "$tmp" "$name"; then
      "$SET" destroy "$tmp" >/dev/null 2>&1 || true
      fail "$name: swap failed - keeping old set"
      return 1
    fi
    "$SET" destroy "$tmp" >/dev/null 2>&1 || true   # tmp now holds the old contents
  fi

  # ensure the iptables rule exists (exact check, insert only if missing)
  if ! "$IPT" -C "$CHAIN" -m set --match-set "$name" src -j DROP 2>/dev/null; then
    if "$IPT" -I "$CHAIN" -m set --match-set "$name" src -j DROP 2>/dev/null; then
      vlog "$name: inserted DROP rule into $CHAIN"
    else
      fail "$name: could not insert iptables rule"
      return 1
    fi
  fi

  vlog "$name: ok ($entries entries)"
  return 0
}

# refresh_set NAME TYPE URL MIN_ENTRIES
# Download -> validate -> load. Never touches the live set on failure.
refresh_set() {
  local name=$1 type=$2 url=$3 min=$4
  local raw="$WORK/$name.raw"
  local clean="$WORK/$name.clean"
  local rc=0

  "$GET" -q -4 --timeout="$FETCH_TIMEOUT" --tries=2 -O "$raw" "$url" || rc=$?
  if (( rc != 0 )); then
    fail "$name: download failed (exit $rc) from $url - keeping old set"
    rm -f "$raw"
    return 1
  fi

  rc=0
  filter_valid < "$raw" | LC_ALL=C sort -u > "$clean" || rc=$?
  rm -f "$raw"
  if (( rc != 0 )); then
    fail "$name: could not parse list from $url - keeping old set"
    rm -f "$clean"
    return 1
  fi

  n=$(wc -l < "$clean")
  load_set "$name" "$type" "$clean" "$min"
  rc=$?
  rm -f "$clean"
  return $rc
}

##############################
# preflight

(( EUID == 0 )) || die "must run as root"

for _b in "$IPT" "$SET" "$GET"; do
  [[ -x $_b ]] || die "required binary not found or not executable: $_b"
done
unset _b
command -v flock >/dev/null 2>&1 || die "flock not found"
command -v awk   >/dev/null 2>&1 || die "awk not found"
[[ -d $(dirname "$LOCKFILE") ]] || die "lockfile directory missing: $(dirname "$LOCKFILE")"

exec 9>"$LOCKFILE"
flock -n 9 || die "another countryblock instance is already running"

WORK=$(mktemp -d /tmp/countryblock.XXXXXX) || die "mktemp failed"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

vlog "start (chain=$CHAIN)"

##############################
# FireHOL Level 1
# This list contains both single IPs as well as CIDRs.
# Apparently 'hash:net' works for both types.
refresh_set firehol_level1 hash:net "$URL_FIREHOL" "$MIN_FIREHOL"

##############################
# blocklist.de
refresh_set blocklist_de hash:ip "$URL_BLOCKLIST" "$MIN_BLOCKLIST"

##############################
# block tor exit nodes
refresh_set tor_exit_nodes hash:ip "$URL_TOR" "$MIN_TOR"

##############################
# now let's loop through our country blocks
for _c in "${CC[@]}"; do
  sleep "$IPDENY_SLEEP"
  refresh_set "${_c}_block" hash:net "$URL_IPDENY/${_c}.zone" "$MIN_COUNTRY"
done
unset _c

##############################
# Adhoc IP list
# single IPs or netblocks that annoy us
printf '%s\n' "${ADHOC[@]}" | filter_valid | LC_ALL=C sort -u > "$WORK/adhoc_list.clean"
load_set adhoc_list hash:net "$WORK/adhoc_list.clean" 1
rm -f "$WORK/adhoc_list.clean"

##############################
if (( FAILURES > 0 )); then
  fail_summary="done with $FAILURES failure(s) - see syslog"
  log "$fail_summary"
  echo "countryblock: $fail_summary" >&2
  exit 1
fi
vlog "done, all sources ok"
exit 0
