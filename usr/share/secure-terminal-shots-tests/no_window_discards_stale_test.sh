#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: shoot()'s "window never appeared" early-return must DISCARD any stale shot for the
## pair (.png/.webp/.avif) and set emu_window_failed. Without it, a stale optimized shot from a
## prior run survives, and the re-capture net's missing-check (png||webp||avif) counts the pair as
## PRESENT -- the --jobs orchestrator exits 0 with a stale artifact, and a direct run (no net)
## never notices either. The regression shipped when the missing-check began accepting .webp/.avif
## (commit "Accept .webp shots"): accepting them widened exactly what a stale shot can mask.
##
## Drives the REAL shoot() from comparison-capture.sh (source-safe below its boundary), with the
## external launch/window/watchdog interactions stubbed to FORCE the no-window path -- no display,
## no capture, milliseconds. FAILS on the pre-fix code (stale files survive, emu_window_failed
## unset), so it is a real tripwire, not a tautology.
##
## Subject: comparison-capture.sh, resolved from SECURE_TERMINAL_SHOTS_DIR, a checkout default, or
## the installed path. Absent -> exit 1 (FATAL): a required subject is an environment bug (R-220).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

cap=''
for cand in \
  "${SECURE_TERMINAL_SHOTS_DIR:-}/comparison-capture.sh" \
  "${script_dir}/../secure-terminal-shots/comparison-capture.sh" \
  "${script_dir}/../../share/secure-terminal-shots/comparison-capture.sh" \
  '/usr/share/secure-terminal-shots/comparison-capture.sh'; do
  if [ -n "${cand}" ] && [ -f "${cand}" ]; then
    cap="$(readlink --canonicalize -- "${cand}")"
    break
  fi
done
if [ -z "${cap}" ]; then
  printf '%s\n' 'FATAL: comparison-capture.sh not found (set SECURE_TERMINAL_SHOTS_DIR)' >&2
  exit 1
fi

# shellcheck source=../secure-terminal-shots/comparison-capture.sh
source "${cap}"

pass=0
fail=0
check() {  ## $1=got $2=want $3=label
  if [ "$1" = "$2" ]; then
    printf '%s\n' "PASS: $3"
    pass=$(( pass + 1 ))
  else
    printf '%s\n' "FAIL: $3"
    printf '%s\n' "  got : $1"
    printf '%s\n' "  want: $2"
    fail=$(( fail + 1 ))
  fi
}

## shoot() MUST exist -- absent means the file did not source to its boundary (environment bug).
if ! declare -F shoot >/dev/null 2>&1; then
  printf '%s\n' 'FAIL: shoot not defined -- comparison-capture.sh did not source'
  printf '%s\n' '' '0 pass, 1 fail, 0 skip'
  exit 1
fi

tmp="$(mktemp --directory)"
cleanup() {
  local rc=$?
  ## safe-rm is a required dependency; swallowing its failure (2>/dev/null || true) would leak the
  ## temp dir AND let the suite still exit 0 with safe-rm absent -- a masked environment bug. Make a
  ## cleanup failure FATAL, while preserving a real test-failure exit code captured above.
  if ! safe-rm --recursive --force -- "${tmp}"; then
    printf '%s\n' 'FATAL: safe-rm cleanup failed (safe-rm is a required dependency)' >&2
    rc=1
  fi
  exit "${rc}"
}
trap cleanup EXIT

## Variables shoot() reads on the no-window path.
runtime_dir="${tmp}/rt"
out="${tmp}/shots"
mkdir --parents -- "${runtime_dir}" "${out}"
SHOT_DEADLINE=60
emu_window_failed=''

## Stub the external interactions so shoot() reaches its no-window branch with no display:
##  - px: identity (skip SHOT_SCALE math / deps)
##  - launch: no-op (no real emulator spawned)
##  - shots_watchdog_start: no watchdog (wdog='')
##  - find_window: EMPTY -> forces the "window never appeared" path
##  - watchdog_cancel / reap_group: no-ops (nothing was started)
px() { printf '%s' "$1"; }
launch() { :; }
shots_watchdog_start() { printf '%s' ''; }
find_window() { printf '%s' ''; }
shots_watchdog_cancel() { :; }
shots_reap_group() { :; }

## A prior run's stale shot for this pair, in all three local formats.
touch -- "${out}/xterm.escape.png" "${out}/xterm.escape.webp" "${out}/xterm.escape.avif"

## Drive the REAL no-window branch. shoot() returns 1 here (the direct loop swallows it with
## `|| true`), so capture the rc rather than letting errexit abort the test.
shoot_rc=0
shoot xterm escape >/dev/null 2>&1 || shoot_rc="$?"
check "${shoot_rc}" '1' 'shoot() returns non-zero when the window never appears'

## FIX part 1: the stale shot must be gone in ALL three formats, so the re-capture net's
## missing-check reports the pair missing (and re-shoots / fails hard) instead of counting a
## stale optimized shot as present.
survivors=''
for ext in png webp avif; do
  [ -e "${out}/xterm.escape.${ext}" ] && survivors="${survivors:+${survivors} }${ext}"
done
check "${survivors}" '' 'no-window discards the stale shot in every local format (png/webp/avif)'

## FIX part 2: the launch-failure flag is set, so a DIRECT run (no re-capture net) fails loud at
## the exit check instead of exiting 0 with the shot absent.
check "${emu_window_failed}" '1' 'no-window sets emu_window_failed (direct run fails loud)'

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
  exit 1
fi
printf '%s\n' 'OK: no-window early-return discards stale shots and flags the launch failure'
