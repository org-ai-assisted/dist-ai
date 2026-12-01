#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: the TERMINALS + CASES env lists must be membership-checked (and newline-rejected)
## before any token reaches shoot()'s `safe-rm --force "${out}/${e}.${case}..."` (the discard paths
## AND the no-window early-return). --only is allow-listed at parse time; the env paths were not --
## so a traversal token like TERMINALS='../../../x' (which `type -P` accepts as executable) would run
## safe-rm on a path OUTSIDE shots/, and the no-window stale-shot cleanup made that reachable with no
## mapped window. A multiline value is worse than useless: `read -ra <<<` stops at the first newline,
## so later tokens are silently dropped (bypassing the check) and a LEADING newline yields an empty
## set that runs 0 shots and exits 0 -- a false green.
##
## Drives the REAL validator shots_validate_token_lists() -- sourced from comparison-capture.sh
## (source-safe below its boundary), exercised directly. No display, no capture, no filesystem,
## milliseconds. FAILS on the pre-fix code (the function did not exist / did not reject newlines or
## non-member TERMINALS), so it is a real tripwire.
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

## The validator MUST exist -- absent means the pre-fix harness with no token guard, a regression trip.
if ! declare -F shots_validate_token_lists >/dev/null 2>&1; then
  printf '%s\n' 'FAIL: shots_validate_token_lists not defined -- old harness has no TERMINALS/CASES guard'
  printf '%s\n' '' '0 pass, 1 fail, 0 skip'
  exit 1
fi

## Representative allow-lists (the real caller passes DEFAULT_TERMINALS / all_cases, which live
## below the source-safe boundary and are deliberately not set when sourced). The LOGIC under test
## -- newline rejection, non-member rejection, glob-safety -- is independent of the exact lists.
KT='xterm urxvt st konsole'
KC='escape contrast title'

## $1=label $2=TERMINALS $3=CASES $4=want-rc $5=want-substring-in-stderr ('' = none required)
expect() {
  local label terminals cases want_rc want_sub out rc
  label="$1"; terminals="$2"; cases="$3"; want_rc="$4"; want_sub="$5"
  rc=0
  out="$(shots_validate_token_lists "${terminals}" "${cases}" "${KT}" "${KC}" 2>&1)" || rc="$?"
  if [ "${rc}" != "${want_rc}" ]; then
    printf '%s\n' "FAIL: ${label} (rc ${rc}, want ${want_rc}) :: ${out}"
    fail=$(( fail + 1 ))
    return
  fi
  if [ -n "${want_sub}" ] && case "${out}" in *"${want_sub}"*) false ;; *) true ;; esac; then
    printf '%s\n' "FAIL: ${label} (rc ok but missing '${want_sub}') :: ${out}"
    fail=$(( fail + 1 ))
    return
  fi
  printf '%s\n' "PASS: ${label}"
  pass=$(( pass + 1 ))
}

## Valid lists pass.
expect 'a valid terminal+case list is accepted'            'xterm st' 'escape'        '0' ''
expect 'a valid subset override is accepted'               'xterm urxvt st' 'escape'  '0' ''
## A traversal (or any non-member) token is rejected with exit 2 before it can reach safe-rm.
expect 'a traversal TERMINALS token is rejected'           '../../../x' 'escape'      '2' "unknown terminal '../../../x' in TERMINALS"
expect 'a traversal CASES token is rejected'               'xterm' '../../../x'        '2' "unknown case '../../../x' in CASES"
## A newline must be rejected: read -ra would truncate at it, dropping/ hiding later tokens.
expect 'a newline in TERMINALS is rejected'                $'xterm\n../x' 'escape'     '2' 'TERMINALS must not contain a newline'
expect 'a LEADING newline in TERMINALS is rejected'        $'\nxterm' 'escape'         '2' 'TERMINALS must not contain a newline'
expect 'a newline in CASES is rejected'                    'xterm' $'escape\n../x'     '2' 'CASES must not contain a newline'
## Glob-safety: an exported '*' stays LITERAL (membership-checked), never expanded against the cwd.
expect "CASES='*' stays literal (no cwd glob-expansion)"   'xterm' '*'                '2' "unknown case '*' in CASES"
## A whitespace-only value is non-null (so ${VAR:-default} keeps it) yet names no token: it must be
## rejected, not accepted into a 0-shot exit-0 (false green).
expect 'a whitespace-only TERMINALS is rejected'           ' ' 'escape'               '2' 'TERMINALS is set but names no terminal'
expect 'a whitespace-only CASES is rejected'               'xterm' ' '                '2' 'CASES names no case'
expect 'an empty CASES is rejected'                        'xterm' ''                 '2' 'CASES names no case'
## A tab does not separate tokens (IFS=' '), matching the space-bounded downstream consumers: a
## tab-joined value is one non-member token, rejected -- never silently split + half-skipped.
expect 'a tab in CASES is rejected (not split on tab)'     'xterm' $'escape\tcontrast' '2' 'unknown case'
## An empty TERMINALS (the --st-only path sets it) is valid: no emulator tokens to check.
expect 'an empty TERMINALS list is accepted (st-only)'     '' 'escape'                '0' ''
## Extra ASCII spacing around valid tokens is fine (IFS=' ' collapses runs).
expect 'extra spaces around valid tokens are accepted'     '  xterm   st ' 'escape'   '0' ''

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
  exit 1
fi
printf '%s\n' 'OK: TERMINALS/CASES token lists validated (members only, no newline) before safe-rm'
