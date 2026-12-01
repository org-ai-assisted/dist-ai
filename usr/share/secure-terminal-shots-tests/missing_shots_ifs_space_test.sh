#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: shots_missing_emulator_shots (the --jobs orchestrator's authoritative re-capture
## missing-check) must split its emulator/case args with IFS=' ' PINNED, matching the space-
## delimited validated token set the callers pass (shots_validate_token_lists uses the same IFS).
## With an UNPINNED read -ra the default IFS splits on a tab/newline too, so a token the validator
## treated as one non-member unit would be split into separate (possibly valid) tokens here -- the
## two disagree, and a stale/absent shot for the real (unsplit) token slips past the net. A '*' must
## likewise stay LITERAL (no CWD glob-expansion), or the real case names go unchecked.
##
## Drives the REAL shots_missing_emulator_shots from lib-capture.sh (a sourced-only fragment),
## against an empty out-dir so every pair reads as missing. FAILS on the pre-fix code (the tab-
## joined case split into two emitted pairs instead of one), so it is a real tripwire.
##
## Subject: lib-capture.sh, resolved from SECURE_TERMINAL_SHOTS_DIR, a checkout default, or the
## installed path. Absent -> exit 1 (FATAL): a required subject is an environment bug (R-220).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

lib=''
for cand in \
  "${SECURE_TERMINAL_SHOTS_DIR:-}/lib-capture.sh" \
  "${script_dir}/../secure-terminal-shots/lib-capture.sh" \
  "${script_dir}/../../share/secure-terminal-shots/lib-capture.sh" \
  '/usr/share/secure-terminal-shots/lib-capture.sh'; do
  if [ -n "${cand}" ] && [ -f "${cand}" ]; then
    lib="$(readlink --canonicalize -- "${cand}")"
    break
  fi
done
if [ -z "${lib}" ]; then
  printf '%s\n' 'FATAL: lib-capture.sh not found (set SECURE_TERMINAL_SHOTS_DIR)' >&2
  exit 1
fi

# shellcheck source=../secure-terminal-shots/lib-capture.sh
source "${lib}"

if ! declare -F shots_missing_emulator_shots >/dev/null 2>&1; then
  printf '%s\n' 'FAIL: shots_missing_emulator_shots not defined -- lib-capture.sh did not source'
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

pass=0
fail=0

## $1=label  $2=emulators  $3=cases  $4=want-line-count  -- out-dir is empty, so every pair misses.
expect_lines() {
  local label emus cases want got
  local -a lines
  label="$1"; emus="$2"; cases="$3"; want="$4"
  ## mapfile < <(...) reads the function's stdout directly (no pipe to mask its exit); an empty
  ## emit yields 0 elements, so the element count is the missing-line count.
  mapfile -t lines < <(shots_missing_emulator_shots "${tmp}" "${emus}" "${cases}")
  got="${#lines[@]}"
  if [ "${got}" != "${want}" ]; then
    printf '%s\n' "FAIL: ${label} (${got} missing lines, want ${want})"
    fail=$(( fail + 1 ))
    return
  fi
  printf '%s\n' "PASS: ${label}"
  pass=$(( pass + 1 ))
}

## One emulator x one case = one missing line (baseline).
expect_lines 'a single case yields one missing line'       'xterm' 'escape'                '1'
## A genuine space-separated pair DOES split into two (IFS=' ' still splits on space).
expect_lines 'space-separated cases split into two'         'xterm' 'escape contrast'       '2'
## The fix: a TAB-joined value is ONE token (not split on tab), so ONE missing line, not two.
expect_lines 'a tab-joined case stays one token'            'xterm' $'escape\tcontrast'      '1'
## Glob-safety: an exported '*' stays LITERAL (one token), never expanded against the CWD.
expect_lines "a '*' case stays literal (no glob)"           'xterm' '*'                     '1'

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
  exit 1
fi
printf '%s\n' 'OK: shots_missing_emulator_shots splits with IFS=" " pinned (tab/glob stay literal)'
