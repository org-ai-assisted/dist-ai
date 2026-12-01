#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: the --jobs N (N>1) ORCHESTRATOR path must reject a malformed TERMINALS/CASES env the
## SAME way the single-lane leaf does. The validator (shots_validate_token_lists) was called only on
## the leaf path, AFTER the `jobs > 1` orchestrator block had already exited -- so under --jobs 2 an
## empty/whitespace-only CASES captured nothing yet exited 0 (false green), a tab-joined or newline
## value was split/truncated by the orchestrator's re-capture net, and a non-member/traversal token
## was never membership-checked. The fix hoists finalize+validate ABOVE the orchestrator/leaf split,
## so BOTH paths reject it up front.
##
## Drives the REAL comparison-capture.sh under SHOTS_LANE_DRY_RUN=1 (prints the lane plan, spawns no
## compositor / lane / capture) with SHOTS_OUT_DIR pointed at a throwaway dir (no checkout write),
## so the orchestrator decision path runs host-safe in milliseconds. FAILS on the pre-fix code (the
## orchestrator did not validate: a malformed env exited 0 or 1, never 2), so it is a real tripwire.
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

## $1=label  $2=want-rc  $3..=VAR=VALUE env assignments  --  then '--jobs 2'
## Runs the real script in dry-run with a fresh out-dir; asserts the exit code. Ambient TERMINALS
## and CASES are UNSET first (env --unset before the operands), so a case overriding only one of
## them does not inherit the other from the caller's environment and fail spuriously.
expect() {
  local label want_rc rc
  label="$1"; want_rc="$2"
  shift 2
  rc=0
  env --unset=TERMINALS --unset=CASES "$@" SHOTS_LANE_DRY_RUN=1 \
    SHOTS_OUT_DIR="${tmp}/out.${pass}.${fail}" \
    bash "${cap}" --jobs 2 >/dev/null 2>&1 || rc="$?"
  if [ "${rc}" != "${want_rc}" ]; then
    printf '%s\n' "FAIL: ${label} (rc ${rc}, want ${want_rc})"
    fail=$(( fail + 1 ))
    return
  fi
  printf '%s\n' "PASS: ${label}"
  pass=$(( pass + 1 ))
}

nl=$'\n'
tab=$'\t'

## A valid CASES under --jobs 2 reaches the orchestrator and exits 0 (prints the lane plan).
expect 'orchestrator accepts a valid CASES'              '0' "CASES=escape"
## The false green the fix closes: an empty/whitespace-only CASES must be REJECTED on the
## orchestrator path (pre-fix it exited 0 having captured nothing).
expect 'orchestrator rejects a whitespace-only CASES'    '2' "CASES= "
## A newline is rejected (the re-capture net's read -ra would truncate at it).
expect 'orchestrator rejects a newline in CASES'         '2' "CASES=escape${nl}../x"
## A tab is one non-member token (IFS=' '), not a silent split into two valid cases.
expect 'orchestrator rejects a tab-joined CASES'         '2' "CASES=escape${tab}contrast"
## A traversal / non-member token never reaches a child lane unchecked.
expect 'orchestrator rejects a traversal CASES token'    '2' "CASES=../../../x"
## TERMINALS is validated on the orchestrator path too: a whitespace-only override is rejected.
expect 'orchestrator rejects a whitespace-only TERMINALS' '2' "TERMINALS= "
## A valid TERMINALS subset is accepted.
expect 'orchestrator accepts a valid TERMINALS subset'   '0' "TERMINALS=xterm st"

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
  exit 1
fi
printf '%s\n' 'OK: the --jobs orchestrator validates TERMINALS/CASES before any lane, like the leaf'
