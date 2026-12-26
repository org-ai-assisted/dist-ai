#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dm-check-unicode's run-via-helper-scripts BOOTSTRAP
## PREFLIGHT. Sources the real (source-able) gate and drives check_unicode() with
## the wrapper seam replaced by a stub.
##
## Hazard: grep's exit-code contract is 0 == match, 1 == no match, >1 == error,
## and run-via-helper-scripts FORWARDS the tool's exit code. A wrapper/bootstrap
## failure that itself exits 1 would be read as grep's "no match" and the scan
## would PASS with empty output (fail-open). check_unicode now PROBES the wrapper
## with 'true' first and fails closed with a distinct code (69, EX_UNAVAILABLE).
##
## Guards:
##   1. a wrapper that exits 1 (bootstrap failure) makes check_unicode return 69,
##      NOT 0. Pre-fix: the exit 1 was read as "no match" -> a false clean pass.
##   2. a healthy wrapper (preflight ok) + a genuine grep no-match still returns 0
##      -- the fix fails closed ONLY on a broken wrapper, not on a clean scan.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Standalone dmf component checkout wins (DEVELOPER_META_FILES_DIR), else the
## derivative-maker submodule path. Reference ${HOME} ONLY when neither override
## is set -- expanding it unconditionally aborts under 'nounset' in a HOME-less
## environment, even when an override would have won.
if [ -n "${DEVELOPER_META_FILES_DIR:-}" ]; then
  dmf_dir="${DEVELOPER_META_FILES_DIR}"
elif [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dmf_dir="${DERIVATIVE_MAKER_DIR}/packages/kicksecure/developer-meta-files"
else
  dmf_dir="${HOME}/derivative-maker/packages/kicksecure/developer-meta-files"
fi
script="${dmf_dir}/usr/bin/dm-check-unicode"
if [ ! -r "${script}" ]; then
  printf '%s\n' "FATAL: dm-check-unicode not found at '${script}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

## Sourcing the gate sources helper-scripts' check_runtime.bsh (the was_executed
## provider) via HELPER_SCRIPTS_PATH. Prefer a wired value; else the submodule
## sibling of developer-meta-files. Its absence is an ENVIRONMENT bug -> FATAL.
if [ -z "${HELPER_SCRIPTS_PATH:-}" ]; then
  HELPER_SCRIPTS_PATH="$(cd -- "${dmf_dir}/.." && pwd)/helper-scripts"
fi
export HELPER_SCRIPTS_PATH
check_runtime="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${check_runtime}" ]; then
  printf '%s\n' "FATAL: check_runtime.bsh not readable at '${check_runtime}' (set HELPER_SCRIPTS_PATH)." >&2
  exit 1
fi

pass() {
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  printf '%s\n' "FAIL: $*" >&2
  test_failures=$((test_failures + 1))
}

## Source the REAL gate (the was_executed guard keeps the scan from auto-running).
# shellcheck disable=SC1090  # subject path resolved at runtime from the wired checkout
source "${script}"

if [ "$(type -t check_unicode)" = 'function' ]; then
  pass "check_unicode() sourced from dm-check-unicode"
else
  fail "check_unicode() not defined after sourcing -- not a source-able function"
fi

## Stub the wrapper seam. check_unicode invokes it twice: first '<wrapper> true'
## (the bootstrap preflight), then '<wrapper> grep-find-unicode-wrapper ...' (the
## scan). PREFLIGHT_RC governs the probe; SCAN_RC / SCAN_OUTPUT the scan.
stub_wrapper() {
  if [ "$1" = 'stcat' ]; then
    cat
    return
  fi
  if [ "$1" = 'true' ]; then
    return "${PREFLIGHT_RC:-0}"
  fi
  if [ -n "${SCAN_OUTPUT:-}" ]; then
    printf '%s\n' "${SCAN_OUTPUT}"
  fi
  return "${SCAN_RC:-1}"
}
## Override the LIVE seam check_unicode resolves the wrapper through (dynamic scope).
# shellcheck disable=SC2034  # read by check_unicode() in the sourced subject
run_via_helper_scripts='stub_wrapper'

## 1. A wrapper that FAILS to bootstrap (exits 1, as run-via-helper-scripts does
## before it can run the tool) must fail CLOSED with the distinct code 69 -- not be
## read as grep's "no match" (exit 1) and pass clean.
export PREFLIGHT_RC='1' SCAN_RC='1' SCAN_OUTPUT=''
rc=0
check_unicode >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 69 ]; then
  pass "a wrapper bootstrap failure (exit 1) fails closed with EX_UNAVAILABLE (69)"
else
  fail "wrapper bootstrap failure read as rc ${rc}, not 69 -- fail-open (pre-fix: 0, a false clean)"
fi

## 2. A HEALTHY wrapper (preflight ok) with a genuine grep no-match (exit 1, no
## output) still passes clean -- the preflight fails closed only on a broken
## wrapper, never on a legitimate empty scan.
export PREFLIGHT_RC='0' SCAN_RC='1' SCAN_OUTPUT=''
rc=0
check_unicode >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ]; then
  pass "a healthy wrapper with a genuine no-match still passes clean (exit 0)"
else
  fail "a clean scan wrongly failed (exit ${rc}) -- preflight over-fails"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-check-unicode run-via-helper-scripts bootstrap preflight."
