#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dm-check-unicode's Unicode allow-list mechanism. Sources
## the REAL (source-able) gate and drives its check_unicode() directly, with the
## Unicode wrapper replaced by a stub that emits canned bare filenames -- so the
## test exercises the ACTUAL allow-list filter, not a reimplementation.
##
## Guards:
##   1. the allow-list is non-empty (an emptied list = blanket pass).
##   2. an EXACT allow-listed path is excluded, a non-allow-listed path survives.
##   3. a sibling path that merely CONTAINS an allow-listed path (e.g.
##      '<allow-listed>.bak') is NOT dropped -- the substring-match Trojan-Source
##      bypass. check_unicode uses --fixed-strings --line-regexp (whole-line exact),
##      so the sibling survives; the pre-fix unanchored ERE dropped it.
##   4. the scan FAILS CLOSED: a wrapper error (exit >1) must not read as "clean".

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
   dm_checkout="${HOME}/derivative-maker"
fi
## Standalone dmf component checkout wins (DEVELOPER_META_FILES_DIR); else the
## derivative-maker submodule path.
dmf_dir="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}"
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

## Source the REAL gate (was_executed guard keeps the scan from running).
# shellcheck disable=SC1090  # subject path resolved at runtime from DEVELOPER_META_FILES_DIR
source "${script}"

if [ "$(type -t check_unicode)" = 'function' ]; then
   pass "check_unicode() sourced from dm-check-unicode"
else
   fail "check_unicode() not defined after sourcing -- the Unicode check is not a source-able function"
fi

## Densely re-index the sourced allow-list (shellcheck cannot see a symbol defined
## by a dynamically-resolved source), so later refs use 'dense', not whitelist_list.
# shellcheck disable=SC2154  # whitelist_list is defined by the sourced dm-check-unicode
dense=("${whitelist_list[@]}")

## Structural: the allow-list is NOT empty. An emptied list would turn the Unicode
## check into a blanket pass. WHICH paths are allow-listed is dm-check-unicode's
## call; the behavioral checks below track the LIVE list.
if [ "${#dense[@]}" -ge 1 ]; then
   pass "whitelist_list is non-empty (${#dense[@]} entries)"
else
   fail "whitelist_list is empty -- the Unicode allow-list would blanket-pass"
fi

## Stub the Unicode wrapper: emit STUB_UNICODE_OUTPUT (bare filenames, as the real
## grep -l wrapper does) and return STUB_UNICODE_RC. check_unicode runs the wrapper as
## '"${run_via_helper_scripts}" grep-find-unicode-wrapper ...', so the stub overrides
## run_via_helper_scripts and ignores its first arg (the subcommand name). It records
## each call in a marker file: check_unicode captures the wrapper in a $(...) subshell,
## so a variable set here would not survive to the parent -- a file does.
stub_marker="$(mktemp --suffix=.unicode-stub-marker)"
# shellcheck disable=SC2317  # invoked via the EXIT trap, not inline
cleanup() { safe-rm --force -- "${stub_marker}"; }
trap cleanup EXIT
stub_wrapper() {
   printf '%s\n' x >> "${stub_marker}"
   ## check_unicode first PROBES the wrapper with 'true' (a bootstrap preflight);
   ## that must succeed here so the cases below exercise the real grep branch, not
   ## the preflight. Only the 'grep-find-unicode-wrapper' call is canned.
   if [ "$1" = 'stcat' ]; then
      cat
      return
   fi
   if [ "$1" = 'true' ]; then
      return 0
   fi
   if [ -n "${STUB_UNICODE_OUTPUT:-}" ]; then
      printf '%s\n' "${STUB_UNICODE_OUTPUT}"
   fi
   return "${STUB_UNICODE_RC:-0}"
}
## Override the LIVE seam check_unicode resolves the wrapper through (global dynamic scope).
# shellcheck disable=SC2034  # read by check_unicode() in the sourced subject
run_via_helper_scripts='stub_wrapper'

## Seam probe: prove the stub is the command check_unicode actually runs, before any
## allow-list verdict is trusted. A later rename of run_via_helper_scripts would leave
## the stub inert and the real wrapper running against cwd -- mis-reported as a "bypass".
STUB_UNICODE_OUTPUT='./seam-probe-canary'
export STUB_UNICODE_OUTPUT STUB_UNICODE_RC='0'
check_unicode >/dev/null 2>&1 || true
if [ -s "${stub_marker}" ]; then
   pass "wrapper stub invoked via run_via_helper_scripts (override seam intact)"
else
   fail "wrapper stub NEVER invoked -- check_unicode's wrapper seam was renamed; update the stub"
fi

entry="${dense[0]}"
not_whitelisted='./not-whitelisted/unicode-check-canary'
sibling="${entry}.bak"

## BYPASS REGRESSION (finding #5): a non-allow-listed hit AND a sibling that only
## CONTAINS an allow-listed path must both SURVIVE; the exact entry must not.
export STUB_UNICODE_RC='0'
STUB_UNICODE_OUTPUT="$(printf '%s\n' "${entry}" "${not_whitelisted}" "${sibling}")"
export STUB_UNICODE_OUTPUT
rc=0
out="$( check_unicode 2>&1 )" || rc=$?

if [ "${rc}" -ne 0 ]; then
   pass "non-allow-listed Unicode hits make check_unicode fail (exit ${rc})"
else
   fail "check_unicode passed despite non-allow-listed hits -- allow-list over-matches"
fi
if grep --quiet --fixed-strings -- "${not_whitelisted}" <<< "${out}"; then
   pass "a non-allow-listed hit survives the filter"
else
   fail "a non-allow-listed hit was filtered out -- allow-list is blanket/over-broad"
fi
if grep --quiet --fixed-strings -- "${sibling}" <<< "${out}"; then
   pass "a sibling that merely contains an allow-listed path survives (no substring bypass)"
else
   fail "sibling '${sibling}' was dropped -- substring-match Trojan-Source bypass"
fi
if grep --quiet --line-regexp --fixed-strings -- "${entry}" <<< "${out}"; then
   fail "the exact allow-listed entry was NOT excluded by the whitelist"
else
   pass "the exact allow-listed entry is excluded by the whitelist"
fi

## CLEAN: output containing ONLY allow-listed exact paths is OK (exit 0).
STUB_UNICODE_OUTPUT="${entry}"
export STUB_UNICODE_OUTPUT STUB_UNICODE_RC='0'
rc=0
check_unicode >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ]; then
   pass "output with only allow-listed paths is clean (exit 0)"
else
   fail "an all-allow-listed scan wrongly failed (exit ${rc})"
fi

## FAIL CLOSED (finding #4): a wrapper scan error (exit >1) must NOT read as clean.
STUB_UNICODE_OUTPUT=''
export STUB_UNICODE_OUTPUT STUB_UNICODE_RC='2'
rc=0
check_unicode >/dev/null 2>&1 || rc=$?
if [ "${rc}" -ne 0 ]; then
   pass "a Unicode scan error fails closed (exit ${rc}, not a false clean)"
else
   fail "a Unicode scan error (wrapper exit 2) read as clean -- fail-open gate"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: dm-check-unicode Unicode allow-list mechanism."
