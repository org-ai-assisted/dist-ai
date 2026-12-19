#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling registry tests.

## Regression: the shared suite harness (dist-ai-tests-common/harness.bash) must count
## pass/fail, emit the standard PASS:/FAIL: lines + summary + exit code, and record
## per-case wall-clock to DAI_CASE_TIMES ONLY when that var is set (a pure no-op
## otherwise, so a standalone/production run writes nothing). The harness is driven in
## isolated SUBSHELLS so its pass()/fail()/counter globals never collide with this
## test's own.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
## usr/share/dist-ai-registry-tests -> repo root is three levels up (installed: '/').
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
harness="${repo}/usr/share/dist-ai-tests-common/harness.bash"
[ -r "${harness}" ] || { printf '%s\n' "FATAL: harness.bash not found: ${harness}" >&2; exit 1; }

failures=0
ok() { printf '%s\n' "PASS: $*"; }
no() { printf '%s\n' "FAIL: $*" >&2; failures=$(( failures + 1 )); }

work="$( mktemp --directory )"
cleanup() { safe-rm --recursive --force -- "${work}" || true; }
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi
trap cleanup EXIT

## 1. Counters + summary + rc, with timing ON. 2 pass, 1 fail.
ct1="${work}/ct1"
out1="$( {
   export DAI_CASE_TIMES="${ct1}"
   # shellcheck disable=SC1090
   source "${harness}"
   pass "alpha"
   fail "beta"
   pass "gamma"
   harness_summary
   printf '%s\n' "RC=$( harness_rc )"
} 2>&1 )"
if [[ "${out1}" == *"PASS: alpha"* ]] \
   && [[ "${out1}" == *"FAIL: beta"* ]] \
   && [[ "${out1}" == *"PASS: gamma"* ]]; then
   ok "pass/fail emit the standard lines"
else
   no "missing PASS:/FAIL: lines: '${out1}'"
fi
if [[ "${out1}" == *"2 passed, 1 failed"* ]]; then
   ok "summary counts 2 passed, 1 failed"
else
   no "wrong summary: '${out1}'"
fi
if [[ "${out1}" == *"RC=1"* ]]; then
   ok "harness_rc is 1 when a case failed"
else
   no "harness_rc not 1 on failure: '${out1}'"
fi

## 2. DAI_CASE_TIMES got one '<us>\t<label>' row per verdict, in order, us numeric.
if [ -r "${ct1}" ]; then
   mapfile -t ct_labels < <( cut -f2 -- "${ct1}" )
   mapfile -t ct_us < <( cut -f1 -- "${ct1}" )
   if [ "${#ct_labels[@]}" -eq 3 ] \
      && [ "${ct_labels[0]-}" = 'alpha' ] \
      && [ "${ct_labels[1]-}" = 'beta' ] \
      && [ "${ct_labels[2]-}" = 'gamma' ]; then
      ok "timing sink has one labelled row per verdict, in order"
   else
      no "timing sink rows wrong: ${ct_labels[*]-}"
   fi
   us_ok=1
   for u in "${ct_us[@]-}"; do
      case "${u}" in
         ''|*[!0-9]*)
            us_ok=0
            ;;
      esac
   done
   if [ "${us_ok}" -eq 1 ] && [ "${#ct_us[@]}" -eq 3 ]; then
      ok "timing sink us field is a plain integer"
   else
      no "timing sink us field not integer: ${ct_us[*]-}"
   fi
else
   no "DAI_CASE_TIMES sink not written when set"
fi

## 3. Timing OFF (DAI_CASE_TIMES unset): clean run, correct counts, and NO sink file is
## created anywhere we pointed it (the guard must not write).
ct_absent="${work}/should-not-exist"
out2="$( {
   unset DAI_CASE_TIMES 2>/dev/null || true
   # shellcheck disable=SC1090
   source "${harness}"
   pass "solo"
   harness_summary
   printf '%s\n' "RC=$( harness_rc )"
} 2>&1 )"
if [[ "${out2}" == *"1 passed, 0 failed"* ]] && [[ "${out2}" == *"RC=0"* ]]; then
   ok "timing unset -> clean run, 1 passed 0 failed, rc 0"
else
   no "timing-unset run wrong: '${out2}'"
fi
if [ ! -e "${ct_absent}" ]; then
   ok "timing unset -> no sink file written"
else
   no "a sink file appeared with timing unset"
fi

## 4. check_eq: equal -> pass, unequal -> fail and shows both values.
out3="$( {
   # shellcheck disable=SC1090
   source "${harness}"
   check_eq foo foo "eq-match"
   check_eq foo bar "eq-mismatch"
   harness_summary
   printf '%s\n' "RC=$( harness_rc )"
} 2>&1 )"
if [[ "${out3}" == *"PASS: eq-match"* ]] \
   && [[ "${out3}" == *"FAIL: eq-mismatch (expected 'bar', got 'foo')"* ]] \
   && [[ "${out3}" == *"1 passed, 1 failed"* ]] \
   && [[ "${out3}" == *"RC=1"* ]]; then
   ok "check_eq passes on equal, fails on unequal with both values shown"
else
   no "check_eq behaviour wrong: '${out3}'"
fi

printf '%s\n' ""
if [ "${failures}" -eq 0 ]; then
   printf '%s\n' "harness-lib-test: all checks passed"
else
   printf '%s\n' "harness-lib-test: ${failures} check(s) failed" >&2
fi
[ "${failures}" -eq 0 ]
