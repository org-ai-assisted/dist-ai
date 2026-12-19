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
   ## DAI_CASE_TIMES is deliberately scoped to this subshell (and the test-6 one); the
   ## pairing is what shellcheck flags, not a lost write.
   # shellcheck disable=SC2030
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

## 5. FAIL-CLOSED on an EMPTY run: a suite that recorded ZERO cases must NOT read green
## (repo no-silent-empty-pass policy). CANARY: the pre-fix harness_rc keyed on fail_count
## alone, so zero-pass/zero-fail returned 0.
out4="$( {
   unset DAI_CASE_TIMES 2>/dev/null || true
   # shellcheck disable=SC1090
   source "${harness}"
   harness_summary
   printf '%s\n' "RC=$( harness_rc )"
} 2>&1 )"
if [[ "${out4}" == *"0 passed, 0 failed"* ]] && [[ "${out4}" == *"RC=1"* ]]; then
   ok "zero-case run is fail-closed (rc 1)"
else
   no "empty run not fail-closed: '${out4}'"
fi

## 6. LABEL INJECTION: a verdict label carrying a newline/tab must not forge extra timing
## rows -- one verdict is exactly one sink record. CANARY: the pre-fix harness wrote the
## label raw, so a label with an embedded '<newline><digits><tab><name>' split into a second
## row the roll-up then reported as a case that never ran, with a fabricated huge duration.
ct6="${work}/ct6"
## Exercise all three record/display control chars: newline (record split), tab (field
## split), carriage return (terminal line rewrite).
label6=$'real\r999999999\tforged\nmore'
## Subshell (not a brace group) so the exported DAI_CASE_TIMES stays isolated from this test shell.
(
   # shellcheck disable=SC2031
   export DAI_CASE_TIMES="${ct6}"
   # shellcheck disable=SC1090
   source "${harness}"
   pass "${label6}"
) >/dev/null 2>&1
if [ -r "${ct6}" ]; then
   n6="$( wc -l <"${ct6}" )"
   us6="$( cut -f1 -- "${ct6}" )"
   body6="$( cat -- "${ct6}" )"
   case "${body6}" in
      *$'\r'*)
         cr6=1
         ;;
      *)
         cr6=0
         ;;
   esac
   if [ "${n6}" -eq 1 ] && [ "${us6}" != '999999999' ] && [ "${cr6}" -eq 0 ]; then
      ok "label newline/CR/tab folded -> one clean record, no forged row, no CR"
   else
      no "label injection produced ${n6} row(s), us='${us6}', cr=${cr6}"
   fi
else
   no "DAI_CASE_TIMES sink not written for the injection case"
fi

## 7. NO ENV INHERITANCE of the counters: a sourced harness starts its count at 0 regardless
## of an inherited pass_count/fail_count. This is the ROOT of the arithmetic-injection fix --
## once the env value is never read, '$(( pass_count + 1 ))' can never evaluate an attacker
## string. CANARY: the pre-fix 'pass_count="${pass_count:-0}"' inherited the values below, so
## the summary read '501 passed, 7 failed'.
out5="$(
   export pass_count=500 fail_count=7
   # shellcheck disable=SC1090
   source "${harness}"
   pass demo
   harness_summary
)"
if [[ "${out5}" == *"1 passed, 0 failed"* ]]; then
   ok "counters ignore the environment (start at 0, closing the arithmetic-injection vector)"
else
   no "counters inherited from the environment: '${out5}'"
fi

printf '%s\n' ""
if [ "${failures}" -eq 0 ]; then
   printf '%s\n' "harness-lib-test: all checks passed"
else
   printf '%s\n' "harness-lib-test: ${failures} check(s) failed" >&2
fi
[ "${failures}" -eq 0 ]
