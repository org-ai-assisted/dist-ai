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
   # shellcheck disable=SC2030,SC2031  ## intentional per-subshell scoping; code varies with order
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

## 3. Timing OFF (DAI_CASE_TIMES unset): clean run, correct counts, and the guard writes
## NOTHING. Run with an EMPTY scratch dir as CWD so a regression that wrote to a derived or
## empty path (e.g. a bare '>>"${DAI_CASE_TIMES}"' with the var unset) would drop a file HERE;
## assert the dir stays empty. (The old check tested a path nothing was ever pointed at --
## vacuously true, so it could not fail.)
noct_dir="${work}/noct"
mkdir -- "${noct_dir}"
out2="$( {
   cd -- "${noct_dir}"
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
shopt -s nullglob dotglob
noct_files=( "${noct_dir}"/* )
shopt -u nullglob dotglob
if [ "${#noct_files[@]}" -eq 0 ]; then
   ok "timing unset -> harness wrote no sink file"
else
   no "timing unset but harness created: ${noct_files[*]}"
fi

## 4. check_eq: equal -> pass, unequal -> fail and shows both values.
out3="$( {
   ## Scope DAI_CASE_TIMES: unset so these synthetic check_eq verdicts never append to the
   ## orchestrator's inherited per-suite sink (which would surface them as phantom roll-up rows).
   unset DAI_CASE_TIMES 2>/dev/null || true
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

## 6. LABEL INJECTION: a verdict label carrying ANY control char must not forge an extra timing
## row OR rewrite the roll-up display -- one verdict is exactly one clean single-line record with
## a control-free label. CANARY: (a) a pre-fix harness folded only \n\r\t, so an embedded
## '<newline><digits><tab><name>' forged a second row AND an embedded ESC/CSI (\e[2K\e[1G) survived;
## (b) folding only [[:cntrl:]] under the C locale still let a VALID-UTF-8 C1 CSI (0xC2 0x9B == U+009B)
## survive (it is two non-cntrl bytes to a byte-wise match) to clear + reposition the roll-up line.
ct6="${work}/ct6"
## Exercise record split (newline), field split (tab), line rewrite (CR), ESC-CSI (\e[2K clear-line,
## \e[1G column-1), AND the C1-introducer CSI as its UTF-8 encoding (0xC2 0x9B 2K / 0xC2 0x9B 1G).
label6=$'real\e[2K\e[1G\xc2\x9b2K\xc2\x9b1G\r999999999\tforged\nmore'
## Subshell (not a brace group) so the exported DAI_CASE_TIMES stays isolated from this test shell.
(
   # shellcheck disable=SC2030,SC2031  ## intentional per-subshell scoping; code varies with order
   export DAI_CASE_TIMES="${ct6}"
   # shellcheck disable=SC1090
   source "${harness}"
   pass "${label6}"
) >/dev/null 2>&1
if [ -r "${ct6}" ]; then
   n6="$( wc -l <"${ct6}" )"
   us6="$( cut -f1 -- "${ct6}" )"
   ## The label field (col 2) must carry NO control char -- a surviving CR/ESC/etc is a display-
   ## forgery vector. Check the FIELD, not the whole record (its \t separator + trailing \n are
   ## legitimate control bytes of the sink schema).
   lbl6="$( cut -f2 -- "${ct6}" )"
   case "${lbl6}" in
      *[[:cntrl:]]*)
         ctl6=1
         ;;
      *)
         ctl6=0
         ;;
   esac
   ## A VALID-UTF-8 C1 control (0xC2 0x9B == U+009B CSI) is TWO non-cntrl bytes to the byte-wise
   ## C-locale [[:cntrl:]] above, so ctl6 cannot see it -- a C1-honouring terminal still renders it as
   ## CSI. Guard the field against the whole UTF-8-encoded C1 block (0xC2 0x80..0xC2 0x9F) directly.
   case "${lbl6}" in
      *$'\xc2'[$'\x80'-$'\x9f']*)
         c1b6=1
         ;;
      *)
         c1b6=0
         ;;
   esac
   ## Field count MUST be exactly 2 ('<us>\t<label>'). A surviving TAB in the label splits off a 3rd
   ## field -- which the control-char check on field 2 ALONE cannot see (the tab becomes the field
   ## SEPARATOR, not a byte inside field 2). This guards the tab-fold specifically.
   ## Field count via a pure-bash tab tally -- no awk, so no operand-vs-assignment footgun (awk reads
   ## an operand whose pre-'=' prefix is an identifier, e.g. a relative TMPDIR='a=b' path, as a
   ## variable assignment and silently reads stdin) and no subshell: read the first record raw, delete
   ## every non-tab byte, the remainder's length is the tab count. Exactly ONE tab == the 2-field
   ## '<us>\t<label>' schema; a surviving label tab adds a field. Counts ADJACENT tabs too, unlike
   ## 'IFS=$'\t' read -ra' (tab is IFS-whitespace there, so a run of tabs collapses to one separator).
   IFS= read -r rec6 < "${ct6}" || true
   only_tabs6="${rec6//[!$'\t']/}"
   nf6=$(( ${#only_tabs6} + 1 ))
   if [ "${n6}" -eq 1 ] && [ "${nf6}" -eq 2 ] && [ "${us6}" != '999999999' ] \
      && [ "${ctl6}" -eq 0 ] && [ "${c1b6}" -eq 0 ]; then
      ok "label control chars (newline/tab/CR/ESC-CSI/UTF-8-C1-CSI) folded -> one clean 2-field record, no forged row or display"
   else
      no "label injection produced ${n6} row(s), ${nf6} field(s), us='${us6}', ctl=${ctl6}, c1=${c1b6}"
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
   ## Scope DAI_CASE_TIMES: unset so this synthetic 'demo' verdict never appends to the
   ## orchestrator's inherited per-suite sink.
   unset DAI_CASE_TIMES 2>/dev/null || true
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

## 8. BEST-EFFORT WRITE: an unwritable DAI_CASE_TIMES stays a SILENT no-op -- the suite runs
## clean AND nothing reaches stderr. Timing is instrumentation; a misconfigured/unwritable sink
## must not emit a write error per verdict (it would repeat once per case into the suite log).
## A DIRECTORY sink makes '>>' fail for every uid (root too), so the check is not root-exempt.
## CANARY: the pre-fix unguarded redirect wrote one 'Is a directory' line per verdict to stderr
## (the suite did not abort -- pass()'s trailing assignment already returned 0 -- so the defect
## is the noise, which the '2>/dev/null || true' guard also makes an explicit best-effort no-op).
ct_dir="${work}/sink-is-a-dir"
mkdir -- "${ct_dir}"
err8="${work}/err8"
out6="$( {
   set -o errexit
   # shellcheck disable=SC2030,SC2031  ## intentional per-subshell scoping; code varies with order
   export DAI_CASE_TIMES="${ct_dir}"
   # shellcheck disable=SC1090
   source "${harness}"
   pass "best-effort"
   harness_summary
   printf '%s\n' "RC=$( harness_rc )"
} 2>"${err8}" )" || true
if [[ "${out6}" == *"1 passed, 0 failed"* ]] && [[ "${out6}" == *"RC=0"* ]] && [ ! -s "${err8}" ]; then
   ok "unwritable DAI_CASE_TIMES stays a silent best-effort no-op (suite clean, no stderr)"
else
   no "unwritable sink not handled cleanly: out='${out6}' err='$( cat -- "${err8}" 2>/dev/null )'"
fi

printf '%s\n' ""
if [ "${failures}" -eq 0 ]; then
   printf '%s\n' "harness-lib-test: all checks passed"
else
   printf '%s\n' "harness-lib-test: ${failures} check(s) failed" >&2
fi
[ "${failures}" -eq 0 ]
