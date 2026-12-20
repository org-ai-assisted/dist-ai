#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced library; a top-level strict-mode block would leak
## 'set -o errexit'/'nounset' into the sourcing suite shell.
## style-ok: R-003  -- 3-space indent to match the dist-ai-tests-common siblings.

## Canonical pass/fail/counter harness for dist-ai suites, replacing the per-suite
## copy-pasted trio. Source it from a suite:
##
##    source "${DIST_AI_TESTS_COMMON:-/usr/share/dist-ai-tests-common}/harness.bash"
##    ... ; pass "case description"   ## or: fail "case description"
##    harness_summary; exit "$( harness_rc )"
##
## PER-CASE TIMING (default-on, zero per-suite boilerplate): every pass/fail records the
## wall-clock since the previous verdict, so individual slow cases surface without any
## per-case wrapper for an author to remember. The aggregator (dist-ai-tests-all) points
## DAI_CASE_TIMES at a per-suite file and rolls the files up into a "slowest cases" table;
## when DAI_CASE_TIMES is unset (a standalone / production run) timing is a pure no-op.
##
## Clock: $EPOCHREALTIME (bash-5 builtin, microsecond, in-process -- no fork, unlike
## 'date +%s.%N' which would fork once per case and defeat "lightweight"). Delta is
## integer microseconds via digit-only extraction (radix char dropped), so it is correct
## regardless of locale and needs no float arithmetic.
##
## ATTRIBUTION CAVEAT: the recorded time is the wall-clock from the PREVIOUS verdict to
## this one, i.e. it includes any setup run between the two assertions (and the first case
## includes suite setup since source). It is an offender-finder, not a profiler -- good for
## spotting a case that costs seconds, not for apportioning sub-steps.

## Counters start LITERALLY at zero, never from the environment: a sourced suite must begin
## its own count, and reading an inherited value would feed '$(( pass_count + 1 ))' an
## attacker-controlled arithmetic string (code execution via 'pass_count=BASH_VERSINFO[$(cmd)]').
pass_count=0
fail_count=0
## TAB separating the two fields the sink writes; casetimes-lib.bash splits on it.
_harness_tab=$'\t'

## Microseconds-since-epoch as a plain integer: strip the locale radix char from
## $EPOCHREALTIME ("S.uuuuuu" -> "Suuuuuu"). 64-bit safe.
_harness_now_us() {
   local raw="${EPOCHREALTIME}"
   printf '%s' "${raw//[!0-9]/}"
}

## Marks the start of the next case's timing window. Called on source and after each verdict.
_harness_last_us="$( _harness_now_us )"

## Record this verdict's elapsed microseconds against DAI_CASE_TIMES, then reset the window.
## No-op (but still resets the window) when DAI_CASE_TIMES is unset.
_harness_time_case() {
   local now_us dur_us safe_label
   now_us="$( _harness_now_us )"
   if [ -n "${DAI_CASE_TIMES:-}" ]; then
      dur_us=$(( now_us - _harness_last_us ))
      ## A negative delta cannot occur from a monotonic-enough wall clock here; clamp
      ## defensively so a one-off clock step never emits a garbage sort key.
      [ "${dur_us}" -ge 0 ] || dur_us=0
      ## The sink is a 2-field '<us>\t<label>\n' schema; fold EVERY control char in the label to a
      ## space so one verdict is always exactly one clean single-line record AND no label can forge
      ## the roll-up DISPLAY: newline splits the record, tab splits the field, a carriage return
      ## rewrites the line, and CSI (ESC [ ..., or the C1 introducer U+009B, e.g. \e[2K \e[1G) clears +
      ## repositions it -- all making a case that never ran appear. The label is a check_eq comparison
      ## value, so it can carry control bytes straight from the DATA under test -- why this is cleaned.
      safe_label="${1:-}"
      ## (1) C0 + DEL. Under the harness's C locale [[:cntrl:]] matches by BYTE, covering only
      ## 0x00-0x1F + 0x7F -- NOT C1, so a VALID-UTF-8 C1 control survives as its two bytes.
      safe_label="${safe_label//[[:cntrl:]]/ }"
      ## (2) The UTF-8-encoded C1 block U+0080..U+009F == 0xC2 0x80..0xC2 0x9F (incl. U+009B CSI): a
      ## C1-honouring UTF-8 terminal decodes 0xC2 0x9B as CSI and renders an \e[2K/\e[1G-equivalent
      ## erase+reposition -- the same forgery (1) misses under C. 0xC2 is only ever the 2-byte lead for
      ## U+0080..U+00BF (never a UTF-8 continuation byte) and no printable encodes as 0xC2 0x8X/0x9X, so
      ## this folds exactly the C1 block and cannot corrupt other characters -- unlike folding raw
      ## 0x80-0x9F, which ARE UTF-8 continuation bytes. Under a UTF-8 locale (1) already caught it and
      ## this is a harmless no-op.
      safe_label="${safe_label//$'\xc2'[$'\x80'-$'\x9f']/ }"
      ## Best-effort: timing is instrumentation (a pure no-op when unset), so an unwritable or
      ## relative-after-a-cd DAI_CASE_TIMES stays a no-op rather than noise. Silence the write
      ## error (it would otherwise repeat once per verdict into the suite log) and '|| true' so
      ## a failed redirect can never surface -- explicit best-effort, not relying on pass()'s
      ## trailing assignment to accidentally mask the failure under a suite's errexit.
      ## '2>/dev/null' MUST precede the '>>' so it catches BASH's own redirection-setup error
      ## (e.g. 'Is a directory'): redirections apply left-to-right, and a failing one aborts the
      ## rest, so a trailing '2>/dev/null' would never take effect.
      printf '%s\n' "${dur_us}${_harness_tab}${safe_label}" 2>/dev/null >>"${DAI_CASE_TIMES}" || true
   fi
   _harness_last_us="${now_us}"
}

pass() {
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' "PASS: ${1:-}"
   _harness_time_case "${1:-}"
}

fail() {
   fail_count=$(( fail_count + 1 ))
   printf '%s\n' "FAIL: ${1:-}" >&2
   _harness_time_case "${1:-}"
}

## check_eq ACTUAL EXPECTED DESC: pass when ACTUAL == EXPECTED (string), else fail and show both.
check_eq() {
   if [ "${1:-}" = "${2:-}" ]; then
      pass "${3:-}"
   else
      fail "${3:-} (expected '${2:-}', got '${1:-}')"
   fi
}

## Print the standard summary line.
harness_summary() {
   printf '%s\n' "---- ${pass_count} passed, ${fail_count} failed ----"
}

## Exit code for a suite: 0 ONLY when at least one case ran and none failed. A run that
## recorded ZERO cases is fail-closed (rc 1) per the repo's no-silent-empty-pass policy --
## a suite that asserted nothing must never read green.
harness_rc() {
   if [ "${fail_count}" -eq 0 ] && [ "${pass_count}" -gt 0 ]; then
      printf '%s' 0
   else
      printf '%s' 1
   fi
}
