#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling registry tests.

## Regression: casetimes_slowest (dist-ai-tests-common/casetimes-lib.bash) rolls up the
## per-case timing sinks dist-ai-tests-all harvests at the end of a run. It must sort
## slowest-first across ALL suites' sinks, convert microseconds to ms, label each row
## '<suite> :: <case>', cap at the limit, and emit NOTHING when no sink exists. This is
## the only unit coverage of the roll-up -- the orchestrator that calls it is not
## source-able.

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
lib="${repo}/usr/share/dist-ai-tests-common/casetimes-lib.bash"
[ -r "${lib}" ] || { printf '%s\n' "FATAL: casetimes-lib.bash not found: ${lib}" >&2; exit 1; }
# shellcheck source=../dist-ai-tests-common/casetimes-lib.bash
. "${lib}"
if ! declare -F casetimes_slowest >/dev/null; then
   printf '%s\n' "FATAL: sourcing casetimes-lib.bash did not define casetimes_slowest" >&2
   exit 1
fi

failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; failures=$(( failures + 1 )); }

tab=$'\t'
work="$( mktemp --directory )"
cleanup() { safe-rm --recursive --force -- "${work}" || true; }
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi
trap cleanup EXIT

## Two suites' sinks, deliberately interleaved us values so the merge must sort ACROSS
## files, not just within one.
printf '%s\n' "1500000${tab}case A" >"${work}/dist-ai-tests-all.alpha.casetimes"
printf '%s\n' "500000${tab}case B" >>"${work}/dist-ai-tests-all.alpha.casetimes"
printf '%s\n' "3000000${tab}case C" >"${work}/dist-ai-tests-all.beta.casetimes"
printf '%s\n' "250000${tab}case D" >>"${work}/dist-ai-tests-all.beta.casetimes"

## 1. Empty dir -> no output, exit 0.
empty="$( mktemp --directory )"
out="$( casetimes_slowest "${empty}" 20 )"
safe-rm --recursive --force -- "${empty}" || true
if [ -z "${out}" ]; then
   pass "no .casetimes sink -> empty output"
else
   fail "expected empty output for a sink-less dir, got: '${out}'"
fi

## 2. Slowest-first ACROSS suites: case C (3000ms, beta) must be the first row.
mapfile -t rows < <( casetimes_slowest "${work}" 20 )
if [ "${#rows[@]}" -eq 4 ]; then
   pass "all 4 cases rolled up"
else
   fail "expected 4 rows, got ${#rows[@]}: ${rows[*]-}"
fi
case "${rows[0]-}" in
   *3000ms*'beta :: case C'*)
      pass "slowest row first (3000ms beta :: case C)"
      ;;
   *)
      fail "top row is not the slowest: '${rows[0]-}'"
      ;;
esac
case "${rows[3]-}" in
   *250ms*'beta :: case D'*)
      pass "fastest row last (250ms beta :: case D)"
      ;;
   *)
      fail "bottom row is not the fastest: '${rows[3]-}'"
      ;;
esac

## 3. us->ms is integer division by 1000 (1500000us -> 1500ms).
case "${rows[1]-}" in
   *1500ms*'alpha :: case A'*)
      pass "microseconds converted to ms (1500000us -> 1500ms)"
      ;;
   *)
      fail "ms conversion wrong: '${rows[1]-}'"
      ;;
esac

## 4. The limit caps the rows (top 2 only).
mapfile -t capped < <( casetimes_slowest "${work}" 2 )
if [ "${#capped[@]}" -eq 2 ] \
   && [[ "${capped[0]-}" == *'beta :: case C'* ]] \
   && [[ "${capped[1]-}" == *'alpha :: case A'* ]]; then
   pass "limit caps to the 2 slowest"
else
   fail "limit 2 did not cap correctly: ${capped[*]-}"
fi

## 5. A truncated '\t<label>' row (empty us) is skipped CLEANLY. CANARY: TAB is
## IFS-whitespace, so 'read' folds the leading tab and reads the label into us; a
## plain '-n' emptiness check (the pre-fix code) then lets 'junk' reach '$(( ))' and
## trips the caller's nounset -- stderr gets 'junk: unbound variable', and under the
## orchestrator's errexit that aborts the roll-up. The numeric guard skips it silently.
printf '%s\n' "${tab}junk" >>"${work}/dist-ai-tests-all.alpha.casetimes"
err5="${work}/err5"
mapfile -t rows2 < <( casetimes_slowest "${work}" 20 2>"${err5}" )
if [ "${#rows2[@]}" -eq 4 ] && [ ! -s "${err5}" ]; then
   pass "truncated (non-numeric key) row skipped cleanly: 4 rows, no stderr"
else
   fail "truncated row not handled: ${#rows2[@]} rows, stderr='$(cat -- "${err5}")'"
fi

printf '%s\n' ""
if [ "${failures}" -eq 0 ]; then
   printf '%s\n' "casetimes-lib-test: all checks passed"
else
   printf '%s\n' "casetimes-lib-test: ${failures} check(s) failed" >&2
fi
[ "${failures}" -eq 0 ]
