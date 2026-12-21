#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## safe-pgrep must accept '--ignore-case' / '-i' and pass it through to pgrep.
##
## A UUID is case-insensitive, but a `claude --resume <uuid>` cmdline carries whatever case the
## launcher ran (some fold to lowercase, some run the .env value raw), so a holder probe keyed on
## a lowercase id must still match an UPPER/mixed-case live cmdline. Folding the id inside the
## probe caller instead would BYPASS safe-pgrep's self/ancestry exclusion (the whole point of the
## wrapper); extending the wrapper keeps the safe path the default. Case-insensitivity is a pure
## passthrough to `pgrep --ignore-case`, applied BEFORE the PID-based ancestry exclusion.
##
## CANARY: spawns a throwaway marker with an UPPERCASE token in argv and asserts the LOWERCASE
## pattern matches it ONLY with --ignore-case/-i. FAILS on the pre-fix script (exit 2 'unknown
## option: --ignore-case'). The teeth assertion (no flag -> no match) proves the flag does the
## work, not an accidental match. No root, no network; the marker is reaped by PID at exit.

## style-ok: R-003

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
## The generic-name denylist assertions below require the guard ACTIVE, not overridden.
unset SAFE_PROC_ALLOW_GENERIC 2>/dev/null || true

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
## usr/share/dist-ai-registry-tests -> repo root is three levels up (installed: '/').
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
pgrep_bin="${repo}/usr/bin/safe-pgrep"
[ -f "${pgrep_bin}" ] || { printf '%s\n' "FATAL: required dist-ai file not found: ${pgrep_bin}" >&2; exit 1; }

proc_lib="${repo}/usr/share/dist-ai-tests-common/proc-lib.bash"
[ -r "${proc_lib}" ] || { printf '%s\n' "FATAL: required dist-ai file not found: ${proc_lib}" >&2; exit 1; }
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${proc_lib}"

failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; failures=$(( failures + 1 )); }

require_marker_ready() {
   proc_wait_cmdline "$1" && return 0
   printf '%s\n' "FAIL: setup inconclusive -- marker '$1' never became visible to pgrep within 30s (NOT a safe-pgrep defect)" >&2
   exit 1
}

## Throwaway marker: UNIQUE argv[0] with UPPERCASE LETTERS so case-folding is observable (digits
## alone would match either case). A background CHILD -- a sibling of the safe-pgrep invocation,
## never an ancestor -- so neither self-excluded nor ancestor-protected, and unique so the
## generic-name denylist does not refuse it.
marker="SAFEIC-ABCDEF-$$-${RANDOM}${RANDOM}"
pattern_lower="${marker,,}"
bash -c 'exec -a "$1" sleep 300' _ "${marker}" &
marker_pid=$!
cleanup() { kill "${marker_pid}" 2>/dev/null || true; }
trap cleanup EXIT

require_marker_ready "${marker}"

## run <tool> <args...> -> captures rc into RUN_RC and stdout+stderr into RUN_OUT (so a pre-fix
## 'unknown option' shows up in the asserted text).
RUN_RC=0
RUN_OUT=''
run() {
   RUN_RC=0
   RUN_OUT="$("$@" 2>&1)" || RUN_RC="$?"
}

## 1. --ignore-case: the LOWERCASE pattern matches the UPPERCASE marker (rc 0, exactly its pid).
run "${pgrep_bin}" --ignore-case -- "${pattern_lower}"
if [ "${RUN_RC}" -eq 0 ] && [ "${RUN_OUT}" = "${marker_pid}" ]; then
   pass "safe-pgrep --ignore-case matches an UPPER marker from a lower pattern (found ${marker_pid})"
else
   fail "safe-pgrep --ignore-case failed (rc=${RUN_RC}, out='${RUN_OUT}', expected '${marker_pid}')"
fi

## 2. TEETH: WITHOUT the flag the lower pattern does NOT match the upper marker (rc 1, no match).
## Proves the flag does the work -- not an accidental substring hit.
run "${pgrep_bin}" -- "${pattern_lower}"
if [ "${RUN_RC}" -eq 1 ] && [ -z "${RUN_OUT}" ]; then
   pass "safe-pgrep (no flag) is case-SENSITIVE: lower pattern misses the UPPER marker"
else
   fail "safe-pgrep without --ignore-case unexpectedly matched (rc=${RUN_RC}, out='${RUN_OUT}') -- the case test proves nothing"
fi

## 3. -i is identical to --ignore-case.
run "${pgrep_bin}" --ignore-case -- "${pattern_lower}"
long_out="${RUN_OUT}"
long_rc="${RUN_RC}"
run "${pgrep_bin}" -i -- "${pattern_lower}"
if [ "${RUN_RC}" -eq "${long_rc}" ] && [ "${RUN_OUT}" = "${long_out}" ]; then
   pass "safe-pgrep -i is identical to --ignore-case"
else
   fail "safe-pgrep -i differs from --ignore-case (-i: rc=${RUN_RC} out='${RUN_OUT}'; --ignore-case: rc=${long_rc} out='${long_out}')"
fi

## 4. --ignore-case combines with --count (the exact form the holder probe uses).
run "${pgrep_bin}" --count --ignore-case -- "${pattern_lower}"
if [ "${RUN_RC}" -eq 0 ] && [ "${RUN_OUT}" = '1' ]; then
   pass "safe-pgrep --count --ignore-case reports 1 (the holder-probe form)"
else
   fail "safe-pgrep --count --ignore-case failed (rc=${RUN_RC}, out='${RUN_OUT}', expected '1')"
fi

## 5. --ignore-case must NOT bypass the generic-name denylist: an UPPER spelling of a denylisted
## generic name (sleep) is refused (exit 2) exactly like the lowercase form. Else a case variant
## reopens the cross-session GUI-kill trap -- the guard is case-sensitive over lowercase keys, so it
## MUST fold when the match folds (triple-corroborated: claude/agy/grok). TEETH: the pre-fix code
## exits 0/1 (not refused) here.
run "${pgrep_bin}" --ignore-case -- 'SLEEP'
if [ "${RUN_RC}" -eq 2 ] && case "${RUN_OUT}" in *'refusing the generic process name'*) true ;; *) false ;; esac; then
   pass 'safe-pgrep --ignore-case still REFUSES an UPPER generic name (denylist folds with the match)'
else
   fail "safe-pgrep --ignore-case bypassed the generic-name denylist for 'SLEEP' (rc=${RUN_RC}, out='${RUN_OUT}') -- cross-session GUI-kill trap reopened"
fi

## 6. The same with a trailing space: safe_proc_is_generic trims whitespace, so a folded 'SLEEP '
## still resolves to the denylist key and is refused.
run "${pgrep_bin}" --ignore-case -- 'SLEEP '
if [ "${RUN_RC}" -eq 2 ] && case "${RUN_OUT}" in *'refusing the generic process name'*) true ;; *) false ;; esac; then
   pass 'safe-pgrep --ignore-case refuses a trailing-space UPPER generic name (fold + trim)'
else
   fail "safe-pgrep --ignore-case bypassed the denylist for 'SLEEP ' (rc=${RUN_RC}, out='${RUN_OUT}')"
fi

printf '%s\n' '' "$(( 6 - failures )) pass, ${failures} fail, 0 skip"
if [ "${failures}" -ne 0 ]; then
   exit 1
fi
printf '%s\n' 'OK: safe-pgrep accepts --ignore-case/-i, passes it through to pgrep, and folds the generic-name guard'
