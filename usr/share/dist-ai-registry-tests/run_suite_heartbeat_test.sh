#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling registry tests.

## dist-ai-tests-all's run_suite() runs each suite CAPTURED (stdout/stderr to a per-suite
## log) so the summary stays clean. A long suite would then emit nothing until it ends,
## indistinguishable from a wedged one, and emit()'s --progress file would stop growing
## (a durable-run stall detector reads that growth). run_suite runs the suite in the
## FOREGROUND (so Ctrl-C still reaches it) and a BACKGROUND heartbeat emits progress every
## DIST_AI_HEARTBEAT seconds, stopped by the main shell closing a FIFO (read -t EOF). This
## drives the REAL extracted run_suite with stubbed collaborators + fake suites and asserts:
##   - a slow suite emits a RUNNING banner AND >=1 ...running heartbeat;
##   - a fast suite emits the banner but NO heartbeat (so it pays no heartbeat latency);
##   - the suite's exit code is still captured (PASS on 0, FAIL on non-zero);
##   - DIST_AI_HEARTBEAT=0 is floored (no busy-loop flood);
##   - a long interval still stops promptly when the suite ends (the FIFO EOF channel).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
orch="${test_dir}/../../bin/dist-ai-tests-all"
if [ ! -r "${orch}" ]; then
   orch='/usr/bin/dist-ai-tests-all'
fi
if [ ! -r "${orch}" ]; then
   printf '%s\n' 'FATAL: run_suite_heartbeat_test: dist-ai-tests-all not found' >&2
   exit 1
fi

## Extract the real run_suite() -- from its header to the first column-0 '}'.
src="$(awk '
   /^run_suite\(\) \{/ { f = 1 }
   f { print }
   f && /^\}$/ { exit }
' "${orch}")"
if [ -z "${src}" ]; then
   printf '%s\n' 'FATAL: could not extract run_suite() from dist-ai-tests-all' >&2
   exit 1
fi
eval "${src}"

## run_suite calls heartbeat_interval() to floor the interval; extract + define it too
## (its own flooring logic is unit-tested in heartbeat_interval_test.sh).
src_hb="$(awk '
   /^heartbeat_interval\(\) \{/ { f = 1 }
   f { print }
   f && /^\}$/ { exit }
' "${orch}")"
if [ -z "${src_hb}" ]; then
   printf '%s\n' 'FATAL: could not extract heartbeat_interval() from dist-ai-tests-all' >&2
   exit 1
fi
eval "${src_hb}"

## Scratch + collaborator stubs. emit() records every line to a capture file (and echoes
## so a -x run still shows them); the others force the branches run_suite needs.
work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

mydir="${work}/suites"
log_dir="${work}/logs"
mkdir --parents -- "${mydir}" "${log_dir}"
capture="${work}/emit.log"

emit() { printf '%s\n' "$1" >> "${capture}"; }
effective_timeout() { printf '%s' "$2"; }   ## pass the budget through unchanged
skip_is_fatal() { return 1; }               ## never fatal -> no captured-log dump on skip
wire() { return 0; }                         ## always wired

## Consumed by the eval'd run_suite via dynamic scope; shellcheck cannot see that use,
## so its SC2034 "appears unused" is a false positive for each of these.
# shellcheck disable=SC2034
declare -A suite_elapsed_map
# shellcheck disable=SC2034
wire_env=()
# shellcheck disable=SC2034
wire_args=()
# shellcheck disable=SC2034
skip_count=0

## Make a fake suite entrypoint; "$@" is the body.
make_suite() {
   local name="$1"; shift
   printf '%s\n' '#!/bin/bash' "$@" > "${mydir}/${name}"
   chmod -- +x "${mydir}/${name}"
}

pass=0
fail=0
check() {
   local label got want
   label="$1"; got="$2"; want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')"
      fail=$((fail + 1))
   fi
}

## grep --count prints '0' AND exits 1 on no match; capture the count, map the exit to 0.
count_lines() { local c; c="$(grep --count -- "$1" "${capture}" 2>/dev/null)" || c=0; printf '%s' "${c}"; }

## --- slow suite: RUNNING banner + at least one heartbeat -----------------------------
make_suite slowsuite 'printf "%s\n" one; sleep 1; printf "%s\n" two; sleep 1; printf "%s\n" three'
printf '%s' "" > "${capture}"; pass_count=0; fail_count=0
DIST_AI_HEARTBEAT=1 run_suite slowsuite core 30
check "slow suite: one RUNNING banner"        "$(count_lines 'slowsuite.*RUNNING')" '1'
check "slow suite: at least one heartbeat"     "$([ "$(count_lines 'slowsuite.*\.\.\.running')" -ge 1 ] && printf '%s' yes || printf '%s' no)" 'yes'
check "slow suite: PASS verdict"               "$(count_lines 'slowsuite.*PASS')" '1'
check "slow suite: pass_count incremented"     "${pass_count}" '1'

## --- DIST_AI_HEARTBEAT=0 must NOT busy-loop (floored to the default) -------------------
## slowsuite is still in place from above. Unfloored, sleep 0 spins the subshell ->
## thousands of ...running lines in ~2s; floored, the 60s interval never fires in 2s.
printf '%s' "" > "${capture}"; pass_count=0; fail_count=0
DIST_AI_HEARTBEAT=0 run_suite slowsuite core 30
check "heartbeat=0: no busy-loop flood"        "$([ "$(count_lines 'slowsuite.*\.\.\.running')" -le 2 ] && printf '%s' yes || printf '%s' no)" 'yes'
check "heartbeat=0: suite still PASSes"        "$(count_lines 'slowsuite.*\[core\].*PASS')" '1'

## --- stop channel: a long interval must still return promptly (FIFO EOF stop) ---------
## slowsuite (~2s) with a 60s interval: the main shell closing the FIFO write end must
## EOF the heartbeat's read so run_suite returns in ~2s, not block ~60s waiting out the
## interval. Guards the EOF stop channel against a future regression.
printf '%s' "" > "${capture}"; pass_count=0; fail_count=0
prompt_t0="${SECONDS}"
DIST_AI_HEARTBEAT=60 run_suite slowsuite core 120
prompt_elapsed=$(( SECONDS - prompt_t0 ))
check "stop channel: 60s interval returns promptly on a 2s suite" "$([ "${prompt_elapsed}" -lt 20 ] && printf '%s' yes || printf '%s' no)" 'yes'
check "stop channel: no heartbeat within the 2s window"           "$(count_lines 'slowsuite.*\.\.\.running')" '0'

## --- fd leak: a suite's lingering child must not hold the heartbeat's stop FIFO -------
## A child that outlives the suite would inherit the FIFO write end (bash {var} fds are
## NOT close-on-exec) and keep the heartbeat's read from ever seeing EOF, so run_suite
## would hang until the child exits. leaksuite exits 0 immediately but leaves a 3s child;
## run_suite must still return in ~0s (the {hb_wfd}>&- close on the suite), not ~3s.
make_suite leaksuite 'sleep 3 & exit 0'
printf '%s' "" > "${capture}"; pass_count=0; fail_count=0
leak_t0="${SECONDS}"
DIST_AI_HEARTBEAT=60 run_suite leaksuite core 30
leak_elapsed=$(( SECONDS - leak_t0 ))
check "fd leak: a lingering suite child does not delay run_suite" "$([ "${leak_elapsed}" -lt 2 ] && printf '%s' yes || printf '%s' no)" 'yes'
check "fd leak: suite still PASSes"             "$(count_lines 'leaksuite.*\[core\].*PASS')" '1'

## --- fast suite: banner but NO heartbeat (proves no added latency) --------------------
make_suite fastsuite 'printf "%s\n" done; exit 0'
printf '%s' "" > "${capture}"; pass_count=0; fail_count=0
DIST_AI_HEARTBEAT=1 run_suite fastsuite core 30
check "fast suite: one RUNNING banner"         "$(count_lines 'fastsuite.*RUNNING')" '1'
check "fast suite: NO heartbeat emitted"       "$(count_lines 'fastsuite.*\.\.\.running')" '0'
check "fast suite: PASS verdict"               "$(count_lines 'fastsuite.*PASS')" '1'

## --- failing suite: backgrounding still captures a non-zero exit ----------------------
make_suite failsuite 'printf "%s\n" boom; exit 3'
printf '%s' "" > "${capture}"; pass_count=0; fail_count=0
DIST_AI_HEARTBEAT=1 run_suite failsuite core 30
## Match the verdict LINE (it carries the '[core]' category tag) -- not the
## captured-output dump header, which also contains the suite name + 'FAIL(3)'.
check "fail suite: FAIL(3) verdict"            "$(count_lines 'failsuite.*\[core\].*FAIL(3)')" '1'
check "fail suite: fail_count incremented"     "${fail_count}" '1'
check "fail suite: captured log echoed"        "$(count_lines '^boom$')" '1'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
