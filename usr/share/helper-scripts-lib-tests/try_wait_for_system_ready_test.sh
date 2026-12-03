#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Contract test for helper-scripts try-wait-for-system-ready.
##
## The subject re-probes 'leaprun system-ready-check' and must:
##  - return 0 as soon as a whole output LINE is 'running' or 'degraded' --
##    matching the STDOUT state regardless of leaprun's exit code (real
##    'systemctl is-system-running' exits non-zero for 'degraded'), and
##    tolerating a stderr warning line that system-ready-check merges into the
##    output ahead of the state;
##  - re-probe every iteration, so a system that becomes ready on a later probe
##    is still detected;
##  - NOT accept any other state ('starting', 'offline', ...) or empty output;
##  - be bounded by ELAPSED WALL-CLOCK, not an iteration count: with a slow
##    probe an iteration-count loop runs iterations*probe, far past the cap --
##    Case "wall-clock" is the canary that fails such a loop;
##  - bound each probe with 'timeout', so a hung leaprun cannot block past the
##    cap -- Case "probe-timeout" is the canary for that;
##  - still return 0 (best-effort) when never ready, so the consumer's own gate
##    stays authoritative.
##
## Drives the REAL script by SOURCING it (the was_executed guard suppresses its
## main). 'leaprun' is the real privileged action in production; here it is a
## stub EXECUTABLE on PATH (not a shell function -- the subject runs it through
## 'timeout', which execs via PATH and would miss a function), driven by
## LEAPRUN_FAKE_* env. No root, no systemd, no privleap.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   repo="${HELPER_SCRIPTS_REPO}"
else
   repo="/"
fi
subject="${repo%/}/usr/libexec/helper-scripts/try-wait-for-system-ready"
libdir="${repo%/}/usr/libexec/helper-scripts"

## Absent subject / libs -> SKIP (a source-tree or partial run whose wired
## helper-scripts predates this helper); once helper-scripts ships it, the lane
## runs for real.
if [ ! -r "${subject}" ]; then
   printf '%s\n' "SKIP: subject not readable at '${subject}' (set HELPER_SCRIPTS_REPO)" >&2
   exit 77  ## style-ok: allow-skip: try-wait-for-system-ready absent (source-tree / helper-scripts not installed)
fi
for lib in check_runtime.bsh strings.bsh light_sleep.bsh; do
   if [ ! -r "${libdir}/${lib}" ]; then
      printf '%s\n' "SKIP: helper-scripts lib '${lib}' not readable under '${libdir}'" >&2
      exit 77  ## style-ok: allow-skip: helper-scripts lib absent (source-tree / helper-scripts not installed)
   fi
done

## The subject resolves its libs through HELPER_SCRIPTS_PATH; empty -> the
## installed /usr/libexec, same as production.
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"

pass_count=0
fail_count=0
pass() { pass_count=$((pass_count + 1)); printf '%s\n' "PASS: $*"; }
fail() { fail_count=$((fail_count + 1)); printf '%s\n' "FAIL: $*" >&2; }

## Elapsed seconds via /proc/uptime -- the SAME monotonic clock the subject bounds
## on. `date +%s` is wall-clock: an sdwdate/NTP step mid-probe (routine on a
## Kicksecure/Whonix guest) jumps it forward, inflating a correct ~4s wait to >7s
## and flaking the wall-clock canaries below. uptime is immune to that step.
mono_s() { local u; read -r u _ < /proc/uptime; printf '%s' "${u%%.*}"; }

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached via the EXIT trap
## Best-effort removal: '|| true' keeps a cleanup failure from firing errexit
## INSIDE the EXIT trap, which would flip an all-assertions-passed run to a
## non-zero exit that the suite runner mis-counts as a FAILED case (the case still
## printed '0 fail'). The real verdict is the final '[ fail_count -eq 0 ]' below.
cleanup() { safe-rm --recursive --force -- "${work_dir}" || true; }
## safe-rm is a required dep (dist-ai CI installs it); the cleanup trap's
## 'safe-rm ... || true' tolerates a runtime rm failure but would also MASK
## safe-rm being absent -- assert it up front so a missing dep fails loud.
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

trap cleanup EXIT

probe_log="${work_dir}/leaprun-calls"
export LEAPRUN_PROBE_LOG="${probe_log}"
timeout_arg_log="${work_dir}/timeout-args"
export TIMEOUT_ARG_LOG="${timeout_arg_log}"

## Stub 'leaprun' executable, modelling 'leaprun system-ready-check':
##  - logs one line per call (count survives across the timeout/exec boundary);
##  - optionally delays (a slow / hung probe);
##  - once LEAPRUN_READY_ON_CALL (>0) calls have happened, reports 'running';
##  - prints LEAPRUN_FAKE_RESULT to stdout (empty -> nothing);
##  - exits 0 ONLY for 'running', non-zero otherwise -- as real
##    'systemctl is-system-running' does (exit 0 only when fully running).
leaprun_stub="${work_dir}/leaprun"
cat >"${leaprun_stub}" <<'STUB'
#!/bin/bash
## The subject MUST invoke exactly the 'system-ready-check' action; any other
## args mean a wrong call -> fail loud so the test catches it.
if [ "$*" != 'system-ready-check' ]; then
   printf '%s\n' "leaprun-stub: unexpected args: $*" >&2
   exit 99
fi
printf '%s\n' 'call' >>"${LEAPRUN_PROBE_LOG}"
if [ "${LEAPRUN_FAKE_DELAY:-0}" -gt 0 ]; then
   ## Model production (systemctl): die PROMPTLY on SIGTERM. A FOREGROUND 'sleep' in a
   ## non-interactive bash defers the signal until it returns, so the subject's
   ## 'timeout --kill-after=3' could not actually bound the probe and a loaded runner
   ## overshot the wall-clock band. Background the sleep + kill it on TERM so the configured
   ## probe timeout genuinely holds.
   sleep "${LEAPRUN_FAKE_DELAY}" &
   _sp="$!"
   trap 'kill "${_sp}" 2>/dev/null || true; exit 143' TERM
   wait "${_sp}"
fi
out="${LEAPRUN_FAKE_RESULT:-}"
calls="$(wc -l <"${LEAPRUN_PROBE_LOG}")"
if [ "${LEAPRUN_READY_ON_CALL:-0}" -gt 0 ] \
   && [ "${calls}" -ge "${LEAPRUN_READY_ON_CALL}" ]; then
   out='running'
fi
if [ -n "${out}" ]; then
   printf '%s\n' "${out}"
fi
[ "${out}" = 'running' ]
STUB
chmod 0755 "${leaprun_stub}"

## Stub 'timeout' wrapper: records the DURATION operand, then execs the REAL timeout.
## Parses GNU timeout's '[OPTION]... DURATION COMMAND' grammar -- skipping options AND
## the separate operand of -k/--kill-after and -s/--signal (so 'timeout -k 3 2 ...'
## records 2, the duration, not 3) -- so the test asserts the CONFIGURED
## system_ready_probe_timeout is actually passed, not merely a wall-clock band. The
## real path is resolved before work_dir is prepended to PATH, so exec never recurses.
real_timeout="$(type -P timeout)"
timeout_stub="${work_dir}/timeout"
cat >"${timeout_stub}" <<STUB
#!/bin/bash
args=("\$@")
dur=''
i=0
while [ "\${i}" -lt "\${#args[@]}" ]; do
   case "\${args[\${i}]}" in
      --kill-after=*|--signal=*) i=\$(( i + 1 )) ;;
      -k|--kill-after|-s|--signal) i=\$(( i + 2 )) ;;
      --) dur="\${args[\$(( i + 1 ))]}"; break ;;
      -*) i=\$(( i + 1 )) ;;
      *) dur="\${args[\${i}]}"; break ;;
   esac
done
printf '%s\n' "\${dur}" >>"\${TIMEOUT_ARG_LOG}"
exec "${real_timeout}" "\${args[@]}"
STUB
chmod 0755 "${timeout_stub}"
export PATH="${work_dir}:${PATH}"

## Reset per-case stub state to known defaults.
reset_stub() {
   true >"${probe_log}"
   true >"${timeout_arg_log}"
   export LEAPRUN_FAKE_RESULT=''
   export LEAPRUN_FAKE_DELAY='0'
   export LEAPRUN_READY_ON_CALL='0'
   unset system_ready_wait_max_seconds system_ready_probe_timeout 2>/dev/null || true
}

## Sourcing defines the pure function without running main.
# shellcheck disable=SC1090
source "${subject}"
if ! declare -F try_wait_for_system_ready >/dev/null; then
   printf '%s\n' "FATAL: sourcing the subject did not define try_wait_for_system_ready" >&2
   exit 1
fi

## 'running' (exit 0) -> return 0 after one probe, no wait.
reset_stub
export LEAPRUN_FAKE_RESULT='running'
rc=0
system_ready_wait_max_seconds=5 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '1' ]; then
   pass "'running' -> exit 0 after 1 probe"
else
   fail "'running' -> rc=${rc}, probes=${probe_calls} (want 0, 1)"
fi

## 'degraded' prints 'degraded' and exits NON-ZERO (as real is-system-running
## does) -> still accepted via the stdout line after one probe. Regression: a
## subject gating on leaprun's exit code would miss it and wait out the cap.
reset_stub
export LEAPRUN_FAKE_RESULT='degraded'
rc=0
system_ready_wait_max_seconds=5 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '1' ]; then
   pass "'degraded' (exit!=0) -> exit 0 after 1 probe"
else
   fail "'degraded' accepted -> rc=${rc}, probes=${probe_calls} (want 0, 1)"
fi

## system-ready-check merges systemctl's stderr into stdout, so a warning line
## can precede the state -> whole-line match still detects 'running'.
reset_stub
export LEAPRUN_FAKE_RESULT='Failed to acquire match for StartupFinished
running'
rc=0
system_ready_wait_max_seconds=5 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '1' ]; then
   pass "stderr-warning line + 'running' -> exit 0 after 1 probe"
else
   fail "multi-line result -> rc=${rc}, probes=${probe_calls} (want 0, 1)"
fi

## Becomes ready on the 3rd probe -> returns 0 after exactly 3 probes, proving
## it re-evaluates every iteration (not a cached first verdict).
reset_stub
export LEAPRUN_READY_ON_CALL='3'
rc=0
system_ready_wait_max_seconds=10 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '3' ]; then
   pass "ready on 3rd probe -> exit 0 after exactly 3 probes"
else
   fail "re-probe -> rc=${rc}, probes=${probe_calls} (want 0, 3)"
fi

## A non-ready, non-empty state ('starting', exit!=0) is NOT accepted: the loop
## keeps re-probing. Proven DETERMINISTICALLY -- the stub returns 'starting' on
## probe 1 and flips to 'running' on probe 2 (LEAPRUN_READY_ON_CALL=2), so a correct
## whole-line subject rejects probe 1, re-probes, and returns 0 after EXACTLY 2
## probes; a subject that treats any non-empty output as ready returns after 1.
## No wall-clock dependence -- the old sleeps-to-cap >=2 assertion flaked under a
## loaded runner (a scheduling stall exhausted the cap after a single probe).
reset_stub
export LEAPRUN_FAKE_RESULT='starting'
export LEAPRUN_READY_ON_CALL='2'
rc=0
system_ready_wait_max_seconds=10 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '2' ]; then
   pass "'starting' not accepted -> re-probed, ready on 2nd (exactly 2 probes)"
else
   fail "'starting' -> rc=${rc}, probes=${probe_calls} (want 0, 2)"
fi

## A state that merely CONTAINS 'running' as a substring ('not-running') is NOT
## ready: the match is whole-line. Regression: a subject using an unanchored
## 'grep -E running|degraded' accepts it and returns after 1 probe. Same
## deterministic 2-probe proof as the 'starting' case (stub flips to 'running' on
## probe 2), not a wall-clock sleeps-to-cap assertion.
reset_stub
export LEAPRUN_FAKE_RESULT='not-running'
export LEAPRUN_READY_ON_CALL='2'
rc=0
system_ready_wait_max_seconds=10 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '2' ]; then
   pass "'not-running' (substring) not accepted -> re-probed, ready on 2nd (exactly 2 probes)"
else
   fail "'not-running' -> rc=${rc}, probes=${probe_calls} (want 0, 2)"
fi

## CANARY (wall-clock): never ready, each probe SLOW (3s), cap 3s. A monotonic
## wall-clock cap issues EXACTLY 1 probe then stops at ~4s (first probe alone
## already exceeds the 3s cap). The TEETH are that exact probe COUNT, not a
## wall-clock band: a loaded all-suite runner inflates the single slow-probe wait
## (an 'elapsed <= 7' band flaked at 8s), but the count stays 1. Both failure
## modes are caught: a subject that returns 0 WITHOUT probing (0 probes) and one
## that treats the cap as an ITERATION count (>= cap probes) both differ from 1.
## Probe count is deterministic and load-immune -- the same migration already
## applied to the 'starting' / 'not-running' cases above. The loose lower
## wall-clock bound only confirms it actually waited out the slow probe.
reset_stub
export LEAPRUN_FAKE_DELAY='3'
rc=0
t0="$(mono_s)"
system_ready_wait_max_seconds=3 try_wait_for_system_ready || rc="$?"
t1="$(mono_s)"
elapsed=$(( t1 - t0 ))
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" -eq 1 ] && [ "${elapsed}" -ge 2 ]; then
   pass "wall-clock cap honoured -> exit 0 after ${probe_calls} probe(s) in ${elapsed}s (slow probe, cap=3)"
else
   fail "wall-clock cap -> rc=${rc}, probes=${probe_calls}, elapsed=${elapsed}s (want rc 0, exactly 1 probe, >=2s)"
fi

## CANARY (probe-timeout): a probe that HANGS (5s) with probe_timeout=1 and cap 1s must be
## bounded by the CONFIGURED timeout. TEETH are the recorded 'timeout' DURATION operand (==1,
## deterministic, load-immune), NOT a wall-clock ceiling -- a loaded all-suite runner inflates
## the single bounded wait ('elapsed <= 3' flaked at 12s) while the passed timeout value stays
## exact. Regressions caught: an UNBOUNDED probe (no 'timeout' wrap -> empty arg log, recorded
## != 1) and one that IGNORES the configured value and hardcodes a larger timeout (recorded !=
## 1). The loose lower wall-clock bound only confirms it actually waited out the bounded probe.
reset_stub
export LEAPRUN_FAKE_DELAY='5'
rc=0
t0="$(mono_s)"
system_ready_wait_max_seconds=1 system_ready_probe_timeout=1 \
   try_wait_for_system_ready || rc="$?"
t1="$(mono_s)"
elapsed=$(( t1 - t0 ))
probe_calls="$(wc -l <"${probe_log}")"
recorded_timeout="$(head -n1 "${timeout_arg_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" -ge 1 ] && [ "${elapsed}" -ge 1 ] && [ "${recorded_timeout}" = '1' ]; then
   pass "hung probe bounded by configured timeout -> 'timeout ${recorded_timeout}', exit 0 in ${elapsed}s (${probe_calls} probes)"
else
   fail "probe-timeout -> rc=${rc}, elapsed=${elapsed}s, probes=${probe_calls}, timeout-arg='${recorded_timeout}' (want rc 0, >=1 probe, >=1s, timeout-arg 1)"
fi

## Configured per-probe timeout is passed through verbatim. With max_seconds >
## probe_timeout the remaining-budget clamp (probe_this=min(probe_timeout,remaining))
## does not apply, so the recorded 'timeout' DURATION must equal the configured value.
## TWO distinct values: a subject that ignores system_ready_probe_timeout and hardcodes
## a constant records the same number for both, so it fails one assertion (a single
## value would let a subject hardcoding exactly that value pass). 'running' exits after
## one probe.
for cfg in 2 4; do
   reset_stub
   export LEAPRUN_FAKE_RESULT='running'
   rc=0
   system_ready_wait_max_seconds=10 system_ready_probe_timeout="${cfg}" \
      try_wait_for_system_ready || rc="$?"
   recorded_timeout="$(head -n1 "${timeout_arg_log}")"
   probe_calls="$(wc -l <"${probe_log}")"
   if [ "${rc}" = '0' ] && [ "${probe_calls}" = '1' ] && [ "${recorded_timeout}" = "${cfg}" ]; then
      pass "configured probe timeout ${cfg} passed through -> 'timeout ${recorded_timeout}' (1 probe)"
   else
      fail "configured timeout ${cfg} -> rc=${rc}, probes=${probe_calls}, timeout-arg='${recorded_timeout}' (want 0, 1, ${cfg})"
   fi
done

## Errexit contract: main() calls this under 'set -o errexit', so a never-ready
## run must RETURN 0, not abort on an internal command. errexit is ignored
## inside an if-condition / '&&'-'||' list, so assert it in a real child 'bash'
## where the function runs as a plain command at top level.
errexit_probe="${work_dir}/errexit-probe.bash"
cat >"${errexit_probe}" <<'PROBE'
#!/bin/bash
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
source "${SUBJECT}"
system_ready_wait_max_seconds=1 try_wait_for_system_ready
PROBE
reset_stub
rc=0
SUBJECT="${subject}" HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_PATH}" PATH="${PATH}" \
   LEAPRUN_PROBE_LOG="${probe_log}" LEAPRUN_FAKE_RESULT='' \
   bash "${errexit_probe}" >/dev/null 2>&1 || rc="$?"
if [ "${rc}" = '0' ]; then
   pass "never-ready run returns cleanly under errexit (child process)"
else
   fail "aborted under errexit (rc=${rc})"
fi

printf '%s\n' ""
printf '%s\n' "===== try_wait_for_system_ready: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
