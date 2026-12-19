#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Contract test for helper-scripts try-wait-for-system-ready.
##
## The subject re-probes 'systemctl is-system-running' DIRECTLY (no privleap, no
## per-probe 'timeout' wrap) and must:
##  - return 0 as soon as the probe output is a whole line 'running' or 'degraded'
##    -- matching the STDOUT state regardless of exit code (real
##    'systemctl is-system-running' exits non-zero for 'degraded');
##  - re-probe every iteration, so a system that becomes ready on a later probe is
##    still detected;
##  - NOT accept any other state ('starting', 'offline', ...), a substring
##    ('not-running'), or empty output;
##  - be bounded by the ITERATION COUNT system_ready_wait_max_seconds (one
##    light_sleep-spaced probe per second of budget) -- the subject is deliberately
##    iteration+light_sleep, NOT a /proc/uptime wall clock (that counts suspend as
##    elapsed; see the subject's own "do not rearchitecture" note), so the TEETH are
##    the exact probe COUNT, load-immune, never a wall-clock band;
##  - still return 0 (best-effort) when never ready, so the consumer's own gate
##    stays authoritative.
##
## Drives the REAL script by SOURCING it (the was_executed guard suppresses its
## main). 'systemctl' is a stub EXECUTABLE on PATH (the subject runs the probe via
## a command substitution, which execs via PATH), driven by SYSTEMCTL_FAKE_* env;
## any non-'is-system-running' call passes through to the real binary. No root, no
## systemd state touched.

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

probe_log="${work_dir}/systemctl-calls"
export SYSTEMCTL_PROBE_LOG="${probe_log}"

## Stub 'systemctl' executable, modelling 'systemctl is-system-running':
##  - logs one line per 'is-system-running' call (count survives the exec boundary);
##  - once SYSTEMCTL_READY_ON_CALL (>0) calls have happened, reports 'running';
##  - otherwise prints SYSTEMCTL_FAKE_RESULT to stdout (empty -> nothing);
##  - exits 0 ONLY for 'running', non-zero otherwise -- as real is-system-running
##    does (exit 0 only when fully running; non-zero for degraded/starting);
##  - any OTHER subcommand passes through to the real binary, so an unrelated
##    systemctl call from a sourced lib still behaves.
real_systemctl="$(type -P systemctl || true)"
export REAL_SYSTEMCTL="${real_systemctl}"
systemctl_stub="${work_dir}/systemctl"
cat >"${systemctl_stub}" <<'STUB'
#!/bin/bash
if [ "$*" != 'is-system-running' ]; then
   if [ -n "${REAL_SYSTEMCTL:-}" ]; then
      exec "${REAL_SYSTEMCTL}" "$@"
   fi
   exit 0
fi
printf '%s\n' 'call' >>"${SYSTEMCTL_PROBE_LOG}"
out="${SYSTEMCTL_FAKE_RESULT:-}"
calls="$(wc -l <"${SYSTEMCTL_PROBE_LOG}")"
if [ "${SYSTEMCTL_READY_ON_CALL:-0}" -gt 0 ] \
   && [ "${calls}" -ge "${SYSTEMCTL_READY_ON_CALL}" ]; then
   out='running'
fi
if [ -n "${out}" ]; then
   printf '%s\n' "${out}"
fi
[ "${out}" = 'running' ]
STUB
chmod 0755 "${systemctl_stub}"
export PATH="${work_dir}:${PATH}"

## Reset per-case stub state to known defaults.
reset_stub() {
   true >"${probe_log}"
   export SYSTEMCTL_FAKE_RESULT=''
   export SYSTEMCTL_READY_ON_CALL='0'
   unset system_ready_wait_max_seconds 2>/dev/null || true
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
export SYSTEMCTL_FAKE_RESULT='running'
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
## subject gating on the probe's exit code would miss it and wait out the cap.
reset_stub
export SYSTEMCTL_FAKE_RESULT='degraded'
rc=0
system_ready_wait_max_seconds=5 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '1' ]; then
   pass "'degraded' (exit!=0) -> exit 0 after 1 probe"
else
   fail "'degraded' accepted -> rc=${rc}, probes=${probe_calls} (want 0, 1)"
fi

## Becomes ready on the 3rd probe -> returns 0 after exactly 3 probes, proving
## it re-evaluates every iteration (not a cached first verdict).
reset_stub
export SYSTEMCTL_READY_ON_CALL='3'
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
## probe 1 and flips to 'running' on probe 2 (SYSTEMCTL_READY_ON_CALL=2), so a
## correct whole-line subject rejects probe 1, re-probes, and returns 0 after
## EXACTLY 2 probes; a subject that treats any non-empty output as ready returns
## after 1.
reset_stub
export SYSTEMCTL_FAKE_RESULT='starting'
export SYSTEMCTL_READY_ON_CALL='2'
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
## probe 2).
reset_stub
export SYSTEMCTL_FAKE_RESULT='not-running'
export SYSTEMCTL_READY_ON_CALL='2'
rc=0
system_ready_wait_max_seconds=10 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '2' ]; then
   pass "'not-running' (substring) not accepted -> re-probed, ready on 2nd (exactly 2 probes)"
else
   fail "'not-running' -> rc=${rc}, probes=${probe_calls} (want 0, 2)"
fi

## ITERATION-COUNT bound: never ready, cap 3 -> the loop probes EXACTLY 3 times
## (one per budget second) then returns 0 best-effort. TEETH are the exact probe
## count, deterministic and load-immune. Catches both failure modes: a subject
## returning 0 WITHOUT probing (0 probes) and one ignoring the cap (> 3 probes).
reset_stub
rc=0
system_ready_wait_max_seconds=3 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '3' ]; then
   pass "never ready, cap 3 -> exit 0 after exactly 3 probes (iteration bound)"
else
   fail "iteration bound -> rc=${rc}, probes=${probe_calls} (want 0, 3)"
fi

## Degenerate cap 0 -> the loop body never runs: 0 probes, return 0. Proves the
## bound holds at the low extreme and the subject never probes past it.
reset_stub
rc=0
system_ready_wait_max_seconds=0 try_wait_for_system_ready || rc="$?"
probe_calls="$(wc -l <"${probe_log}")"
if [ "${rc}" = '0' ] && [ "${probe_calls}" = '0' ]; then
   pass "cap 0 -> exit 0 with 0 probes"
else
   fail "cap 0 -> rc=${rc}, probes=${probe_calls} (want 0, 0)"
fi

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
   REAL_SYSTEMCTL="${REAL_SYSTEMCTL}" SYSTEMCTL_PROBE_LOG="${probe_log}" \
   SYSTEMCTL_FAKE_RESULT='' \
   bash "${errexit_probe}" >/dev/null 2>&1 || rc="$?"
if [ "${rc}" = '0' ]; then
   pass "never-ready run returns cleanly under errexit (child process)"
else
   fail "aborted under errexit (rc=${rc})"
fi

printf '%s\n' ""
printf '%s\n' "===== try_wait_for_system_ready: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
