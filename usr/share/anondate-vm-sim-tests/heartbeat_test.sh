#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent matches the dist-ai siblings

## Regression test for the background liveness heartbeat (anondate-vm-sim).
##
## The bug: _avs_hb_start forks a background subshell that INHERITED fd 1. run_scenario_one
## starts it inside a command substitution ("$(run_scenario_one ...)"), so fd 1 is the capture
## pipe. A caller exiting via die ('exit', which does NOT fire a RETURN trap) orphaned the
## heartbeat still holding that pipe's write end, so the parent read never saw EOF -> the whole
## tool DEADLOCKED instead of exiting. The fix redirects the heartbeat's fd 1 to /dev/null (it
## writes only to fd 3), so the capture pipe is never held here regardless of trap timing.
##
## This sources the REAL tool (its BASH_SOURCE guard skips main) and re-execs itself in probe
## mode under `timeout`: on the OLD code the probe DEADLOCKS (timeout -> 124/137); on the fix it
## returns cleanly (rc 0). The assertion is fail-CLOSED -- only a clean return passes.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" && pwd )"
tool="${test_dir}/../../bin/anondate-vm-sim"

## Probe mode: start the heartbeat inside a command substitution and leave the subshell via
## exit WITHOUT stopping it (the die path -- exactly the abandonment the fd-1 redirect must
## survive). fd 3 is held open (simulating main alive) so the heartbeat cannot self-heal via an
## fd-3 close -- isolating the fd-1 property. The started pid is recorded so the parent reaps
## the abandoned heartbeat (this test must leak no process). With the bug the parent read hangs;
## with the fix it returns.
if [ "${AVS_HB_PROBE:-}" = '1' ]; then
   ## ANONDATE_SIM_HEARTBEAT_SECS + me are consumed by _avs_hb_start in the sourced tool.
   # shellcheck disable=SC2034
   ANONDATE_SIM_HEARTBEAT_SECS=1
   # shellcheck disable=SC2034
   me='hbprobe'
   exec 3>/dev/null
   # shellcheck source=../../bin/anondate-vm-sim
   source "${tool}"
   ## the command sub exits 2 (the die path); tolerate it with || true, never an errexit toggle.
   ## _avs_hb_pid is assigned by _avs_hb_start in the sourced tool.
   # shellcheck disable=SC2154
   out="$( _avs_hb_start probe; printf '%s' "${_avs_hb_pid}" > "${AVS_HB_PIDFILE}"; exit 2 )" || true
   printf '%s' "${out}" >/dev/null
   exit 0
fi

[ -x "${tool}" ] || { printf '%s\n' "FATAL: anondate-vm-sim not executable at '${tool}'." >&2; exit 1; }

## zombie-safe process-liveness (proc_dead / proc_diag / proc_wait_dead): a bare `kill -0`
## reports a killed-but-unreaped zombie as ALIVE, flaking the reap assertions under a slow CI PID 1.
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${test_dir}/../dist-ai-tests-common/proc-lib.bash"

pass_count=0
fail_count=0
ok()  { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $1"; }
bad() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $1"; }

## --- the deadlock regression -------------------------------------------------
## Re-exec this file in probe mode under a timeout. Fail-CLOSED: only a clean return (rc 0)
## passes; a hang (124 SIGTERM / 137 SIGKILL escalation) or ANY other code is a failure.
pidfile="$(mktemp)"
probe_rc=0
timeout --kill-after=8 8 env AVS_HB_PROBE=1 AVS_HB_PIDFILE="${pidfile}" bash "${BASH_SOURCE[0]}" >/dev/null 2>&1 || probe_rc=$?
## reap the heartbeat the probe deliberately abandoned (kill -> its TERM trap reaps the sleep too)
leaked="$(cat "${pidfile}" 2>/dev/null || true)"
[ -z "${leaked}" ] || kill "${leaked}" 2>/dev/null || true
safe-rm --force -- "${pidfile}" 2>/dev/null || true
if [ "${probe_rc}" = '0' ]; then
   ok "heartbeat does not deadlock a capturing caller"
else
   bad "heartbeat deadlocks/errors a capturing caller (rc ${probe_rc})"
fi

## --- _avs_hb_stop reaps the WHOLE heartbeat (bash + sleep child), idempotently ------
## A long interval so a leaked `sleep` child would linger observably (the finding-3 regression:
## killing only the heartbeat bash orphans its foreground sleep to init, holding fd 3).
## ANONDATE_SIM_HEARTBEAT_SECS + me are consumed by _avs_hb_start in the sourced tool.
# shellcheck disable=SC2034
ANONDATE_SIM_HEARTBEAT_SECS=30
# shellcheck disable=SC2034
me='hbtest'
exec 3>/dev/null
# shellcheck source=../../bin/anondate-vm-sim
source "${tool}"

_avs_hb_start probe
## _avs_hb_pid is assigned by _avs_hb_start in the sourced tool.
# shellcheck disable=SC2154
hb_pid="${_avs_hb_pid}"
if [ -n "${hb_pid}" ] && ! proc_dead "${hb_pid}"; then
   ok "heartbeat is alive after start"
else
   bad "heartbeat is alive after start"
fi
## Wait (bounded) for the sleep child to appear, so the reap assertion is race-free.
sleep_pid=''
waited_ms=0
while [ "${waited_ms}" -lt 3000 ]; do
   sleep_pid="$(pgrep -P "${hb_pid}" 2>/dev/null | head -n 1 || true)"
   [ -z "${sleep_pid}" ] || break
   sleep 0.1
   waited_ms=$(( waited_ms + 100 ))
done
_avs_hb_stop
## kill delivery is async; wait (bounded) before deciding, then proc_dead (zombie counts as dead).
proc_wait_dead "${hb_pid}" || true
if proc_dead "${hb_pid}"; then
   ok "_avs_hb_stop reaps the heartbeat bash"
else
   proc_diag "heartbeat bash" "${hb_pid}"
   bad "_avs_hb_stop reaps the heartbeat bash"
fi
## finding-3 regression: the sleep child must be reaped too, not orphaned to init.
if [ -z "${sleep_pid}" ]; then
   bad "sleep child was observable before stop (test precondition)"
else
   proc_wait_dead "${sleep_pid}" || true
   if proc_dead "${sleep_pid}"; then
      ok "_avs_hb_stop reaps the sleep child"
   else
      proc_diag "sleep child" "${sleep_pid}"
      bad "_avs_hb_stop reaps the sleep child (still alive -> orphaned, holds fd 3)"
   fi
fi
## idempotent: a second stop is a clean no-op
if _avs_hb_stop; then
   ok "_avs_hb_stop is idempotent"
else
   bad "_avs_hb_stop is idempotent"
fi

printf '%s\n' '' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
