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
## mode under `timeout`: on the OLD code the probe DEADLOCKS (timeout -> 124); on the fix it
## returns promptly.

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
## exit WITHOUT stopping it (the die path). fd 3 is held open for the whole probe (simulating
## main alive) so the heartbeat cannot self-heal via an fd-3 close -- isolating the fd-1
## property. With the bug the parent read below hangs; with the fix it returns.
if [ "${AVS_HB_PROBE:-}" = '1' ]; then
   HEARTBEAT_SECS=1
   me='hbprobe'
   exec 3>/dev/null
   # shellcheck source=../../bin/anondate-vm-sim
   source "${tool}"
   ## the command sub exits 2 (the die path); tolerate it with || true, never an errexit toggle.
   out="$( _avs_hb_start probe; exit 2 )" || true
   printf '%s' "${out}" >/dev/null
   exit 0
fi

[ -x "${tool}" ] || { printf '%s\n' "FATAL: anondate-vm-sim not executable at '${tool}'." >&2; exit 1; }

pass_count=0
fail_count=0
ok()  { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $1"; }
bad() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $1"; }

## --- the deadlock regression -------------------------------------------------
## Re-exec this file in probe mode under a timeout. 124 == timed out == the fd-1 deadlock is
## present; any other code == the capture returned (fixed).
probe_rc=0
timeout --kill-after=8 8 env AVS_HB_PROBE=1 bash "${BASH_SOURCE[0]}" >/dev/null 2>&1 || probe_rc=$?
if [ "${probe_rc}" = '124' ]; then
   bad "heartbeat does not deadlock a capturing caller (timed out -> fd 1 held open)"
else
   ok "heartbeat does not deadlock a capturing caller (returned rc ${probe_rc})"
fi

## --- _avs_hb_stop actually reaps, idempotently -------------------------------
## HEARTBEAT_SECS + me are consumed by _avs_hb_start in the sourced tool, not locally.
# shellcheck disable=SC2034
HEARTBEAT_SECS=1
# shellcheck disable=SC2034
me='hbtest'
exec 3>/dev/null
# shellcheck source=../../bin/anondate-vm-sim
source "${tool}"

_avs_hb_start probe
## _avs_hb_pid is assigned by _avs_hb_start in the sourced tool.
# shellcheck disable=SC2154
hb_pid="${_avs_hb_pid}"
if [ -n "${hb_pid}" ] && kill -0 "${hb_pid}" 2>/dev/null; then
   ok "heartbeat is alive after start"
else
   bad "heartbeat is alive after start"
fi
_avs_hb_stop
if kill -0 "${hb_pid}" 2>/dev/null; then
   bad "_avs_hb_stop reaps the heartbeat"
else
   ok "_avs_hb_stop reaps the heartbeat"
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
