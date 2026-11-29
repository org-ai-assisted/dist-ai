#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## REGRESSION TEST for the spool FIFO-DoS: a same-uid process can plant a
## readerless FIFO at a spool path the session-wide msgdispatcher daemon 'cat's.
## A bare 'cat' on a readerless FIFO blocks in open() forever, wedging the daemon
## for the whole session. The fix wraps every daemon spool read in
## 'timeout_command', bounding the open to ~2s so the daemon proceeds instead of
## hanging. (The nosymfollow spool mount handles symlinks; no mount option blocks
## FIFOs, hence this code guard.)
##
## This drives the REAL daemon headless (same scaffold as progressbar_dispatch_test):
## a valid progressbarx request is pre-dropped, but the SECONDARY _progressbartitlex
## field is a readerless FIFO. With the guard the daemon times out the title read
## and STILL dispatches the bar to the yad stub; WITHOUT it the daemon hangs on the
## title 'cat' and never dispatches. Assertion: the bar reaches yad within a bound.
## Canaried: removing the timeout wrap flips this to a FAIL (no dispatch / timeout).

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""
msgcollector_libexec="${MSGCOLLECTOR_REPO}/usr/libexec/msgcollector"
[ -v MSGCOLLECTOR_PATH ] || MSGCOLLECTOR_PATH="${MSGCOLLECTOR_REPO}"
export MSGCOLLECTOR_PATH

if [ ! -r "${msgcollector_libexec}/msgdispatcher" ]; then
  printf '%s\n' "$0: FATAL: msgdispatcher not found at '${msgcollector_libexec}/msgdispatcher'" >&2
  printf '%s\n' "$0: set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
  exit 1
fi

proc_lib="$(dirname -- "$(readlink -f -- "$0")")/../dist-ai-tests-common/proc-lib.bash"
if [ ! -r "${proc_lib}" ]; then
  printf '%s\n' "$0: FATAL: required dist-ai file not found: ${proc_lib}" >&2
  exit 1
fi
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${proc_lib}"

PASS=0
FAIL=0

pass() {
  printf '%s\n' "$0: PASS: $1"
  PASS=$(( PASS + 1 ))
}

fail() {
  printf '%s\n' "$0: FAIL: $1" >&2
  FAIL=$(( FAIL + 1 ))
}

msgcollector_run_base="$(mktemp --directory)"
export MSGCOLLECTOR_RUN_DIR_BASE="${msgcollector_run_base}"
stub_dir="$(mktemp --directory)"
daemon_log="${stub_dir}/daemon.log"
yad_capture="${stub_dir}/yad_launches"
yad_pids="${stub_dir}/yad_pids"
daemon_pid=""

test_cleanup_handler() {
  # shellcheck disable=SC2317
  if [ -f "${yad_pids}" ]; then
    while read -r -- yad_pid; do
      if [ -n "${yad_pid}" ]; then
        kill -TERM "${yad_pid}" 2>/dev/null || true
      fi
    done < "${yad_pids}"
  fi
  # shellcheck disable=SC2317
  if [ -n "${daemon_pid}" ]; then
    kill -TERM -- -"${daemon_pid}" 2>/dev/null || true
    proc_wait_dead "${daemon_pid}" 2>/dev/null || kill -KILL -- -"${daemon_pid}" 2>/dev/null || true
  fi
  # shellcheck disable=SC2317
  safe-rm --recursive --force -- "${msgcollector_run_base}" "${stub_dir}"
}
trap test_cleanup_handler EXIT INT TERM

# shellcheck disable=SC1091
source "${msgcollector_libexec}/msgcollector_shared"
folder_init
# shellcheck disable=SC2154
run_dir="${msgcollector_run_dir}"
## folder_init no longer creates the spool (the root mount helper owns that in
## production); the harness provides it under the overridden base.
mkdir --parents -- "${run_dir}"

## yad stub: record the launch, then block so msgprogressbar sees yad alive.
# shellcheck disable=SC2016
{
  printf '%s\n' '#!/bin/bash'
  printf '%s\n' 'printf "YAD-LAUNCH\n" >> "${YAD_CAPTURE}"'
  printf '%s\n' 'printf "%s\n" "$$" >> "${YAD_PIDS}"'
  printf '%s\n' 'exec sleep 30'
} > "${stub_dir}/yad"
chmod u+rwx -- "${stub_dir}/yad"

identifier="pbfifo"
idx="pbfifoidx"
body="fifo guard body"

## Valid request EXCEPT the secondary title field is a readerless FIFO.
printf '%s\n' "0000000000" > "${run_dir}/${identifier}_${idx}_parentpid"
printf '%s\n' "${body}" > "${run_dir}/${identifier}_${idx}_progressbarx"
mkfifo -- "${run_dir}/${identifier}_${idx}_progressbartitlex"
## Sentinel LAST (the trigger).
touch -- "${run_dir}/${identifier}_${idx}_progressbarx_done"

## Start the REAL daemon as its own session leader.
DISPLAY=:99 QT_QPA_PLATFORM=offscreen YAD_CAPTURE="${yad_capture}" YAD_PIDS="${yad_pids}" \
  PATH="${stub_dir}:${PATH}" \
  setsid "${msgcollector_libexec}/msgdispatcher" > "${daemon_log}" 2>&1 &
daemon_pid="$!"

## Bounded wait for dispatch. The guard's per-read timeout is ~2s; allow ample
## headroom. If the daemon hangs on the FIFO title 'cat' (no guard), the bar
## never reaches yad and this loop exhausts -> FAIL.
dispatched=0
for _ in $(seq 1 150); do
  if [ -f "${yad_capture}" ] && grep --quiet --fixed-strings -- "YAD-LAUNCH" "${yad_capture}"; then
    dispatched=1
    break
  fi
  if proc_dead "${daemon_pid}"; then
    break
  fi
  sleep 0.1
done

if [ "${dispatched}" = "1" ]; then
  pass "daemon dispatched past a readerless-FIFO secondary field (timeout guard bounds the read)"
else
  fail "daemon did NOT dispatch -- hung on the FIFO title read (missing timeout guard); daemon log:"
  sed 's/^/    /' -- "${daemon_log}" >&2 || true
fi

printf '%s\n' "$0: SUMMARY: PASS=${PASS} FAIL=${FAIL}"
if [ "${FAIL}" -ne 0 ]; then
  exit 1
fi
exit 0
