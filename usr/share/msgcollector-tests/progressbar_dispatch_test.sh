#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The GUI progress bar is dispatched by the msgdispatcher session daemon, the
## same file-drop path popups/dialogs use: the client drops
## '<id>_<idx>_progressbarx' (+ title/parentpid) and a '<id>_<idx>_progressbarx_done'
## sentinel; the daemon reads them and launches msgprogressbar (which owns the GUI
## env). This drives the REAL msgdispatcher daemon end-to-end, headless:
##   - DISPLAY=:99 forces GUI mode (preparation() keys off a non-empty DISPLAY);
##   - NOTIFY_SOCKET unset -> systemd-notify.bsh no-ops, so the readiness wait
##     returns immediately (no systemd needed);
##   - a 'yad' stub on PATH records each launch (no real X); msgfallbacks does not
##     shadow yad because DISPLAY is set, so real msgprogressbar reaches the stub.
## Files are pre-dropped before start, so parse_existing_files() processes them
## deterministically at startup (no inotify-timing race).
##
## Asserts: a valid sentinel reaches yad with the right title/text; an
## invalid-progressbaridx sentinel is rejected by the handler (not dispatched);
## the sentinel + consumed body/title are removed while _parentpid (the cancel
## bridge) survives; a DUPLICATE _done event after the body is consumed does not
## relaunch an empty bar (idempotent '[ -f body ]' guard); and a non-regular
## (fifo) body does not stall the synchronous dispatch loop.
##
## Subject resolution follows the dist-ai convention: scripts under test live at
## ${MSGCOLLECTOR_REPO:-}/usr/libexec/msgcollector/... (unset -> /usr/libexec).

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""
msgcollector_libexec="${MSGCOLLECTOR_REPO}/usr/libexec/msgcollector"
## msgdispatcher resolves its siblings (msgcollector_shared, msgfallbacks,
## msgprogressbar) via MSGCOLLECTOR_PATH; default it to the checkout.
[ -v MSGCOLLECTOR_PATH ] || MSGCOLLECTOR_PATH="${MSGCOLLECTOR_REPO}"
export MSGCOLLECTOR_PATH

if [ ! -r "${msgcollector_libexec}/msgdispatcher" ]; then
  printf '%s\n' "$0: FATAL: msgdispatcher not found at '${msgcollector_libexec}/msgdispatcher'" >&2
  printf '%s\n' "$0: set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
  exit 1
fi

## proc_dead / proc_wait_dead: correct liveness (a zombie reads as dead), for
## tearing the daemon down without a flaky bare 'kill -0'. The daemon's own hard
## deps (inotifywait, flock) are asserted by the daemon itself; if either is
## missing it exits and the dispatch assertion below FAILS loudly with its log.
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

XDG_RUNTIME_DIR="$(mktemp --directory)"
export XDG_RUNTIME_DIR
stub_dir="$(mktemp --directory)"
daemon_log="${stub_dir}/daemon.log"
yad_capture="${stub_dir}/yad_launches"
daemon_pid=""

test_cleanup_handler() {
  ## Invoked via trap, not called directly.
  # shellcheck disable=SC2317
  if [ -n "${daemon_pid}" ] && kill -0 "${daemon_pid}" 2>/dev/null; then
    ## The daemon is its own session/group leader (started via setsid), so a
    ## negative-PID signal reaps it together with inotifywait + the reader.
    kill -TERM -- -"${daemon_pid}" 2>/dev/null || true
    proc_wait_dead "${daemon_pid}" || kill -KILL -- -"${daemon_pid}" 2>/dev/null || true
  fi
  # shellcheck disable=SC2317
  safe-rm --recursive --force -- "${XDG_RUNTIME_DIR}" "${stub_dir}"
}
trap test_cleanup_handler EXIT INT TERM

## Resolve the run dir the same way msgdispatcher does.
# shellcheck disable=SC1091
source "${msgcollector_libexec}/msgcollector_shared"
folder_init
## msgcollector_run_dir (= ${XDG_RUNTIME_DIR}/msgcollector) is assigned by the
## sourced folder_init above; bind it to a locally-assigned name for clarity.
# shellcheck disable=SC2154
run_dir="${msgcollector_run_dir}"

## A 'yad' stub that APPENDS one tagged record per launch (so we can both read
## the argv and count launches). SC2016: the body is LITERAL.
# shellcheck disable=SC2016
{
  printf '%s\n' '#!/bin/bash'
  printf '%s\n' 'printf "YAD-LAUNCH\n" >> "${YAD_CAPTURE}"'
  printf '%s\n' 'for arg in "$@"; do printf "%s\n" "${arg}"; done >> "${YAD_CAPTURE}"'
  printf '%s\n' 'exit 0'
} > "${stub_dir}/yad"
chmod u+rwx -- "${stub_dir}/yad"

identifier="pbdispatch"
good_idx="pbgoodidx"
bad_idx='bad!idx'
good_title="Good Dispatch Title"
good_body="good dispatch body"

## Pre-drop the request files + sentinels BEFORE starting the daemon, so
## parse_existing_files() handles them at startup.
printf '%s\n' "0000000000" > "${run_dir}/${identifier}_${good_idx}_parentpid"
printf '%s\n' "${good_title}" > "${run_dir}/${identifier}_${good_idx}_progressbartitlex"
printf '%s\n' "${good_body}" > "${run_dir}/${identifier}_${good_idx}_progressbarx"
touch -- "${run_dir}/${identifier}_${good_idx}_progressbarx_done"
## Invalid progressbaridx: the handler must reject it (no dispatch).
touch -- "${run_dir}/${identifier}_${bad_idx}_progressbarx_done"

good_sentinel="${run_dir}/${identifier}_${good_idx}_progressbarx_done"
good_body_file="${run_dir}/${identifier}_${good_idx}_progressbarx"
good_title_file="${run_dir}/${identifier}_${good_idx}_progressbartitlex"
good_parentpid="${run_dir}/${identifier}_${good_idx}_parentpid"

## Start the REAL daemon as its own session leader for clean teardown.
## QT_QPA_PLATFORM=offscreen: harmless, only matters if an error popup fired.
DISPLAY=:99 QT_QPA_PLATFORM=offscreen YAD_CAPTURE="${yad_capture}" \
  PATH="${stub_dir}:${PATH}" \
  setsid "${msgcollector_libexec}/msgdispatcher" > "${daemon_log}" 2>&1 &
daemon_pid="$!"

## Wait (bounded) for the dispatched bar to reach the yad stub.
dispatched=0
for _ in $(seq 1 100); do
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
  pass "daemon dispatched the valid progressbarx_done sentinel to msgprogressbar/yad"
else
  fail "daemon did not dispatch the valid sentinel (no yad launch); daemon log:"
  sed 's/^/    /' -- "${daemon_log}" >&2 || true
fi

if [ "${dispatched}" = "1" ]; then
  argv="$(cat -- "${yad_capture}")"
  if grep --quiet --fixed-strings -- "--title=${good_title}" <<< "${argv}"; then
    pass "dispatched bar carries the caller's title verbatim"
  else
    fail "dispatched bar missing the caller's title (--title=${good_title})"
  fi
  if grep --quiet --fixed-strings -- "${good_body}" <<< "${argv}"; then
    pass "dispatched bar carries the caller's message body"
  else
    fail "dispatched bar missing the caller's message body"
  fi
  ## Exactly one launch: the invalid-idx sentinel must NOT have been dispatched.
  launches="$(grep --count --fixed-strings -- "YAD-LAUNCH" "${yad_capture}" || true)"
  if [ "${launches}" = "1" ]; then
    pass "invalid progressbaridx sentinel is rejected by the handler (one launch only)"
  else
    fail "expected exactly one dispatch, got ${launches} (invalid-idx sentinel not rejected?)"
  fi
fi

## The handler consumes the sentinel + body + title, but must preserve _parentpid
## for the SIGUSR2 cancel bridge. Bounded wait for the removals.
for _ in $(seq 1 50); do
  [ -f "${good_sentinel}" ] || break
  sleep 0.1
done

if [ ! -f "${good_sentinel}" ] && [ ! -f "${good_body_file}" ] && [ ! -f "${good_title_file}" ]; then
  pass "daemon removed the consumed sentinel, body and title"
else
  fail "daemon left consumed progressbar files behind"
fi

if [ -f "${good_parentpid}" ]; then
  pass "daemon preserved _parentpid (cancel bridge intact)"
else
  fail "daemon deleted _parentpid (cancel bridge would break)"
fi

## Canary A -- idempotency against a DUPLICATE _done event.
## The client's sentinel is written by append_to_file (via --done); a stray second
## close_write (the double-touch bug) must NOT relaunch an empty bar that would
## clobber the live one's shared fifo/_parentpid. Re-touch the good sentinel now
## that its body is consumed: the handler's '[ -f body ]' guard must skip it.
## Without the guard, the handler cats the now-deleted body (empty) and launches
## msgprogressbar again -> a second YAD-LAUNCH.
touch -- "${good_sentinel}"
launches_after=""
for _ in $(seq 1 20); do
  launches_after="$(grep --count --fixed-strings -- "YAD-LAUNCH" "${yad_capture}" || true)"
  [ "${launches_after}" -ge 2 ] && break
  sleep 0.1
done
if [ "${launches_after}" = "1" ]; then
  pass "duplicate _done after body consumed does not relaunch (idempotent guard)"
else
  fail "duplicate _done relaunched the bar (${launches_after} launches); [ -f body ] guard missing"
fi

## Canary B -- a non-regular body must not STALL the synchronous dispatch loop.
## Drop a fifo as the body (no writer): without the '[ -f body ]' guard the handler
## 'cat's it and blocks the inotify loop forever, so every later GUI message is
## wedged. Then drop a NORMAL probe request; it must still dispatch.
fifo_idx="fifoidx"
mkfifo -- "${run_dir}/${identifier}_${fifo_idx}_progressbarx"
printf '%s\n' "0000000000" > "${run_dir}/${identifier}_${fifo_idx}_parentpid"
printf '%s\n' "fifo title" > "${run_dir}/${identifier}_${fifo_idx}_progressbartitlex"
touch -- "${run_dir}/${identifier}_${fifo_idx}_progressbarx_done"

probe_idx="probeidx"
probe_title="Probe Dispatch Title"
printf '%s\n' "0000000000" > "${run_dir}/${identifier}_${probe_idx}_parentpid"
printf '%s\n' "${probe_title}" > "${run_dir}/${identifier}_${probe_idx}_progressbartitlex"
printf '%s\n' "probe body" > "${run_dir}/${identifier}_${probe_idx}_progressbarx"
touch -- "${run_dir}/${identifier}_${probe_idx}_progressbarx_done"

probe_ok=0
for _ in $(seq 1 100); do
  if grep --quiet --fixed-strings -- "--title=${probe_title}" "${yad_capture}"; then
    probe_ok=1
    break
  fi
  if proc_dead "${daemon_pid}"; then
    break
  fi
  sleep 0.1
done
if [ "${probe_ok}" = "1" ]; then
  pass "fifo body does not stall the dispatch loop; a later probe still dispatches"
else
  fail "dispatch loop stalled on a fifo body; probe never dispatched (missing [ -f body ] guard)"
fi

printf '%s\n' "$0: Results: ${PASS} passed, ${FAIL} failed"
if [ "${FAIL}" -ne "0" ]; then
  exit 1
fi
exit 0
