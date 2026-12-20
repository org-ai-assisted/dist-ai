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
## relaunch an empty bar (idempotent '[ -f body ]' guard); a non-regular (fifo)
## body does not stall the synchronous dispatch loop; and both orphan cases (the
## duplicate and the fifo) have their stale _done sentinel cleaned up, not leaked.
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

## The 'msgcollector_dispatch_' run-dir name carries a literal '_' ON PURPOSE: msgdispatcher_handler
## parses the identifier out of the spool FILE NAME and must strip the run dir BEFORE cutting at the
## first '_' (strip-then-cut). The buggy order (cut-then-strip: '${name%%_*}' then '##*/') truncates
## at the FIRST '_' in the whole path -- here the one in 'msgcollector_dispatch_' -> a WRONG
## identifier ('msgcollector', not 'pbdispatch'), so the daemon never matches the sentinel and the
## dispatch assertions below FAIL. That is the regression guard for the parse order.
##
## HERMETIC ROOTING: the guard only fires when that first '_' is the test-owned one. An ambient-tmp
## ANCESTOR containing a '_' (e.g. TMPDIR=/x/pbdispatch_oops) would supply the first '_' instead and
## could COINCIDENTALLY reproduce 'pbdispatch', silently disabling the guard against the very bug it
## guards. So root the run dir at a '_'-free base: mktemp's default dir is '_'-free in a normal env;
## if it is not, re-root under a '_'-free base dir. Try several ('/dev/shm' can be absent or mode 000
## under PrivateDevices / a --dev bwrap / a minimal chroot -- so do NOT hard-depend on it) and fail
## loud if none is usable, rather than aborting unconditionally where one specific dir is missing.
run_base="$(mktemp --directory)"
case "${run_base}" in
   *_*)
      safe-rm --recursive --force -- "${run_base}"
      run_base=""
      for _base in /tmp /dev/shm /var/tmp; do  ## style-ok: R-170 -- intentional '_'-free literal bases; ${TMP} is exactly what may carry a '_'
         run_base="$( mktemp --directory --tmpdir="${_base}" 2>/dev/null )" && break
      done
      [ -n "${run_base}" ] || { printf '%s\n' "FATAL: no writable underscore-free temp base found" >&2; exit 1; }
      ;;
esac
XDG_RUNTIME_DIR="$(mktemp --directory -- "${run_base}/msgcollector_dispatch_XXXXXX")"
export XDG_RUNTIME_DIR
stub_dir="$(mktemp --directory)"
daemon_log="${stub_dir}/daemon.log"
yad_capture="${stub_dir}/yad_launches"
## Each yad stub records its own pid here so cleanup can reap the setsid-detached
## msgprogressbar+yad subtree (the daemon's process group cannot reach it).
yad_pids="${stub_dir}/yad_pids"
daemon_pid=""

test_cleanup_handler() {
  ## Invoked via trap, not called directly.
  # shellcheck disable=SC2317
  if [ -f "${yad_pids}" ]; then
    ## Reap the setsid-detached yad stubs (each 'exec sleep'); killing a stub makes
    ## its msgprogressbar see yad dead and exit via cleanup_self.
    while read -r -- yad_pid; do
      if [ -n "${yad_pid}" ]; then
        kill -TERM "${yad_pid}" 2>/dev/null || true
      fi
    done < "${yad_pids}"
  fi
  # shellcheck disable=SC2317
  ## Reap the daemon's own group UNCONDITIONALLY (not gated on the leader being
  ## alive): if msgdispatcher died early, inotifywait + the reader subshell would
  ## otherwise leak.
  if [ -n "${daemon_pid}" ]; then
    kill -TERM -- -"${daemon_pid}" 2>/dev/null || true
    proc_wait_dead "${daemon_pid}" 2>/dev/null || kill -KILL -- -"${daemon_pid}" 2>/dev/null || true
  fi
  # shellcheck disable=SC2317
  safe-rm --recursive --force -- "${run_base}" "${stub_dir}"
}
trap test_cleanup_handler EXIT INT TERM

## Resolve the run dir the same way msgdispatcher does.
# shellcheck disable=SC1091
source "${msgcollector_libexec}/msgcollector_shared"
folder_init
## msgcollector_run_dir (= ${XDG_RUNTIME_DIR}/msgcollector) is assigned and
## created by the sourced folder_init above; bind it to a locally-assigned name
## for clarity.
# shellcheck disable=SC2154
run_dir="${msgcollector_run_dir}"

## A 'yad' stub that records each launch. It writes the argv FIRST and the
## YAD-LAUNCH marker LAST, so a reader keying on the marker always sees the full
## argv already written (no half-captured-argv race). It then records its pid and
## BLOCKS (exec sleep): msgprogressbar sees yad alive, so it never runs
## cleanup_self (which deletes _parentpid) and the assertions below are not raced
## by a self-tearing-down bar. SC2016: the body is LITERAL (its $-expansions run
## when the stub executes, not here).
# shellcheck disable=SC2016
{
  printf '%s\n' '#!/bin/bash'
  printf '%s\n' 'for arg in "$@"; do printf "ARG %s\n" "${arg}"; done >> "${YAD_CAPTURE}"'
  printf '%s\n' 'printf "YAD-LAUNCH\n" >> "${YAD_CAPTURE}"'
  printf '%s\n' 'printf "%s\n" "$$" >> "${YAD_PIDS}"'
  printf '%s\n' 'exec sleep 30'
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
DISPLAY=:99 QT_QPA_PLATFORM=offscreen YAD_CAPTURE="${yad_capture}" YAD_PIDS="${yad_pids}" \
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
  ## Brief settle so a (buggy) late second dispatch would have landed before we
  ## sample -- not read at the first-launch edge.
  sleep 0.5
  launches="$(grep --count --fixed-strings -- "YAD-LAUNCH" "${yad_capture}" || true)"
  if [ "${launches}" = "1" ]; then
    pass "exactly one bar launched (no spurious dispatch)"
  else
    fail "expected exactly one launch, got ${launches}"
  fi
fi

## The invalid progressbaridx must be REJECTED at the handler's
## check_is_alpha_numeric gate, which returns BEFORE consuming anything -- so the
## bad sentinel is left in place. This IS discriminating against the gate: the bad
## idx has no body, so without the early return it falls through to the handler's
## orphan-cleanup else arm, which DELETES the sentinel -- i.e. gate present => sentinel
## survives (PASS), gate removed => sentinel consumed (FAIL). (Canaried: neutralizing
## the gate flips this assertion to fail.) A yad-launch count could NOT prove this:
## real msgprogressbar ALSO rejects a bad idx via its own check, so "no launch" would
## pass even if the handler never rejected it. parse_existing_files processes the
## bad sentinel (sorts before the good one) at startup, so by now it is decided.
bad_sentinel="${run_dir}/${identifier}_${bad_idx}_progressbarx_done"
if [ -f "${bad_sentinel}" ]; then
  pass "invalid progressbaridx rejected at the handler's validation gate (sentinel not consumed)"
else
  fail "invalid-idx sentinel was consumed; handler did not reject it at the validation gate"
fi

## The handler consumes the sentinel + body + title, but must preserve _parentpid
## for the SIGUSR2 cancel bridge. Wait for ALL THREE to go: the handler deletes
## the sentinel FIRST, then body, then title, so gating only on the sentinel would
## race the later two.
for _ in $(seq 1 50); do
  { [ -f "${good_sentinel}" ] || [ -f "${good_body_file}" ] || [ -f "${good_title_file}" ]; } || break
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

## The handler's else arm must also DROP the orphan sentinel (like every sibling
## branch), not leak it -- else it lingers and re-processes on every restart.
dup_sentinel_gone=0
for _ in $(seq 1 20); do
  if [ ! -f "${good_sentinel}" ]; then
    dup_sentinel_gone=1
    break
  fi
  sleep 0.1
done
if [ "${dup_sentinel_gone}" = "1" ]; then
  pass "duplicate _done sentinel is cleaned up (no leak)"
else
  fail "duplicate _done sentinel leaked (handler has no else-branch cleanup)"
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

## The fifo's orphan sentinel must be dropped too (else arm), not left behind.
fifo_sentinel="${run_dir}/${identifier}_${fifo_idx}_progressbarx_done"
fifo_sentinel_gone=0
for _ in $(seq 1 20); do
  if [ ! -f "${fifo_sentinel}" ]; then
    fifo_sentinel_gone=1
    break
  fi
  sleep 0.1
done
if [ "${fifo_sentinel_gone}" = "1" ]; then
  pass "non-regular (fifo) body's orphan sentinel is cleaned up (no leak)"
else
  fail "fifo body's sentinel leaked (handler has no else-branch cleanup)"
fi

printf '%s\n' "$0: Results: ${PASS} passed, ${FAIL} failed"
if [ "${FAIL}" -ne "0" ]; then
  exit 1
fi
exit 0
