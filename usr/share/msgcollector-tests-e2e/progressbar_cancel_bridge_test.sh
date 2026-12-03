#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## E2E, graphical: the daemon-rendered progress bar's CANCEL still reaches the
## caller. The move-to-daemon refactor made the msgdispatcher session daemon
## (not the client) render the yad bar; this locks the cancel bridge that the
## move had to preserve -- and that the daemon-side setsid isolation must NOT
## sever. Full chain, REAL scripts, REAL headless compositor:
##
##   client drops spool files + _progressbarx_done sentinel
##     -> msgdispatcher daemon renders the yad progress bar
##     -> the user cancels: yad runs --no-buttons, so there is NO cancel button;
##        --auto-kill turns a window close / Escape into SIGHUP to msgprogressbar
##     -> msgprogressbar output_sighup -> msgprogressbar_kill_helper
##     -> SIGUSR2 to the caller's _parentpid
##     -> the caller's SIGUSR2 trap fires and it terminates.
##
## Compositor bringup reuses dist-ai-tests-common's wl-headless harness (labwc on
## WLR_BACKENDS=headless). The runner (msgcollector-tests-e2e) gates on compositor
## capability and SKIPs (env-unmet) where absent, so this script assumes it is
## present and fails LOUD otherwise (never a false green).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Subject resolution (same convention as msgcollector-tests; dist-ai-tests-all
## wires MSGCOLLECTOR_REPO/MSGCOLLECTOR_PATH/HELPER_SCRIPTS_PATH to the checkout).
[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""
msgcollector_libexec="${MSGCOLLECTOR_REPO}/usr/libexec/msgcollector"
[ -v MSGCOLLECTOR_PATH ] || MSGCOLLECTOR_PATH="${MSGCOLLECTOR_REPO}"
export MSGCOLLECTOR_PATH

if [ ! -r "${msgcollector_libexec}/msgcollector" ]; then
  printf '%s\n' "$0: FATAL: msgcollector not found at '${msgcollector_libexec}/msgcollector'" >&2
  printf '%s\n' "$0: set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
  exit 1
fi

## The shared headless-Wayland harness lives beside this suite in
## dist-ai-tests-common -- checkout layout first, installed path as the fallback.
common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -d "${common_dir}" ] || common_dir='/usr/share/dist-ai-tests-common'
wl_headless_run="${common_dir}/wl-headless-run"

## OUTER pass: bring up the private headless compositor by re-execing this script
## under the shared harness (which owns labwc bringup, the X11 id-squash self-heal,
## and teardown). The INNER pass runs the actual E2E with WAYLAND_DISPLAY +
## XDG_RUNTIME_DIR exported by the harness. --no-autoconfirm: no Alt+Y clicker (it
## would race our own cancel). The wired env (MSGCOLLECTOR_REPO, ...) carries across.
if [ -z "${MSGCOLLECTOR_CANCEL_E2E_INNER:-}" ]; then
  if [ ! -x "${wl_headless_run}" ]; then
    printf '%s\n' "$0: FATAL: wl-headless-run not found at '${wl_headless_run}'" >&2
    exit 1
  fi
  ## style-ok: R-103 -- deliberate re-exec into the shared headless-Wayland harness
  ## (it owns compositor bringup + teardown); nothing is set up yet, so no trap is bypassed.
  exec env MSGCOLLECTOR_CANCEL_E2E_INNER=1 "${wl_headless_run}" --no-autoconfirm -- bash "$0" "$@"
fi

## ---- INNER pass: inside the compositor ----

# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${common_dir}/proc-lib.bash"

## The daemon auto-detects GUI mode from WAYLAND_DISPLAY. yad prefers X11; hand it
## labwc's Xwayland so it renders regardless of GTK backend. NOTIFY_SOCKET unset so
## the daemon's systemd-notify readiness loop no-ops (systemd-notify.bsh: true) --
## it is not a systemd unit here.
unset NOTIFY_SOCKET
export DISPLAY="${WL_XWAYLAND_DISPLAY:-}"

## The harness exports XDG_RUNTIME_DIR (the compositor + spool runtime dir). Assert
## it (self-assign so shellcheck sees an assignment, SC2154) -- absent means the
## re-exec under wl-headless-run did not happen; fail loud rather than use a bad dir.
XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:?wl-headless-run must export XDG_RUNTIME_DIR}"

run_dir="${XDG_RUNTIME_DIR}/msgcollector"
marker="${XDG_RUNTIME_DIR}/caller_got_sigusr2"
identifier="pbcancele2e"
progressbaridx="pbcancelidx"
yad_pid_file="${run_dir}/${identifier}_${progressbaridx}_yadprogresspid"

PASS=0
FAIL=0
pass() { printf '%s\n' "$0: PASS: $1"; PASS=$(( PASS + 1 )); }
fail() { printf '%s\n' "$0: FAIL: $1" >&2; FAIL=$(( FAIL + 1 )); }

dispatcher_pid=''
caller_pid=''
caller_script=''
cleanup() {
  ## Invoked via trap.
  # shellcheck disable=SC2317
  [ -z "${caller_pid}" ] || kill "${caller_pid}" 2>/dev/null || true
  # shellcheck disable=SC2317
  [ -z "${dispatcher_pid}" ] || kill "${dispatcher_pid}" 2>/dev/null || true
  # shellcheck disable=SC2317
  wait 2>/dev/null || true
  ## Remove the artifacts THIS test created (never the harness-owned spool/runtime
  ## dir): the generated caller script, the daemon log, and the sigusr2 marker.
  # shellcheck disable=SC2317
  [ -z "${caller_script}" ] || safe-rm --force -- "${caller_script}" || true
  # shellcheck disable=SC2317
  safe-rm --force -- "${marker}" "${XDG_RUNTIME_DIR}/dispatcher.log" || true
}
## Reap + clean on a Ctrl-C / kill mid-run too, not only a clean exit -- via the shared helper,
## which routes INT/TERM through `exit` so the signal is not swallowed (a bare
## `trap cleanup EXIT INT TERM` runs cleanup then CONTINUES the script).
# shellcheck source=../dist-ai-tests-common/signal-cleanup.bash
source "${common_dir}/signal-cleanup.bash"
dist_ai_trap_cleanup cleanup

safe-rm --force -- "${marker}"

## Phase 1 -- NEGATIVE CONTROL: the client ALONE (no daemon running) must render
## NO bar. This is what makes Phase 2's render attributable to the DAEMON rather
## than assumed: a client that still execs yad itself (the pre-refactor
## 'msgprogressbar ... & disown', or a regression back to it) would create the yad
## pid file HERE, with no daemon, and fail this assertion -- so a false green where
## the client renders and the daemon never runs is caught, not passed.
nd_id="pbcancelnodaemon"
nd_idx="pbcancelndidx"
nd_yad_pid_file="${run_dir}/${nd_id}_${nd_idx}_yadprogresspid"
"${msgcollector_libexec}/msgcollector" --progressbarx \
  --identifier "${nd_id}" --progressbaridx "${nd_idx}" \
  --progressbartitlex "No Daemon Control" --message "working" \
  --parentpid "$$" --done
nd_rendered=0
for _ in $(seq 1 15); do
  if [ -f "${nd_yad_pid_file}" ]; then
    nd_rendered=1
    break
  fi
  sleep 0.2
done
if [ "${nd_rendered}" = 0 ]; then
  pass "client alone renders no bar -- rendering is the daemon's job, not the client's"
else
  fail "client rendered a bar with NO daemon running (client still execs yad itself)"
fi
## Clear the control's spool drop so the daemon does not dispatch it in Phase 2.
safe-rm --force -- "${run_dir}/${nd_id}_${nd_idx}"*

## Phase 2 -- start the REAL msgdispatcher daemon (renders the bar, as in production).
"${msgcollector_libexec}/msgdispatcher" > "${XDG_RUNTIME_DIR}/dispatcher.log" 2>&1 &
dispatcher_pid="$!"

## Wait for the daemon's gui inotify watch to be live.
for _ in $(seq 1 100); do
  [ -p "${run_dir}/msgdispatcher_x_subshell_fifo" ] && break
  sleep 0.2
done

## The REAL caller: trap SIGUSR2 -> record + exit, then create the bar via the
## REAL client (passing its OWN pid as --parentpid) and stay alive for the signal.
## The client drops files and returns at once (it no longer execs yad), so the
## caller reaches the wait loop while the daemon renders.
caller_script="${XDG_RUNTIME_DIR}/cancel_e2e_caller.sh"
cat > "${caller_script}" <<EOF
#!/bin/bash
trap 'printf got > "${marker}"; exit 0' SIGUSR2
export MSGCOLLECTOR_PATH="${MSGCOLLECTOR_PATH}"
[ -z "${HELPER_SCRIPTS_PATH:-}" ] || export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_PATH:-}"
"${msgcollector_libexec}/msgcollector" --progressbarx \
  --identifier "${identifier}" --progressbaridx "${progressbaridx}" \
  --progressbartitlex "Cancel Bridge E2E" --message "working" \
  --parentpid \$\$ --done
for _ in \$(seq 1 600); do sleep 0.2; done
EOF
bash "${caller_script}" &
caller_pid="$!"

## Wait for the daemon to render the bar (msgprogressbar writes the yad pid file).
rendered=0
for _ in $(seq 1 150); do
  if [ -f "${yad_pid_file}" ]; then
    rendered=1
    break
  fi
  sleep 0.2
done
if [ "${rendered}" = 1 ]; then
  pass "daemon rendered the progress bar from the client's spool drop (Phase 1 proved it was not the client)"
else
  fail "daemon never rendered the bar (yad pid file ${yad_pid_file} absent)"
fi

## Cancel the bar and confirm the caller is signalled. yad --no-buttons: cancel is
## a window close (wlrctl, when the toplevel lists) or Escape (wtype, focused
## single window). Retry a few times so a slow map / backend variance cannot flake
## the trigger; assert on the OUTCOME (SIGUSR2 delivered), not the input method.
got=0
for _ in $(seq 1 30); do
  wlrctl toplevel close title:'Cancel Bridge E2E' 2>/dev/null || true
  wlrctl toplevel close app_id:yad 2>/dev/null || true
  wtype -k Escape 2>/dev/null || true
  for _ in 1 2 3 4 5; do
    if [ -f "${marker}" ]; then
      got=1
      break
    fi
    sleep 0.2
  done
  if [ "${got}" = 1 ]; then
    break
  fi
done
if [ "${got}" = 1 ]; then
  pass "cancel reached the caller: SIGUSR2 delivered to the _parentpid via the kill_helper bridge"
else
  fail "caller never received SIGUSR2 after cancel (bridge severed)"
fi

## The caller's trap exits the process; confirm it actually terminated (proc_dead
## counts a killed-but-unreaped zombie as dead).
terminated=0
for _ in $(seq 1 25); do
  if proc_dead "${caller_pid}"; then
    terminated=1
    break
  fi
  sleep 0.2
done
if [ "${terminated}" = 1 ]; then
  pass "caller noticed the signal and terminated"
else
  fail "caller did not terminate after SIGUSR2"
fi

if [ "${FAIL}" -ne 0 ]; then
  printf '%s\n' "---- dispatcher.log (tail) ----" >&2
  tail -30 -- "${XDG_RUNTIME_DIR}/dispatcher.log" 2>/dev/null >&2 || true
fi

printf '%s\n' "$0: Results: ${PASS} passed, ${FAIL} failed"
[ "${FAIL}" -eq 0 ]
