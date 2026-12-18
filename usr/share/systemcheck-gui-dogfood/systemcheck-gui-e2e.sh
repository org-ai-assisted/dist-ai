#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Faithful end-to-end systemcheck GUI popup capture, run INSIDE a Kicksecure qube:
##   real `systemcheck --gui` -> msgcollector spool -> msgcollector-gui.service
##   (msgdispatcher) -> msgdispatcher_dispatch_x.py popup, DRAWN on a headless labwc
##   Wayland session, grim-captured. systemcheck generates the HTML; the real session
##   daemon renders it -- nothing hand-fed. Drives the REAL installed systemcheck +
##   msgcollector-gui.service in the qube (no synthetic copy).
##
## Staged + run by the host wrapper `systemcheck-gui-dogfood` via `sandbox run
## --pid-scope host` (needs the user systemd manager). Writes ./out/popup.png ONLY on a
## real capture; diagnostics (labwc.log, systemcheck.log, frame.png) always land in
## ./out/ so the wrapper's `--sync-pull` brings them back even when no popup rendered.
##
## Isolation (so it is safe against a concurrent compositor on the SAME qube, and a
## non-throwaway --target): kills ONLY the labwc it started (never a name pattern),
## binds + captures ONLY the wayland socket that labwc newly created, runs labwc with an
## isolated -C config dir (no autostart false-positive), and an EXIT trap restores the
## daemon's prior environment + restarts it, whatever the exit path.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## trap state (set by main, read by cleanup)
labwc_pid=""
env_wired="no"
saved_show=""
## Where stash_gui_spool moved the user's queued popups (empty = nothing stashed); cleanup
## restores them. A dogfood run must not destroy a real user's genuine queued popups.
gui_spool_stash=""
## Set by cleanup when GUI-daemon env teardown fails; cleanup then drops a ${out}/teardown-failed
## marker that the wrapper turns into a run failure (report failures as failures -- a
## half-restored daemon env is not a clean capture).
teardown_failed="no"
## The run's artifact dir (global so the EXIT-trap cleanup can drop its marker there). main
## re-creates it; the wrapper judges success by ${out}/popup.png and syncs ${out} back.
out="./out"

cleanup() {
  ## Restore the user manager's env to its pre-run state (set-to-prior or unset), then
  ## restart the daemon so it picks the restored env back up -- only if we wired it.
  if [ "${env_wired}" = "yes" ]; then
    local var line
    for var in WAYLAND_DISPLAY QT_QPA_PLATFORM XDG_RUNTIME_DIR; do
      line="$(printf '%s\n' "${saved_show}" | grep -E "^${var}=" || true)"
      if [ -n "${line}" ]; then
        systemctl --user set-environment "${line}" >/dev/null 2>&1 \
          || { teardown_failed="yes"; printf '%s\n' "WARN: could not restore ${var} in the user manager env" >&2; }
      else
        systemctl --user unset-environment "${var}" >/dev/null 2>&1 \
          || { teardown_failed="yes"; printf '%s\n' "WARN: could not unset ${var} from the user manager env" >&2; }
      fi
    done
    ## A failed env restore leaves the daemon about to be restarted pointed at the headless
    ## display we then kill -- surface it rather than reporting a clean capture over a now-
    ## broken msgcollector-gui.service.
    if ! systemctl --user restart msgcollector-gui.service >/dev/null 2>&1; then
      teardown_failed="yes"
      printf '%s\n' "WARN: could not restart msgcollector-gui.service after env restore" >&2
    fi
    if [ "${teardown_failed}" = "yes" ]; then
      printf '%s\n' "WARN: GUI daemon env teardown incomplete; msgcollector-gui.service may be left pointed at the killed headless display" >&2
    fi
  fi
  ## Kill ONLY our own labwc, and WAIT for it so it is gone (and done writing its log)
  ## before the wrapper's `--sync-pull` reads the tree.
  if [ -n "${labwc_pid}" ]; then
    kill "${labwc_pid}" >/dev/null 2>&1 || true
    wait "${labwc_pid}" 2>/dev/null || true
  fi
  ## Surface a broken teardown WITHOUT breaking the harness: the payload must still exit 0 so
  ## `sandbox run --sync-pull` (rc-0-only) brings ./out back with its diagnostics, exactly as a
  ## failed capture does. Drop a marker the wrapper turns into a run failure, so a broken
  ## msgcollector-gui.service can no longer read as a clean capture (a non-zero EXIT-trap exit
  ## would instead abort the pull and lose every diagnostic).
  mkdir --parents -- "${out}" 2>/dev/null || true
  if [ "${teardown_failed}" = "yes" ]; then
    printf '%s\n' "GUI daemon env teardown FAILED; msgcollector-gui.service may be left pointed at the killed headless display" \
      > "${out}/teardown-failed" 2>/dev/null || true
  else
    ## POSITIVE confirmation the teardown completed. The wrapper requires it, so a
    ## failure-only marker that could not be written (ENOSPC / read-only fs) or
    ## that is a directory its `-f` test misses can no longer read as a clean
    ## capture -- absence of this marker fails the run CLOSED.
    printf '%s\n' "ok" > "${out}/teardown-ok" 2>/dev/null || true
  fi
  ## Restore the user's stashed popups LAST -- after the daemon is back on its own env (so they
  ## are redrawn by the user's real session, not consumed by our headless daemon). Independent of
  ## the teardown markers: a restore failure leaves the popups recoverable in the stash, it does
  ## not turn a clean capture into a failed one.
  restore_gui_spool "${gui_spool_stash}"
}

## Confirm the tall custom mode actually applied. grim captures the WHOLE output, so a
## probe frame's height equals the live display height; if wlr-randr silently failed to
## set the mode the display stays ~720 and a scrolled/clipped popup would still clear the
## h>300 capture gate -- a false-green capture with checks scrolled off. Fail loud instead.
verify_display_tall() {
  local out="$1" want_h="$2" probe ph
  if ! wlr-randr --output HEADLESS-1 --custom-mode "1280x${want_h}" >"${out}/wlr-randr.log" 2>&1; then
    printf '%s\n' "wlr-randr could not set the 1280x${want_h} mode (see ${out}/wlr-randr.log)" >&2
    return 1
  fi
  sleep 1   ## let the mode settle before probing the live height
  probe="${out}/mode-probe.png"
  ## FAIL CLOSED. Drop any stale probe first (a leftover from a prior call in this out dir would
  ## be read as the live height), require grim to actually capture, require a PURELY-numeric
  ## height, and require it to MATCH the requested tall mode. A 3/4 floor accepted a clipped
  ## shorter display (e.g. 2048 for a 2600 request), and a non-numeric / partial / concatenated
  ## identify result under `[ -lt ]` exits 2 -- which an `if` reads as false, i.e. "tall". None
  ## of those may read as a tall display: a clipped popup must not pass as a successful capture.
  safe-rm --force -- "${probe}"
  if ! grim -t png "${probe}" >/dev/null 2>&1; then
    printf '%s\n' "grim could not capture the mode-probe frame" >&2
    return 1
  fi
  ph="$(identify -format '%h\n' "${probe}" 2>/dev/null | head -n1 || true)"
  case "${ph}" in
    ''|*[!0-9]*)
      printf '%s\n' "could not read a numeric probe height (identify gave: ${ph:-<empty>})" >&2
      return 1
      ;;
  esac
  ## A real display height is a few digits; a very long all-digit string (corrupted/concatenated
  ## identify output) overflows bash's signed-64-bit `[ -lt ]`, which then exits 2 -- read by the
  ## `if` as "not less", i.e. fail-OPEN. Reject an implausibly long value (identify prints no
  ## leading zeros, so length is the digit count).
  if [ "${#ph}" -gt 7 ]; then
    printf '%s\n' "implausible probe height '${ph}' (>7 digits); refusing rather than overflowing the compare" >&2
    return 1
  fi
  if [ "${ph}" -lt "${want_h}" ]; then
    printf '%s\n' "display height ${ph} below the requested ${want_h} tall mode; mode did not apply" >&2
    return 1
  fi
  return 0
}

## A wayland socket is LIVE only while a compositor holds its companion `<name>.lock`
## (libwayland flocks it for the socket's lifetime). A non-blocking flock that SUCCEEDS
## means NO holder -- the socket is a crashed compositor's STALE leftover, not a live
## session. Used to exclude stale sockets from BOTH the pre-run snapshot and discovery,
## so a stale `wayland-0` neither hides OUR labwc (when labwc reuses that freed name) nor
## is itself mistaken for the new socket. No lock file -> treat as not-live (junk).
socket_live() {
  local lock="${1}.lock" fd rc
  ## Require a REGULAR, NON-SYMLINK lock file. `[ -e ]` would accept a FIFO, and the
  ## blocking `exec {fd}<` below would then wait forever for a writer -- hanging the
  ## whole e2e. `-f` dereferences, so ALSO reject a symlink (`-L`): libwayland's lock
  ## is a regular file IT creates in XDG_RUNTIME_DIR, never a symlink. A planted
  ## `wayland-N.lock` symlinked onto OUR labwc's real lock would otherwise pass this
  ## liveness probe (the flock conflict is real -- labwc holds it) AND holder_is_labwc
  ## (readlink canonicalizes to labwc's own lock), binding us to the attacker's decoy
  ## SOCKET that sorts ahead by glob order. Anything but a real regular file -> not-live.
  [ -f "${lock}" ] || return 1
  if [ -L "${lock}" ]; then return 1; fi
  ## Open the lock OURSELVES, so "no holder" (our non-blocking flock ACQUIRES ->
  ## stale) is told apart from "cannot even test it" (open fails: a permission
  ## denial on the lock, e.g. a chmod-000 lock -> return 1 here). An untestable
  ## lock is treated as NOT live, never as held. The `2>/dev/null` is GROUP-SCOPED:
  ## a command-less `exec <redir> 2>/dev/null` makes BOTH redirections PERMANENT in the
  ## current shell, silently pointing our OWN fd 2 at /dev/null for the rest of the run
  ## (swallowing every later diagnostic -- and, in the test harness, every `fail`).
  { exec {fd}<"${lock}"; } 2>/dev/null || return 1
  ## `-E 42`: with `-n`, a CONFLICT (another process holds the lock) exits 42, and
  ## acquisition exits 0. Any OTHER non-zero is an flock ERROR (binary missing ->
  ## 127, usage, OS error) -- untestable, NOT a held lock. Branching only on
  ## success-vs-failure (the old `if flock ...`) wrongly read every such error as
  ## "held/live", so a stale socket plus a broken flock could be taken for the live
  ## display. Classify explicitly; an error is treated as NOT live, never as held.
  ## `|| rc="$?"`: capture the status WITHOUT letting errexit abort a DIRECT socket_live
  ## call on the conflict (42) path before the fd is closed below (in-script callers run it
  ## in an `if` so errexit is already suppressed, but a direct call must not leak the fd).
  rc=0
  flock -n -E 42 "${fd}" 2>/dev/null || rc="$?"
  ## Group-scoped, same reason as the open above: a bare `exec {fd}<&- 2>/dev/null`
  ## would make fd 2 -> /dev/null permanent for the whole shell.
  { exec {fd}<&-; } 2>/dev/null || true
  case "${rc}" in
    0)
      ## acquired -> no compositor holds it -> stale leftover
      return 1
      ;;
    42)
      ## conflict -> a compositor holds it -> live
      return 0
      ;;
    *)
      ## flock error -> untestable -> NOT live, never held
      return 1
      ;;
  esac
}

## True if PID actually HOLDS the flock on PATH -- an fd in /proc/<pid>/fd resolves to PATH
## *and* that fd holds a FLOCK. Ties the chosen wayland socket to OUR labwc: libwayland keeps
## `<name>.lock` flock-held (a REGULAR file, so its fd readlinks to the path -- the listening
## socket fd would only show `socket:[inode]`) for the display's lifetime. socket_live proves
## SOME holder exists; this proves OUR labwc is that holder, so a concurrent FOREIGN compositor
## that wins the sorted glob is never bound-to and captured. Resolution ALONE is insufficient:
## an inherited/duplicated OPEN-but-unlocked fd (or PATH symlinked onto another file labwc merely
## has open, e.g. its own log) would match on readlink; the flock check is the ownership proof.
holder_is_labwc() {
  local path="${1}" pid="${2}" fd target want
  [ -n "${pid}" ] || return 1
  [ -d "/proc/${pid}/fd" ] || return 1
  ## Canonicalize PATH to match the kernel-canonical readlink of the fd: a trailing slash
  ## (/run/user/1000//wayland-0.lock) or a symlinked prefix (/var/run -> /run) in
  ## XDG_RUNTIME_DIR would otherwise never string-equal the target, rejecting our own labwc.
  want="$(readlink --canonicalize -- "${path}" 2>/dev/null)" || want="${path}"
  [ -n "${want}" ] || want="${path}"
  for fd in "/proc/${pid}/fd"/*; do
    target="$(readlink -- "${fd}" 2>/dev/null)" || continue
    [ "${target}" = "${want}" ] || continue
    ## OWNERSHIP, not mere resolution: fdinfo prints a `lock:` line IFF this fd holds a
    ## lock; FLOCK is libwayland's type. The fd number is the basename of the fd entry.
    if grep --quiet --no-messages '^lock:.*FLOCK' "/proc/${pid}/fdinfo/${fd##*/}"; then
      return 0
    fi
  done
  return 1
}

## Move (NOT delete) any QUEUED GUI popup spool drawers aside before the systemcheck run, so the
## restarted daemon starts with an empty spool and the ONLY popup it draws (and grim captures) is
## systemcheck's OWN output. A stale/queued popup of ANY identifier would otherwise be redrawn and
## clear the height-only capture gate -- a false success unrelated to systemcheck. We STASH rather
## than remove (cleanup restores): a dogfood run on a REAL system must not permanently destroy a
## user's genuine queued popups (e.g. apt-updates). The stash is a hidden subdir of the spool
## itself -- same filesystem (atomic rename), user-owned, NOT matched by the daemon's
## `<spool>/*_messagex` glob, and never pulled back into ./out. Progressbar fifos are untouched.
## Records the stash path in the gui_spool_stash global for cleanup's restore_gui_spool.
stash_gui_spool() {
  local spool="${1}" stash="" f base
  gui_spool_stash=""
  [ -d "${spool}" ] || return 0
  for f in "${spool}"/*_messagex "${spool}"/*_passivepopupqueuex; do
    [ -e "${f}" ] || continue
    if [ -z "${stash}" ]; then
      ## Per-run unique dir (mktemp) so a prior run's un-restored popup is never
      ## clobbered by this run's stash. Hidden + not matched by the daemon glob.
      stash="$(mktemp --directory -- "${spool}/.dogfood-stash.XXXXXX")" || return 1
      ## Record NOW (before the moves) so cleanup restores partial moves on abort.
      gui_spool_stash="${stash}"
    fi
    base="$(basename -- "${f}")"
    ## Fail-closed: a popup we cannot move OUT of the spool would be redrawn and
    ## captured as a false success, so a stash failure MUST abort the run (the
    ## caller exits non-zero), never return 0 leaving a dirty spool.
    mv -- "${f}" "${stash}/${base}" || return 1
  done
  return 0
}

## Restore the stashed popups after the capture + daemon teardown, so a real user's queued popups
## survive the dogfood run (redrawn by the user's own next msgdispatcher session). Best-effort: on
## any failure leave the file IN the stash (recoverable) and WARN -- NEVER delete a user's popup.
restore_gui_spool() {
  local stash="${1}" spool f base
  [ -n "${stash}" ] || return 0
  [ -d "${stash}" ] || return 0
  spool="$(dirname -- "${stash}")"
  for f in "${stash}"/*_messagex "${stash}"/*_passivepopupqueuex; do
    [ -e "${f}" ] || continue
    base="$(basename -- "${f}")"
    ## --no-clobber: a NEWER popup of the same id written to the spool during the
    ## capture window WINS -- never overwrite it with our older stashed copy.
    ## --no-target-directory: if ${spool}/${base} is a DIRECTORY, plain mv would move
    ## the file INTO it (${base}/${base}) -- source gone, so the recoverability WARN
    ## below never fires and the popup is silently lost; -T refuses a dir target
    ## instead, leaving the source in the stash for the WARN to report.
    mv --no-clobber --no-target-directory -- "${f}" "${spool}/${base}" 2>/dev/null || true
    ## Source still present => skipped (collision) or move failed: leave it in the
    ## stash (recoverable) and WARN. Never delete a user's popup.
    if [ -e "${f}" ]; then
      printf '%s\n' "WARN: did not restore ${base} to ${spool} (newer popup present or move failed; left in ${stash})" >&2
    fi
  done
  ## Drop the stash dir only if now empty (everything restored); keep it + contents otherwise.
  rmdir -- "${stash}" 2>/dev/null || true
}

main() {
  trap cleanup EXIT

  ## A fresh work dir is staged per run, so ./out starts empty -- popup.png exists ONLY
  ## if this run writes it (on a confirmed capture), which is how the wrapper judges
  ## success. The poll trims into a scratch frame; popup.png is the authoritative copy.
  ## `out` is a module global (the EXIT-trap cleanup drops its teardown marker there).
  out="./out"
  mkdir --parents -- "${out}"

  : "${XDG_RUNTIME_DIR:=/run/user/$(id -u)}"
  export XDG_RUNTIME_DIR

  ## Isolated config dir: bare labwc would load ~/.config/labwc + /etc/xdg/labwc
  ## autostart (panel/wallpaper), inflating the trim into a false-positive capture.
  local cfg="${out}/labwc-config"
  mkdir --parents -- "${cfg}"

  ## 1. headless labwc Wayland session. Tall output so the dialog auto-sizes to the FULL
  ## message: msgdispatcher_dispatch_x.py setSize() grows the dialog to content height
  ## when it fits availableGeometry.height-25 -> no scrollbar, every line in one grab.
  export WLR_BACKENDS=headless WLR_RENDERER=pixman
  labwc -C "${cfg}" >"${out}/labwc.log" 2>&1 &
  labwc_pid="$!"

  local wd="" _ s
  for _ in $(seq 1 60); do
    for s in "${XDG_RUNTIME_DIR}"/wayland-[0-9]*; do
      ## OWNERSHIP is the decisive test: the socket whose `.lock` OUR labwc holds. More precise
      ## than a pre-run snapshot -- it ACCEPTS a freed name our labwc reused, and REJECTS a
      ## concurrent foreign compositor's socket, with no snapshot to go stale. socket_live stays
      ## as a cheap liveness pre-filter (a stale leftover has no holder, so no labwc lock either).
      if [ -S "${s}" ] && socket_live "${s}" && holder_is_labwc "${s}.lock" "${labwc_pid}"; then
        wd="$(basename -- "${s}")"
        break
      fi
    done
    if [ -n "${wd}" ]; then
      break
    fi
    sleep 0.2
  done
  if [ -z "${wd}" ]; then
    printf '%s\n' "no NEW wayland socket appeared; labwc failed to start (see ${out}/labwc.log)" >&2
    return 0
  fi
  export WAYLAND_DISPLAY="${wd}" QT_QPA_PLATFORM=wayland
  printf '%s\n' "WAYLAND_DISPLAY=${wd}"
  if ! verify_display_tall "${out}" 2600; then
    printf '%s\n' "tall mode did not apply; a capture would clip checks out of the popup; see ${out}/" >&2
    return 0
  fi

  ## 2. wire the GUI daemon to THIS display + restart so its popup subprocess inherits
  ## it. Save the daemon's prior env FIRST so the EXIT trap restores it (a non-throwaway
  ## --target may have a real session env we must not clobber).
  if ! saved_show="$(systemctl --user show-environment 2>/dev/null)"; then
    printf '%s\n' "systemctl --user show-environment failed; the user manager is unusable so the GUI daemon cannot be wired -- skipping capture rather than clobbering its env; see ${out}/" >&2
    return 0
  fi
  ## Stash any queued popup aside BEFORE the restart, so the restarted daemon starts with an empty
  ## spool and the only popup drawn is the systemcheck run's own (step 3). cleanup restores them.
  if ! stash_gui_spool "/run/user/$(id -u)/msgcollector"; then
    ## Capture stays blocked (no popup.png written -> the wrapper reports failure), but return 0
    ## like every other abort path so the rc-0-only --sync-pull still brings ./out diagnostics back.
    printf '%s\n' "ERROR: could not stash pre-existing GUI popups out of the spool; aborting to avoid capturing a stale popup as a false success; see ${out}/" >&2
    return 0
  fi
  ## Mark wired RIGHT BEFORE the env actually changes -- not earlier. cleanup restores the saved
  ## env + restarts the daemon only when env_wired=yes, so an abort BEFORE this point (e.g. a stash
  ## failure) must NOT trigger a restore of an env this run never touched (that would clobber a
  ## concurrently-changed user-manager env back to a stale snapshot). Set it BEFORE the call (not
  ## after) so even a partial set-environment is still torn down.
  env_wired="yes"
  systemctl --user set-environment WAYLAND_DISPLAY="${wd}" QT_QPA_PLATFORM=wayland XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR}"
  systemctl --user restart msgcollector-gui.service
  sleep 1
  systemctl --user is-active msgcollector-gui.service || true

  ## 3. the real full systemcheck GUI run. Synchronous: it writes every spool message
  ## then exits; the daemon draws the popup ASYNCHRONOUSLY afterwards.
  local sc_rc=0
  systemcheck --verbose --leak-tests --gui >"${out}/systemcheck.log" 2>&1 || sc_rc="$?"
  printf '%s\n' "${sc_rc}" > "${out}/systemcheck.rc"
  ## Record rc for diagnostics but do NOT gate the capture on sc_rc==0: systemcheck exits 1
  ## for BENIGN findings (pending apt updates, a degraded service) -- the normal case this
  ## tool captures. The false-green defense is the spool PRE-CLEAR above (the captured popup
  ## is necessarily systemcheck's own output), not the exit status. Do NOT add an rc==0 gate.
  printf '%s\n' "systemcheck finished (rc=${sc_rc}); polling for the popup to render..."

  ## 4. poll for the daemon-drawn popup to appear + settle, then capture it.
  local captured="no" h h2
  for _ in $(seq 1 40); do
    sleep 1
    grim -t png "${out}/frame.png" >/dev/null 2>&1 || continue
    convert "${out}/frame.png" -fuzz 8% -trim +repage "${out}/trim.png" >/dev/null 2>&1 || continue
    h="$(identify -format '%h' "${out}/trim.png" 2>/dev/null || true)"
    if [ "${h:-0}" -gt 300 ]; then
      sleep 2   ## let the Qt dialog finish painting
      ## || continue (NOT || true): a failed settle re-capture must NOT fall
      ## through to re-read this iteration's PRE-settle trim.png (still h>300) and
      ## publish without a validated settled capture -- match the first-capture guard.
      grim -t png "${out}/frame.png" >/dev/null 2>&1 || continue
      convert "${out}/frame.png" -fuzz 8% -trim +repage "${out}/trim.png" >/dev/null 2>&1 || continue
      ## Re-validate after the settle: a transient window (closing progress bar, passive
      ## notification) can inflate iteration 1 then vanish during the sleep.
      h2="$(identify -format '%h' "${out}/trim.png" 2>/dev/null || true)"
      if [ "${h2:-0}" -gt 300 ]; then
        cp -- "${out}/trim.png" "${out}/popup.png"
        captured="yes"
        break
      fi
    fi
  done
  printf '%s\n' "captured=${captured}"

  if [ "${captured}" = "yes" ]; then
    identify -format 'popup size: %wx%h\n' "${out}/popup.png" 2>/dev/null || true
  else
    ## No popup.png is written, so the wrapper reports failure; return 0 so --sync-pull
    ## still brings the diagnostics in ./out/ back to the host.
    printf '%s\n' "no popup captured; see ${out}/ (labwc.log, systemcheck.log, frame.png)" >&2
  fi
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
  main "$@"
fi
