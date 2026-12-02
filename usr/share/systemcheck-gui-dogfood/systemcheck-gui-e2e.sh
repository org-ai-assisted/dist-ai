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

cleanup() {
  ## Restore the user manager's env to its pre-run state (set-to-prior or unset), then
  ## restart the daemon so it picks the restored env back up -- only if we wired it.
  if [ "${env_wired}" = "yes" ]; then
    local var line teardown_failed="no"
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
}

## Confirm the tall custom mode actually applied. grim captures the WHOLE output, so a
## probe frame's height equals the live display height; if wlr-randr silently failed to
## set the mode the display stays ~720 and a scrolled/clipped popup would still clear the
## h>300 capture gate -- a false-green capture with checks scrolled off. Fail loud instead.
verify_display_tall() {
  local out="$1" want_h="$2" min_h probe ph
  min_h=$(( want_h * 3 / 4 ))
  if ! wlr-randr --output HEADLESS-1 --custom-mode "1280x${want_h}" >"${out}/wlr-randr.log" 2>&1; then
    printf '%s\n' "wlr-randr could not set the 1280x${want_h} mode (see ${out}/wlr-randr.log)" >&2
    return 1
  fi
  sleep 1   ## let the mode settle before probing the live height
  probe="${out}/mode-probe.png"
  grim -t png "${probe}" >/dev/null 2>&1 || true
  ph="$(identify -format '%h' "${probe}" 2>/dev/null || printf '%s' 0)"
  if [ "${ph:-0}" -lt "${min_h}" ]; then
    printf '%s\n' "display height ${ph} below the ${want_h} tall mode (min ${min_h}); mode did not apply" >&2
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
  local lock="${1}.lock"
  [ -e "${lock}" ] || return 1
  if flock -n "${lock}" true >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

main() {
  trap cleanup EXIT

  ## A fresh work dir is staged per run, so ./out starts empty -- popup.png exists ONLY
  ## if this run writes it (on a confirmed capture), which is how the wrapper judges
  ## success. The poll trims into a scratch frame; popup.png is the authoritative copy.
  local out="./out"
  mkdir --parents -- "${out}"

  : "${XDG_RUNTIME_DIR:=/run/user/$(id -u)}"
  export XDG_RUNTIME_DIR

  ## Snapshot pre-existing wayland sockets so we can pick the one OUR labwc creates --
  ## never a stale socket or a foreign/live compositor's (which grim would capture and
  ## the wrapper would ship to the host).
  local s b
  local -A pre_sockets=()
  for s in "${XDG_RUNTIME_DIR}"/wayland-[0-9]*; do
    ## Record only LIVE foreign compositors; a STALE leftover must NOT be recorded, or
    ## labwc reusing its freed name below would be misread as "no new socket appeared".
    if [ -S "${s}" ] && socket_live "${s}"; then
      pre_sockets["$(basename -- "${s}")"]=1
    fi
  done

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

  local wd="" _
  for _ in $(seq 1 60); do
    for s in "${XDG_RUNTIME_DIR}"/wayland-[0-9]*; do
      ## Only a LIVE socket is a candidate: a stale leftover still passes -S but has no
      ## compositor behind it, so it must never be picked as OUR new display.
      if [ -S "${s}" ] && socket_live "${s}"; then
        b="$(basename -- "${s}")"
        if [ -z "${pre_sockets[${b}]:-}" ]; then
          wd="${b}"
          break
        fi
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
  env_wired="yes"
  systemctl --user set-environment WAYLAND_DISPLAY="${wd}" QT_QPA_PLATFORM=wayland XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR}"
  systemctl --user restart msgcollector-gui.service
  sleep 1
  systemctl --user is-active msgcollector-gui.service || true

  ## 3. the real full systemcheck GUI run. Synchronous: it writes every spool message
  ## then exits; the daemon draws the popup ASYNCHRONOUSLY afterwards.
  systemcheck --verbose --leak-tests --gui >"${out}/systemcheck.log" 2>&1 || true
  printf '%s\n' "systemcheck finished; polling for the popup to render..."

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
