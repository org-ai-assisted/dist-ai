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
## --pid-scope host` (needs the user systemd manager). Writes ./out/popup.png.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

main() {
  local out="./out"
  mkdir --parents -- "${out}"

  : "${XDG_RUNTIME_DIR:=/run/user/$(id -u)}"
  export XDG_RUNTIME_DIR

  ## A stale labwc from a prior run holds the wayland/X socket -> clean first. This runs
  ## in a DEDICATED single-user qube, so an exact-name match is safe here (NOT on the
  ## shared host, where safe-pkill is mandatory).
  pkill -x labwc >/dev/null 2>&1 || true
  sleep 1

  ## 1. headless labwc Wayland session. Tall output so the dialog auto-sizes to the FULL
  ## message: msgdispatcher_dispatch_x.py setSize() grows the dialog to content height
  ## when it fits availableGeometry.height-25 -> no scrollbar, every line in one grab.
  export WLR_BACKENDS=headless WLR_RENDERER=pixman
  labwc >"${out}/labwc.log" 2>&1 &
  local labwc_pid="$!"

  local wd="" s _
  for _ in $(seq 1 60); do
    for s in "${XDG_RUNTIME_DIR}"/wayland-[0-9]*; do
      if [ -S "${s}" ]; then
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
    printf '%s\n' "no wayland socket appeared" >&2
    return 1
  fi
  export WAYLAND_DISPLAY="${wd}" QT_QPA_PLATFORM=wayland
  printf '%s\n' "WAYLAND_DISPLAY=${wd}"
  wlr-randr --output HEADLESS-1 --custom-mode 1280x2600 >/dev/null 2>&1 || true

  ## 2. wire the GUI daemon to THIS display + restart so its popup subprocess inherits it.
  ## systemcheck itself strips DISPLAY/WAYLAND on purpose -- the UNCONFINED daemon owns
  ## the display, so this is where it must be set.
  systemctl --user set-environment WAYLAND_DISPLAY="${wd}" QT_QPA_PLATFORM=wayland XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR}"
  systemctl --user restart msgcollector-gui.service
  sleep 1
  systemctl --user is-active msgcollector-gui.service || true

  ## 3. the real full systemcheck GUI run. Synchronous: it writes every spool message
  ## then exits; the daemon draws the popup ASYNCHRONOUSLY afterwards.
  systemcheck --verbose --leak-tests --gui >"${out}/systemcheck.log" 2>&1 || true
  printf '%s\n' "systemcheck finished; polling for the popup to render..."

  ## 4. poll for the daemon-drawn popup to appear + settle, then capture it.
  local captured="no" h
  for _ in $(seq 1 40); do
    sleep 1
    grim -t png "${out}/frame.png" >/dev/null 2>&1 || continue
    convert "${out}/frame.png" -fuzz 8% -trim +repage "${out}/popup.png" >/dev/null 2>&1 || continue
    h="$(identify -format '%h' "${out}/popup.png" 2>/dev/null || true)"
    if [ "${h:-0}" -gt 300 ]; then
      sleep 2   ## let the Qt dialog finish painting
      grim -t png "${out}/frame.png" >/dev/null 2>&1 || true
      convert "${out}/frame.png" -fuzz 8% -trim +repage "${out}/popup.png" >/dev/null 2>&1 || true
      captured="yes"
      break
    fi
  done
  printf '%s\n' "captured=${captured}"
  identify -format 'popup size: %wx%h\n' "${out}/popup.png" 2>/dev/null || true

  ## 5. teardown: clear the daemon env back to clean, stop labwc.
  systemctl --user unset-environment WAYLAND_DISPLAY QT_QPA_PLATFORM >/dev/null 2>&1 || true
  systemctl --user restart msgcollector-gui.service >/dev/null 2>&1 || true
  kill "${labwc_pid}" >/dev/null 2>&1 || true

  if [ "${captured}" != "yes" ]; then
    printf '%s\n' "no popup captured; see ${out}/" >&2
    return 1
  fi
}

main "$@"
