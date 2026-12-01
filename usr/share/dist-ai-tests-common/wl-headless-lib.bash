#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced-only fragment; a top-level strict-mode block would leak
## set -o errexit/nounset into the consumer (every caller already sets it).

## Single source for bringing up a private, headless Wayland compositor for tests and
## screenshot capture. SOURCE this file; it defines functions, sets nothing on load.
##
## The one idiomatic recipe: labwc (wlroots) on WLR_BACKENDS=headless + WLR_RENDERER=pixman
## (software, no GPU). Real compositor rendering -- unlike QT_QPA_PLATFORM=offscreen it has
## the full activation/decoration/input path -- so Qt/GTK clients render exactly as onscreen.
## Native Wayland clients connect to WAYLAND_DISPLAY; X11-only clients (xterm/urxvt/st) reach
## labwc's own Xwayland at WL_XWAYLAND_DISPLAY. grim (wlr-screencopy) captures the output.
##
## Callers:
##   wl-headless-run                 -- run one command against the compositor (Qt suites)
##   secure-terminal-shots capture   -- one compositor, many per-window grabs
##   setup-wizard / sdwdate-gui / private-ai-config headless-capture
##
## API (all set/export into the SOURCING shell):
##   wl_headless_start [--runtime DIR] [--icon-theme NAME]
##       Bring up labwc; export XDG_RUNTIME_DIR, WLR_BACKENDS, WLR_RENDERER, WAYLAND_DISPLAY,
##       WL_XWAYLAND_DISPLAY, XCURSOR_PATH/THEME/SIZE. Set WL_HEADLESS_LABWC_PID and
##       WL_HEADLESS_RUNTIME (+ WL_HEADLESS_RUNTIME_MINTED=1 if it minted the dir). The pointer
##       is hidden (transparent Xcursor) so a per-window trim crop is exact. With --icon-theme,
##       labwc resolves each window's titlebar favicon via that theme (app-id -> .desktop ->
##       Icon= -> theme). Returns non-zero (compositor log dumped to stderr) if no socket.
##   wl_headless_stop
##       Kill labwc; remove the runtime dir only if wl_headless_start minted it. Idempotent.
##   wl_headless_capture_window <outfile.png>
##       grim the whole output, trim the black field to the single visible window. Returns 2 if
##       the trimmed result is degenerate (no window rendered).
##   wl_headless_capture_settled <outfile.png> [tries] [max-diff-px]
##       As capture_window, but grab until two consecutive frames match (rendering settled), then
##       write the stable frame. Returns non-zero WITHOUT writing the output if it never
##       stabilises within tries -- so a mid-paint frame is never published.
##
## helper-scripts 'has' for command-presence checks (R-090).
# shellcheck disable=SC1091
source /usr/libexec/helper-scripts/has.bsh

## Directory holding this lib + its wl-blank-cursor.py sibling.
_wl_headless_lib_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

## The X socket dir is fixed by the X protocol; libX11/wlroots look here and ignore TMPDIR.
## style-ok: no-tmp-hardcode -- protocol-fixed X socket directory, cannot be relocated to ${TMP}
_wl_x11_socket_dir='/tmp/.X11-unix'

## --- X11 socket-dir id-squash self-heal (default-namespace sandboxes) ---------------------
##
## A user-namespaced sandbox (Qubes 'sandbox run/exec' DEFAULT) idmaps the real uid to itself
## but squashes every OTHER owner to nobody(65534). So a root-owned /tmp/.X11-unix reads as
## nobody INSIDE the namespace; Xwayland then refuses it ("not owned by root or us") and labwc
## never publishes its Wayland socket -- every Qt suite fails to start. The historical
## workaround ran the whole sandbox under a shared (non-squashing) namespace ('--no-pidns'), a
## flag every caller had to REMEMBER -> skipped. Instead self-heal: when the squash is detected,
## re-exec the entry script inside its OWN user+mount+net namespace with root mapped to us
## (--map-root-user) and a FRESH private tmpfs on /tmp/.X11-unix -- inside that namespace the dir
## is genuinely root-owned (== us), Xwayland accepts it, and the compositor comes up. CI and the
## host are NOT squashed (owner reads as root/us) -> the gate is false -> byte-for-byte no-op.

## True iff /tmp/.X11-unix EXISTS and its owner is neither root(0) nor the current uid -- the
## id-squash view. An absent dir is NOT squashed (Xwayland, or our setup, creates it owned by
## us; nothing to heal).
_wl_headless_x11_squashed() {
   local owner
   [ -d "${_wl_x11_socket_dir}" ] || return 1
   owner="$(stat -c '%u' -- "${_wl_x11_socket_dir}" 2>/dev/null)" || return 1
   case "${owner}" in ''|*[!0-9]*) return 1 ;; esac
   [ "${owner}" = '0' ] && return 1
   [ "${owner}" = "$(id -u)" ] && return 1
   return 0
}

## Inside the re-exec'd namespace: give this lane a private, genuinely-owned X socket dir. A
## fresh tmpfs root inode is owned by the namespace root (== us via --map-root-user), so
## Xwayland's owner check passes; mode 1777 mirrors the real /tmp/.X11-unix (sticky, world-rwx).
## lo up: --net gave this lane its own network namespace so its Xwayland's abstract socket
## (@/tmp/.X11-unix/X0, a NET-namespace object) cannot collide with a parallel lane's, and any
## X client dialing localhost still has loopback.
_wl_headless_setup_private_x11() {
   mkdir --parents -- "${_wl_x11_socket_dir}"
   ## Unguarded on purpose: called only from the WL_HEADLESS_UNSHARED second pass, once per freshly
   ## created `unshare --mount` namespace (the guard short-circuits re-entry), so the target is a
   ## pristine dir in a private mount namespace with no prior tmpfs to stack on -- a double mount
   ## cannot occur, so no mountpoint pre-check is warranted.
   mount -t tmpfs -o mode=1777 tmpfs "${_wl_x11_socket_dir}"
   ip link set lo up
}

## Call at the TOP of a compositor entry script -- `wl_headless_selfheal_reexec "$0" "$@"` --
## BEFORE it parses args or mints any state, so the re-exec restarts the whole flow cleanly and
## every child (labwc, Xwayland, the Qt/X clients, grim) shares the one namespace and its private
## /tmp/.X11-unix. WL_HEADLESS_UNSHARED guards the re-exec loop. Not squashed -> returns at once,
## nothing changes.
wl_headless_selfheal_reexec() {
   local self="$1"
   shift
   ## Second pass (already inside the namespace): finish the private-dir setup, then continue.
   if [ -n "${WL_HEADLESS_UNSHARED:-}" ]; then
      _wl_headless_setup_private_x11
      return 0
   fi
   ## CI/host: not squashed -> the existing bringup path runs unchanged.
   _wl_headless_x11_squashed || return 0
   ## Squashed but no namespace tool -> warn and continue best-effort; the compositor's socket
   ## wait will fail LOUD if bringup does not recover, which is honest, not a silent green.
   if ! has unshare; then
      printf '%s\n' 'wl_headless_selfheal_reexec: /tmp/.X11-unix id-squashed but unshare (Debian: util-linux) missing; cannot self-heal, compositor bringup may fail.' >&2
      return 0
   fi
   local -a reexec=(env WL_HEADLESS_UNSHARED=1 unshare --user --map-root-user --mount --net -- "${self}" "$@")
   ## Test seam: WL_HEADLESS_UNSHARE names a recorder that captures the argv instead of spawning
   ## a real namespace (a nested userns cannot be asserted portably in a CI unit test). The
   ## recorder just records and exits, so no loop and no real namespace.
   if [ -n "${WL_HEADLESS_UNSHARE:-}" ]; then
      ## style-ok: R-103 -- deliberate re-exec into the private namespace (test-seam recorder);
      ## nothing is set up yet, so no trap/cleanup is bypassed.
      exec "${WL_HEADLESS_UNSHARE}" "${reexec[@]}"
   fi
   ## style-ok: R-103 -- deliberate re-exec of this entry script into a private user+mount+net
   ## namespace with a root-owned /tmp/.X11-unix; the WL_HEADLESS_UNSHARED guard above makes the
   ## re-run skip straight to the private-dir setup. Nothing is set up yet, so no trap is bypassed.
   exec "${reexec[@]}"
}

wl_headless_start() {
   local runtime='' icon_theme='' output_scale=1
   while [ "$#" -gt 0 ]; do
      ## Every option here takes a value; guard the value so a missing one is a clean usage
      ## error, not an unbound-variable abort (nounset caller) or a shift-past-end spin.
      case "$1" in
         --runtime|--icon-theme|--output-scale)
            if [ "$#" -lt 2 ]; then
               printf '%s\n' "wl_headless_start: ${1} needs a value" >&2
               return 2
            fi
            ;;
      esac
      case "$1" in
         --runtime)
            runtime="$2"
            shift 2
            ;;
         --icon-theme)
            icon_theme="$2"
            shift 2
            ;;
         --output-scale)
            output_scale="$2"
            shift 2
            ;;
         *)
            printf '%s\n' "wl_headless_start: unknown option '$1'" >&2
            return 2
            ;;
      esac
   done
   ## icon-theme is interpolated into rc.xml; keep it a plain theme name so a stray '&' or '<'
   ## cannot break (or inject into) the XML and silently disable the whole config.
   case "${icon_theme}" in
      *[!A-Za-z0-9._-]*)
         printf '%s\n' "wl_headless_start: --icon-theme must be a plain theme name, got '${icon_theme}'" >&2
         return 2
         ;;
   esac

   if ! has labwc; then
      printf '%s\n' 'wl_headless_start: labwc not installed (Debian: labwc); cannot start a headless Wayland compositor.' >&2
      return 127
   fi

   ## Save the caller's runtime/display env so wl_headless_stop can restore it -- a long-lived
   ## sourcing shell must not be left pointing at the (removed) private runtime dir.
   WL_HEADLESS_SAVED_XDG_SET="${XDG_RUNTIME_DIR+1}"; WL_HEADLESS_SAVED_XDG="${XDG_RUNTIME_DIR:-}"
   WL_HEADLESS_SAVED_WL_SET="${WAYLAND_DISPLAY+1}"; WL_HEADLESS_SAVED_WL="${WAYLAND_DISPLAY:-}"

   WL_HEADLESS_RUNTIME_MINTED=''
   if [ -z "${runtime}" ]; then
      runtime="$(mktemp --directory)"
      WL_HEADLESS_RUNTIME_MINTED=1
   fi
   ## Create a caller-supplied --runtime that does not exist yet, so the chmod (and everything
   ## below) has a dir to act on -- otherwise, under the caller's set -e (this fragment runs
   ## without its own), a chmod of a missing path aborts the WHOLE calling shell.
   install -d -m 700 -- "${runtime}"
   WL_HEADLESS_RUNTIME="${runtime}"
   export XDG_RUNTIME_DIR="${runtime}"
   export WLR_BACKENDS='headless'
   export WLR_RENDERER='pixman'

   ## Invisible pointer: labwc software-composites its cursor into the pixman output, so grim
   ## captures it (overlay-cursor-off does not drop it) and a stray pointer on the black field
   ## defeats the trim crop. A transparent Xcursor theme removes it.
   local icons_dir="${runtime}/icons" cursor_theme=''
   cursor_theme="$("${_wl_headless_lib_dir}/wl-blank-cursor.py" "${icons_dir}" blank)" || cursor_theme=''
   if [ -n "${cursor_theme}" ]; then
      export XCURSOR_PATH="${icons_dir}"
      export XCURSOR_THEME="${cursor_theme}"
      export XCURSOR_SIZE=24
   fi

   ## labwc config: the icon theme (for honest per-window favicons) when asked. rc.xml lives in
   ## its own dir so labwc -C reads exactly this and nothing from a real user config.
   local cfg="${runtime}/labwc-config"
   mkdir --parents -- "${cfg}"
   {
      printf '%s\n' '<?xml version="1.0"?>'
      printf '%s\n' '<labwc_config>'
      if [ -n "${icon_theme}" ]; then
         printf '%s\n' "  <theme><icon>${icon_theme}</icon></theme>"
      fi
      printf '%s\n' '</labwc_config>'
   } > "${cfg}/rc.xml"

   ## A caller-supplied --runtime may already hold a live wayland-N socket (a prior compositor /
   ## the user session); snapshot the existing ones so the discovery below picks labwc's NEW one.
   local before_wl=' ' s
   for s in "${runtime}"/wayland-[0-9]*; do
      [ -S "${s}" ] || continue
      before_wl+="$(basename -- "${s}") "
   done
   ## The Xwayland socket lives in the SHARED, protocol-fixed /tmp/.X11-unix, where dead prior
   ## servers leave lingering socket files -- so a name/existence diff mis-fires when labwc's
   ## Xwayland reuses a stale display number. A marker stamped just before labwc starts lets
   ## discovery pick the X socket labwc (re)CREATES after it (newer mtime), robust to leftovers.
   ##
   ## CONCURRENCY: two compositors brought up AT ONCE (the shots --jobs lanes) both create X
   ## sockets against that one shared dir, so the newer-than-marker test can hand BOTH the same
   ## socket -- a second lane's X11 clients then bind the first lane's compositor. A per-user flock
   ## held ONLY across labwc-start + socket discovery (a couple of seconds) serializes the bringups
   ## so each lane's new sockets are unambiguous; the captures afterwards still run fully parallel.
   ##
   ## The lock must sit at a STABLE per-user path so separate lane PROCESSES contend on the SAME
   ## file -- but NOT a predictable name directly in world-writable /tmp: that is symlink- and
   ## fifo-plantable, so a plain O_TRUNC `>` open would follow a planted symlink and truncate an
   ## arbitrary victim-writable file, a planted fifo would hang the open, and a pre-created
   ## unwritable file would silently drop the lock and re-open the very --jobs race this guards
   ## (the same attack class lib-capture.sh's state-dir already refuses). Home it in the caller's
   ## own 0700 XDG_RUNTIME_DIR (/run/user/UID, safe by construction) when present; else a
   ## self-owned 0700 dir we create + verify under TMPDIR (no foreign entry can be planted inside
   ## a dir only we can write). Open with <> (no truncate; O_RDWR on a fifo would not block).
   local _wl_lock_fd='' _wl_lock _wl_lock_dir=''
   if [ -n "${WL_HEADLESS_SAVED_XDG_SET}" ] && [ -d "${WL_HEADLESS_SAVED_XDG}" ] \
         && [ -O "${WL_HEADLESS_SAVED_XDG}" ] && [ ! -L "${WL_HEADLESS_SAVED_XDG}" ]; then
      _wl_lock_dir="${WL_HEADLESS_SAVED_XDG}"
   else
      _wl_lock_dir="${TMPDIR:-/tmp}/wl-headless.$(id --user)"
      ## mkdir --mode=700 sets the mode ATOMICALLY at create -- no separate chmod that would
      ## follow a symlink planted between a check and the chmod (the TOCTOU the check-then-chmod
      ## form had). Then VERIFY after: whether we just created it or it pre-existed, it must be a
      ## real dir we own and NOT a symlink. A pre-planted symlink / foreign entry is refused; a
      ## dir we created cannot then be swapped (the /tmp sticky bit stops another user deleting
      ## our entry). Idempotent -- reused across the user's runs.
      mkdir --mode=700 -- "${_wl_lock_dir}" 2>/dev/null || true
      if [ -L "${_wl_lock_dir}" ] || [ ! -d "${_wl_lock_dir}" ] || [ ! -O "${_wl_lock_dir}" ]; then
         printf '%s\n' "wl_headless_start: refusing unsafe lock dir '${_wl_lock_dir}' (symlink or not owned by us); bringup serialization skipped" >&2
         _wl_lock_dir=''
      fi
   fi
   if [ -n "${_wl_lock_dir}" ]; then
      _wl_lock="${_wl_lock_dir}/wl-headless-bringup.lock"
      ## Group-scope the 2>/dev/null. A bare `exec {fd}<>file 2>/dev/null` is a redirection
      ## with NO command, so bash applies BOTH redirections to the shell PERMANENTLY -- the
      ## 2>/dev/null then silently discards every later stderr write, including each test
      ## suite's `FAIL:` lines (a failing suite would show only "exit 1", no reason). The
      ## { ...; } confines the suppression to the fd-open; the opened fd still persists.
      ## exec is invisible under `set -x`, so a `true "INFO: ..."` before each exec names the
      ## line that ran -- trace the lock path, do not guess it.
      true "INFO: wl_headless_start: opening bringup lock fd on '${_wl_lock}'"
      if { exec {_wl_lock_fd}<>"${_wl_lock}"; } 2>/dev/null; then
         ## Bounded wait: a bringup holds the lock through its socket-discovery polls (~15s worst
         ## case), so serialized --jobs lanes queue at ~15s each; 120s covers a realistic lane
         ## depth. A wedged holder still cannot deadlock a caller forever -- after 120s it proceeds
         ## UNLOCKED. A residual race (proceeding unlocked while a HEALTHY peer still holds, only at
         ## very deep --jobs under load) can hand two lanes the same Xwayland socket; the
         ## orchestrator's sequential missing-shot RE-SHOOT net recovers that (a re-shoot, not a
         ## corrupt result). The single-lane common case never contends.
         if flock -w 120 "${_wl_lock_fd}" 2>/dev/null; then
            true "INFO: wl_headless_start: bringup lock ACQUIRED (fd ${_wl_lock_fd})"
         else
            true "INFO: wl_headless_start: flock timed out; proceeding UNLOCKED, closing lock fd ${_wl_lock_fd}"
            if ! { exec {_wl_lock_fd}>&-; } 2>/dev/null; then
               true "INFO: wl_headless_start: lock fd close returned nonzero (ignored)"
            fi
            _wl_lock_fd=''
         fi
      else
         true "INFO: wl_headless_start: could not open bringup lock fd; proceeding UNLOCKED"
         _wl_lock_fd=''
      fi
   fi

   local xwl_marker="${runtime}/.xwl-marker"
   touch -- "${xwl_marker}"

   ## Start labwc with the bringup lock fd CLOSED in the child ({fd}>&-). A flock is held as long
   ## as ANY fd on the open file description stays open, and labwc (and the Xwayland it spawns)
   ## would otherwise INHERIT the fd -- so the lock would stay held for labwc's whole LIFETIME,
   ## not just bringup, serializing every concurrent bringup against every running compositor and
   ## deadlocking parallel --jobs / cross-session callers. Closing it in the child means the
   ## parent's release below actually frees the lock once discovery is done.
   if [ -n "${_wl_lock_fd}" ]; then
      labwc -C "${cfg}" >"${runtime}/labwc.log" 2>&1 {_wl_lock_fd}>&- &
   else
      labwc -C "${cfg}" >"${runtime}/labwc.log" 2>&1 &
   fi
   WL_HEADLESS_LABWC_PID="$!"

   ## Discover the NEW wayland-N socket labwc creates (its .lock companion is not a socket;
   ## a pre-existing socket from the snapshot above is skipped).
   local socket='' candidate cand_base
   for _ in $(seq 1 100); do
      for candidate in "${runtime}"/wayland-[0-9]*; do
         [ -S "${candidate}" ] || continue
         cand_base="$(basename -- "${candidate}")"
         case "${before_wl}" in *" ${cand_base} "*) continue ;; esac
         socket="${cand_base}"
         break
      done
      [ -n "${socket}" ] && break
      sleep 0.1
   done
   if [ -z "${socket}" ]; then
      printf '%s\n' 'wl_headless_start: labwc did not create a Wayland socket.' >&2
      cat -- "${runtime}/labwc.log" >&2 || true
      if [ -n "${_wl_lock_fd}" ]; then
         true "INFO: wl_headless_start: socket discovery FAILED; closing bringup lock fd ${_wl_lock_fd}"
         if ! { exec {_wl_lock_fd}>&-; } 2>/dev/null; then
            true "INFO: wl_headless_start: lock fd close returned nonzero (ignored)"
         fi
         _wl_lock_fd=''
      fi
      wl_headless_stop
      return 1
   fi
   export WAYLAND_DISPLAY="${socket}"

   ## Discover labwc's Xwayland display: the X socket (re)created AFTER the marker above (newer
   ## mtime). Absent is fine -- only the X11-only emulators need it; a caller that uses none can
   ## ignore it. wlroots creates Xwayland lazily, so poll a while for the socket to appear.
   WL_XWAYLAND_DISPLAY=''
   local n
   for _ in $(seq 1 50); do
      if [ -d "${_wl_x11_socket_dir}" ]; then
         for s in "${_wl_x11_socket_dir}"/X*; do
            [ -S "${s}" ] || continue
            [ "${s}" -nt "${xwl_marker}" ] || continue
            n="${s##*/X}"
            case "${n}" in ''|*[!0-9]*) continue ;; esac
            WL_XWAYLAND_DISPLAY=":${n}"
            break
         done
      fi
      [ -n "${WL_XWAYLAND_DISPLAY}" ] && break
      sleep 0.1
   done
   export WL_XWAYLAND_DISPLAY
   ## Bringup done: THIS compositor's sockets are discovered, so a concurrent lane can safely
   ## bring up its own now. Release the serialization lock (captures run parallel from here).
   if [ -n "${_wl_lock_fd}" ]; then
      true "INFO: wl_headless_start: bringup done; releasing serialization lock fd ${_wl_lock_fd}"
      if ! { exec {_wl_lock_fd}>&-; } 2>/dev/null; then
         true "INFO: wl_headless_start: lock fd close returned nonzero (ignored)"
      fi
      _wl_lock_fd=''
   fi

   ## HiDPI: raise the single headless output to `output_scale`, sized to a generous logical
   ## area so any shot window fits. Native Wayland clients then render at that scale automatically
   ## (the wl_output scale), and labwc applies the same scale to Xwayland clients -- so a 2x
   ## capture is crisp for both without any per-client scale env. grim grabs the physical
   ## (scaled) pixels. Geometry stays in LOGICAL units; the scale supplies the device pixels.
   case "${output_scale}" in ''|*[!0-9]*) output_scale=1 ;; esac
   if [ "${output_scale}" -gt 1 ]; then
      if ! has wlr-randr; then
         printf '%s\n' "wl_headless_start: wlr-randr not installed (Debian: wlr-randr); cannot set output scale ${output_scale}." >&2
         wl_headless_stop
         return 1
      fi
      local out_name lw=1600 lh=1000
      out_name="$(wlr-randr 2>/dev/null | awk 'NR==1{print $1; exit}')"
      [ -n "${out_name}" ] || out_name='HEADLESS-1'
      wlr-randr --output "${out_name}" \
         --custom-mode "$(( lw * output_scale ))x$(( lh * output_scale ))" \
         --scale "${output_scale}" 2>/dev/null \
         || printf '%s\n' "wl_headless_start: wlr-randr failed to set ${out_name} scale ${output_scale}" >&2
      sleep 0.5
   fi
   return 0
}

wl_headless_stop() {
   if [ -n "${WL_HEADLESS_LABWC_PID:-}" ]; then
      ## SIGTERM, then a BOUNDED wait on a MONOTONIC deadline, then SIGKILL: a
      ## wedged labwc that ignores SIGTERM must not HANG the lane on an unbounded
      ## `wait`. Bound by /proc/uptime elapsed, never an iteration count: a fixed
      ## count of `sleep 0.1` + `kill -0` fork overruns 0.1s per pass under load, so
      ## N iterations inflate far past the intended ~5s (observed ~11s on a loaded
      ## VBox guest). /proc/uptime is also immune to wall-clock/NTP steps. Poll
      ## liveness until ~5s of real time elapse, force-kill, then reap (the child is
      ## already dead, so this wait returns at once). The deadline adds 6, not 5:
      ## '%%.*' floors the fractional uptime, so a bare +5 could SIGKILL as early as
      ## ~4.0s (when the sampled fraction is ~0.9); +6 keeps the grace at ~5-6s so a
      ## slow-but-responsive labwc is never force-killed before the intended ~5s.
      kill "${WL_HEADLESS_LABWC_PID}" 2>/dev/null || true
      local _wl_now _wl_deadline
      read -r _wl_now _ < /proc/uptime
      _wl_now="${_wl_now%%.*}"
      _wl_deadline=$(( _wl_now + 6 ))
      while kill -0 "${WL_HEADLESS_LABWC_PID}" 2>/dev/null; do
         read -r _wl_now _ < /proc/uptime
         _wl_now="${_wl_now%%.*}"
         if [ "${_wl_now}" -ge "${_wl_deadline}" ]; then
            kill -KILL "${WL_HEADLESS_LABWC_PID}" 2>/dev/null || true
            break
         fi
         sleep 0.1
      done
      wait "${WL_HEADLESS_LABWC_PID}" 2>/dev/null || true
      WL_HEADLESS_LABWC_PID=''
   fi
   if [ "${WL_HEADLESS_RUNTIME_MINTED:-}" = '1' ] && [ -n "${WL_HEADLESS_RUNTIME:-}" ]; then
      safe-rm --recursive --force -- "${WL_HEADLESS_RUNTIME}"
      WL_HEADLESS_RUNTIME_MINTED=''
   fi
   ## Restore the caller's runtime/display env (wl_headless_start overwrote it) so a long-lived
   ## sourcing shell is not left pointing at the removed private runtime dir. Only if start ran.
   if [ -n "${WL_HEADLESS_SAVED_XDG_SET+x}" ]; then
      if [ "${WL_HEADLESS_SAVED_XDG_SET}" = 1 ]; then export XDG_RUNTIME_DIR="${WL_HEADLESS_SAVED_XDG}"; else unset XDG_RUNTIME_DIR; fi
      if [ "${WL_HEADLESS_SAVED_WL_SET}" = 1 ]; then export WAYLAND_DISPLAY="${WL_HEADLESS_SAVED_WL}"; else unset WAYLAND_DISPLAY; fi
      unset WL_HEADLESS_SAVED_XDG_SET WL_HEADLESS_SAVED_XDG WL_HEADLESS_SAVED_WL_SET WL_HEADLESS_SAVED_WL
   fi
}

wl_headless_capture_window() {
   local outfile="$1" full
   if [ -z "${outfile}" ]; then
      printf '%s\n' 'wl_headless_capture_window: no output file' >&2
      return 2
   fi
   if ! has grim; then
      printf '%s\n' 'wl_headless_capture_window: grim not installed (Debian: grim); cannot screenshot a Wayland output.' >&2
      return 127
   fi
   full="$(mktemp --suffix=.png)"
   if ! grim -t png "${full}" 2>/dev/null; then
      safe-rm --force -- "${full}"
      return 1
   fi
   ## One window on the black output: a 1px black border gives trim a uniform edge to remove,
   ## so it crops exactly to the window's decorations (labwc's default theme draws no shadow).
   convert "${full}" -bordercolor black -border 1 -trim +repage "${outfile}" 2>/dev/null || {
      safe-rm --force -- "${full}"
      return 1
   }
   safe-rm --force -- "${full}"
   ## Degenerate (a few px in either dimension) means nothing mapped -- report it, and REMOVE the
   ## degenerate outfile. Trim of an all-black (nothing-rendered) grab collapses to ~1x1; leaving
   ## that file behind lets a later blanket step (comparison-capture's --optimize-only webp-converts
   ## every shots/*.png) publish a 1x1 "shot". Deleting it means a never-mapped window yields NO
   ## file -> the caller's discard/retry sees the miss, and a persistently-missing shot fails LOUD
   ## (the driver's missing-shot check) instead of shipping a degenerate placeholder.
   local dims w h
   dims="$(identify -format '%w %h' "${outfile}" 2>/dev/null || printf '%s' "0 0")"
   w="${dims% *}"; h="${dims#* }"
   if [ "${w:-0}" -lt 20 ] || [ "${h:-0}" -lt 20 ]; then
      safe-rm --force -- "${outfile}" 2>/dev/null || true
      return 2
   fi
   return 0
}

## Grab repeatedly until the window stops painting, then write the STABLE frame. Two
## consecutive trim-to-window grabs that match (<= max-diff pixels) mean rendering settled --
## the pixman software renderer is deterministic, so a settled frame reprints identically while
## a still-painting one differs (or changes size). Use it for content that maps then fills in
## (a truecolor board, a tooltip popup, an app still laying out). Returns non-zero WITHOUT
## writing the output if it never stabilises within `tries`, so the caller fails loud rather
## than publishing a mid-paint frame.
wl_headless_capture_settled() {  ## $1=outfile  $2=max-tries(default 12)  $3=max-diff-pixels(default 0)
   local outfile="$1" tries="${2:-12}" maxdiff="${3:-0}" prev cur ae ae_int n rc=1
   if [ -z "${outfile}" ]; then
      printf '%s\n' 'wl_headless_capture_settled: no output file' >&2
      return 2
   fi
   if ! has compare; then
      printf '%s\n' 'wl_headless_capture_settled: compare (Debian: imagemagick) not installed; cannot detect a settled frame.' >&2
      return 127
   fi
   prev="$(mktemp --suffix=.png)"
   cur="$(mktemp --suffix=.png)"
   if wl_headless_capture_window "${prev}"; then
      for (( n = 1; n <= tries; n++ )); do
         sleep 0.4
         wl_headless_capture_window "${cur}" || continue
         ## AE = count of differing pixels (to stderr). compare prints it in SCIENTIFIC notation
         ## once it exceeds ~1e6 (e.g. "1.44e+06"), so a leading-digits trim would read that as
         ## "1" and wrongly settle against any maxdiff>=1 (publishing a mid-paint frame). Take the
         ## first token and round to an integer via printf; a SIZE mismatch (window still resizing)
         ## prints a non-numeric error string -> printf fails -> ae_int empty -> not-yet-settled.
         ae="$(compare -metric AE "${prev}" "${cur}" null: 2>&1)"
         ae="${ae%%[[:space:]]*}"
         printf -v ae_int '%.0f' "${ae}" 2>/dev/null || ae_int=''
         if [ -n "${ae_int}" ] && [ "${ae_int}" -le "${maxdiff}" ]; then
            cp -- "${cur}" "${outfile}"
            rc=0
            break
         fi
         cp -- "${cur}" "${prev}"
      done
   fi
   safe-rm --force -- "${prev}" "${cur}"
   return "${rc}"
}
