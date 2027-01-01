#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The Tor Data shortcut: the file manager opens /var/lib/tor as root, and a file that
## only root can read opens with its content. Under Wayland and under X11.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck source=./root-test-lib.bash
source "$(dirname -- "$(readlink --canonicalize -- "$0")")/root-test-lib.bash"
enter_namespace "$@"

safe-rm --recursive --force -- /var/lib/tor
install --directory --mode=0700 -- /var/lib/tor /var/lib/tor/hidden_service
printf '%s\n' 'example.onion' > /var/lib/tor/hidden_service/hostname
chmod 0600 /var/lib/tor/hidden_service/hostname

## The application for text files records what it can read.
cat > /run/test/viewer <<'VIEWER'
#!/bin/bash
{ id --user; cat -- "$1"; } > /run/test/viewer-saw 2>&1
VIEWER
chmod 0755 /run/test/viewer
printf '%s\n' '[Desktop Entry]' 'Type=Application' 'Name=Viewer' 'Exec=/run/test/viewer %f' \
  'MimeType=text/plain;' > /usr/share/applications/gsudo-test-viewer.desktop
mkdir --parents /etc/xdg
printf '%s\n' '[Default Applications]' 'text/plain=gsudo-test-viewer.desktop' \
  'inode/directory=pcmanfm-qt.desktop' > /etc/xdg/mimeapps.list

# shellcheck disable=SC2317  # called by name
viewer_ran() {
  [ "$(wc --lines < /run/test/viewer-saw)" -ge 2 ]
}

shortcut() {
  as_user /usr/libexec/gateway-shortcuts/tordata > "/run/test/out-$1" 2>&1 < /dev/null &
  shortcut_pid="$!"
}

check_viewer() {
  if ! wait_until viewer_ran; then
    cat -- "/run/test/out-$1" >&2
    printf '%s\n' 'Open windows:' >&2
    as_user wlrctl toplevel list >&2 || true
    as_user xdotool search --onlyvisible --name . getwindowname %@ >&2 || true
  fi
  check_eq "$(cat /run/test/viewer-saw 2>&1)" $'0\nexample.onion' "$1: a root-only file opens with its content"
  safe-rm --force -- /run/test/viewer-saw
}

## Usage: open_entry TYPE_COMMAND NAME RESULT_COMMAND [ARGUMENT...]
## Types the name in the file manager and presses Return. Again if there is no result:
## the keys are lost while the file manager still loads the folder.
open_entry() {
  local type_command name attempt
  type_command="$1"
  name="$2"
  shift 2
  for ((attempt = 0; attempt < 6; attempt++)); do
    "${type_command}" "${name}"
    if wait_attempts=30 wait_until "$@"; then
      return 0
    fi
  done
  return 1
}

# shellcheck disable=SC2317  # called by name
wayland_type() {
  ## Escape closes what keys of an earlier attempt opened. The pauses: see answer_prompt.
  as_user wtype -s 500 -k Escape
  as_user wtype -s 500 "$1"
  as_user wtype -s 500 -k Return
}

start_compositor 23
shortcut Wayland
check 'Wayland: the file manager opens' wait_until wayland_window tor
check_eq "$(uid_of pcmanfm-qt)" '0' 'Wayland: the file manager runs as root'
open_entry wayland_type hidden wayland_window hidden_service || true
open_entry wayland_type hostname viewer_ran || true
check_viewer Wayland
pkill --exact pcmanfm-qt
wait "${shortcut_pid}" || true
check 'Wayland: root has no access to the compositor afterwards' not mountpoint --quiet -- "/run/user/0/${test_uid}-wayland-0"

start_x_server
x_window() {
  as_user xdotool search --onlyvisible --name "$1"
}
x_type() {
  as_user xdotool windowfocus --sync "$(x_window "$1" | tail --lines=1)"
  as_user xdotool type --delay 20 -- "$2"
  as_user xdotool key Return
}
sudo_rule 'ALL'
shortcut X11
check 'X11: the password prompt opens' wait_until x_window 'LXQt sudo'
x_type 'LXQt sudo' "${test_password}"
check 'X11: the file manager opens' wait_until x_window '^tor'
check_eq "$(uid_of pcmanfm-qt)" '0' 'X11: the file manager runs as root'
# shellcheck disable=SC2317  # called by name
x_type_in_file_manager() {
  x_type '^(tor|hidden_service)' "$1"
}
open_entry x_type_in_file_manager hidden x_window hidden_service || true
open_entry x_type_in_file_manager hostname viewer_ran || true
check_viewer X11

finish
