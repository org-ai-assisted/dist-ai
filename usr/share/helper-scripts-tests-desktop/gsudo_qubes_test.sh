#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudo-x and the 'Tor Data' shortcut on the real display of a Qubes qube: the X server of the Qubes
## GUI agent, no window manager in the qube, no Wayland.
##
## - Needs sudo without a password, the packages helper-scripts, lxqt-sudo, pcmanfm-qt, xdotool, yad,
##   and a folder /var/lib/tor, which it only reads.
## - gsudo-x is the INSTALLED one: sudo drops HELPER_SCRIPTS_PATH.
## - Tor Data is the one of ANON_GW_ANONYMIZER_CONFIG_REPO, else the installed one.
## - Only ends programs that it started.

# shellcheck disable=SC2317  # 'check' and the EXIT trap call most functions
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck source=../helper-scripts-tests-root/root-test-lib.bash
source "$(dirname -- "$(readlink --canonicalize -- "$0")")/../helper-scripts-tests-root/root-test-lib.bash"

if ! pgrep --exact qubes-gui >/dev/null; then
  printf '%s\n' "FATAL: no Qubes GUI agent: run this in a qube with a display" >&2
  exit 1
fi
tor_data="${ANON_GW_ANONYMIZER_CONFIG_REPO:-}/usr/libexec/gateway-shortcuts/tordata"
if [ ! -r "${tor_data}" ]; then
  printf '%s\n' "FATAL: '${tor_data}' not found -- set ANON_GW_ANONYMIZER_CONFIG_REPO to a checkout" >&2
  exit 1
fi

export DISPLAY=':0'
unset WAYLAND_DISPLAY
title="gsudo-qubes-test-$$"
work_dir="$(mktemp --directory)"
## Programs that run as root, started by this test.
window_pid=''

end_window() {
  [ -n "${window_pid}" ] || return 0
  sudo --non-interactive -- kill -- "${window_pid}" || true
  window_pid=''
}

cleanup() {
  end_window
  ## Revokes the permission of root, if a gsudo-x of this test could not do it.
  gsudo-x true || true
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

root_permitted() {
  [[ "$(xhost)" == *localuser:root* ]]
}

## Not 'not root_permitted': an xhost that fails must not count as a pass.
root_not_permitted() {
  local permissions
  permissions="$(xhost)" || return 1
  [[ "${permissions}" == 'access control enabled'* && "${permissions}" != *localuser:root* ]]
}

## Usage: window_opens NAME_PATTERN
## Sets window_pid.
window_opens() {
  local window
  wait_until xdotool search --onlyvisible --name "$1" || return 1
  window="$(xdotool search --onlyvisible --name "$1")"
  window_pid="$(xdotool getwindowpid "${window%%$'\n'*}")"
}

## Usage: window_user
window_user() {
  if [ -z "${window_pid}" ]; then
    printf '%s\n' 'no window'
    return 0
  fi
  stat --format=%U -- "/proc/${window_pid}"
}

check 'root has no permission before' root_not_permitted
## 'timeout' here and below: without a window, nothing else ends the program.
gsudo-x timeout 20 yad --title="${title}" --text=test > "${work_dir}/gsudo-x" 2>&1 < /dev/null &
launcher_pid="$!"
check 'gsudo-x: a window opens' window_opens "^${title}\$"
check_eq "$(window_user)" 'root' 'gsudo-x: the program runs as root'
check 'gsudo-x: root has permission while the program runs' root_permitted
end_window
wait "${launcher_pid}" || true
check 'gsudo-x: root has no permission afterwards' root_not_permitted
exit_code=0
gsudo-x sh -c 'exit 42' || exit_code="$?"
check_eq "${exit_code}" '42' 'gsudo-x: passes on the exit code'

## Usage: opens_tor_folder DESCRIPTION COMMAND [ARGUMENT...]
opens_tor_folder() {
  local description
  description="$1"
  shift
  if xdotool search --onlyvisible --name '^tor$' >/dev/null 2>&1; then
    fail "${description}: a window of another program has the same title"
    return 0
  fi
  "$@" > "${work_dir}/log" 2>&1 < /dev/null &
  launcher_pid="$!"
  check "${description}: the folder opens" window_opens '^tor$'
  check_eq "$(window_user)" 'root' "${description}: the file manager runs as root"
  end_window
  ## lxqt-sudo can show a message about the ended program, and then ignores SIGTERM. Tor Data starts
  ## it as a child. gsudo-x ends by itself and must revoke the permission of root first.
  if [ "$1" != 'gsudo-x' ]; then
    pkill --signal KILL --parent "${launcher_pid}" --exact lxqt-sudo || true
    kill -s KILL -- "${launcher_pid}" 2>/dev/null || true
  fi
  wait "${launcher_pid}" || true
  check "${description}: the window closes" wait_until not xdotool search --onlyvisible --name '^tor$'
}

opens_tor_folder 'Tor Data' bash -- "${tor_data}"
## The file manager of the Whonix images. The one that xdg-open selects is that of this qube.
opens_tor_folder 'Tor Data with pcmanfm-qt' \
  lxqt-sudo env XDG_CURRENT_DESKTOP=X-Generic timeout 20 pcmanfm-qt /var/lib/tor
opens_tor_folder 'gsudo-x with pcmanfm-qt' gsudo-x timeout 20 pcmanfm-qt /var/lib/tor
check 'root has no permission at the end' wait_until root_not_permitted

finish
