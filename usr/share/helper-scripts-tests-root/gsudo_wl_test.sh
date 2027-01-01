#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudo-wl with a real compositor, real sudo and real mounts.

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
start_compositor 20

socket="/run/user/0/${test_uid}-wayland-0"

# shellcheck disable=SC2317  # called by name
no_socket() {
  ! mountpoint --quiet -- "${socket}" && [ ! -e "${socket}" ]
}

as_user gsudo-wl yad --title=gsudo-window --text=test > /run/test/out 2>&1 < /dev/null &
window_pid="$!"
check 'window opens' wait_until wayland_window gsudo-window
check_eq "$(uid_of yad)" '0' 'the application runs as root'
check 'socket is mounted while the application runs' mountpoint --quiet -- "${socket}"
pkill --exact yad
wait "${window_pid}" || true
check 'socket is gone afterwards' no_socket

check_eq "$(exit_code_of as_user gsudo-wl true)" '0' 'exit code of a program that succeeds'
check_eq "$(exit_code_of as_user gsudo-wl sh -c 'exit 42')" '42' 'exit code of a program that fails'
check 'socket is gone after a program that fails' no_socket

start_instance gsudo-wl first
first_pid="${instance_pid}"
start_instance gsudo-wl second
second_pid="${instance_pid}"
touch /run/test/stop-first
wait "${first_pid}"
check 'two instances: the first that ends keeps the socket' mountpoint --quiet -- "${socket}"
touch /run/test/stop-second
wait "${second_pid}"
check 'two instances: the last one removes the socket' no_socket

for signal in INT TERM; do
  start_instance gsudo-wl "${signal}"
  signal_instance "${signal}" "${signal}"
  exit_code=0
  wait "${instance_pid}" || exit_code="$?"
  check "${signal}: exit code is not 0" test "${exit_code}" -ne 0
  check "${signal}: socket is gone" wait_until no_socket
done

## For example an editor that the file manager started.
check_eq "$(exit_code_of as_user gsudo-wl sh -c 'sleep 300 &')" '0' 'application leaves a background program'
check_eq "$(exit_code_of as_user timeout 10 gsudo-wl true)" '0' 'the background program does not block the next start'
pkill --exact sleep || true

check_eq "$(exit_code_of as_user bash -x /usr/bin/gsudo-wl true)" '0' 'xtrace: exit code'
check 'xtrace: covers the part that runs as root' grep --quiet -- '^+\+ *mount --bind' /run/test/out

check_eq "$(exit_code_of as_user gsudo-wl)" '2' 'no arguments: exit code'
check 'no arguments: message' grep --quiet 'No command specified' /run/test/out

printf '%s\n' '#!/bin/sh' 'echo /run/test/wayland-0' > /run/test/finder
chmod 0755 /run/test/finder
mount --bind -- /run/test/finder /usr/libexec/helper-scripts/find_wl_compositor
check_eq "$(exit_code_of as_user gsudo-wl true)" '1' 'unexpected socket path: exit code'
check 'unexpected socket path: message' grep --quiet 'unexpected path' /run/test/out
umount -- /usr/libexec/helper-scripts/find_wl_compositor

pkill --exact labwc
wait_until not pgrep --exact labwc
check_eq "$(exit_code_of as_user gsudo-wl true)" '1' 'no compositor: exit code'
check 'no compositor: message' grep --quiet 'Cannot find active Wayland compositor' /run/test/out

finish
