#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudo-x with a real X server and real sudo.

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
start_x_server
## Without the cookie: root could use it at any time.
user_env=( DISPLAY="${test_display}" )

# shellcheck disable=SC2317  # called by name
root_permitted() {
  grep --quiet --line-regexp 'SI:localuser:root' <<< "$(as_user xhost)"
}

check 'root has no permission before' not env DISPLAY="${test_display}" xhost

as_user gsudo-x yad --title=gsudo-window --text=test > /run/test/out 2>&1 < /dev/null &
window_pid="$!"
check 'window opens' wait_until as_user xdotool search --name gsudo-window
check_eq "$(uid_of yad)" '0' 'the application runs as root'
check 'root has permission while the application runs' root_permitted
pkill --exact yad
wait "${window_pid}" || true
check 'root has no permission afterwards' not root_permitted

check_eq "$(exit_code_of as_user gsudo-x true)" '0' 'exit code of a program that succeeds'
check_eq "$(exit_code_of as_user gsudo-x sh -c 'exit 42')" '42' 'exit code of a program that fails'
check 'root has no permission after a program that fails' not root_permitted

start_instance gsudo-x first
first_pid="${instance_pid}"
start_instance gsudo-x second
second_pid="${instance_pid}"
touch /run/test/stop-first
wait "${first_pid}"
check 'two instances: the first that ends keeps the permission' root_permitted
touch /run/test/stop-second
wait "${second_pid}"
check 'two instances: the last one revokes the permission' not root_permitted

for signal in INT TERM; do
  start_instance gsudo-x "${signal}"
  signal_instance "${signal}" "${signal}"
  exit_code=0
  wait "${instance_pid}" || exit_code="$?"
  check "${signal}: exit code is not 0" test "${exit_code}" -ne 0
  check "${signal}: root has no permission" wait_until not root_permitted
done

check_eq "$(exit_code_of as_user gsudo-x sh -c 'sleep 300 &')" '0' 'application leaves a background program'
check_eq "$(exit_code_of as_user timeout 10 gsudo-x true)" '0' 'the background program does not block the next start'
pkill --exact sleep || true

check_eq "$(exit_code_of as_user bash -x /usr/bin/gsudo-x true)" '0' 'xtrace: exit code'
check 'xtrace: covers the part that runs as root' grep --quiet -- 'flock --shared' /run/test/out

check_eq "$(exit_code_of as_user gsudo-x)" '2' 'no arguments: exit code'
check 'no arguments: message' grep --quiet 'No command specified' /run/test/out

check_eq "$(exit_code_of env --unset=SUDO_USER DISPLAY="${test_display}" gsudo-x true)" '1' 'no SUDO_USER: exit code'
check 'no SUDO_USER: message' grep --quiet 'SUDO_USER.*not set' /run/test/out

user_env=()
check_eq "$(exit_code_of as_user gsudo-x true)" '1' 'no DISPLAY: exit code'
check 'no DISPLAY: message' grep --quiet 'DISPLAY.*not set' /run/test/out

finish
