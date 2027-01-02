#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## sudo-askpass-gui: the real dialog, answered by key presses, alone and with real sudo.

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
start_compositor 21

askpass=( '/usr/libexec/helper-scripts/sudo-askpass-gui' 'Password: ' )

## Usage: ask TEXT KEY COMMAND [ARGUMENT...]
## Runs the command and answers its password prompt. Sets exit_code. Output in
## /run/test/stdout.
ask() {
  local text key command_pid
  text="$1"
  key="$2"
  shift 2
  as_user timeout 20 "$@" > /run/test/stdout 2> /run/test/stderr < /dev/null &
  command_pid="$!"
  answer_prompt "${text}" "${key}" || fail 'the prompt opens'
  exit_code=0
  wait "${command_pid}" || exit_code="$?"
}

ask "${test_password}" Return "${askpass[@]}"
check_eq "${exit_code}" '0' 'password: exit code'
check_eq "$(cat /run/test/stdout)" "${test_password}" 'password: on standard output'

non_ascii=$'p\xc3\xa4ssw\xc3\xb6rd'
ask "${non_ascii}" Return "${askpass[@]}"
check_eq "$(cat /run/test/stdout)" "${non_ascii}" 'non-ASCII password: on standard output'

ask 'not sent' Escape "${askpass[@]}"
check 'cancel: exit code is not 0' ended_with_error "${exit_code}"
check_eq "$(cat /run/test/stdout)" '' 'cancel: nothing on standard output'

## yad would warn about an incomplete escape sequence.
ask "${test_password}" Return "${askpass[0]}" $'password for DOMAIN\\'
check_eq "$(cat /run/test/stdout)" "${test_password}" 'prompt with a backslash: password on standard output'
check 'prompt with a backslash: shown as is' not grep --quiet --fixed-strings -- 'g_strcompress' /run/test/stderr

## yad would not start.
ask "${test_password}" Return env LC_ALL=C "${askpass[0]}" $'Passwort f\xc3\xbcr user: '
check_eq "$(cat /run/test/stdout)" "${test_password}" 'umlaut with LC_ALL=C: password on standard output'
ask "${test_password}" Return env LC_ALL=C.UTF-8 "${askpass[0]}" $'Passwort f\xfcr user: '
check_eq "$(cat /run/test/stdout)" "${test_password}" 'not UTF-8: password on standard output'

## The program writes to a file: PAM modules print to standard output too.
program=( gsudo-wl sh -c 'id --user > /run/test/program-uid' )
sudo_rule 'ALL'
ask '' Escape "${program[@]}"
check 'sudo, cancel: exit code is not 0' ended_with_error "${exit_code}"
check 'sudo, cancel: the program does not run' test ! -e /run/test/program-uid

## sudo asks again after a wrong password.
as_user timeout 30 "${program[@]}" > /run/test/stdout 2> /run/test/stderr < /dev/null &
sudo_pid="$!"
# shellcheck disable=SC2317  # called by name
new_prompt() {
  local pid
  pid="$(pgrep --newest --exact yad)" || return 1
  [ "${pid}" != "${first_prompt_pid}" ] && wayland_window askpass
}
first_prompt_pid='none'
check 'sudo: the prompt opens' wait_until new_prompt
first_prompt_pid="$(pgrep --newest --exact yad)" || true
check 'sudo: the dialog shows the prompt of sudo' \
  grep --quiet --fixed-strings -- "[sudo] password for ${test_account}:" "/proc/${first_prompt_pid}/cmdline"
answer_prompt 'wrong' Return || fail 'the prompt opens'
check 'sudo, wrong password: the prompt closes' wait_until test ! -e "/proc/${first_prompt_pid}"
check 'sudo, wrong password: the prompt opens again' wait_until new_prompt
check 'sudo, wrong password: the program does not run' test ! -e /run/test/program-uid
answer_prompt "${test_password}" Return || fail 'the prompt opens'
exit_code=0
wait "${sudo_pid}" || exit_code="$?"
check_eq "${exit_code}" '0' 'sudo, right password: exit code'
check_eq "$(cat /run/test/program-uid)" '0' 'sudo, right password: the program runs as root'

finish
