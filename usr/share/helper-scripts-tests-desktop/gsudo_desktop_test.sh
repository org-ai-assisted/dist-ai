#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudo-wl, gsudo-x, sudo-askpass-gui, gsudoedit, Tor Data and torrc of the INSTALLED packages, in
## the real desktop session of a Whonix-Gateway VM. The test uses windows and keys as a person does.
##
## For a disposable VM: changes the password of sysmaint and files in /var/lib/tor while it runs.
## - Boot with the sysmaint session: all programs work.
## - Boot with the user session: no sudo there, so the menu entries must refuse with an error message.
##
## One file without other files of this repository, so that it can go to a VM over standard input.
## SCREENSHOT_DIR (optional): folder in the VM for a screenshot of each step.

# shellcheck disable=SC2317  # 'check' and the EXIT trap call most functions
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

XDG_RUNTIME_DIR="/run/user/$(id --user)"
export XDG_RUNTIME_DIR WAYLAND_DISPLAY='wayland-0' DISPLAY=':0'
password='gsudo-desktop-test'
sudoers_file='/etc/sudoers.d/zz-gsudo-desktop-test'
hidden_service='/var/lib/tor/gsudo-desktop-test'
torrc_file='/usr/local/etc/torrc.d/50_user.conf'
work_dir="$(mktemp --directory)"
pass_count=0
fail_count=0
account_changed='no'
files_changed='no'
## Two digits, for the order of the file names.
step=10

pass() {
  pass_count=$((pass_count + 1))
  printf '%s\n' "PASS: $1"
}

fail() {
  fail_count=$((fail_count + 1))
  printf '%s\n' "FAIL: $1" >&2
  wlrctl toplevel list >&2 || true
}

## Usage: check DESCRIPTION COMMAND [ARGUMENT...]
check() {
  local description
  description="$1"
  shift
  if "$@"; then
    pass "${description}"
  else
    fail "${description}"
  fi
}

as_root() {
  if [ "${account_changed}" = 'yes' ]; then
    sudo --non-interactive -- "$@"
  else
    dsudo "$@"
  fi
}

screenshot() {
  [ -n "${SCREENSHOT_DIR:-}" ] || return 0
  step=$((step + 1))
  grim "${SCREENSHOT_DIR}/${step}-$1.png"
}

has_window() {
  wlrctl toplevel list | grep --fixed-strings -- "$1" >/dev/null
}

wait_window() {
  local attempt
  for (( attempt = 0; attempt < 50; attempt++ )); do
    if has_window "$1"; then
      ## The window exists before it takes keys.
      sleep 1
      return 0
    fi
    sleep 0.3
  done
  return 1
}

wait_no_window() {
  local attempt
  for (( attempt = 0; attempt < 30; attempt++ )); do
    has_window "$1" || return 0
    sleep 0.3
  done
  return 1
}

wait_no_process() {
  local attempt
  for (( attempt = 0; attempt < 30; attempt++ )); do
    as_root pgrep --exact "$1" >/dev/null || return 0
    sleep 0.3
  done
  return 1
}

keys() {
  wlrctl keyboard type "$@"
  sleep 0.4
}

close_window() {
  wlrctl toplevel close "title:$1" || true
  wait_no_window "$1"
}

close_program() {
  wlrctl toplevel close "app_id:$1" || true
}

## Starts a menu entry as the desktop does. KillMode: the program outlives 'gio launch'.
launch() {
  systemd-run --user --quiet --collect --property=KillMode=process \
    gio launch "/usr/share/applications/$1"
}

## Starts a program without a terminal. Its exit code goes to a file.
start_without_terminal() {
  safe-rm --force -- "${work_dir}/exit-code"
  (
    rc=0
    setsid --wait -- "$@" </dev/null >"${work_dir}/output" 2>&1 || rc="$?"
    printf '%s\n' "${rc}" > "${work_dir}/exit-code"
  ) &
}

exit_code_is() {
  local attempt
  for (( attempt = 0; attempt < 30; attempt++ )); do
    [ ! -s "${work_dir}/exit-code" ] || break
    sleep 0.3
  done
  [ "$(cat -- "${work_dir}/exit-code")" = "$1" ]
}

exit_code_is_not_zero() {
  ! exit_code_is 0 && [ -s "${work_dir}/exit-code" ]
}

process_user_is() {
  [ "$(as_root ps -o user= -C "$1" | sort --unique | tr --delete ' \n')" = "$2" ]
}

## Here and below: 'check' turns errexit off, and a program that fails must not count as a pass.
no_socket_left() {
  local sockets
  sockets="$(as_root find /run/user/0 -maxdepth 1 -name '*wayland*')" || return 1
  [ -z "${sockets}" ]
}

root_has_no_x_access() {
  local permissions
  permissions="$(xhost)" || return 1
  [[ "${permissions}" == 'access control enabled'* && "${permissions}" != *localuser:root* ]]
}

# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  if [ "${files_changed}" = 'yes' ]; then
    as_root safe-rm --recursive --force -- "${hidden_service}" || true
    as_root cp --archive --no-target-directory -- "${work_dir}/torrc" "${torrc_file}" || true
  fi
  if [ "${account_changed}" = 'yes' ]; then
    as_root usermod --password "${account_hash}" sysmaint || true
    ## Last: as_root needs it.
    as_root safe-rm --force -- "${sudoers_file}" || true
  fi
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

finish() {
  printf '%s\n' "${pass_count} pass, ${fail_count} fail, 0 skip"
  [ "${fail_count}" -eq 0 ]
  exit
}

missing=0
for tool in wlrctl labwc pcmanfm-qt featherpad yad xhost gio gsudo-wl gsudo-x gsudoedit dsudo; do
  if ! type -P "${tool}" >/dev/null; then
    printf '%s\n' "FATAL: missing program: ${tool}" >&2
    missing=1
  fi
done
if ! wlrctl toplevel list >/dev/null; then
  printf '%s\n' 'FATAL: no desktop session' >&2
  missing=1
fi
[ "${missing}" -eq 0 ] || exit 1
[ -z "${SCREENSHOT_DIR:-}" ] || mkdir --parents -- "${SCREENSHOT_DIR}"

if ! grep --word-regexp -- 'boot-role=sysmaint' /proc/cmdline >/dev/null; then
  printf '%s\n' '== user session: no sudo =='
  for shortcut in tordata torrc; do
    start_without_terminal "/usr/libexec/gateway-shortcuts/${shortcut}"
    check "${shortcut}: refuses with an error" exit_code_is_not_zero
    check "${shortcut}: the message names sudo" \
      grep --ignore-case -- 'error.*sudo' "${work_dir}/output"
  done
  launch gateway-tordata.desktop
  check 'the menu entry opens a terminal' wait_window 'qterminal: '
  sleep 3
  screenshot user-session-tordata
  check 'the menu entry opens no file manager' wait_no_window 'pcmanfm-qt: '
  check 'the terminal stays open, to read the message' has_window 'qterminal: '
  finish
fi

if [ "$(as_root id --user)" != '0' ]; then
  printf '%s\n' 'FATAL: cannot become root in the sysmaint session' >&2
  exit 1
fi

as_root cp --archive --no-target-directory -- "${torrc_file}" "${work_dir}/torrc"
files_changed='yes'
as_root install --directory --mode=0700 --owner=debian-tor --group=debian-tor -- "${hidden_service}"
printf '%s\n' 'example.onion' > "${work_dir}/hostname"
as_root install --mode=0600 --owner=debian-tor --group=debian-tor \
  -- "${work_dir}/hostname" "${hidden_service}/hostname"

printf '%s\n' '== Tor Data from the menu =='
launch gateway-tordata.desktop
check 'the file manager opens /var/lib/tor' wait_window 'pcmanfm-qt: tor'
screenshot tor-data
check 'the file manager runs as root' process_user_is pcmanfm-qt root
## The file manager selects an entry by the letters that one types.
wlrctl toplevel focus app_id:pcmanfm-qt
keys 'gsudo-desktop-test'
keys $'\n'
check 'a folder of Tor opens' wait_window 'pcmanfm-qt: gsudo-desktop-test'
keys 'hostname'
keys $'\n'
check 'a file that only Tor can read opens in an editor' wait_window "featherpad: ${hidden_service}/hostname"
screenshot hostname
check 'that editor runs as root' process_user_is featherpad root
keys 'EDITED'
keys 's' modifiers CTRL
sleep 1
check 'the editor had the content, and saves it' \
  test "$(as_root cat -- "${hidden_service}/hostname")" = 'EDITEDexample.onion'
check 'owner and mode stay' \
  test "$(as_root stat --format='%U %a' -- "${hidden_service}/hostname")" = 'debian-tor 600'
close_window "${hidden_service}/hostname" || fail 'the editor closes'
close_window 'gsudo-desktop-test' || fail 'the file manager closes'
check 'the file manager ends' wait_no_process pcmanfm-qt
check 'no Wayland socket is left for root' no_socket_left

## From here on with a password, which the image does not have. 'rootpw' is not an option:
## security-misc rejects root in a sysmaint session. Only the tested commands ask for it.
account_hash="$(as_root getent shadow sysmaint | cut --delimiter=: --fields=2)"
printf '%s\n' \
  'Defaults:sysmaint timestamp_timeout=0' \
  "sysmaint ALL=(ALL:ALL) NOPASSWD: ALL, PASSWD: /usr/bin/gsudo-wl, /usr/bin/gsudo-x, sudoedit ${torrc_file}" \
  > "${work_dir}/sudoers"
/usr/sbin/visudo --check --quiet --file="${work_dir}/sudoers"
as_root install --mode=0440 --owner=root --group=root -- "${work_dir}/sudoers" "${sudoers_file}"
account_changed='yes'
printf '%s\n' "sysmaint:${password}" | as_root chpasswd

printf '%s\n' '== gsudo-wl without a terminal, with a password =='
start_without_terminal gsudo-wl featherpad
check 'the password window opens' wait_window 'askpass'
screenshot askpass
check 'nothing runs before the password' wait_no_process featherpad
keys "${password}"
keys $'\n'
check 'the editor opens after the password' wait_window 'featherpad: '
screenshot gsudo-wl
check 'the editor runs as root' process_user_is featherpad root
close_program featherpad
check 'exit code 0' exit_code_is 0

printf '%s\n' '== the password window is closed =='
start_without_terminal gsudo-wl featherpad
check 'the password window opens' wait_window 'askpass'
close_window askpass || fail 'the password window closes'
check 'exit code is not 0' exit_code_is_not_zero
check 'no editor runs' wait_no_process featherpad
check 'no Wayland socket is left for root' no_socket_left

printf '%s\n' '== torrc from the menu =='
launch gateway-torrc.desktop
check 'the password window opens' wait_window 'askpass'
screenshot torrc-askpass
keys "${password}"
keys $'\n'
check 'the editor opens torrc' wait_window '50_user'
screenshot torrc
check 'the editor does not run as root' process_user_is featherpad "$(id --user --name)"
keys '## gsudo-desktop-test'
keys $'\n'
keys 's' modifiers CTRL
sleep 1
close_program featherpad
check 'the editor ends' wait_no_process featherpad
sleep 1
check 'the change is in torrc' as_root grep --line-regexp -- '## gsudo-desktop-test' "${torrc_file}"
check 'torrc still belongs to root' test "$(as_root stat --format='%U:%G' -- "${torrc_file}")" = 'root:root'

printf '%s\n' '== gsudo-x with the X server of the desktop =='
start_without_terminal gsudo-x featherpad
check 'the password window opens' wait_window 'askpass'
keys "${password}"
keys $'\n'
check 'the editor opens' wait_window 'eather'
screenshot gsudo-x
check 'the editor runs as root' process_user_is featherpad root
check 'root has access to the X server meanwhile' \
  test "$(xhost | grep --count --fixed-strings -- 'localuser:root')" = 1
close_program featherpad
check 'exit code 0' exit_code_is 0
check 'root has no access to the X server afterwards' root_has_no_x_access

finish
