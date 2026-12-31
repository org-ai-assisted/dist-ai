#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## With --local-repo, main_functional_cli runs systemcheck only after the upgrade and a reboot:
## remount-secure and the pam_namespace mounts of the new packages start only at boot.
## Sources the real script; the steps are stubs that record their order. No VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
# shellcheck source=../../bin/dm-whonix-pair
source "${here}/../../bin/dm-whonix-pair"

pass=0
fail=0
check_rc() {
  local label="$1" want="$2" got=0
  shift 2
  ( "$@" ) >/dev/null 2>&1 || got=$?
  if [ "${got}" = "${want}" ]; then
    pass=$(( pass + 1 ))
    printf '%s\n' "PASS: ${label}"
  else
    fail=$(( fail + 1 ))
    printf '%s\n' "FAIL: ${label}: got exit code ${got}, want ${want}"
  fi
}

## The real functions, with a guest that has no Tor and a VirtualBox that cannot start a VM.
# shellcheck disable=SC2317  # called by the functions under test
{
  sleep() { true; }
  assert_vm_running() { true; }
  guest_run_shown() { false; }
  clean_poweroff() { true; }
  wait_vm_off() { true; }
  wait_guestcontrol_ready() { true; }
}
VBOXMANAGE='false'
target='virtualbox'
check_rc 'no Tor before the upgrade: inconclusive' "${SETUP_RC}" ws_func_tor_gate
check_rc 'no Tor after the upgrade: failure' "${FAIL_RC}" ws_func_tor_gate upgraded
check_rc 'no start after the upgrade: failure' "${FAIL_RC}" ws_func_reboot_user

steps=''
# shellcheck disable=SC2317  # called by main_functional_cli
{
  story_pair_defined() { true; }
  story_card() { true; }
  story_snap() { true; }
  on_exit() { true; }
  boot_gateway_functional() { true; }
  boot_workstation_user() { true; }
  ws_func_tor_gate() { steps+=" tor${1:+-$1}"; }
  ws_func_enable_local_repo() { steps+=' enable'; }
  ws_func_verify_local_repo_installed() { steps+=' install'; }
  run_release_check_battery() { steps+=' battery'; }
  ws_func_reboot_user() { steps+=' reboot'; }
  ws_cli_console_systemcheck() { steps+=' systemcheck'; }
}

check_steps() {
  local label="$1" want="$2"
  steps=''
  main_functional_cli >/dev/null
  if [ "${steps}" = "${want}" ]; then
    pass=$(( pass + 1 ))
    printf '%s\n' "PASS: ${label}"
  else
    fail=$(( fail + 1 ))
    printf '%s\n' "FAIL: ${label}: got '${steps}', want '${want}'"
  fi
}

local_repo='whonix'
check_steps 'local repo: systemcheck after the upgrade and a reboot' \
  ' tor enable install battery reboot tor-upgraded systemcheck'
local_repo=''
check_steps 'no local repo: systemcheck tests the image as shipped' \
  ' tor systemcheck battery'

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
