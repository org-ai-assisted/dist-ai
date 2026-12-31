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

steps=''
# shellcheck disable=SC2317  # called by main_functional_cli
{
  story_pair_defined() { true; }
  story_card() { true; }
  story_snap() { true; }
  on_exit() { true; }
  boot_gateway_functional() { true; }
  boot_workstation_user() { true; }
  ws_func_tor_gate() { steps+=' tor'; }
  ws_func_enable_local_repo() { steps+=' enable'; }
  ws_func_verify_local_repo_installed() { steps+=' install'; }
  run_release_check_battery() { steps+=' battery'; }
  ws_func_reboot_user() { steps+=' reboot'; }
  ws_cli_console_systemcheck() { steps+=' systemcheck'; }
}

pass=0
fail=0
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
  ' tor enable install battery reboot tor systemcheck'
local_repo=''
check_steps 'no local repo: systemcheck tests the image as shipped' \
  ' tor systemcheck battery'

printf '%s\n' '' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
