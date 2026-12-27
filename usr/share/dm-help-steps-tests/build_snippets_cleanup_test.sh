#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A failed build must not leave its dracut / dkms snippets behind, and a
## '--target root' build must never suppress initrds on the host. Runs the REAL functions
## of 3500_install-packages and help-steps/pre against a scratch root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
  dm_checkout="${HOME}/derivative-maker"
fi
tool="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../bin" && pwd)/dm-build-step-fn"

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

step="${dm_checkout}/build-steps.d/3500_install-packages"
pre="${dm_checkout}/help-steps/pre"
{
  "${tool}" --file "${step}" --fn build-snippets-remove
  "${tool}" --file "${step}" --fn build-snippets-install
  "${tool}" --file "${pre}" --fn exception_handler_register_cleanup
  "${tool}" --file "${pre}" --fn exception_handler_run_registered_cleanups
} > "${work}/functions"
# shellcheck disable=SC1091
source "${work}/functions"

unset dist_build_install_to_root
# shellcheck disable=SC2034
{
  SUDO_TO_ROOT="env"
  BUILD_INITRAMFS_PKGS="dracut"
  exception_handler_cleanup_functions=()
  source_dkms_suppress_mok_snippet="${work}/source"
  source_dracut_disable_config_snippet="${work}/source"
  target_dkms_suppress_mok_snippet="${work}/root/etc/dkms/x.conf"
  target_dracut_disable_config_snippet="${work}/root/etc/dracut.conf.d/x.conf"
}
printf '%s\n' 'exit 0' > "${work}/source"

build-snippets-install > /dev/null
if [ "$(find "${work}/root" -type f | wc --lines)" != "2" ]; then
  printf '%s\n' "FAIL: the build did not install both snippets"
  exit 1
fi
exception_handler_run_registered_cleanups "tolerate-failure" > /dev/null
leftover="$(find "${work}/root" -type f)"
if [ -n "${leftover}" ]; then
  printf '%s\n' "FAIL: left behind: ${leftover}"
  exit 1
fi
printf '%s\n' "PASS: a failed build removes its snippets"

# shellcheck disable=SC2034
dist_build_install_to_root="true"
build-snippets-install > /dev/null
if [ -e "${target_dracut_disable_config_snippet}" ]; then
  printf '%s\n' "FAIL: a '--target root' build suppresses initrds on the host"
  exit 1
fi
if [ ! -e "${target_dkms_suppress_mok_snippet}" ]; then
  printf '%s\n' "FAIL: a '--target root' build does not suppress the MOK key"
  exit 1
fi
printf '%s\n' "PASS: a '--target root' build keeps creating initrds"
