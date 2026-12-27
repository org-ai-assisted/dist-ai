#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The privleap actions that read the install disk run as root in their own
## session, where /tmp is a different directory. The default disk must live in
## the account's home, for both hypervisors.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject="${DM_CALAMARES_INSTALL:-${test_dir}/../../bin/dm-calamares-install}"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: not readable: '${subject}'" >&2
  exit 1
fi

work_dir="$(mktemp --directory)"
## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

passed=0
failed=0
for pair in virtualbox:vdi kvm:qcow2; do
  ## No '||' here: it would turn errexit off for the sourced code.
  got="$(
    # shellcheck disable=SC1090
    source "${subject}"
    HOME="${work_dir}/home"
    # shellcheck disable=SC2034  # read by the sourced default_disk_path
    target="${pair%:*}" vm='testvm'
    default_disk_path
  )"
  case "${got}" in
    "${work_dir}/home/.cache/dm-calamares-install/testvm."*".${pair#*:}")
      printf '%s\n' "PASS: ${pair%:*} disk is in the account's home"
      passed=$(( passed + 1 ))
      ;;
    *)
      printf '%s\n' "FAIL: ${pair%:*} disk path '${got}'" >&2
      failed=$(( failed + 1 ))
      ;;
  esac
done

## A later run removes the disks this VM left behind, and nothing else.
cache="${work_dir}/home/.cache/dm-calamares-install"
touch -- "${cache}/testvm.aaaaaa.vdi" "${cache}/testvm.bbbbbb.qcow2" \
  "${cache}/testvm-2.cccccc.vdi" "${cache}/testvm-sb-vars.fd"
(
  # shellcheck disable=SC1090
  source "${subject}"
  HOME="${work_dir}/home"
  # shellcheck disable=SC2034  # read by the sourced function
  vm='testvm'
  remove_stale_default_disks
)
left="$(cd -- "${cache}" && printf '%s\n' *)"
if [ "${left}" = $'testvm-2.cccccc.vdi\ntestvm-sb-vars.fd' ]; then
  printf '%s\n' "PASS: only this VM's old disks are removed"
  passed=$(( passed + 1 ))
else
  printf '%s\n' "FAIL: left over: '${left}'" >&2
  failed=$(( failed + 1 ))
fi
printf '%s\n' "===== default_disk_path: ${passed} pass, ${failed} fail ====="
[ "${failed}" -eq 0 ]
