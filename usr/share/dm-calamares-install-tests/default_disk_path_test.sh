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
[ -r "${subject}" ] || subject='/usr/bin/dm-calamares-install'

work_dir="$(mktemp --directory)"
## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

failed=0
for pair in virtualbox:vdi kvm:qcow2; do
  got="$(
    # shellcheck disable=SC1090
    source "${subject}"
    HOME="${work_dir}/home"
    # shellcheck disable=SC2034  # read by the sourced default_disk_path
    target="${pair%:*}" vm='testvm'
    default_disk_path
  )" || true
  case "${got}" in
    "${work_dir}/home/.cache/dm-calamares-install/testvm."*".${pair#*:}")
      printf '%s\n' "PASS: ${pair%:*} disk is in the account's home"
      ;;
    *)
      printf '%s\n' "FAIL: ${pair%:*} disk path '${got}'" >&2
      failed=1
      ;;
  esac
done
exit "${failed}"
