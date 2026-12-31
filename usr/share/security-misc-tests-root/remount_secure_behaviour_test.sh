#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Can a non-root account start a program, start a setuid-root program or open a
## device node where remount-secure should prevent it? See mount_behaviour.py.
##
## All mounts are made in a mount namespace of its own, one per level.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
script="${REMOUNT_SECURE_BIN:-${SECURITY_MISC_REPO:-}/usr/bin/remount-secure#security-misc-shared}"

if [ ! -f "${script}" ]; then
  printf '%s\n' "FAIL: remount-secure not found at '${script}'." >&2
  exit 1
fi

created_rw='false'
## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  if [ "${created_rw}" = 'true' ]; then
    rmdir -- /rw
  fi
}
trap cleanup EXIT

if [ ! -d /rw ]; then
  mkdir -- /rw
  created_rw='true'
fi

## With mount(2), 'mount' adds options such as noexec only after the new mount was
## also copied to /home. The newer mount API sets them before.
rc=0
for force_mount2 in never always; do
  for level in 1 2 3 upgrade; do
    printf '%s\n' "INFO: level ${level}, LIBMOUNT_FORCE_MOUNT2=${force_mount2}"
    LIBMOUNT_FORCE_MOUNT2="${force_mount2}" unshare --mount --propagation private -- \
      /usr/bin/python3 -Bsu "${test_dir}/remount_secure_behaviour.py" "${script}" "${level}" || rc=1
  done
done
exit "${rc}"
