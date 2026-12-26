#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## get_writable_fs_lists.sh must find the disk of a partition with any number,
## and must know the file system type 9p. The disk's 'removable' flag decides
## whether a mount below /media or /mnt counts as safe.
##
## No root, no network: mounts and sysfs are fixtures.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
fi
libexec_dir="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts"

pass_count=0
fail_count=0
check_eq() {
  if [ "$2" = "$3" ]; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: $1"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: $1: got $(printf '%q' "$2"), want $(printf '%q' "$3")"
  fi
}

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}" || true
}
trap cleanup EXIT

for disk in sda nvme0n1 mmcblk0 loop10; do
  mkdir --parents -- "${work_dir}/sys/class/block/${disk}"
  printf '%s\n' '0' > "${work_dir}/sys/class/block/${disk}/removable"
done
mkdir --parents -- "${work_dir}/sys/class/block/sdb"
printf '%s\n' '1' > "${work_dir}/sys/class/block/sdb/removable"

## Prints 'safe' or 'unsafe' for a read-write mount at /mnt/x.
classify() {
  local output
  output="$(proc_mount_contents="$1 $2 $3 rw 0 0" sysfs_prefix="${work_dir}" \
    "${libexec_dir}/get_writable_fs_lists.sh")"
  case "${output}" in
    "$2"*)
      printf '%s\n' 'safe'
      ;;
    *"$2")
      printf '%s\n' 'unsafe'
      ;;
    *)
      printf '%s\n' 'not listed'
      ;;
  esac
}

for device in sda sda1 sda12 nvme0n1 nvme0n1p1 nvme0n1p12 mmcblk0p2 loop10; do
  check_eq "internal disk: ${device}" "$(classify "/dev/${device}" /mnt/x ext4)" 'unsafe'
done
for device in sdb sdb1 sdb12; do
  check_eq "removable disk: ${device}" "$(classify "/dev/${device}" /mnt/x ext4)" 'safe'
done
check_eq '9p share below /mnt' "$(classify share /mnt/x 9p)" 'safe'
check_eq '9p share elsewhere' "$(classify share /srv/x 9p)" 'unsafe'

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
