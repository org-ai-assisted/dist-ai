#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs the real ram-wipe shutdown hook in a private mount namespace.
##
## - Files on the /run and /dev/shm tmpfs are deleted: they stay in RAM otherwise.
## - The initramfs directory the hook runs from is kept.
## - A disk that is still mounted below /run is NOT touched. Deleting user data
##   there is the worst thing this hook could do.
## - The keyring that caches the disk encryption passphrase is cleared.
## - A file that remains is reported, even if its name is only a newline.
## - A keyring that could not be cleared is reported, and the rest is still wiped.
## - wiperam=skip does none of this.
##
## What remains in RAM is measured by ram-wipe-residue-test.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${RAM_WIPE_REPO:?set RAM_WIPE_REPO to a ram-wipe checkout}"
hook="${repo}/usr/lib/dracut/modules.d/40ram-wipe/wipe-ram.sh"
lib="${repo}/usr/libexec/ram-wipe/ram-wipe-lib.sh"
for file in "${hook}" "${lib}"; do
  [ -r "${file}" ] || { printf '%s\n' "FATAL: missing: ${file}" >&2; exit 1; }
done

if [ "${1:-}" != '--in-namespace' ]; then
  ## Outside of the tmpfs mounts under test.
  work_dir="$(mktemp --directory --tmpdir=/var/tmp ram-wipe-hook.XXXXXX)"
  # shellcheck disable=SC2317
  cleanup() {
    safe-rm --recursive --force -- "${work_dir}"
  }
  trap cleanup EXIT
  rc=0
  for mode in run disks newline keyring skip; do
    mkdir --parents -- "${work_dir}/${mode}"
    unshare --mount -- bash -- "$0" --in-namespace "${work_dir}/${mode}" "${mode}" || rc=1
  done
  exit "${rc}"
fi

work_dir="$2"
mode="$3"
failed=0

check() {
  local description
  description="$1"
  shift
  if "$@"; then
    printf '%s\n' "PASS: ${mode}: ${description}"
  else
    printf '%s\n' "FAIL: ${mode}: ${description}" >&2
    failed=1
  fi
}

mkdir -- "${work_dir}"/{bin,disk1,disk2,upper,overlay}
printf '%s\n' 'user data' | tee -- "${work_dir}/disk1/file" > "${work_dir}/disk2/file"

## The hook reads its library from the initramfs path.
mount -t overlay overlay \
  -o "lowerdir=/usr/lib,upperdir=${work_dir}/upper,workdir=${work_dir}/overlay" /usr/lib
cp -- "${lib}" /lib/ram-wipe-lib.sh

printf '%s\n' '#!/bin/sh' "printf '%s\\n' \"\$*\" >> '${work_dir}/keyctl.log'" \
  "[ '${mode}' != 'keyring' ] || [ \"\$2\" != '@u' ]" > "${work_dir}/bin/keyctl"
printf '%s\n' '#!/bin/sh' "echo 'No devices found'" > "${work_dir}/bin/dmsetup"
chmod -- +x "${work_dir}"/bin/*

mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /dev/shm
mkdir --parents -- /run/initramfs /run/dir/deep /run/disk1 /run/media/user/disk2 /run/credentials/unit
touch -- /run/initramfs/shutdown /run/file /run/.hidden /run/..odd '/run/with space' \
  /run/dir/deep/file /dev/shm/file /dev/shm/.hidden /dev/shm/initramfs /run/credentials/unit/secret
## systemd does this when it returns to the initramfs.
mount --bind -- /run/credentials /run/credentials
if [ "${mode}" = 'disks' ]; then
  mount --bind -- "${work_dir}/disk1" /run/disk1
  mount --bind -- "${work_dir}/disk2" /run/media/user/disk2
fi
if [ "${mode}" = 'newline' ]; then
  mkdir -- /run/separate
  mount -t tmpfs tmpfs /run/separate
  touch -- $'/run/separate/\n'
fi

wiperam=''
[ "${mode}" != 'skip' ] || wiperam='skip'
printf '%s\n' '#!/bin/sh' "getarg() { printf '%s' '${wiperam}'; }" ". '${hook}'" > "${work_dir}/bin/run-hook"
PATH="${work_dir}/bin:${PATH}" DRACUT_SYSTEMD=1 sh "${work_dir}/bin/run-hook" 2>&1 | tee -- "${work_dir}/output"

remaining="$(find /run /run/credentials /dev/shm -xdev -type f | sort --unique)"
check 'initramfs kept' test -e /run/initramfs/shutdown
if [ "${mode}" = 'disks' ]; then
  check 'disk mounted directly below /run untouched' test -s "${work_dir}/disk1/file"
  check 'disk mounted deeper below /run untouched' test -s "${work_dir}/disk2/file"
fi
case "${mode}" in
  disks|newline|keyring)
    check 'what remains is reported' grep --quiet 'RAM wipe incomplete' "${work_dir}/output"
    check 'no success is reported' test "$(grep --count 'RAM wipe pass completed, OK' "${work_dir}/output")" = 0
    ;;
esac
if [ "${mode}" = 'run' ]; then
  check 'success is reported' grep --quiet 'RAM wipe pass completed, OK' "${work_dir}/output"
  check 'no failure is reported' test "$(grep --count 'RAM wipe incomplete' "${work_dir}/output")" = 0
fi
if [ "${mode}" = 'skip' ]; then
  check 'tmpfs files kept' test "$(printf '%s\n' "${remaining}" | wc --lines)" = 10
  check 'keyrings kept' test ! -e "${work_dir}/keyctl.log"
else
  check 'all other tmpfs files deleted' test "${remaining}" = /run/initramfs/shutdown
  check 'all keyrings of root cleared' test "$(cat -- "${work_dir}/keyctl.log")" = $'clear @u\nclear @us\nclear @s'
fi
exit "${failed}"
