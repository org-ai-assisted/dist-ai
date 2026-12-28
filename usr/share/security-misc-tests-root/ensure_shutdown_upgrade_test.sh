#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A package upgrade must also replace the copy of emerg-shutdown in memory.
## Otherwise, the next shutdown is guarded by the old version.
##
## Runs the real build script, which replaces the copy, and the real tmpfiles.d
## file, which creates it at boot. Private mounts keep the real /usr and /run
## unchanged.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

work_dir="$(mktemp --directory --tmpdir ensure-shutdown-upgrade.XXXXXX)"
## Not in work_dir, which the script below mounts over.
log_file="$(mktemp --tmpdir ensure-shutdown-upgrade-log.XXXXXX)"
## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  safe-rm -rf -- "${work_dir}" "${log_file}"
}
trap cleanup EXIT

# shellcheck disable=SC2016
upgrade_script='
set -o errexit
repo="$1"
work_dir="$2"
suffix="#security-misc-shared"
mount -t tmpfs tmpfs "${work_dir}"
mkdir -- "${work_dir}/upper" "${work_dir}/work"
mount -t overlay overlay \
  -o "lowerdir=/usr,upperdir=${work_dir}/upper,workdir=${work_dir}/work" /usr
mount -t tmpfs tmpfs /run
for file in usr/libexec/security-misc/build-emerg-shutdown \
  usr/libexec/security-misc/compile-emerg-shutdown \
  usr/src/security-misc/emerg-shutdown.c \
  usr/lib/tmpfiles.d/30_security-misc-ensure-shutdown.conf; do
  install -D -m 0755 -- "${repo}/${file}${suffix}" "/${file}"
done
mkdir -- /run/initramfs
printf "%s\n" "old version" > /run/initramfs/ensure-shutdown
/usr/libexec/security-misc/build-emerg-shutdown
cmp -- /usr/bin/emerg-shutdown /run/initramfs/ensure-shutdown
[ "$(stat --format=%a /run/initramfs/ensure-shutdown)" = "700" ]
## A boot starts without the copy. systemd-tmpfiles must create it.
safe-rm -- /run/initramfs/ensure-shutdown
systemd-tmpfiles --create 30_security-misc-ensure-shutdown.conf
cmp -- /usr/bin/emerg-shutdown /run/initramfs/ensure-shutdown
[ "$(stat --format=%a /run/initramfs/ensure-shutdown)" = "700" ]
'

if ! unshare --mount -- bash -c "${upgrade_script}" bash \
  "$(realpath -- "${SECURITY_MISC_REPO:?}")" "${work_dir}" \
  > "${log_file}" 2>&1; then
  printf '%s\n' "FAIL: the copy in memory is missing or wrong:" >&2
  tail --lines=10 -- "${log_file}" >&2
  exit 1
fi
printf '%s\n' "PASS: an upgrade replaces the copy in memory, a boot creates it"
