#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## An upgrade from a version that shipped remount-secure.service disabled enables it once.
##
## Real deb-systemd-helper, systemctl, unit and preset file, in a temporary root. The postinst
## is not source-able, so the function is extracted and its state folder moved to that root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

: "${SECURITY_MISC_REPO:?set it to a security-misc checkout}"
unit='remount-secure.service'

test_dir="$(mktemp --directory)"
cleanup_handler() {
  safe-rm --recursive --force -- "${test_dir}"
}
trap cleanup_handler EXIT
root="${test_dir}/root"
preset_dir="${root}/usr/lib/systemd/system-preset"
link="${root}/etc/systemd/system/sysinit-post.target.wants/${unit}"
mkdir --parents -- "${root}/etc" "${preset_dir}" "${root}/usr/lib/systemd/system" \
  "${root}/usr/bin"
## Without it, deb-systemd-helper ignores presets.
ln --symbolic -- "$(type -P systemctl)" "${root}/usr/bin/systemctl"
cp -- "${SECURITY_MISC_REPO}/usr/lib/systemd/system/${unit}#security-misc-shared" \
  "${root}/usr/lib/systemd/system/${unit}"

export DPKG_ROOT="${root}" DPKG_MAINTSCRIPT_PACKAGE='security-misc-shared'

fail() {
  printf '%s\n' "FAIL: $*" >&2
  exit 1
}

function_file="${test_dir}/function.bsh"
sed --quiet '/^remount_secure_apply_preset() {$/,/^}$/p' \
  -- "${SECURITY_MISC_REPO}/debian/security-misc-shared.postinst" \
  | sed "s#/var/lib/security-misc#${root}/var/lib/security-misc#g" > "${function_file}"
# shellcheck disable=SC1090
source "${function_file}"
declare -F remount_secure_apply_preset >/dev/null \
  || fail 'the postinst has no function remount_secure_apply_preset.'

## What dh_installsystemd generates (debhelper autoscripts/postinst-systemd-enable).
debhelper_code() {
  if deb-systemd-helper --quiet was-enabled "${unit}"; then
    deb-systemd-helper enable "${unit}" >/dev/null
  else
    deb-systemd-helper update-state "${unit}" >/dev/null
  fi
}

## Older version.
printf '%s\n' "disable ${unit}" > "${preset_dir}/50-security-misc.preset"
debhelper_code
[ ! -L "${link}" ] || fail 'setup: the older version enabled the service.'

cp -- "${SECURITY_MISC_REPO}"/usr/lib/systemd/system-preset/50-security-misc.preset* \
  "${preset_dir}/50-security-misc.preset"
debhelper_code
[ ! -L "${link}" ] || fail 'control: enabled without the function, so this test proves nothing.'

remount_secure_apply_preset
debhelper_code
[ -L "${link}" ] || fail 'the upgrade did not enable the service.'

systemctl --root="${root}" disable "${unit}" 2>/dev/null
remount_secure_apply_preset
debhelper_code
[ ! -L "${link}" ] || fail 'a later upgrade enabled the service that the administrator disabled.'

printf '%s\n' 'PASS: remount-secure.service is enabled once on upgrade'
