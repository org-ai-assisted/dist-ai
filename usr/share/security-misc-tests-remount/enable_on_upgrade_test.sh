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

## 'is-enabled' exits non-zero for a masked unit.
assert_state() {
  local state
  state="$(systemctl --root="${root}" is-enabled "${unit}" 2>/dev/null)" || true
  [ "${state}" = "$1" ] || fail "expected the state '$1', got '${state}'."
}

older_version() {
  safe-rm --recursive --force -- "${root}/etc" "${root}/run" "${root}/var"
  mkdir --parents -- "${root}/etc" "${root}/run"
  printf '%s\n' "disable ${unit}" > "${preset_dir}/50-security-misc.preset"
  debhelper_code
  [ ! -L "${link}" ] || fail 'setup: the older version enabled the service.'
}

new_preset() {
  cp -- "${SECURITY_MISC_REPO}"/usr/lib/systemd/system-preset/50-security-misc.preset* \
    "${preset_dir}/50-security-misc.preset"
}

older_version
new_preset
debhelper_code
[ ! -L "${link}" ] || fail 'control: enabled without the function, so this test proves nothing.'

remount_secure_apply_preset
debhelper_code
[ -L "${link}" ] || fail 'the upgrade did not enable the service.'

systemctl --root="${root}" disable "${unit}" 2>/dev/null
remount_secure_apply_preset
debhelper_code
[ ! -L "${link}" ] || fail 'a later upgrade enabled the service that the administrator disabled.'

older_version
mkdir --parents -- "${root}/etc/systemd/system-preset"
printf '%s\n' 'disable *' > "${root}/etc/systemd/system-preset/00-local.preset"
systemctl --root="${root}" enable "${unit}" 2>/dev/null
new_preset
remount_secure_apply_preset
debhelper_code
[ -L "${link}" ] || fail 'the upgrade disabled the service that the administrator enabled.'

older_version
systemctl --root="${root}" enable "${unit}" 2>/dev/null
systemctl --root="${root}" mask --runtime "${unit}" 2>/dev/null
new_preset
remount_secure_apply_preset
debhelper_code
assert_state 'masked-runtime'
systemctl --root="${root}" unmask --runtime "${unit}" 2>/dev/null
[ -L "${link}" ] || fail 'the upgrade disabled an enabled service that was masked.'

older_version
systemctl --root="${root}" enable --runtime "${unit}" 2>/dev/null
assert_state 'enabled-runtime'
new_preset
remount_secure_apply_preset
debhelper_code
[ -L "${link}" ] || fail 'the upgrade did not enable a service that was enabled until reboot.'

older_version
new_preset
## systemctl fails.
DPKG_ROOT="${test_dir}/missing" remount_secure_apply_preset
debhelper_code
remount_secure_apply_preset
debhelper_code
[ -L "${link}" ] || fail 'the upgrade after one with a failed query did not enable the service.'

older_version
systemctl --root="${root}" mask "${unit}" 2>/dev/null
new_preset
remount_secure_apply_preset
debhelper_code
assert_state 'masked'
systemctl --root="${root}" unmask "${unit}" 2>/dev/null
remount_secure_apply_preset
debhelper_code
[ -L "${link}" ] || fail 'the upgrade after the unmask did not enable the service.'

printf '%s\n' 'PASS: remount-secure.service is enabled once on upgrade'
