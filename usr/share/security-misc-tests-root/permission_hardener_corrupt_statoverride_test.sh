#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A dpkg-statoverride database that cannot be parsed (exit code 2) must fail
## 'print-diagnostics', 'disable' and 'enable'. Read as an empty one, 'disable'
## reports success while the override stays, and 'enable' starts changing files.
## A database without overrides (exit code 1) is fine.
##
## DPKG_ADMINDIR points dpkg at throwaway databases. Requires root: hides the
## hardener's config and state folders behind empty private mounts, because
## 'enable' records every file in the policy before it reads the database.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

ph_bin="${PERMISSION_HARDENER_BIN:-${SECURITY_MISC_REPO:-}/usr/bin/permission-hardener#security-misc-shared}"

if [ ! -f "${ph_bin}" ]; then
  printf '%s\n' "FAIL: permission-hardener not found at '${ph_bin}'." >&2
  exit 1
fi

config_dir='/etc/permission-hardener.d'
## Must match store_dir in the script under test.
store_dir='/var/lib/permission-hardener-v2'

if [ "${1:-}" != 'in-private-mounts' ]; then
  unshare --mount -- bash "${BASH_SOURCE[0]}" in-private-mounts
  exit 0
fi

mkdir --parents -- "${config_dir}" "${store_dir}"
for private_dir in "${config_dir}" "${store_dir}" \
  /usr/lib/permission-hardener.d /usr/local/etc/permission-hardener.d \
  /etc/permission-hardening.d /usr/local/etc/permission-hardening.d; do
  if [ -d "${private_dir}" ]; then
    mount --types tmpfs tmpfs "${private_dir}"
  fi
done

test_dir="$(mktemp --directory --tmpdir ph-csd-test.XXXXXX)"
test_file="${test_dir}/file"
touch -- "${test_file}"
mkdir -- "${test_dir}/empty" "${test_dir}/corrupt"
touch -- "${test_dir}/empty/statoverride"
printf '%s\n' 'corrupt' > "${test_dir}/corrupt/statoverride"

config_file="${config_dir}/test.conf"
existing_mode_admindir="${store_dir}/existing_mode"

## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  safe-rm -rf -- "${test_dir}"
}
trap cleanup EXIT

test_status=0

## $1: 'pass' or 'fail', $2: name of the database, rest: arguments.
expect() {
  local expected database return_code actual
  expected="$1"
  database="$2"
  shift 2
  return_code=0
  DPKG_ADMINDIR="${test_dir}/${database}" "${ph_bin}" "$@" \
    >"${test_dir}/output" 2>&1 || return_code="$?"
  actual='pass'
  [ "${return_code}" = '0' ] || actual='fail'
  if [ "${actual}" = "${expected}" ]; then
    printf '%s\n' "PASS: '$1' with ${database} database: exit code ${return_code}."
    return 0
  fi
  printf '%s\n' "FAIL: '$1' with ${database} database: exit code ${return_code}, expected to ${expected}." >&2
  tail --lines=20 -- "${test_dir}/output" >&2
  test_status=1
}

printf '%s\n' "${test_file} 0744 root root" > "${config_file}"
expect pass empty print-diagnostics
expect fail corrupt print-diagnostics

## 'disable' acts only on files recorded in the state.
mkdir --parents -- "${existing_mode_admindir}"
dpkg-statoverride --admindir "${existing_mode_admindir}" --add \
  root root 0644 "${test_file}"
expect fail corrupt disable "${test_file}"
expect pass empty disable "${test_file}"

expect fail corrupt enable
if grep --quiet --fixed-strings -- 'Executing:' "${test_dir}/output"; then
  printf '%s\n' "FAIL: 'enable' started changing files despite the corrupt database." >&2
  test_status=1
else
  printf '%s\n' "PASS: 'enable' with corrupt database changed nothing."
fi

exit "${test_status}"
