#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## minimum-unixtime-show: a valid override file must be used, and a bad one must
## be named in the error message.
##
## The files are at fixed paths, so /etc and /usr/local/etc are fixtures inside a
## mount namespace. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./bwrap_capability.bash
source "${script_dir}/bwrap_capability.bash"

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
fi

subject="${HELPER_SCRIPTS_REPO}/usr/bin/minimum-unixtime-show"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: subject not readable at '${subject}'" >&2
  exit 1
fi
bwrap_require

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
mkdir -- "${work_dir}/empty"

## $1: folder that gets the override file, $2: file content
run_subject() {
  safe-rm --recursive --force -- "${work_dir}/override"
  mkdir -- "${work_dir}/override"
  printf '%s\n' "$2" > "${work_dir}/override/minimum-unixtime.override"
  local binds=( --ro-bind "${work_dir}/empty" /usr/local/etc )
  if [ "$1" = '/usr/local/etc' ]; then
    binds=( --ro-bind "${work_dir}/override" /usr/local/etc )
  else
    binds+=( --tmpfs /etc --ro-bind "${work_dir}/override/minimum-unixtime.override" /etc/minimum-unixtime.override )
  fi
  bwrap --bind / / --dev /dev --proc /proc "${binds[@]}" "${subject}"
}

for folder in /usr/local/etc /etc; do
  output="$(run_subject "${folder}" 1700000000 2>/dev/null)" || output="failed: ${output}"
  check_eq "override in ${folder} is used" "${output}" '1700000000'
  output="$(run_subject "${folder}" broken 2>&1)" && output="accepted: ${output}"
  named='no'
  [[ "${output}" != 'accepted:'* ]] && [[ "${output}" = *"'${folder}/minimum-unixtime.override' invalid"* ]] && named='yes'
  check_eq "bad override in ${folder} is named" "${named}" 'yes'
done

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
