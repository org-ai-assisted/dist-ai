#!/bin/bash

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## tinyproxy-config-patch must add its settings to the tinyproxy configuration
## of Qubes exactly once, and must not change the existing settings. It runs
## before every start of qubes-updates-proxy.service. Without the 'Upstream'
## setting, updates of templates do not go through Tor.
##
## Runs the real script with the real append-once. Only the path of the
## configuration file is redirected. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v QUBES_WHONIX_REPO ] || QUBES_WHONIX_REPO=""
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""
[ -v PYTHONPATH ] || PYTHONPATH=""

subject="${QUBES_WHONIX_REPO}/usr/lib/qubes-whonix/tinyproxy-config-patch"

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: '${subject}' not found -- set QUBES_WHONIX_REPO to a qubes-whonix checkout" >&2
   exit 1
fi

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

export PATH="${HELPER_SCRIPTS_PATH}/usr/bin:${PATH}"
export PYTHONPATH="${HELPER_SCRIPTS_PATH}/usr/lib/python3/dist-packages:${PYTHONPATH}"
append_once_bin="$(type -P append-once)"
export append_once_bin
export config_file="${work_dir}/tinyproxy-updates.conf"

## The script uses an absolute path.
# shellcheck disable=SC2317  # called by the script under test
append-once() {
   if [ "$1" != "/etc/tinyproxy/tinyproxy-updates.conf" ]; then
      printf '%s\n' "FAIL: unexpected configuration file: '$1'" >&2
      return 1
   fi
   "${append_once_bin}" "${config_file}" "$2"
}
export -f append-once

pass=0
fail=0
check() {
   if [ "$2" = "$3" ]; then
      printf '%s\n' "PASS: $1"
      pass=$(( pass + 1 ))
   else
      printf '%s\n' "FAIL: $1: expected '$2', got '$3'" >&2
      fail=$(( fail + 1 ))
   fi
}

run_subject() {
   bash "${subject}" > "${work_dir}/log" 2>&1 || {
      cat -- "${work_dir}/log" >&2
      printf '%s\n' "FAIL: the script exited non-zero" >&2
      exit 1
   }
}

## The last settings of the file as shipped by Qubes, without a newline at the
## end, which is the harder case.
stock_config='ConnectPort 443

# Explicitly block connections to the proxy IP
Filter "/etc/tinyproxy/updates-blacklist"'
printf '%s' "${stock_config}" > "${config_file}"

run_subject
cp --no-target-directory -- "${config_file}" "${work_dir}/first_run"
run_subject
second_run_diff="$(cmp -- "${work_dir}/first_run" "${config_file}" 2>&1 || true)"

check "existing settings are unchanged" \
   "${stock_config}" "$(head --lines=4 -- "${config_file}")"
check "updates go through the Tor SocksPort" \
   "Upstream socks5 127.0.0.1:9104" "$(grep -- '^Upstream' "${config_file}")"
check "no active setting other than Upstream is added" \
   "1" "$(tail --lines=+5 -- "${config_file}" | grep --count --invert-match --extended-regexp -- '^(#|$)')"
check "a second run changes nothing" "" "${second_run_diff}"

printf '%s\n' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
