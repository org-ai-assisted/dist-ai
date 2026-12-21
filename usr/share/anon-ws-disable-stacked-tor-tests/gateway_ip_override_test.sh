#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## systemd-unit-files-generator: a drop-in that sets GATEWAY_IP / GATEWAY_IP6
## must reach the generated unit, as the service template documents.
##
## THE BUG: settings_echo runs in a child process. The generator sourced the
## drop-in into a shell variable that it never exported, then called
## settings_echo whenever EITHER GATEWAY_IP or GATEWAY_IP6 was empty. A drop-in
## setting only one of the two (the common case -- few users set IPv6) left the
## other empty, triggered the recompute, and the child -- blind to the
## non-exported override -- echoed the environment default back, clobbering the
## set value. The forwarder then pointed at the default instead of the chosen
## gateway. https://forums.whonix.org/t/how-to-change-gateway-ip-in-workstation/23750
##
## The generator is source-able; the real resolver is driven directly with the
## REAL settings_echo (no stub -- it is what honors an exported value), so no
## systemctl, no unit written. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TMP ] || TMP=/tmp
[ -v ANON_WS_DISABLE_STACKED_TOR_REPO ] || ANON_WS_DISABLE_STACKED_TOR_REPO=""
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""

if [ -n "${ANON_WS_DISABLE_STACKED_TOR_REPO}" ]; then
  subject="${ANON_WS_DISABLE_STACKED_TOR_REPO}/usr/libexec/anon-ws-disable-stacked-tor/systemd-unit-files-generator"
else
  subject='/usr/libexec/anon-ws-disable-stacked-tor/systemd-unit-files-generator'
fi

if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: systemd-unit-files-generator not found at '${subject}'" >&2
  printf '%s\n' "set ANON_WS_DISABLE_STACKED_TOR_REPO to a checkout, or install the package" >&2
  exit 1
fi

## settings_echo is a required dependency, not an optional target: its absence is
## an environment bug, so FATAL rather than SKIP.
settings_echo="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/settings_echo"
if [ ! -x "${settings_echo}" ]; then
  printf '%s\n' "FATAL: settings_echo not found at '${settings_echo}'" >&2
  printf '%s\n' "set HELPER_SCRIPTS_PATH to a helper-scripts checkout, or install it" >&2
  exit 1
fi
export HELPER_SCRIPTS_PATH

## The resolver reached by this test must still exist and still export. If the
## generator is refactored and the function is renamed or the export dropped,
## the extraction below would silently drive nothing -- guard against that.
if ! grep --quiet -- '^anon_ws_resolve_gateway_ips()' "${subject}"; then
  printf '%s\n' "FATAL: anon_ws_resolve_gateway_ips not found in '${subject}'" >&2
  printf '%s\n' "the resolver was renamed; this test would pass vacuously" >&2
  exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/gateway-ip-override-test.XXXXXX")"

test_cleanup_handler() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap test_cleanup_handler EXIT

pass_count=0
fail_count=0

## run_case <drop-in body> -> prints the resolved "GATEWAY_IP=... GATEWAY_IP6=..."
## A subshell isolates the exported state so cases cannot bleed into each other.
run_case() {
  local body conf
  body="$1"
  conf="${work_dir}/conf"
  safe-rm --recursive --force -- "${conf}"
  mkdir --parents -- "${conf}"
  printf '%s\n' "${body}" >"${conf}/50_test.conf"

  (
    unset GATEWAY_IP GATEWAY_IP6 gateway_control_port
    ## Subject path is resolved at runtime; shellcheck cannot follow it.
    # shellcheck disable=SC1090
    source "${subject}"
    ## Consumed by anon_ws_source_config_folders in the sourced generator.
    # shellcheck disable=SC2034
    anon_ws_config_dirs=( "${conf}" )
    anon_ws_source_config_folders
    ## "system" == system runtime, the mode that consults settings_echo.
    anon_ws_resolve_gateway_ips "system"
    ## GATEWAY_IP / GATEWAY_IP6 are set by the sourced generator + settings_echo.
    # shellcheck disable=SC2154
    printf '%s\n' "GATEWAY_IP=${GATEWAY_IP} GATEWAY_IP6=${GATEWAY_IP6}"
  )
}

## check <description> <drop-in body> <field> <expected>
## field: GATEWAY_IP or GATEWAY_IP6. expected: exact value, or the literal
## NON_EMPTY to assert only that a default resolved.
check() {
  local description body field expected output actual verdict token
  description="$1"
  body="$2"
  field="$3"
  expected="$4"

  output="$(run_case "${body}")"
  ## output is "GATEWAY_IP=X GATEWAY_IP6=Y"; pull the requested field.
  actual=""
  for token in ${output}; do
    if [ "${token%%=*}" = "${field}" ]; then
      actual="${token#*=}"
    fi
  done

  verdict=PASS
  if [ "${expected}" = "NON_EMPTY" ]; then
    [ -n "${actual}" ] || verdict=FAIL
  else
    [ "${actual}" = "${expected}" ] || verdict=FAIL
  fi

  if [ "${verdict}" = PASS ]; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: ${description}"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: ${description}: expected ${field}='${expected}', got '${actual}'"
    printf '%s\n' "  output: ${output}"
  fi
}

## A GATEWAY_IP-only drop-in must survive the child-process recompute.
check 'GATEWAY_IP-only drop-in survives (the bug)' \
  'GATEWAY_IP="10.137.0.17"' GATEWAY_IP '10.137.0.17'
## Same bug in the IPv6 direction.
check 'GATEWAY_IP6-only drop-in survives (the bug)' \
  'GATEWAY_IP6="fd00::1234"' GATEWAY_IP6 'fd00::1234'
## Both set: settings_echo is never consulted; both must be preserved.
check 'both set: GATEWAY_IP preserved' \
  'GATEWAY_IP="10.137.0.17"
GATEWAY_IP6="fd00::1234"' GATEWAY_IP '10.137.0.17'
check 'both set: GATEWAY_IP6 preserved' \
  'GATEWAY_IP="10.137.0.17"
GATEWAY_IP6="fd00::1234"' GATEWAY_IP6 'fd00::1234'
## No override: the default must still resolve to something non-empty, so the
## fix cannot be bought by refusing to recompute.
check 'no drop-in: GATEWAY_IP default still resolves' \
  '## nothing here' GATEWAY_IP NON_EMPTY
check 'no drop-in: GATEWAY_IP6 default still resolves' \
  '## nothing here' GATEWAY_IP6 NON_EMPTY

printf '%s\n' ""
printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
