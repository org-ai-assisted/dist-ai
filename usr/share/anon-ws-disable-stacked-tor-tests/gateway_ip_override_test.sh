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
##
## Override IPs are RFC 5737 / RFC 3849 documentation addresses so they can
## never equal an environment default (e.g. a real Qubes 10.137.0.x gateway),
## which would blind the test to the clobber.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v ANON_WS_DISABLE_STACKED_TOR_REPO ] || ANON_WS_DISABLE_STACKED_TOR_REPO=""
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""

readonly TEST_IP4="198.51.100.17"
readonly TEST_IP6="2001:db8::1234"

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
## driving it would silently test nothing -- guard against that.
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

## run_case <drop-in body> -> two lines: "GATEWAY_IP=<v>" then "GATEWAY_IP6=<v>".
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
    ## One field per line; GATEWAY_IP / GATEWAY_IP6 are set by the sourced
    ## generator + settings_echo.
    # shellcheck disable=SC2154
    printf '%s\n' "GATEWAY_IP=${GATEWAY_IP}"
    # shellcheck disable=SC2154
    printf '%s\n' "GATEWAY_IP6=${GATEWAY_IP6}"
  )
}

## field_value <field> <output> -> the exact value for that field line.
## Exact, line-oriented, quoted: no word splitting or glob expansion (a resolved
## value with whitespace or a glob char must not silently parse to something else
## and mask a regression).
field_value() {
  local field="$1" output="$2" line
  while IFS= read -r line; do
    [ "${line%%=*}" = "${field}" ] || continue
    printf '%s' "${line#*=}"
    return 0
  done <<< "${output}"
}

## field_ok <field> <expected> <output>: expected is an exact value or the
## literal NON_EMPTY (assert only that a default resolved).
field_ok() {
  local field="$1" expected="$2" output="$3" actual
  actual="$(field_value "${field}" "${output}")"
  if [ "${expected}" = "NON_EMPTY" ]; then
    [ -n "${actual}" ]
  else
    [ "${actual}" = "${expected}" ]
  fi
}

## check <description> <drop-in body> <expect GATEWAY_IP> <expect GATEWAY_IP6>.
## BOTH fields are always asserted: a one-sided drop-in must set its own value
## AND leave the other resolving to a non-empty default (so a resolver that
## recomputes only when BOTH are empty, instead of either, is caught).
check() {
  local description body expect_ip expect_ip6 output
  description="$1"
  body="$2"
  expect_ip="$3"
  expect_ip6="$4"

  output="$(run_case "${body}")"
  if field_ok GATEWAY_IP "${expect_ip}" "${output}" \
    && field_ok GATEWAY_IP6 "${expect_ip6}" "${output}"; then
    pass_count=$(( pass_count + 1 ))
    printf '%s\n' "PASS: ${description}"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: ${description}: expected GATEWAY_IP='${expect_ip}' GATEWAY_IP6='${expect_ip6}'"
    printf '%s\n' "  output: $(printf '%s' "${output}" | tr '\n' ' ')"
  fi
}

## The regression: an IPv4-only drop-in survives, and IPv6 still resolves.
check 'GATEWAY_IP-only drop-in survives; IPv6 still resolves' \
  "GATEWAY_IP=\"${TEST_IP4}\"" "${TEST_IP4}" NON_EMPTY
## Same bug in the IPv6 direction; IPv4 still resolves.
check 'GATEWAY_IP6-only drop-in survives; IPv4 still resolves' \
  "GATEWAY_IP6=\"${TEST_IP6}\"" NON_EMPTY "${TEST_IP6}"
## Both set: settings_echo is never consulted; both must be preserved.
check 'both set: both preserved' \
  "GATEWAY_IP=\"${TEST_IP4}\"
GATEWAY_IP6=\"${TEST_IP6}\"" "${TEST_IP4}" "${TEST_IP6}"
## No override: both defaults must resolve non-empty, so the fix cannot be
## bought by refusing to recompute.
check 'no drop-in: both defaults resolve' \
  '## nothing here' NON_EMPTY NON_EMPTY

printf '%s\n' ""
printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
