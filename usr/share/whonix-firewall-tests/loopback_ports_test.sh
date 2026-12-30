#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Every generated ruleset, loaded into a network namespace, with a listener on
## each port: which local ports can programs of the machine itself connect to?
## - Until sdwdate succeeded, the Tor SocksPorts are refused, over IPv4 and IPv6.
##   Not 9108: sdwdate needs it to succeed.
##   At once: over IPv6, a plain nftables 'reject' takes effect after a second.
## - All other ports, and all ports in the other modes, are open.
## The host firewall is not touched.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./firewall_lib.bash
source "${script_dir}/firewall_lib.bash"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${script_dir}/../dist-ai-tests-common/harness.bash"

## Before a possible sudo: an absent package is a skip.
firewall_require_subject /usr/libexec/whonix-firewall/firewall-common
firewall_need_userns "$@"

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

first_port=9050
last_port=9151
connections=$(( 2 * (last_port - first_port + 1) ))
## The SocksPorts that firewall-common adds to INTERNAL_OPEN_PORTS, without 9108.
socks_ports=( 9050 {9100..9107} {9109..9111} 9114 9115 9117 9118 {9122..9125} 9150 )

firewall_ruleset_start "${work_dir}" \
  python3 -Bsu "${work_dir}/connect_loopback.py" "${first_port}" "${last_port}"

timesync_count=0
for name in "${firewall_ruleset_names[@]}"; do
  if ! firewall_ruleset_wait "${work_dir}" "${name}"; then
    continue
  fi
  check_eq "$(wc --lines < "${work_dir}/${name}.verdicts")" "${connections}" "${name}: all connections tried"
  expected=""
  case "${name}" in
    *-timesync)
      expected="${socks_ports[*]}"
      timesync_count=$(( timesync_count + 1 ))
      ;;
  esac
  for address in 127.0.0.1 ::1; do
    refused="$(awk -v address="${address}" '$1 == address && $3 == "refused" { print $2 }' "${work_dir}/${name}.verdicts" \
      | paste --serial --delimiters=' ')"
    check_eq "${refused}" "${expected}" "${name}: refused ports of ${address}"
  done
  check_eq "$(grep --count ' timeout$' "${work_dir}/${name}.verdicts" || true)" 0 "${name}: no connection waits for an answer"
done

## gateway-timesync, workstation-timesync, cli-mode-timesync
check_eq "${timesync_count}" 3 "rulesets of the time before sdwdate succeeded"

harness_summary
exit "$(harness_rc)"
