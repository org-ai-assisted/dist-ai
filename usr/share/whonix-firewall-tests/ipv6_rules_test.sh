#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The rulesets with rules of their own for IPv6, loaded into a network namespace:
## - Whonix-Gateway redirects the workstation to the same port over IPv4 and IPv6:
##   to the SocksPort it asked for, or to the TransPort and DnsPort.
## - It redirects its own traffic to Tor over IPv4 and IPv6: that of the user
##   vm-updates on Qubes, and all of it with GATEWAY_TRANSPARENT_TCP and
##   GATEWAY_TRANSPARENT_DNS. Not connections to the machine itself.
## - An IPv6 socket of Whonix-Workstation can use an allowed IPv4 address
##   (IPv4-mapped, ::ffff:198.51.100.1). Linux sends IPv4 packets, so the rules for
##   IPv4 decide.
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

"${script_dir}/generate_rulesets.sh" "${work_dir}"
## The namespace has no user but root, who stands in for vm-updates.
sed --in-place --expression='s/skuid 110 /skuid 0 /' -- "${work_dir}/gateway-qubes.nft"
cp -- "${script_dir}/ruleset_netns.sh" "${script_dir}/ipv6_rules.py" "${work_dir}/"

declare -A pids=()
for name in gateway-default gateway-transparent gateway-qubes gateway-qubes-transparent workstation-ip-list workstation-qubes; do
  timeout --kill-after=5 100 unshare --user --map-root-user --net --mount -- \
    bash "${work_dir}/ruleset_netns.sh" "${work_dir}/${name}.nft" 10 11 \
    python3 -Bsu "${work_dir}/ipv6_rules.py" "${name%%-*}" \
    > "${work_dir}/${name}.results" 2> "${work_dir}/${name}.log" &
  pids["${name}"]="$!"
done

## Usage: check_result NAME EXPECTED FROM PROTOCOL ADDRESS PORT
check_result() {
  local name="$1" expected="$2"
  shift 2
  check_eq "$(awk -v key="$*" '$1 " " $2 " " $3 " " $4 == key { print $5 }' "${work_dir}/${name}.results")" \
    "${expected}" "${name}: $*"
}

for name in "${!pids[@]}"; do
  rc=0
  wait "${pids["${name}"]}" || rc="$?"
  if [ "${rc}" -ne 0 ]; then
    fail "${name}: the command exited ${rc}"
    cat -- "${work_dir}/${name}.log" >&2
  fi
done

own=( 10.152.152.10 fd19:c33d:88bc::10 )
qubes=( 10.137.0.8 fd09:24ef:4179::a89:8 10.138.0.8 fd09:24ef:4179::a8a:8 )
outside=( 198.51.100.1 2001:db8::1 )
socks_ports=( 9050 9051 9100 9125 9150 9152 9229 )

for name in gateway-default gateway-qubes; do
  to_socks=( "${own[@]}" )
  to_trans=( "${outside[@]}" )
  if [ "${name}" = "gateway-qubes" ]; then
    to_socks+=( "${qubes[@]}" )
  else
    to_trans+=( "${qubes[@]}" )
  fi
  for address in "${to_socks[@]}" "${to_trans[@]}"; do
    check_result "${name}" 5300 peer udp "${address}" 53
    check_result "${name}" 9040 peer tcp "${address}" 80
  done
  for port in "${socks_ports[@]}"; do
    for address in "${to_socks[@]}"; do
      check_result "${name}" "${port}" peer tcp "${address}" "${port}"
    done
    for address in "${to_trans[@]}"; do
      check_result "${name}" 9040 peer tcp "${address}" "${port}"
    done
  done
done

for address in "${outside[@]}"; do
  for name in gateway-qubes gateway-transparent gateway-qubes-transparent; do
    check_result "${name}" 9041 local tcp "${address}" 80
    check_result "${name}" 5400 local udp "${address}" 53
  done
  check_result gateway-default refused local tcp "${address}" 80
  check_result gateway-default refused local udp "${address}" 53
done
for address in 127.0.0.1 ::1; do
  for name in gateway-default gateway-transparent gateway-qubes-transparent; do
    check_result "${name}" 9050 local tcp "${address}" 9050
  done
done

check_result workstation-ip-list sent-ipv4 local tcp ::ffff:198.51.100.1 80
check_result workstation-ip-list refused local tcp ::ffff:198.51.100.9 80
check_result workstation-qubes sent-ipv4 local udp ::ffff:10.139.1.1 53
check_result workstation-qubes refused local udp ::ffff:10.139.1.9 53

harness_summary
exit "$(harness_rc)"
