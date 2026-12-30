#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Every tested configuration generates an nft script that nft accepts and that
## holds the expected rules. Nothing is loaded into the host firewall.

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

rulesets="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${rulesets}"
}
trap cleanup EXIT

"${script_dir}/generate_rulesets.sh" "${rulesets}"

## Usage: contains RULESET PATTERN...
contains() {
  local name="$1" pattern
  shift
  for pattern in "$@"; do
    if grep --quiet -- "${pattern}" "${rulesets}/${name}.nft"; then
      pass "${name}: contains '${pattern}'"
    else
      fail "${name}: missing '${pattern}'"
    fi
  done
}

## Usage: omits RULESET PATTERN...
omits() {
  local name="$1" pattern
  shift
  for pattern in "$@"; do
    if grep --quiet -- "${pattern}" "${rulesets}/${name}.nft"; then
      fail "${name}: unexpectedly contains '${pattern}'"
    else
      pass "${name}: omits '${pattern}'"
    fi
  done
}

for ruleset in "${rulesets}"/*.nft; do
  name="$(basename -- "${ruleset}" .nft)"
  if [ -s "${ruleset}" ]; then
    pass "${name}: not empty"
  else
    fail "${name}: empty"
  fi
  if PATH="/usr/sbin:${PATH}" timeout --kill-after=5 30 \
    unshare --user --map-root-user --net -- nft --check --file "${ruleset}"; then
    pass "${name}: nft --check"
  else
    fail "${name}: nft --check"
  fi
done

urpf_chain='add chain inet filter prerouting { type filter hook prerouting priority raw; policy accept; }'
urpf_rule='add rule inet filter prerouting .*fib saddr . iif oif missing counter drop'

contains gateway-default \
  'add table inet filter' \
  'add table inet nat' \
  'policy drop' \
  'iifname lo counter accept' \
  'oifname lo counter accept' \
  'ct state established counter accept' \
  'counter reject' \
  'redirect to :9040' \
  'redirect to :5300' \
  'inet nat output skuid 101 counter return' \
  'inet filter output skuid 101 counter accept' \
  'tcp dport 9050 counter accept' \
  'tcp dport 9150 counter accept' \
  'nd-neighbor-solicit' \
  "${urpf_chain}" \
  "${urpf_rule}"

## Tor itself must use the VPN.
contains gateway-vpn 'oifname tun0 counter accept'
omits gateway-vpn 'skuid 101'

contains gateway-int-tif \
  "${urpf_chain}" \
  'add rule inet filter prerouting iifname eth1 fib saddr . iif oif missing counter drop' \
  'add rule inet filter prerouting iifname tun0 fib saddr . iif oif missing counter drop'

## Only the sdwdate SocksPort stays open before time synchronization. The uRPF
## anti-spoofing does not depend on the redirect rules, which are absent here.
contains gateway-timesync 'tcp dport 9050 counter reject' "${urpf_chain}" "${urpf_rule}"
omits gateway-timesync 'tcp dport 9108 counter reject' 'redirect to :9040'

contains gateway-timesync-sdwdate-ok 'redirect to :9040'
omits gateway-timesync-sdwdate-ok 'tcp dport 9050 counter reject'

contains gateway-no-socks 'oifname lo counter accept' 'redirect to :9040'
omits gateway-no-socks 'tcp dport 9050 counter accept' 'tcp dport 9150 counter accept'

contains workstation-default \
  'add table inet filter' \
  'policy drop' \
  'oifname lo counter accept' \
  'ct state established counter accept' \
  'udp dport 53 counter accept' \
  'meta l4proto != tcp counter reject' \
  'meta l4proto tcp counter reject with tcp reset' \
  'counter accept' \
  'counter reject'

contains workstation-tunnel 'oifname tun0 counter accept' 'counter reject'

contains workstation-timesync 'tcp dport 9050 counter reject'
omits workstation-timesync 'tcp dport 9108 counter reject' 'udp dport 53 counter accept'

contains workstation-ip-list \
  'ip daddr 198.51.100.1 counter accept' \
  'ip daddr 203.0.113.5 counter accept'

## Only a router sends these, so they would be a way out for other data.
for name in workstation-default workstation-tunnel workstation-timesync workstation-ip-list; do
  contains "${name}" 'inet filter output icmpv6 type .*nd-neighbor-solicit'
  omits "${name}" 'inet filter output .*nd-router-advert' 'inet filter output .*nd-redirect'
done

contains host-default \
  'add table inet filter' \
  'policy drop' \
  'oifname lo counter accept' \
  'nd-neighbor-solicit' \
  'counter reject' \
  "${urpf_chain}" \
  "${urpf_rule}"

contains host-vpn 'oifname tun0 counter accept'

contains cli-mode-full 'redirect to :9040'
omits cli-mode-full 'tcp dport 9050 counter reject'

contains cli-mode-timesync 'tcp dport 9050 counter reject'
omits cli-mode-timesync 'redirect to :9040'

harness_summary
exit "$(harness_rc)"
