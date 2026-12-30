#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Helper of packet_verdict_test.sh, run by ruleset_netns.sh: send the packets of
## send_packets.py and print what the loaded ruleset did with them, a line each:
##   neighbor-discovery by-peer|by-machine works|fails
##   echo-request multicast|unicast ACCEPTED
##   DIRECTION PROTOCOL CASE SENT NONFIRST ACCEPTED
## SENT: packets that reached the machine. NONFIRST: accepted fragments that are
## not the first one, so have no port to filter by. ACCEPTED: accepted packets
## with the ports of the case.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

## Not 'ip -netns': it mounts /sys, which a container denies.
in_peer=( nsenter --net=/run/netns/peer -- )

## Look up the link-layer address of ADDRESS, with ip run by PREFIX.
## Usage: discover LABEL ADDRESS INTERFACE [PREFIX...]
discover() {
  local label="$1" address="$2" interface="$3" result=fails
  shift 3
  ## A solicitation of the other side leaves an entry, too.
  "$@" ip neighbor flush to "${address}" dev "${interface}"
  ## 'use' starts a lookup without a packet, which the ruleset may reject before that.
  "$@" ip neighbor replace "${address}" dev "${interface}" use
  for _ in {1..30}; do
    if [ -n "$("$@" ip -json neighbor show to "${address}" dev "${interface}" | jq --raw-output '.[].lladdr // empty')" ]; then
      result=works
      break
    fi
    sleep 0.1
  done
  printf '%s\n' "neighbor-discovery ${label} ${result}"
}

discover by-peer fd19:c33d:88bc::10 peer0 "${in_peer[@]}"
discover by-machine fd19:c33d:88bc::11 eth1

own_mac="$(ip -json link show dev eth1 | jq --raw-output '.[0].address')"
peer_mac="$("${in_peer[@]}" ip -json link show dev peer0 | jq --raw-output '.[0].address')"
## Otherwise raw packets wait for an address resolution that the ruleset may block.
ip neighbor replace 10.152.152.11 lladdr "${peer_mac}" dev eth1
ip neighbor replace fd19:c33d:88bc::11 lladdr "${peer_mac}" dev eth1

## Count before the defragmentation (-400), and after the filter chains (0), which
## only accepted packets get past. The sets are keyed by the number of the case.
nft --file - <<'EOF'
table inet probe {
  set sent_port { type inet_service; flags dynamic; size 256; }
  set sent_id4 { typeof ip id; flags dynamic; size 256; }
  set sent_id6 { typeof frag id; flags dynamic; size 256; }
  set nonfirst_id4 { typeof ip id; flags dynamic; size 256; }
  set nonfirst_id6 { typeof frag id; flags dynamic; size 256; }
  set accepted_port { type inet_service; flags dynamic; size 256; }
  chain before {
    exthdr frag exists add @sent_id6 { frag id counter } return
    ip frag-off & 0x3fff != 0 add @sent_id4 { ip id counter } return
    meta l4proto { tcp, udp } th sport 40000-40999 add @sent_port { th sport counter }
  }
  chain after {
    ip frag-off & 0x1fff != 0 add @nonfirst_id4 { ip id counter } return
    frag frag-off != 0 add @nonfirst_id6 { frag id counter } return
    meta l4proto { tcp, udp } th sport 40000-40999 add @accepted_port { th sport counter }
  }
  chain prerouting { type filter hook prerouting priority -450; iifname eth1 jump before; }
  chain input { type filter hook input priority 10; iifname eth1 jump after; }
  chain output_before { type filter hook output priority -450; oifname eth1 jump before; }
  chain output_after { type filter hook output priority 10; oifname eth1 jump after; }
  counter multicast { }
  counter unicast { }
  chain output_echo {
    type filter hook output priority 10
    oifname eth1 icmpv6 type echo-request ip6 daddr ff02::1 counter name multicast
    oifname eth1 icmpv6 type echo-request ip6 daddr fd19:c33d:88bc::11 counter name unicast
  }
}
EOF

## Through the interpreter: packet_verdict_test.sh runs a copy of this directory's
## scripts from a temporary directory, which may be mounted noexec.
## style-ok: R-193
"${in_peer[@]}" python3 -Bsu "${script_dir}/send_packets.py" wire 100 \
  10.152.152.11 10.152.152.10 fd19:c33d:88bc::11 fd19:c33d:88bc::10 "${own_mac}" > /run/input
python3 -Bsu "${script_dir}/send_packets.py" local 200 \
  10.152.152.10 10.152.152.11 fd19:c33d:88bc::10 fd19:c33d:88bc::11 > /run/output
python3 -Bsu - <<'EOF'
import socket

with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex("eth1"))
    for address in ("ff02::1", "fd19:c33d:88bc::11"):
        try:
            ## Type 128, echo request. The kernel fills in the checksum.
            sock.sendto(bytes((128, 0, 0, 0, 0, 1, 0, 1)), (address, 0))
        except PermissionError:
            ## The firewall rejected it.
            pass
EOF
## The receive path runs in a softirq, maybe on another CPU.
sleep 0.5

nft --json list table inet probe > /run/probe.json
# shellcheck disable=SC2016  # jq variables
jq --raw-output '.nftables[].counter // empty | "echo-request \(.name) \(.packets)"' /run/probe.json
for direction in input output; do
  # shellcheck disable=SC2016  # jq variables
  jq --raw-output --raw-input --slurp --slurpfile probe /run/probe.json --arg direction "${direction}" '
    def count(prefix; number):
      [$probe[0].nftables[].set // empty
        | select(.name | startswith(prefix))
        | (if (.name | endswith("_port")) then number + 40000 else number end) as $key
        | .elem // [] | .[].elem | select(.val == $key) | .counter.packets]
      | add // 0;
    split("\n")[] | select(. != "") | split(" ") as [$number, $protocol, $case] | ($number | tonumber) as $n
    | "\($direction) \($protocol) \($case) \(count("sent_"; $n)) \(count("nonfirst_"; $n)) \(count("accepted_"; $n))"
  ' "/run/${direction}"
done
