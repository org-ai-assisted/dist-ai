#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Run COMMAND on a machine that has RULESET loaded and one neighbor, the network
## namespace 'peer'. 'none' loads no ruleset.
## Own interface: eth1. Interface of the neighbor: peer0. Addresses: the internal
## Whonix networks, with OWN and PEER as host part.
##
## Must start in network and mount namespaces of its own.
##
## Usage: ruleset_netns.sh RULESET OWN PEER COMMAND...

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
export PATH="/usr/sbin:${PATH}"

ruleset="$1"
own="$2"
peer="$3"
shift 3

for namespace in net mnt; do
  if [ "$(readlink -- "/proc/self/ns/${namespace}")" = "$(readlink -- "/proc/${PPID}/ns/${namespace}")" ]; then
    printf '%s\n' "FATAL: $0: not in a ${namespace} namespace of its own" >&2
    exit 1
  fi
done

mount --types tmpfs tmpfs /run
mkdir -- /run/netns
ip netns add peer
ip link set dev lo up
ip link add eth1 type veth peer name peer0 netns peer
ip address add "10.152.152.${own}/18" dev eth1
ip address add "fd19:c33d:88bc::${own}/64" dev eth1 nodad
## The kernel's own link-local address is unusable for the first seconds, until its
## duplicate address detection ends. Neighbor discovery needs one.
ip link set dev eth1 addrgenmode none
ip address add "fe80::${own}/64" dev eth1 nodad
ip link set dev eth1 up
## Not 'ip -netns': it mounts /sys, which a container denies.
in_peer=( nsenter --net=/run/netns/peer -- )
"${in_peer[@]}" ip address add "10.152.152.${peer}/18" dev peer0
"${in_peer[@]}" ip address add "fd19:c33d:88bc::${peer}/64" dev peer0 nodad
"${in_peer[@]}" ip link set dev peer0 addrgenmode none
"${in_peer[@]}" ip address add "fe80::${peer}/64" dev peer0 nodad
"${in_peer[@]}" ip link set dev lo up
"${in_peer[@]}" ip link set dev peer0 up

if [ "${ruleset}" != "none" ]; then
  nft --file "${ruleset}"
fi

"$@"
