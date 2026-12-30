#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Load rulesets in turns while UDP packets arrive, leave and are forwarded without a pause.

Runs below ruleset_netns.sh. Prints a line 'DIRECTION FAMILY yes|no' for each
direction and address family: whether any packet got through. The line
'chains kept yes|no' says whether the swaps kept all tables and chains.

Usage: swap_rulesets.py SECONDS RULESET...
"""

import json
import os
import signal
import socket
import subprocess
import sys
import time

PORT = 7777
OWN_NAMESPACE = "/proc/self/ns/net"
PEER_NAMESPACE = "/run/netns/peer"
## Outside of the local networks, which the full gateway firewall opens to all.
OUTSIDE = {"IPv4": "203.0.113.1", "IPv6": "2001:db8::1"}
OWN = {"IPv4": "10.152.152.10", "IPv6": "fd19:c33d:88bc::10"}
PEER = {"IPv4": "10.152.152.11", "IPv6": "fd19:c33d:88bc::11"}
OWN_MAC = "0a:1b:2c:3d:4e:10"
PEER_MAC = "0a:1b:2c:3d:4e:11"
## A third machine, which the peer can only reach through the firewalled one.
FAR = {"IPv4": "198.18.0.2", "IPv6": "2001:db8:1::2"}
OWN_TOWARDS_FAR = {"IPv4": "198.18.0.1", "IPv6": "2001:db8:1::1"}
FAR_MAC = "0a:1b:2c:3d:4e:12"
PREFIX = {"IPv4": "24", "IPv6": "64"}
FAMILIES = {"IPv4": socket.AF_INET, "IPv6": socket.AF_INET6}


def run(*command: str) -> None:
    """Run a command that must succeed."""
    subprocess.run(command, check=True)


def enter(namespace: int) -> None:
    """Enter a network namespace."""
    os.setns(namespace, os.CLONE_NEWNET)


def send_forever(namespace: int, targets: dict[str, str]) -> int:
    """Start a process that sends to all targets. Returns its PID."""
    pid = os.fork()
    if pid:
        return pid
    enter(namespace)
    sockets = [
        (socket.socket(FAMILIES[name], socket.SOCK_DGRAM), address)
        for name, address in targets.items()
    ]
    while True:
        for sock, address in sockets:
            try:
                sock.sendto(b"x", (address, PORT))
            except OSError:
                ## Refused by the ruleset.
                pass


def object_handles() -> set[tuple[str, int]]:
    """Return the handles of all tables and chains. A new object gets a new one."""
    result = subprocess.run(
        ["nft", "--json", "list", "ruleset"], check=True, stdout=subprocess.PIPE
    )
    handles = set()
    for entry in json.loads(result.stdout)["nftables"]:
        for kind in ("table", "chain"):
            if kind in entry:
                item = entry[kind]
                name = f"{kind} {item['family']} {item.get('table', '')} {item['name']}"
                handles.add((name, item["handle"]))
    return handles


def add_addresses(device: str, addresses: dict[str, str]) -> None:
    """Add addresses to a network device and bring it up."""
    for name, address in addresses.items():
        ## An IPv6 address is unusable until its duplicate address detection ends.
        options = ["nodad"] if name == "IPv6" else []
        run("ip", "address", "add", f"{address}/{PREFIX[name]}", "dev", device, *options)
    run("ip", "link", "set", "dev", device, "up")


def connect_far(own: int, peer: int) -> int:
    """Add the third machine behind the firewalled one. Returns its namespace."""
    enter(own)
    run("ip", "netns", "add", "far")
    far = os.open("/run/netns/far", os.O_RDONLY)
    run("ip", "link", "add", "eth0", "type", "veth", "peer", "name", "far0", "netns", "far")
    add_addresses("eth0", OWN_TOWARDS_FAR)
    enter(far)
    run("ip", "link", "set", "dev", "far0", "address", FAR_MAC)
    add_addresses("far0", FAR)
    ## The kernel may drop packets from a source that it has no route to.
    for name, address in OWN_TOWARDS_FAR.items():
        run("ip", "route", "add", PEER[name], "via", address)
    enter(own)
    run("ip", "neighbor", "replace", FAR["IPv6"], "lladdr", FAR_MAC, "dev", "eth0")
    for setting in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        with open(f"/proc/sys/net/{setting}", "w", encoding="ascii") as file:
            file.write("1")
    enter(peer)
    for name, address in FAR.items():
        run("ip", "route", "add", address, "via", OWN[name])
    enter(own)
    return far


def main() -> None:
    """Swap the rulesets and report."""
    seconds = float(sys.argv[1])
    rulesets = sys.argv[2:]
    own = os.open(OWN_NAMESPACE, os.O_RDONLY)
    peer = os.open(PEER_NAMESPACE, os.O_RDONLY)

    ## The rulesets block IPv6 neighbor discovery at times, hence fixed neighbors.
    enter(peer)
    run("ip", "link", "set", "dev", "peer0", "address", PEER_MAC)
    run("ip", "neighbor", "replace", OWN["IPv6"], "lladdr", OWN_MAC, "dev", "peer0")
    for name, address in OUTSIDE.items():
        run("ip", "address", "add", address, "dev", "lo")
    enter(own)
    run("ip", "link", "set", "dev", "eth1", "address", OWN_MAC)
    run("ip", "neighbor", "replace", PEER["IPv6"], "lladdr", PEER_MAC, "dev", "eth1")
    far = connect_far(own, peer)
    receivers = {}
    for direction, namespace, addresses in (
        ("in", own, OWN),
        ("out", peer, OUTSIDE),
        ("forward", far, FAR),
    ):
        enter(namespace)
        for name, address in addresses.items():
            sock = socket.socket(FAMILIES[name], socket.SOCK_DGRAM)
            sock.bind((address, PORT))
            sock.setblocking(False)
            receivers[(direction, name)] = sock
    enter(own)
    for name, address in OUTSIDE.items():
        run("ip", "route", "add", address, "via", PEER[name])

    ## Of every ruleset: one may have a chain that the others lack.
    handles = set()
    for ruleset in rulesets:
        run("nft", "--file", ruleset)
        handles |= object_handles()
    senders = [
        send_forever(own, OUTSIDE),
        send_forever(peer, OWN),
        send_forever(peer, FAR),
    ]
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            for ruleset in rulesets:
                run("nft", "--file", ruleset)
    finally:
        for pid in senders:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)

    kept = bool(handles) and handles <= object_handles()
    print("chains kept", "yes" if kept else "no")
    for (direction, name), sock in receivers.items():
        try:
            sock.recv(1)
            arrived = "yes"
        except BlockingIOError:
            arrived = "no"
        print(direction, name, arrived)


if __name__ == "__main__":
    main()
