#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Load rulesets in turns while UDP packets arrive and leave without a pause.

Runs below ruleset_netns.sh. Prints a line 'DIRECTION FAMILY yes|no' for each
direction and address family: whether any packet got through.

Usage: swap_rulesets.py SECONDS RULESET...
"""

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
    receivers = {}
    for direction, namespace in (("in", own), ("out", peer)):
        enter(namespace)
        for name, address in (OWN if direction == "in" else OUTSIDE).items():
            sock = socket.socket(FAMILIES[name], socket.SOCK_DGRAM)
            sock.bind((address, PORT))
            sock.setblocking(False)
            receivers[(direction, name)] = sock
    enter(own)
    for name, address in OUTSIDE.items():
        run("ip", "route", "add", address, "via", PEER[name])

    run("nft", "--file", rulesets[0])
    senders = [send_forever(own, OUTSIDE), send_forever(peer, OWN)]
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            for ruleset in rulesets:
                run("nft", "--file", ruleset)
    finally:
        for pid in senders:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)

    for (direction, name), sock in receivers.items():
        try:
            sock.recv(1)
            arrived = "yes"
        except BlockingIOError:
            arrived = "no"
        print(direction, name, arrived)


if __name__ == "__main__":
    main()
