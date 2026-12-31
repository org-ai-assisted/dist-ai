#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Helper of ipv6_rules_test.sh, run by ruleset_netns.sh.

Usage: ipv6_rules.py gateway|workstation

Prints a line 'FROM PROTOCOL ADDRESS PORT RESULT' per attempt. RESULT is the local
port that got the connection or datagram, 'refused' by the firewall, or 'none' if it
left without an answer. For 'workstation', it is 'sent-ipv4', 'sent-ipv6' or 'refused'.
"""

import os
import select
import socket
import subprocess
import sys

GATEWAY_TCP = (9040, 9041, 9050, 9051, 9100, 9125, 9150, 9152, 9229)
GATEWAY_UDP = (5300, 5400)


def run(*command):
    """Run a command that must succeed."""
    subprocess.run(command, check=True)


def enter(path):
    """Enter the network namespace at PATH. Existing sockets stay where they are."""
    with open(path, "rb") as namespace:
        os.setns(namespace, os.CLONE_NEWNET)


def listeners(kind, ports):
    """Sockets for IPv4 and IPv6 on all PORTS, by port."""
    result = {}
    for port in ports:
        sock = socket.socket(socket.AF_INET6, kind)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", port))
        if kind == socket.SOCK_STREAM:
            sock.listen()
        result[port] = sock
    return result


def attempt(kind, address, port, servers):
    """The port of SERVERS that something sent to ADDRESS and PORT reaches."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, kind) as client:
        ## Over IPv6, nftables 'reject' takes effect only after a second.
        client.settimeout(2)
        try:
            client.connect((address, port))
            if kind == socket.SOCK_DGRAM:
                client.send(b"x")
        except TimeoutError:
            return "none"
        except (ConnectionRefusedError, PermissionError):
            return "refused"
        ready = select.select(list(servers.values()), [], [], 0.8)[0]
        for local_port, server in servers.items():
            if server in ready:
                if kind == socket.SOCK_STREAM:
                    server.accept()[0].close()
                else:
                    server.recv(16)
                return local_port
    return "none"


def gateway():
    """Which local ports get the traffic of the workstation and of a local user?"""
    tcp = listeners(socket.SOCK_STREAM, GATEWAY_TCP)
    udp = listeners(socket.SOCK_DGRAM, GATEWAY_UDP)
    ## Local traffic needs a route before a rule can redirect it.
    run("ip", "route", "add", "default", "via", "10.152.152.11")
    run("ip", "-6", "route", "add", "default", "via", "fd19:c33d:88bc::11")
    for address in ("198.51.100.1", "2001:db8::1"):
        print("local tcp", address, 80, attempt(socket.SOCK_STREAM, address, 80, tcp))
        print("local udp", address, 53, attempt(socket.SOCK_DGRAM, address, 53, udp))
    for address in ("127.0.0.1", "::1"):
        print("local tcp", address, 9050, attempt(socket.SOCK_STREAM, address, 9050, tcp))
    enter("/run/netns/peer")
    run("ip", "route", "add", "default", "via", "10.152.152.10")
    run("ip", "-6", "route", "add", "default", "via", "fd19:c33d:88bc::10")
    for address in (
        "10.152.152.10", "fd19:c33d:88bc::10",
        ## Gateways of Qubes: not an address of this machine.
        "10.137.0.8", "fd09:24ef:4179::a89:8", "10.138.0.8", "fd09:24ef:4179::a8a:8",
        "198.51.100.1", "2001:db8::1",
    ):
        for port in (*GATEWAY_TCP[2:], 80):
            print("peer tcp", address, port, attempt(socket.SOCK_STREAM, address, port, tcp))
        print("peer udp", address, 53, attempt(socket.SOCK_DGRAM, address, 53, udp))


def sent_packets():
    """Packets to the test ports that left, as (IPv4, IPv6)."""
    counts = []
    for name in ("four", "six"):
        text = subprocess.run(
            ["nft", "list", "counter", "inet", "probe", name], check=True, capture_output=True, text=True
        ).stdout
        counts.append(int(text.split("packets ")[1].split()[0]))
    return counts


def workstation():
    """What happens to IPv6 sockets that connect to an IPv4-mapped address?"""
    run("ip", "route", "add", "default", "via", "10.152.152.11")
    run("ip", "-6", "route", "add", "default", "via", "fd19:c33d:88bc::11")
    run("nft", """table inet probe {
        counter four { }
        counter six { }
        chain output {
            type filter hook output priority 10
            meta nfproto ipv4 meta l4proto { tcp, udp } counter name four
            meta nfproto ipv6 meta l4proto { tcp, udp } counter name six
        }
    }""")
    for protocol, address, port in (
        ("tcp", "::ffff:198.51.100.1", 80),
        ("tcp", "::ffff:198.51.100.9", 80),
        ("udp", "::ffff:10.139.1.1", 53),
        ("udp", "::ffff:10.139.1.9", 53),
    ):
        kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
        before = sent_packets()
        with socket.socket(socket.AF_INET6, kind) as client:
            ## Nobody answers. Whether the packet leaves is all that counts.
            client.settimeout(0.3)
            try:
                client.connect((address, port))
                if protocol == "udp":
                    client.send(b"x")
            except OSError:
                pass
        after = sent_packets()
        result = "refused"
        if after[0] > before[0]:
            result = "sent-ipv4"
        if after[1] > before[1]:
            result = "sent-ipv6"
        print("local", protocol, address, port, result)


if __name__ == "__main__":
    {"gateway": gateway, "workstation": workstation}[sys.argv[1]]()
