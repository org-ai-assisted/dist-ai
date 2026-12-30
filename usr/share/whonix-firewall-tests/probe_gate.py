#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Helper of timesync_gate_rules_test.sh, run by ruleset_netns.sh without a ruleset:
open two connections, load RULESET over them, and try all kinds of traffic.
OWN and PEER are the host parts, as for ruleset_netns.sh. The peer also has the
addresses 10.192.0.1, where Tor maps onions, and 203.0.113.1.

Usage: probe_gate.py RULESET OWN PEER

Prints a line per result:
  local IPv4|IPv6 PORT open|refused|timeout
  own IPv4|IPv6 PORT open|refused|timeout
  peer|private|public IPv4|IPv6 PORT open|blocked
  udp-local|udp-peer IPv4|IPv6 PORT open|blocked
  incoming IPv4|IPv6 PORT open|blocked
  source-port refused|timeout
  established to-peer|from-peer open|blocked
"""

import concurrent.futures
import os
import socket
import subprocess
import sys

LOCAL_PORTS = (5300, 5400, 8080, 9040, 9041, 9050, 9051, 9100, 9108, 9150, 9229)
PEER_PORTS = (80, 9050, 9051, 9108)
UDP_LOCAL_PORTS = (5300, 5400, 7777)
UDP_PEER_PORTS = (53, 7777)
INCOMING_PORTS = (22, 9050, 9108)

V4 = socket.AF_INET
V6 = socket.AF_INET6
ADDRESSES = {
    "local": {V4: "127.0.0.1", V6: "::1"},
    "own": {V4: f"10.152.152.{sys.argv[2]}", V6: f"fd19:c33d:88bc::{sys.argv[2]}"},
    "peer": {V4: f"10.152.152.{sys.argv[3]}", V6: f"fd19:c33d:88bc::{sys.argv[3]}"},
    "private": {V4: "10.192.0.1", V6: "fd00::1"},
    "public": {V4: "203.0.113.1", V6: "2001:db8::1"},
}
ANY = {V4: "0.0.0.0", V6: "::"}
NAMES = {V4: "IPv4", V6: "IPv6"}


class Peer:
    """Sockets created inside of this context belong to the peer."""

    def __enter__(self):
        self.own = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        peer = os.open("/run/netns/peer", os.O_RDONLY)
        os.setns(peer, os.CLONE_NEWNET)
        os.close(peer)

    def __exit__(self, *_args):
        os.setns(self.own, os.CLONE_NEWNET)
        os.close(self.own)


def add_far_addresses():
    """Give the peer addresses outside of the subnet."""
    in_peer = ("nsenter", "--net=/run/netns/peer", "--")
    for place in ("private", "public"):
        address, address6 = ADDRESSES[place][V4], ADDRESSES[place][V6]
        for command in (
                (*in_peer, "ip", "address", "add", f"{address}/32", "dev", "peer0"),
                (*in_peer, "ip", "address", "add", f"{address6}/128", "dev", "peer0", "nodad"),
                ## Not 'dev eth1': with arp_ignore=2, the peer does not answer for an
                ## address outside of the subnet.
                ("ip", "route", "add", f"{address}/32", "via", ADDRESSES["peer"][V4]),
                ("ip", "route", "add", f"{address6}/128", "via", ADDRESSES["peer"][V6])):
            subprocess.run(command, check=True)


def listen(family, port, kind=socket.SOCK_STREAM):
    """A listener on all addresses."""
    listener = socket.socket(family, kind)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == V6:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    listener.bind((ANY[family], port))
    if kind == socket.SOCK_STREAM:
        listener.listen()
    return listener


def connect(client, address, port):
    """Verdict of one connection."""
    with client:
        ## Less than the second after which TCP tries again.
        client.settimeout(0.8)
        try:
            client.connect((address, port))
        except ConnectionRefusedError:
            return "refused"
        except (TimeoutError, OSError):
            return "timeout"
        return "open"


def send(client, listener, address, port):
    """Verdict of one datagram."""
    with client:
        listener.settimeout(0.5)
        try:
            client.sendto(b"probe", (address, port))
            listener.recv(16)
        except (TimeoutError, OSError):
            return "blocked"
        return "open"


def deliver(sender, receiver):
    """Whether data still gets through an established connection."""
    receiver.settimeout(0.5)
    try:
        sender.sendall(b"probe")
        received = receiver.recv(16)
    except (TimeoutError, OSError):
        return "blocked"
    return "open" if received else "blocked"


def main():
    """Load the ruleset and print the results."""
    add_far_addresses()

    keep = [listen(family, port) for family in (V4, V6)
            for port in {*LOCAL_PORTS, *INCOMING_PORTS} - {22}]
    incoming_listener = listen(V4, 22)
    keep.append(listen(V6, 22))
    local_udp = {(family, port): listen(family, port, socket.SOCK_DGRAM)
                 for family in (V4, V6) for port in UDP_LOCAL_PORTS}
    with Peer():
        peer_listener = listen(V4, 8000)
        keep += [listen(family, port) for family in (V4, V6) for port in PEER_PORTS]
        peer_udp = {(family, port): listen(family, port, socket.SOCK_DGRAM)
                    for family in (V4, V6) for port in UDP_PEER_PORTS}

    ## The full firewall is loaded before a suspend, so connections are tracked.
    subprocess.run(
        ("nft", "add table inet track; "
                "add chain inet track input { type filter hook input priority 10; }; "
                "add rule inet track input ct state established counter"),
        check=True)
    outgoing = socket.create_connection((ADDRESSES["peer"][V4], 8000), 1)
    outgoing_end, _ = peer_listener.accept()
    with Peer():
        incoming = socket.create_connection((ADDRESSES["own"][V4], 22), 1)
    incoming_end, _ = incoming_listener.accept()
    if (deliver(outgoing, outgoing_end), deliver(incoming, incoming_end)) != ("open", "open"):
        raise SystemExit("FATAL: the connections do not work without the ruleset")

    subprocess.run(("nft", "--file", sys.argv[1]), check=True)

    jobs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for family in (V4, V6):
            for place, ports in (("local", LOCAL_PORTS), ("own", LOCAL_PORTS),
                                 ("peer", PEER_PORTS), ("private", PEER_PORTS),
                                 ("public", PEER_PORTS)):
                for port in ports:
                    jobs.append((
                        f"{place} {NAMES[family]} {port}",
                        pool.submit(connect, socket.socket(family), ADDRESSES[place][family], port)))
            for port in INCOMING_PORTS:
                with Peer():
                    client = socket.socket(family)
                jobs.append((f"incoming {NAMES[family]} {port}",
                             pool.submit(connect, client, ADDRESSES["own"][family], port)))
            for place, listeners in (("local", local_udp), ("peer", peer_udp)):
                for (listener_family, port), listener in listeners.items():
                    if listener_family == family:
                        client = socket.socket(family, socket.SOCK_DGRAM)
                        jobs.append((
                            f"udp-{place} {NAMES[family]} {port}",
                            pool.submit(send, client, listener, ADDRESSES[place][family], port)))
        ## A port of Tor as the source port, to a port where nothing listens.
        client = socket.socket(V4)
        client.bind((ADDRESSES["local"][V4], 9101))
        jobs.append(("source-port", pool.submit(connect, client, ADDRESSES["local"][V4], 8081)))
        jobs.append(("established to-peer", pool.submit(deliver, outgoing, outgoing_end)))
        jobs.append(("established from-peer", pool.submit(deliver, incoming, incoming_end)))

    for name, job in jobs:
        verdict = job.result()
        ## A plain reject shows up late over IPv6. Only on localhost it matters how.
        if name.split()[0] in ("peer", "private", "public", "incoming") and verdict != "open":
            verdict = "blocked"
        print(name, verdict)


if __name__ == "__main__":
    main()
