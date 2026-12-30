#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Send TCP SYNs and UDP datagrams, whole and as fragments.

Usage: send_packets.py HOW FIRST_NUMBER SRC4 DST4 SRC6 DST6 [DST_MAC]

HOW is 'wire' (link layer of peer0, to DST_MAC: bypasses the firewall of the
sender) or 'local' (raw IP socket: passes it).

Prints a line 'NUMBER PROTOCOL CASE' per case. The packets of a case have the
source port 40000 + NUMBER and the fragment identification NUMBER.
"""

import socket
import struct
import sys

## linux/in.h; the socket module has no name for it.
IP_NODEFRAG = 22

PROTOCOLS = {"udp": (socket.IPPROTO_UDP, 5300), "tcp": (socket.IPPROTO_TCP, 9050)}


def checksum(data):
    """Internet checksum."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Packets:
    """Builds the packets of one protocol and case number."""

    def __init__(self, protocol, number, ends4, ends6):
        self.proto, self.dport = PROTOCOLS[protocol]
        self.number = number
        self.ends4 = ends4
        self.ends6 = ends6

    def segment(self, family, data_length):
        """A UDP header, or a 24 byte TCP header, and data."""
        data = b"A" * data_length
        sport = 40000 + self.number
        if self.proto == socket.IPPROTO_UDP:
            raw, position = struct.pack("!4H", sport, self.dport, 8 + len(data), 0) + data, 6
        else:
            ## SYN, with 4 NOP options.
            raw = struct.pack("!HHIIBBHHH", sport, self.dport, 1, 0, 6 << 4, 2, 1024, 0, 0) + b"\1" * 4 + data
            position = 16
        if family == 4:
            pseudo = self.ends4 + struct.pack("!HH", self.proto, len(raw))
        else:
            pseudo = self.ends6 + struct.pack("!II", len(raw), self.proto)
        ## 0 means "no checksum" in UDP, and is invalid in IPv6. 0xFFFF is equivalent.
        return raw[:position] + struct.pack("!H", checksum(pseudo + raw) or 0xFFFF) + raw[position + 2:]

    def ip4(self, payload, offset=0, more=False):
        """IPv4 packet, a fragment if OFFSET or MORE is set."""
        header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), self.number,
                             more << 13 | offset // 8, 64, self.proto, 0) + self.ends4
        return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload

    def ip6(self, payload, next_header=socket.IPPROTO_FRAGMENT, payload_length=None):
        """IPv6 packet."""
        if payload_length is None:
            payload_length = len(payload)
        return struct.pack("!IHBB", 6 << 28, payload_length, next_header, 64) + self.ends6 + payload

    def frag(self, payload, offset=0, more=False):
        """IPv6 fragment header and its payload."""
        return struct.pack("!BBHI", self.proto, 0, offset | more, self.number) + payload

    def build4(self, case):
        """The packets of the IPv4 case, in sending order."""
        whole = self.segment(4, 16)
        split = len(whole) - 8
        first, last = self.ip4(whole[:split], more=True), self.ip4(whole[split:], split)
        return {
            "whole": [self.ip4(whole)],
            "pair": [first, last],
            "lone-last": [last],
        }[case.removesuffix("-nodefrag")]

    def build6(self, case):
        """The packets of the IPv6 case, in sending order."""
        whole = self.segment(6, 16)
        split = len(whole) - 8
        first, last = self.ip6(self.frag(whole[:split], more=True)), self.ip6(self.frag(whole[split:], split))
        ## Hop-by-Hop header with padding only.
        padding = struct.pack("!BB6B", socket.IPPROTO_FRAGMENT, 0, 1, 4, 0, 0, 0, 0)
        return {
            "whole": [self.ip6(whole, self.proto)],
            "pair": [first, last],
            "lone-last": [last],
            "atomic": [self.ip6(self.frag(whole))],
            ## Ends after the ports.
            "truncated-first": [self.ip6(self.frag(whole[:4], more=True))],
            "odd-length-first": [self.ip6(self.frag(self.segment(6, 4), more=True))],
            "zero-payload-length": [self.ip6(padding + self.frag(whole, more=True), socket.IPPROTO_HOPOPTS, 0)],
        }[case]


def send(how, case, packet, address, mac):
    """Send one IP packet."""
    is4 = case.startswith("v4")
    if how == "wire":
        ethertype = struct.pack("!H", 0x0800 if is4 else 0x86DD)
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
            sock.bind(("peer0", 0))
            sock.send(mac + b"\2\0\0\0\0\2" + ethertype + packet)
        return
    with socket.socket(socket.AF_INET if is4 else socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW) as sock:
        if case.endswith("-nodefrag"):
            sock.setsockopt(socket.IPPROTO_IP, IP_NODEFRAG, 1)
        try:
            sock.sendto(packet, (address, 0))
        except PermissionError:
            ## The firewall rejected it.
            pass


def main():
    """Send the packets of all cases."""
    how, number = sys.argv[1], int(sys.argv[2])
    src4, dst4, src6, dst6 = sys.argv[3:7]
    mac = bytes.fromhex(sys.argv[7].replace(":", "")) if how == "wire" else b""
    ends4 = socket.inet_aton(src4) + socket.inet_aton(dst4)
    ends6 = socket.inet_pton(socket.AF_INET6, src6) + socket.inet_pton(socket.AF_INET6, dst6)
    cases = ["v4-whole", "v4-pair", "v4-lone-last", "v6-whole", "v6-pair", "v6-lone-last", "v6-atomic",
             "v6-truncated-first", "v6-odd-length-first", "v6-zero-payload-length"]
    if how == "local":
        ## Only a local raw socket can opt out of the defragmentation, only for IPv4.
        cases += ["v4-pair-nodefrag", "v4-lone-last-nodefrag"]
    for protocol in PROTOCOLS:
        for case in cases:
            packets = Packets(protocol, number, ends4, ends6)
            family, shape = case.split("-", 1)
            for packet in packets.build4(shape) if family == "v4" else packets.build6(shape):
                send(how, case, packet, dst4 if family == "v4" else dst6, mac)
            print(number, protocol, case)
            number += 1


if __name__ == "__main__":
    main()
