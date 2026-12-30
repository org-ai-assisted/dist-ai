#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Connect to TCP ports of this machine that all have a listener.

Usage: connect_loopback.py FIRST_PORT LAST_PORT

Prints a line 'ADDRESS PORT open|refused|timeout' per connection. Every port has a
listener, so only a firewall can cause anything but 'open'.
"""

import socket
import sys


def connect(family, address, port):
    """Verdict of one connection."""
    with socket.create_server((address, port), family=family), socket.socket(family) as client:
        ## Less than the second after which TCP tries again.
        client.settimeout(0.8)
        try:
            client.connect((address, port))
        except ConnectionRefusedError:
            return "refused"
        except TimeoutError:
            return "timeout"
        return "open"


def main():
    """Connect to all ports over IPv4 and IPv6."""
    first, last = int(sys.argv[1]), int(sys.argv[2])
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        for port in range(first, last + 1):
            print(address, port, connect(family, address, port))


if __name__ == "__main__":
    main()
