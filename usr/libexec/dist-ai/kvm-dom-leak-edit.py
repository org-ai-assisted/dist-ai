#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Deterministic libvirt-domain transform for dm-whonix-pair's KVM leak lane. Reads a domain
## XML (virsh dumpxml) on stdin, applies the requested edits keyed on DEVICE IDENTITY (never
## position), and writes the transformed XML on stdout -- the caller pipes it back into
## `virsh define`. All edits are IDEMPOTENT: re-running with the same flags yields the same tree.
##
## Why a transform helper, not virt-xml: the Whonix Gateway has TWO interfaces (the external
## type='user'/passt NIC and the internal type='udp' tunnel), so virt-xml's positional/selector
## --edit is fragile; and the filter-dump qemu:commandline is not a device virt-xml can
## add/remove cleanly. This helper matches the EXTERNAL NIC by its type='user' identity and keys
## the filter-dump on its object id, so the leak oracle attaches to exactly the right NIC.
##
## Edits (all optional, composable):
##   --disk-file PATH     point the single <disk device='disk'> at a file overlay (type='file'),
##                        replacing a pool-volume or prior-file source (the disposable reset).
##   --extnic-alias NAME  add <alias name='NAME'/> to the external (type='user') interface
##                        (libvirt requires a user alias to start with 'ua-').
##   --link up|down       set the external interface <link state=.../> (the cable toggle).
##   --filter-dump PCAP   add a QEMU filter-dump <qemu:commandline> on the external NIC's host
##                        netdev (alias ua-extnic -> netdev hostua-extnic), capturing to PCAP.
##   --no-filter-dump     remove any filter-dump qemu:commandline (the untraced pin boot).
##
## Query (no transform, prints to stdout and exits):
##   --print-disk-source  the first <disk device='disk'> source as 'file\tPATH' or
##                        'volume\tPOOL\tVOL' -- so the caller resolves the pristine base
##                        robustly across a pool-volume and a (prior-overlay) file disk.
##
## The external NIC alias ua-extnic makes QEMU name its host netdev 'hostua-extnic'; the
## filter-dump binds to that netdev id. passt is a usermode datapath, so filter-dump captures
## its egress (a tap/vhost backing would capture nothing -- the external NIC stays type='user').

import argparse
import sys
import xml.etree.ElementTree as ET

QEMU_NS = "http://libvirt.org/schemas/domain/qemu/1.0"
## Stable id so the filter-dump object is idempotently found/replaced, and the netdev the
## ua-extnic alias produces on the QEMU side.
FILTER_DUMP_ID = "f0"
HOST_NETDEV = "hostua-extnic"


def external_interface(root):
    ## The external NIC is the usermode one (type='user'); the internal tunnel is type='udp'.
    ## Identity match, never position -- so the oracle never attaches to the internal NIC.
    for iface in root.findall("./devices/interface"):
        if iface.get("type") == "user":
            return iface
    return None


def set_disk_file(root, path):
    disk = root.find("./devices/disk[@device='disk']")
    if disk is None:
        raise SystemExit("kvm-dom-leak-edit: no <disk device='disk'> in the domain")
    disk.set("type", "file")
    for src in disk.findall("source"):
        disk.remove(src)
    ## Source first, matching libvirt's canonical child order closely enough for a redefine.
    src = ET.Element("source", {"file": path})
    disk.insert(0, src)


def set_alias(iface, name):
    alias = iface.find("alias")
    if alias is None:
        alias = ET.SubElement(iface, "alias")
    alias.set("name", name)


def set_link(iface, state):
    link = iface.find("link")
    if link is None:
        link = ET.SubElement(iface, "link")
    link.set("state", state)


def find_filter_dump_cmdline(root):
    ## The qemu:commandline block carrying OUR filter-dump (keyed on id=FILTER_DUMP_ID), so an
    ## unrelated qemu:commandline the domain may already carry is never touched.
    for cmdline in root.findall("{%s}commandline" % QEMU_NS):
        for arg in cmdline.findall("{%s}arg" % QEMU_NS):
            if ("filter-dump" in (arg.get("value") or "")) and (
                "id=%s" % FILTER_DUMP_ID in (arg.get("value") or "")
            ):
                return cmdline
    return None


def set_filter_dump(root, pcap):
    existing = find_filter_dump_cmdline(root)
    if existing is not None:
        root.remove(existing)
    cmdline = ET.SubElement(root, "{%s}commandline" % QEMU_NS)
    ET.SubElement(cmdline, "{%s}arg" % QEMU_NS, {"value": "-object"})
    ET.SubElement(
        cmdline,
        "{%s}arg" % QEMU_NS,
        {
            "value": "filter-dump,id=%s,netdev=%s,file=%s"
            % (FILTER_DUMP_ID, HOST_NETDEV, pcap)
        },
    )


def clear_filter_dump(root):
    existing = find_filter_dump_cmdline(root)
    if existing is not None:
        root.remove(existing)


def print_disk_source(root):
    disk = root.find("./devices/disk[@device='disk']")
    if disk is None:
        raise SystemExit("kvm-dom-leak-edit: no <disk device='disk'> in the domain")
    src = disk.find("source")
    if src is None:
        raise SystemExit("kvm-dom-leak-edit: the disk has no <source>")
    if src.get("file"):
        sys.stdout.write("file\t%s\n" % src.get("file"))
    elif src.get("pool") and src.get("volume"):
        sys.stdout.write("volume\t%s\t%s\n" % (src.get("pool"), src.get("volume")))
    else:
        raise SystemExit("kvm-dom-leak-edit: unsupported disk <source> (not file or pool/volume)")


def main():
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--disk-file")
    parser.add_argument("--extnic-alias")
    parser.add_argument("--link", choices=("up", "down"))
    parser.add_argument("--print-disk-source", action="store_true")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--filter-dump")
    group.add_argument("--no-filter-dump", action="store_true")
    args = parser.parse_args()

    ET.register_namespace("qemu", QEMU_NS)
    try:
        tree = ET.parse(sys.stdin)
    except ET.ParseError as exc:
        raise SystemExit("kvm-dom-leak-edit: unparsable domain XML: %s" % exc)
    root = tree.getroot()

    if args.print_disk_source:
        print_disk_source(root)
        return

    if args.disk_file is not None:
        set_disk_file(root, args.disk_file)

    if args.extnic_alias is not None or args.link is not None:
        iface = external_interface(root)
        if iface is None:
            raise SystemExit(
                "kvm-dom-leak-edit: no external (type='user') interface to edit"
            )
        if args.extnic_alias is not None:
            set_alias(iface, args.extnic_alias)
        if args.link is not None:
            set_link(iface, args.link)

    if args.filter_dump is not None:
        set_filter_dump(root, args.filter_dump)
    elif args.no_filter_dump:
        clear_filter_dump(root)

    sys.stdout.write(ET.tostring(root, encoding="unicode"))


if __name__ == "__main__":
    main()
