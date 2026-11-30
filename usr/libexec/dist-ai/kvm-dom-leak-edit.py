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
##   --detach-filesystem NAME  remove the <filesystem> whose <target dir='NAME'/> matches (the 9p
##                        battery share, on teardown -- dm-shared-apt-repo has no detach verb).
##   --detach-filesystem-source DIR  with --detach-filesystem, ALSO require <source dir='DIR'/> to
##                        match, so only the share THIS run attached (source == our share_dir) is
##                        removed, never a pre-existing user 'shared' fsdev with a different source.
##   --assert-no-extnic-ip  die (exit non-zero) if the external (type='user') interface carries an
##                        <ip> child. The leak oracle's gw_ext_ip4 exclusion trusts the passt-default
##                        address (10.0.2.15); an <ip> override would invalidate that constant, so the
##                        caller fails CLOSED (SETUP) instead of silently excluding the wrong dst.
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
    ## Drop any <backingStore>: an empty <backingStore/> is libvirt's EXPLICIT "no backing"
    ## terminator and libvirt honors it over the qcow2 header probe, so a stale one inherited from
    ## the pool-volume base would start our overlay with NO backing (a blank disk -- GRUB never
    ## loads). Removing it makes libvirt re-derive the chain from the overlay header (our
    ## `qemu-img create -b base`).
    for backing in disk.findall("backingStore"):
        disk.remove(backing)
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


def _qemu_object_is_ours(value):
    ## True iff VALUE is exactly OUR filter-dump -object: an EXACT comma-delimited property match,
    ## never a substring. QEMU splits -object properties on commas (',,' escapes a literal comma),
    ## so the type is the first property and 'id=f0' is a whole property. A substring test would
    ## wrongly match an unrelated 'id=f01'/'id=f00' object, or any arg whose text merely contains
    ## 'filter-dump' and 'id=f0' (e.g. a memory-backend mem-path), and skip or delete the wrong one.
    ##
    ## SCOPE: this matches the ONE form WE emit (set_filter_dump below: `filter-dump,id=f0,...`) in
    ## OUR OWN domain XML (virsh dumpxml of domains dm-whonix-pair defines; the base Whonix domain
    ## carries NO <qemu:commandline>). It is deliberately NOT a general QEMU -object parser: the
    ## alternate spellings a hand-crafted domain could use -- the `qom-type=filter-dump` property
    ## form, the JSON `{...}` form, or a duplicate `id=` where QEMU honors the FIRST -- are never
    ## produced here and cannot occur without someone editing their own domain to look like ours.
    ## Matching them would reinvent QEMU's option parser for inputs that never arise.
    opts = [p.replace("\x00", ",") for p in value.replace(",,", "\x00").split(",")]
    return bool(opts) and opts[0] == "filter-dump" and ("id=%s" % FILTER_DUMP_ID) in opts[1:]


def remove_our_object(root):
    ## Remove EVERY '-object' + our-filter-dump arg PAIR (keyed on the EXACT id property), from
    ## whichever <qemu:commandline>(s) hold it, leaving every other arg AND the commandline element
    ## itself intact (libvirt permits only ONE <qemu:commandline>, and it may carry unrelated args
    ## like `-machine smm=off`). Removing ALL -- not just the first -- so a stray duplicate id=f0
    ## (which QEMU would reject at start) can never survive. Returns the first commandline a pair was
    ## removed from (for an add to reuse), else None.
    touched = None
    for cmdline in root.findall("{%s}commandline" % QEMU_NS):
        args = cmdline.findall("{%s}arg" % QEMU_NS)
        for idx, arg in enumerate(args):
            if _qemu_object_is_ours(arg.get("value") or ""):
                if idx > 0 and args[idx - 1].get("value") == "-object":
                    cmdline.remove(args[idx - 1])
                cmdline.remove(arg)
                if touched is None:
                    touched = cmdline
    return touched


def set_filter_dump(root, pcap):
    ## Reuse the commandline our old object lived in, else ANY existing one, else create THE one --
    ## never append a second <qemu:commandline> (libvirt rejects a domain with two).
    cmdline = remove_our_object(root)
    if cmdline is None:
        cmdline = root.find("{%s}commandline" % QEMU_NS)
    if cmdline is None:
        cmdline = ET.SubElement(root, "{%s}commandline" % QEMU_NS)
    ET.SubElement(cmdline, "{%s}arg" % QEMU_NS, {"value": "-object"})
    ET.SubElement(
        cmdline,
        "{%s}arg" % QEMU_NS,
        {
            ## QEMU splits -object properties on commas (',,' is the literal-comma escape), and the
            ## pcap path comes from mktemp under TMPDIR -- a comma in it would otherwise inject a
            ## second file=/netdev= and redirect the capture. Escape every comma.
            "value": "filter-dump,id=%s,netdev=%s,file=%s"
            % (FILTER_DUMP_ID, HOST_NETDEV, pcap.replace(",", ",,"))
        },
    )


def clear_filter_dump(root):
    ## Strip only our arg pair; drop the commandline element solely if it is now empty (so an
    ## unrelated-arg commandline survives).
    cmdline = remove_our_object(root)
    if cmdline is not None and not list(cmdline):
        root.remove(cmdline)


def detach_filesystem(root, name, source=None):
    ## Remove the <filesystem> whose <target dir='NAME'/> matches AND -- when SOURCE is given -- whose
    ## <source dir='SOURCE'/> matches. The attach goes through dm-shared-apt-repo (no detach verb);
    ## teardown drops the host source dir, so the fsdev must leave the persistent config too or the
    ## next `virsh start` fails on a dangling fsdev.
    ##
    ## SOURCE is the teardown's ground truth: the share THIS run attached has source == our share_dir,
    ## so matching on it detaches ONLY our own share and never a PRE-EXISTING user 'shared' fsdev with
    ## a different source. It is correct even when the run was KILLED before any in-script bookkeeping
    ## (e.g. the dm-vm-lock TTL SIGTERM lands between the attach commit and a flag) -- the domain XML
    ## is read directly, where a flag would be unreliable. Keyed on identity, never position.
    devices = root.find("./devices")
    if devices is None:
        return
    for fs in devices.findall("filesystem"):
        tgt = fs.find("target")
        if tgt is None or tgt.get("dir") != name:
            continue
        if source is not None:
            src = fs.find("source")
            if src is None or src.get("dir") != source:
                continue
        devices.remove(fs)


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
    parser.add_argument("--detach-filesystem")
    parser.add_argument("--detach-filesystem-source")
    parser.add_argument("--link", choices=("up", "down"))
    parser.add_argument("--assert-no-extnic-ip", action="store_true")
    parser.add_argument("--print-disk-source", action="store_true")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--filter-dump")
    group.add_argument("--no-filter-dump", action="store_true")
    args = parser.parse_args()

    ET.register_namespace("qemu", QEMU_NS)
    try:
        ## nosec B314 -- parses our OWN `virsh dumpxml` output (libvirt domains we define), not
        ## untrusted input; defusedxml is not warranted here (same disposition as check_seo_test.py).
        tree = ET.parse(sys.stdin)  # nosec
    except ET.ParseError as exc:
        raise SystemExit("kvm-dom-leak-edit: unparsable domain XML: %s" % exc)
    root = tree.getroot()

    if args.print_disk_source:
        print_disk_source(root)
        return

    if args.disk_file is not None:
        set_disk_file(root, args.disk_file)

    if args.detach_filesystem is not None:
        detach_filesystem(root, args.detach_filesystem, args.detach_filesystem_source)

    if args.extnic_alias is not None or args.link is not None or args.assert_no_extnic_ip:
        iface = external_interface(root)
        if iface is None:
            raise SystemExit(
                "kvm-dom-leak-edit: no external (type='user') interface to edit"
            )
        ## The leak oracle excludes the GW's own external-NIC address (gw_ext_ip4) as an inbound-reply
        ## dst, trusting it to be passt's default 10.0.2.15. An <ip> override on the passt interface
        ## would move that address, so refuse rather than silently exclude the wrong dst (fail CLOSED).
        if args.assert_no_extnic_ip and iface.find("ip") is not None:
            raise SystemExit(
                "kvm-dom-leak-edit: the external (type='user') interface carries an <ip> override; "
                "the gw_ext_ip4 leak-exclusion constant assumes passt's default 10.0.2.15 and cannot "
                "trust a domain that overrides it -- refusing (inconclusive, not a pass)"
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
