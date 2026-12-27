#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Drive an INSTALLED, LUKS-encrypted system in qemu: unlock, run root commands, shut
down, and read guest RAM as the shutdown left it.

Reuses dm-smbios-reader-image-test (qemu start + lossless serial socket), serialdrive
(root shell) and qmp_client (QMP). The image needs the SMBIOS reader enabled.

Why plain qemu and not libvirt: libvirt ends qemu when the guest shuts down, and with it
the RAM to inspect."""

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
from typing import Any

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "iso-boot-tests"))

import qmp_client  # noqa: E402  pylint: disable=wrong-import-position
import serialdrive  # noqa: E402  pylint: disable=wrong-import-position

LUKS_MAGIC = b"LUKS\xba\xbe"
PASSPHRASE_PROMPT = r"[Pp]assphrase for [^\r\n]*:"
## Up to this size q35 maps guest RAM as one range starting at 0, so one pmemsave covers it.
MAX_CONTIGUOUS_MB = 2048


class VMError(RuntimeError):
    """The VM did not do what the test needs in order to say anything."""


def _load_image_test():
    path = os.path.join(HERE, "dm-smbios-reader-image-test")
    loader = importlib.machinery.SourceFileLoader("dm_image_test", path)
    spec = importlib.util.spec_from_loader("dm_image_test", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _read_image(disk, disk_format, offset, size, out):
    """Copy a byte range of a disk image to a raw file. Both numbers are multiples of 512."""
    subprocess.run(
        ["qemu-img", "dd", "-f", disk_format, "-O", "raw", "bs=512",
         "skip=%d" % (offset // 512), "count=%d" % ((offset + size) // 512),
         "if=" + disk, "of=" + out],
        check=True, stdout=subprocess.DEVNULL)


def read_volume_key(disk, disk_format, passphrase):
    """The LUKS volume key, read on the host from the disk image, so that looking it up
    leaves no copy in guest RAM."""
    with tempfile.TemporaryDirectory(prefix="dm-luks.") as tmp:
        table = os.path.join(tmp, "table.raw")
        _read_image(disk, disk_format, 0, 1 << 20, table)
        ## sfdisk accepts a GPT only on a device of the size the table states.
        info = subprocess.run(["qemu-img", "info", "-f", disk_format, "--output=json", disk],
                              check=True, capture_output=True, text=True)
        os.truncate(table, json.loads(info.stdout)["virtual-size"])
        listing = subprocess.run(["sfdisk", "--json", table], check=True,
                                 capture_output=True, text=True)
        for part in json.loads(listing.stdout)["partitiontable"]["partitions"]:
            header = os.path.join(tmp, "header.raw")
            _read_image(disk, disk_format, part["start"] * 512, 16 << 20, header)
            with open(header, "rb") as handle:
                if handle.read(len(LUKS_MAGIC)) != LUKS_MAGIC:
                    continue
            key = os.path.join(tmp, "key")
            subprocess.run(
                ["cryptsetup", "luksDump", "--batch-mode", "--dump-volume-key",
                 "--key-file", "-", "--volume-key-file", key, header],
                check=True, input=passphrase.encode(), stdout=subprocess.DEVNULL)
            with open(key, "rb") as handle:
                return handle.read()
    raise VMError("no LUKS partition in %s" % disk)


class InstalledVM:
    """One boot of one disk. Use as a context manager."""

    def __init__(self, disk, passphrase, *, session="user", append="", firmware="efi",
                 persistent=False, memory=2048, serial_log=None, timeout=1800, log=None):
        if memory > MAX_CONTIGUOUS_MB:
            raise ValueError("memory above %d MB is not one contiguous range"
                             % MAX_CONTIGUOUS_MB)
        self.memory = memory
        self._passphrase = passphrase
        self._timeout = timeout
        self._log = log or (lambda message: print(message, file=sys.stderr, flush=True))
        self._tmp = tempfile.TemporaryDirectory(prefix="dm-vm.")
        self._qmp_path = os.path.join(self._tmp.name, "qmp.sock")
        extra = ["--qmp", self._qmp_path, "--pause-at-shutdown", "--memory", str(memory),
                 "--timeout", str(timeout)]
        if persistent:
            extra.append("--persistent")
        self._args = types.SimpleNamespace(
            disk=disk, iso=None, arch="amd64", firmware=firmware, session=session,
            smbios_append=append, timeout=timeout, serial_log=serial_log,
            dm_smbios_reader_qemu=os.path.join(HERE, "dm-smbios-reader-qemu"),
            dm_smbios_reader_qemu_args=extra)
        self._cleanup = None
        self._qmp = qmp_client.QMPClient(self._qmp_path)
        self.serial: Any = None

    def __enter__(self):
        try:
            self._boot()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        """End qemu. An orderly 'quit' first, so a persistent disk image is closed cleanly."""
        self._qmp.execute("quit", timeout=10)
        self._qmp.close()
        if self._cleanup is not None:
            time.sleep(2)
            self._cleanup()
            self._cleanup = None
        self._tmp.cleanup()

    def _boot(self):
        child, self._cleanup = _load_image_test().start_qemu_backend(self._args, self._log)
        self.serial = serialdrive.SerialSession(child, self._timeout, log=self._log)
        if not self._qmp.connect():
            raise VMError("no QMP connection")
        if self.serial.read_until(PASSPHRASE_PROMPT, 300, regex=True) is None:
            raise VMError("no LUKS passphrase prompt on the serial console; last output: %r"
                          % self.serial.transcript[-1000:])
        self.serial.send_line(self._passphrase)
        if not self.serial.establish_root_shell():
            raise VMError("no root shell; last output: %r" % self.serial.transcript[-1000:])
        self.serial.wait_system_running(600)

    def run(self, command, timeout=600):
        """Run a command as root in the guest. Returns (rc, output); a guest that stops
        answering is an error, not a result."""
        rc, output = self.serial.exec_line(command, timeout)
        if rc is None:
            raise VMError("guest did not answer: %s" % command)
        return rc, output.replace("\r\n", "\n")

    def check(self, command, timeout=600):
        """run(), but a non-zero exit code is an error."""
        rc, output = self.run(command, timeout)
        if rc != 0:
            raise VMError("guest command failed (rc=%s): %s\n%s" % (rc, command, output))
        return output

    def shut_down(self, mode, timeout=300):
        """'poweroff' or 'reboot' from inside the guest. Returns the serial output of the
        shutdown. The guest is then paused, with its RAM intact."""
        reasons = []
        ## The serial socket has to be drained the whole time, or the guest blocks on it.
        ## A session past its overall deadline does not read any more, so start a new one.
        self.serial = serialdrive.SerialSession(self.serial.child, timeout + 60, log=self._log)
        waiter = threading.Thread(
            target=lambda: reasons.append(self._qmp.wait_for_shutdown(timeout)), daemon=True)
        waiter.start()
        self.serial.send_line("systemctl %s" % mode)
        never = "\0dm-never-printed\0"
        while waiter.is_alive():
            self.serial.read_until(never, 1)
            ## read_until() returns at once when the guest has closed the console.
            waiter.join(0.1)
        self.serial.read_until(never, 2)
        want = {"poweroff": "guest-shutdown", "reboot": "guest-reset"}[mode]
        if reasons != [want]:
            raise VMError("guest %s ended with %r, expected %r; last output: %r"
                          % (mode, reasons, want, self.serial.transcript[-2000:]))
        return self.serial.transcript.replace("\r\n", "\n")

    def dump_ram(self, path):
        """Write all guest RAM to path. The guest does not run meanwhile."""
        status = self._qmp.execute("query-status")
        running = bool(status and status.get("return", {}).get("running"))
        if running:
            self._qmp.execute("stop")
        size = self.memory << 20
        reply = self._qmp.execute(
            "pmemsave", {"val": 0, "size": size, "filename": path}, timeout=300)
        if running:
            self._qmp.execute("cont")
        if not reply or "return" not in reply:
            raise VMError("pmemsave failed: %r" % reply)
        if os.path.getsize(path) != size:
            raise VMError("short RAM dump: %d bytes" % os.path.getsize(path))
