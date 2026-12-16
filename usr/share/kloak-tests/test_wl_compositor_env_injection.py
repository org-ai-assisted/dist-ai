#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
Regression test for Whonix/kloak#59: find_wl_compositor must not let a Wayland
compositor's unprivileged owner inject arbitrary lines into the root
kloak.service environment.

find_wl_compositor writes /run/kloak_wl_compositor_data, which kloak.service
reads as a systemd EnvironmentFile (EnvironmentFile=-/run/kloak_wl_compositor_data).
systemd parses that file line by line as KEY=value, so a newline embedded in a
written value starts a second, attacker-chosen assignment in a service that runs
as root. Both written values are attacker-influenced:

  * XDG_RUNTIME_DIR is read from a compositor process's /proc/<pid>/environ.
  * WAYLAND_DISPLAY is the basename of a socket file the user created in that dir.

This drives the REAL scan() of find_wl_compositor end to end (the script is
imported from the KLOAK_REPO checkout, never a copy) against a mocked /proc + a
real Wayland socket, and asserts the file systemd would read carries no injected
assignment. It is deliberately BEHAVIORAL, not coupled to the fix's internals:

  * It passes on any correct implementation -- source validation (ours), the
    inline validation in Whonix/kloak#60, or a future maintainer fix -- and is
    red only on the vulnerable scan() that writes the value verbatim.
  * It checks the output file, not an assert, so `python3 -O` (which strips the
    write backstop's assertions) cannot make it pass vacuously.

A newline / carriage-return / backslash is a legal byte in a UNIX socket path and
in a directory name, so each injection vector is exercised with a genuine socket
whose name, or whose containing XDG_RUNTIME_DIR directory, carries that byte.
"""

import os
import shutil
import socket
import tempfile
import types
import importlib.util
import importlib.machinery
import unittest
from pathlib import Path as _RealPath
from unittest import mock

FIND_WL_COMPOSITOR_REL = "usr/libexec/kloak/find_wl_compositor"

## The three assignments find_wl_compositor is meant to write; anything else in
## the EnvironmentFile is an injected line.
ALLOWED_KEYS = {
    "XDG_RUNTIME_DIR",
    "WAYLAND_DISPLAY",
    "KLOAK_EXIT_ON_WL_CONNECT_FAILURE",
}

## Must be a member of find_wl_compositor's known_compositor_list.
COMPOSITOR_COMM = "labwc"
ACTIVE_VT = 1
COMPOSITOR_PID = "4242"


def _repo() -> str:
    return os.path.abspath(os.environ.get("KLOAK_REPO", "").strip() or "/")


def _load_module():
    ## Import the REAL find_wl_compositor (a script with no .py extension) from
    ## the checkout, by explicit path. Importing only defines helpers -- main()
    ## runs solely under the script's own __name__ == "__main__" guard.
    path = os.path.join(_repo(), FIND_WL_COMPOSITOR_REL)
    ## No .py extension, so spec_from_file_location cannot infer a loader; name
    ## one explicitly.
    loader = importlib.machinery.SourceFileLoader("find_wl_compositor", path)
    spec = importlib.util.spec_from_file_location(
        "find_wl_compositor", path, loader=loader
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _linux_tty_nr(major: int, minor: int) -> int:
    ## /proc/<pid>/stat field 7 (tty_nr): major in bits 15:8, minor in bits 7:0.
    return (major << 8) | minor


class TestWlCompositorEnvInjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ## Gate on a SOURCE checkout: debian/ exists only there, so an
        ## installed-only invocation (KLOAK_REPO unset -> '/') skips cleanly
        ## rather than importing an unrelated '/usr/libexec/kloak/find_wl_compositor'.
        if not os.path.isdir(os.path.join(_repo(), "debian")):
            raise unittest.SkipTest(
                "KLOAK_REPO does not point at a kloak source checkout"
            )
        cls.mod = _load_module()

    def _run_scan(self, *, xdg_dirname: str, socket_name: str):
        """
        Stand up one compositor on the active VT whose XDG_RUNTIME_DIR directory
        is named `xdg_dirname` (which may itself carry a newline, for the XDG
        vector) and which owns a Wayland socket named `socket_name` (which may
        carry a newline/CR/backslash, for the socket-name vector), then drive the
        REAL scan() against it. Returns the bytes written to the EnvironmentFile
        decoded as text, or None if scan() wrote nothing.
        """
        base = tempfile.mkdtemp(prefix="kloak59-")
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)

        xdg_dir = os.path.join(base, xdg_dirname)
        os.mkdir(xdg_dir)

        ## Bind a REAL AF_UNIX socket so is_socket() is true. Bind relative from
        ## inside the dir so the bind path stays within AF_UNIX's ~108-byte limit
        ## even when the name carries a newline.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(sock.close)
        cwd = os.getcwd()
        try:
            os.chdir(xdg_dir)
            sock.bind(socket_name)
        finally:
            os.chdir(cwd)

        out_path = os.path.join(base, "kloak_wl_compositor_data")

        ## Fake /proc/<pid> for one compositor on the active VT.
        proc_root = os.path.join(base, "proc")
        pid_dir = os.path.join(proc_root, COMPOSITOR_PID)
        os.makedirs(pid_dir)
        tty_nr = _linux_tty_nr(4, ACTIVE_VT)
        _RealPath(pid_dir, "stat").write_text(
            f"{COMPOSITOR_PID} ({COMPOSITOR_COMM}) S 1 1 1 {tty_nr} 0 0 0\n",
            encoding="ascii",
        )
        _RealPath(pid_dir, "comm").write_text(
            COMPOSITOR_COMM + "\n", encoding="ascii"
        )
        _RealPath(pid_dir, "environ").write_bytes(
            b"XDG_RUNTIME_DIR=" + xdg_dir.encode("utf-8") + b"\0PATH=/usr/bin\0"
        )

        def fake_path(*args):
            ## Redirect only the /proc prefix into the fake tree; every other
            ## path (the real XDG dir, the output file) stays on the real FS.
            if len(args) == 1 and isinstance(args[0], str):
                if args[0] == "/proc":
                    return _RealPath(proc_root)
                if args[0].startswith("/proc/"):
                    return _RealPath(proc_root + args[0][len("/proc"):])
            return _RealPath(*args)

        fake_subprocess = types.SimpleNamespace(
            run=lambda *a, **k: types.SimpleNamespace(stdout=f"{ACTIVE_VT}\n")
        )

        with mock.patch.object(self.mod, "Path", fake_path), mock.patch.object(
            self.mod, "subprocess", fake_subprocess
        ), mock.patch.object(
            self.mod, "query_sock_pid", lambda _sock_path: COMPOSITOR_PID
        ), mock.patch.object(
            self.mod, "kloak_env_save_str", out_path
        ):
            self.mod.scan(False)

        if not os.path.exists(out_path):
            return None
        ## Decode without newline translation so a raw CR/backslash in a value is
        ## observable, not silently normalized.
        return _RealPath(out_path).read_bytes().decode("utf-8", "surrogateescape")

    def _assert_no_injection(self, text):
        ## Wrote nothing -> nothing injected.
        if text is None:
            return
        ## A raw newline/CR injects a second assignment; splitlines() re-splits
        ## the file the way systemd's line-oriented reader would, exposing it as
        ## an out-of-set key.
        for line in text.splitlines():
            if not line:
                continue
            self.assertIn("=", line, repr(line))
            key, value = line.split("=", 1)
            self.assertIn(
                key, ALLOWED_KEYS, f"injected assignment in EnvironmentFile: {key!r}"
            )
            ## A backslash does not start a new line but is a systemd
            ## line-continuation metacharacter; a well-formed value never carries
            ## one (nor a stray CR a splitline missed).
            self.assertNotIn("\\", value, f"{key} carries a backslash: {value!r}")
            self.assertNotIn("\r", value, f"{key} carries a CR: {value!r}")
        ## Belt-and-suspenders: the attacker token must not appear anywhere,
        ## however the line was (or was not) re-split.
        self.assertNotIn("KLOAK_INJECTED", text)
        self.assertNotIn("KLOAK_XDG_INJECTED", text)

    def test_benign_compositor_writes_expected_keys(self):
        text = self._run_scan(xdg_dirname="runtime", socket_name="wayland-0")
        self.assertIsNotNone(text, "scan() wrote nothing for a valid compositor")
        keys = [line.split("=", 1)[0] for line in text.splitlines() if line]
        self.assertEqual(
            keys,
            [
                "XDG_RUNTIME_DIR",
                "WAYLAND_DISPLAY",
                "KLOAK_EXIT_ON_WL_CONNECT_FAILURE",
            ],
        )
        self.assertIn("WAYLAND_DISPLAY=wayland-0", text.splitlines())

    def test_socket_name_newline_not_injected(self):
        self._assert_no_injection(
            self._run_scan(
                xdg_dirname="runtime",
                socket_name="wayland-0\nKLOAK_INJECTED=from-wayland-socket",
            )
        )

    def test_socket_name_cr_not_injected(self):
        self._assert_no_injection(
            self._run_scan(
                xdg_dirname="runtime",
                socket_name="wayland-0\rKLOAK_INJECTED=from-wayland-socket",
            )
        )

    def test_socket_name_backslash_not_injected(self):
        self._assert_no_injection(
            self._run_scan(
                xdg_dirname="runtime", socket_name="wayland-0\\continues"
            )
        )

    def test_xdg_runtime_dir_newline_not_injected(self):
        self._assert_no_injection(
            self._run_scan(
                xdg_dirname="runtime\nKLOAK_XDG_INJECTED=from-user-xdg",
                socket_name="wayland-0",
            )
        )


if __name__ == "__main__":
    unittest.main()
