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
real Wayland socket. It is deliberately BEHAVIORAL, not coupled to the fix's
internals, so it passes on any correct implementation -- source validation
(ours), the inline validation in Whonix/kloak#60, or a future maintainer fix --
and is red only on a scan() that lets a tainted value through.

The invariant for a malicious candidate is STRONG: a compositor whose only socket
name, or whose XDG_RUNTIME_DIR, is malicious must yield NO EnvironmentFile at all.
A correct scan() rejects the candidate at validation and, finding no other
compositor, writes nothing (the file is unlinked at entry). This is what makes
the test independent of python3 -O: a .match()-for-.fullmatch() regression lets
the tainted value past validation, after which scan() either writes the injected
line (no -O) or trips write_env_line's assert mid-write and leaves a truncated
file (normal python) -- EITHER outcome produces a file where a correct run
produces none, so requiring absence catches the regression without relying on the
assert surviving, and without accepting an empty/partial file as proof of safety.

A newline / carriage-return / backslash is a legal byte in a UNIX socket path and
in an environment value, so each vector is exercised with a genuine socket.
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

## A charset-clean XDG_RUNTIME_DIR value the real validator always accepts. scan() only ever
## regex-checks the value from /proc/<pid>/environ, so the benign value is this synthetic path
## (NOT the on-disk tempdir, whose path inherits $TMPDIR and may carry characters the validator
## rejects). fake_path maps it to the real socket directory, so $TMPDIR's charset is irrelevant.
XDG_SYNTHETIC = "/run/user/1000"

## Must be a member of find_wl_compositor's known_compositor_list.
COMPOSITOR_COMM = "labwc"
ACTIVE_VT = 1
COMPOSITOR_PID = "4242"


def _repo() -> str:
    return os.path.abspath(os.environ.get("KLOAK_REPO", "").strip() or "/")


def _load_module():
    ## Import the REAL find_wl_compositor (a script with no .py extension) from the
    ## checkout, by explicit path. Importing only defines helpers -- main() runs
    ## solely under the script's own __name__ == "__main__" guard.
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

    def _run_scan(self, *, xdg_value: str, socket_name: str):
        """
        Stand up one compositor on the active VT whose /proc/<pid>/environ reports
        XDG_RUNTIME_DIR=`xdg_value` (which may carry a newline/CR/backslash, for the
        XDG vector) and which owns a Wayland socket named `socket_name` (which may
        carry one, for the socket-name vector), then drive the REAL scan() against
        it. The socket lives in a real tempdir that fake_path maps `xdg_value` to, so
        the on-disk path never reaches the validator. Returns the bytes written to
        the EnvironmentFile decoded as text, or None if scan() wrote nothing.
        """
        base = tempfile.mkdtemp(prefix="kloak59-")
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)

        ## The real directory the compositor's sockets live in. Its path is arbitrary
        ## (and never validated) -- scan() reaches it only through fake_path.
        real_xdg = os.path.join(base, "xdg")
        os.mkdir(real_xdg)

        ## Bind a REAL AF_UNIX socket so is_socket() is true. Bind relative from inside
        ## the dir so the bind path stays within AF_UNIX's ~108-byte limit even when the
        ## name carries a newline.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(sock.close)
        cwd = os.getcwd()
        try:
            os.chdir(real_xdg)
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
            b"XDG_RUNTIME_DIR=" + xdg_value.encode("utf-8") + b"\0PATH=/usr/bin\0"
        )

        def fake_path(*args):
            ## Redirect the accepted XDG value (whatever scan() iterdir()s) to the real
            ## socket dir, and the /proc prefix to the fake tree. Everything else (the
            ## output file) stays on the real FS.
            if len(args) == 1 and isinstance(args[0], str):
                if args[0] == xdg_value:
                    return _RealPath(real_xdg)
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

    def _assert_malicious_yields_no_file(self, *, xdg_value, socket_name):
        ## A correct scan() rejects the tainted candidate at validation and, with no
        ## other compositor present, writes nothing. Any file at all -- the injected
        ## line, or a truncated file from write_env_line's assert tripping mid-write --
        ## means the taint reached the write path: a regression, caught regardless of
        ## python3 -O.
        text = self._run_scan(xdg_value=xdg_value, socket_name=socket_name)
        self.assertIsNone(
            text,
            f"malicious candidate produced an EnvironmentFile "
            f"(xdg={xdg_value!r} socket={socket_name!r}): {text!r}",
        )

    def test_benign_compositor_writes_expected_keys(self):
        text = self._run_scan(xdg_value=XDG_SYNTHETIC, socket_name="wayland-0")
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
        self.assertIn(f"XDG_RUNTIME_DIR={XDG_SYNTHETIC}", text.splitlines())
        self.assertIn("WAYLAND_DISPLAY=wayland-0", text.splitlines())

    def test_socket_name_newline_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_value=XDG_SYNTHETIC,
            socket_name="wayland-0\nKLOAK_INJECTED=from-wayland-socket",
        )

    def test_socket_name_cr_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_value=XDG_SYNTHETIC,
            socket_name="wayland-0\rKLOAK_INJECTED=from-wayland-socket",
        )

    def test_socket_name_backslash_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_value=XDG_SYNTHETIC, socket_name="wayland-0\\continues"
        )

    def test_xdg_runtime_dir_newline_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_value=f"{XDG_SYNTHETIC}\nKLOAK_XDG_INJECTED=from-user-xdg",
            socket_name="wayland-0",
        )

    def test_xdg_runtime_dir_cr_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_value=f"{XDG_SYNTHETIC}\rKLOAK_XDG_INJECTED=from-user-xdg",
            socket_name="wayland-0",
        )

    def test_xdg_runtime_dir_backslash_not_injected(self):
        ## A trailing backslash is a systemd EnvironmentFile line-continuation
        ## metacharacter (it swallows the following WAYLAND_DISPLAY line).
        self._assert_malicious_yields_no_file(
            xdg_value=f"{XDG_SYNTHETIC}/continues\\", socket_name="wayland-0"
        )


if __name__ == "__main__":
    unittest.main()
