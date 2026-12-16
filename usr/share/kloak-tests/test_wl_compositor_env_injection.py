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
imported from the KLOAK_REPO checkout, never a copy) against a mocked /proc and a
real Wayland socket in a real runtime directory. Only /proc is redirected; the
runtime directory and the value scan() reads from the fake environ are the GENUINE
on-disk path, so a validator that inspects the string, or one that stat()s / lists
the directory, sees exactly what it would in production -- the test is faithful to
any implementation (source-string validation as in ours and Whonix/kloak#60, or a
stat/relist variant), not just one.

The invariant for a malicious candidate is STRONG: a compositor whose only socket
name, or whose XDG_RUNTIME_DIR, is malicious must yield NO EnvironmentFile at all.
A correct scan() rejects the candidate at validation and, finding no other
compositor, writes nothing (the file is unlinked at entry). This makes the test
independent of python3 -O: a .match()-for-.fullmatch() regression lets the tainted
value past validation, after which scan() either writes the injected line (no -O)
or trips write_env_line's assert mid-write and leaves a truncated file (normal
python) -- EITHER outcome produces a file where a correct run produces none, so
requiring absence catches the regression without relying on the assert surviving
and without accepting an empty/partial file as proof of safety.

A newline / carriage-return / backslash is a legal byte in a UNIX socket path and
in a directory name, so each vector is exercised with a genuine socket whose name,
or whose containing directory's name, carries that byte.
"""

import os
import shutil
import socket
import tempfile
import types
import importlib.util
import importlib.machinery
import unittest
import unittest.mock as mock
from pathlib import Path as _RealPath

FIND_WL_COMPOSITOR_REL = "usr/libexec/kloak/find_wl_compositor"

## Must be a member of find_wl_compositor's known_compositor_list.
COMPOSITOR_COMM = "labwc"
ACTIVE_VT = 1
COMPOSITOR_PID = "4242"


def _repo() -> str:
    return os.path.abspath(os.environ.get("KLOAK_REPO", "").strip() or "/")


def _clean_tmp_base() -> str:
    ## The always-present, charset-clean system temp directory. Built from os.sep so the
    ## runtime-dir path the validator inspects always matches find_wl_compositor's
    ## xdg_runtime_dir_re regardless of a $TMPDIR carrying '+' / '~' / spaces (e.g. an
    ## autopkgtest path) -- and so there is no literal "/tmp" for bandit B108 to flag.
    return os.path.join(os.sep, "tmp")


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

    def _run_scan(self, *, xdg_dirname: str, socket_name: str):
        """
        Stand up one compositor on the active VT whose /proc/<pid>/environ reports
        XDG_RUNTIME_DIR as the GENUINE directory `<base>/<xdg_dirname>` (whose name
        may carry a newline/CR/backslash, for the XDG vector) and which owns a real
        Wayland socket named `socket_name` (which may carry one, for the socket-name
        vector), then drive the REAL scan() against it. Returns (xdg_dir, text) where
        text is the bytes written to the EnvironmentFile decoded, or None if scan()
        wrote nothing.
        """
        base = tempfile.mkdtemp(prefix="kloak59-", dir=_clean_tmp_base())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)

        ## The genuine runtime directory. Its name is `xdg_dirname` verbatim, so a
        ## malicious XDG vector is a real directory whose name carries the bad byte.
        xdg_dir = os.path.join(base, xdg_dirname)
        os.mkdir(xdg_dir)

        ## Bind a REAL AF_UNIX socket so is_socket() is true. Bind relative from inside
        ## the dir so the bind path stays within AF_UNIX's ~108-byte limit even when the
        ## name carries a newline.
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
        ## The environ value is the genuine directory path, byte-for-byte (so a CR/newline
        ## in the dir name reaches scan() untranslated, exactly as read_bytes() delivers it).
        _RealPath(pid_dir, "environ").write_bytes(
            b"XDG_RUNTIME_DIR=" + xdg_dir.encode("utf-8") + b"\0PATH=/usr/bin\0"
        )

        def fake_path(*args):
            ## Redirect ONLY the /proc prefix to the fake tree; the runtime directory and the
            ## output file are genuine on-disk paths scan() touches directly.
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
            return xdg_dir, None
        ## Decode without newline translation so a raw CR/backslash in a value is
        ## observable, not silently normalized.
        text = _RealPath(out_path).read_bytes().decode("utf-8", "surrogateescape")
        return xdg_dir, text

    def _assert_malicious_yields_no_file(self, *, xdg_dirname, socket_name):
        ## A correct scan() rejects the tainted candidate at validation and, with no
        ## other compositor present, writes nothing. Any file at all -- the injected
        ## line, or a truncated file from write_env_line's assert tripping mid-write --
        ## means the taint reached the write path: a regression, caught regardless of
        ## python3 -O.
        _xdg_dir, text = self._run_scan(
            xdg_dirname=xdg_dirname, socket_name=socket_name
        )
        self.assertIsNone(
            text,
            f"malicious candidate produced an EnvironmentFile "
            f"(xdg_dirname={xdg_dirname!r} socket={socket_name!r}): {text!r}",
        )

    def test_benign_compositor_writes_expected_keys(self):
        xdg_dir, text = self._run_scan(xdg_dirname="runtime", socket_name="wayland-0")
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
        self.assertIn(f"XDG_RUNTIME_DIR={xdg_dir}", text.splitlines())
        self.assertIn("WAYLAND_DISPLAY=wayland-0", text.splitlines())

    def test_socket_name_newline_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_dirname="runtime",
            socket_name="wayland-0\nKLOAK_INJECTED=from-wayland-socket",
        )

    def test_socket_name_cr_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_dirname="runtime",
            socket_name="wayland-0\rKLOAK_INJECTED=from-wayland-socket",
        )

    def test_socket_name_backslash_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_dirname="runtime", socket_name="wayland-0\\continues"
        )

    def test_xdg_runtime_dir_newline_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_dirname="runtime\nKLOAK_XDG_INJECTED=from-user-xdg",
            socket_name="wayland-0",
        )

    def test_xdg_runtime_dir_cr_not_injected(self):
        self._assert_malicious_yields_no_file(
            xdg_dirname="runtime\rKLOAK_XDG_INJECTED=from-user-xdg",
            socket_name="wayland-0",
        )

    def test_xdg_runtime_dir_backslash_not_injected(self):
        ## A trailing backslash is a systemd EnvironmentFile line-continuation
        ## metacharacter (it swallows the following WAYLAND_DISPLAY line).
        self._assert_malicious_yields_no_file(
            xdg_dirname="runtime.continues\\", socket_name="wayland-0"
        )


if __name__ == "__main__":
    unittest.main()
