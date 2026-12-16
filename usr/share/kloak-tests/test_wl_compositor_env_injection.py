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
as root.

The two written values have DIFFERENT trust origins, and the test pins both:

  * XDG_RUNTIME_DIR is DERIVED, not read from any user-controlled source. scan()
    takes the compositor's kernel owner uid (os.stat(/proc/<pid>).st_uid) and
    builds /run/user/<uid>. The owner cannot forge the uid of their own process,
    so the value is a root-built string over one integer and cannot carry a
    newline. The test proves a malicious XDG_RUNTIME_DIR planted in the
    compositor's /proc/<pid>/environ is IGNORED -- the written value is the
    derived /run/user/<uid>, never the environ string.
  * WAYLAND_DISPLAY is the basename of a socket file the user created, so it is
    user-controlled and charset-validated (wayland_display_re). A newline /
    carriage-return / backslash is a legal byte in a UNIX socket name, so each
    vector is exercised with a GENUINE socket whose name carries that byte; a
    correct scan() rejects the candidate and, with no other compositor present,
    writes nothing (the file is unlinked at entry). Requiring ABSENCE catches a
    .match()-for-.fullmatch() regression regardless of python3 -O: the taint
    reaching the write path either injects the line (no -O) or trips
    write_env_line's assert mid-write (normal python), and EITHER produces a file
    where a correct run produces none.

scan() also cross-checks the socket's kernel SO_PEERCRED uid against the
compositor's /proc owner uid, so the test pins that a uid or pid mismatch is
rejected.

This drives the REAL scan() of find_wl_compositor end to end (the script is
imported from the KLOAK_REPO checkout, never a copy) against a mocked /proc and a
real Wayland socket in a real runtime directory. Only /proc and the derived
/run/user/<uid> are redirected (to the fake tree and the genuine fixture dir);
everything scan() reads on disk is the genuine on-disk path.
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
    ## The always-present, charset-clean system temp directory. Built from os.sep so there
    ## is no literal "/tmp" for bandit B108 to flag.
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

    def _run_scan(self, *, socket_name, peercred=None, environ_xdg=None):
        """
        Stand up one compositor on the active VT owning a GENUINE Wayland socket named
        `socket_name` in its runtime directory, and drive the REAL scan() against it.

        scan() derives XDG_RUNTIME_DIR from the compositor's kernel owner uid: the fake
        /proc/<pid> directory is created by this process, so its st_uid is os.getuid(), and
        the derived /run/user/<uid> is redirected to the genuine fixture directory. `peercred`
        overrides the (pid, uid) the socket's SO_PEERCRED reports (default: a match). `environ_xdg`,
        if set, is planted (bytes) in the fake /proc/<pid>/environ to prove scan() IGNORES it.

        Returns (uid, text): the owner uid, and the decoded EnvironmentFile, or None if scan()
        wrote nothing.
        """
        uid = os.getuid()
        if peercred is None:
            peercred = (COMPOSITOR_PID, uid)

        base = tempfile.mkdtemp(prefix="kloak59-", dir=_clean_tmp_base())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)

        ## The genuine runtime directory scan() reaches at the DERIVED path /run/user/<uid>.
        xdg_dir = os.path.join(base, "runtime")
        os.mkdir(xdg_dir)

        ## Bind a REAL AF_UNIX socket so is_socket() is true. Bind relative from inside the
        ## dir so the path stays within AF_UNIX's ~108-byte limit even with a newline in it.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(sock.close)
        cwd = os.getcwd()
        try:
            os.chdir(xdg_dir)
            sock.bind(socket_name)
        finally:
            os.chdir(cwd)

        out_path = os.path.join(base, "kloak_wl_compositor_data")

        ## Fake /proc/<pid> for one compositor on the active VT. The directory is owned by
        ## this process (os.getuid()), which is the uid scan() derives the runtime dir from.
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
        if environ_xdg is not None:
            ## scan() must NOT read this; it is planted to catch a regression that re-adds
            ## the environ read, which was the Whonix/kloak#59 vector.
            _RealPath(pid_dir, "environ").write_bytes(
                b"XDG_RUNTIME_DIR=" + environ_xdg + b"\0PATH=/usr/bin\0"
            )

        def fake_path(*args):
            ## Redirect ONLY /proc (to the fake tree) and the DERIVED /run/user/<uid> (to the
            ## genuine fixture dir); every other path is the genuine on-disk path.
            if len(args) == 1 and isinstance(args[0], str):
                arg = args[0]
                if arg == "/proc":
                    return _RealPath(proc_root)
                if arg.startswith("/proc/"):
                    return _RealPath(proc_root + arg[len("/proc"):])
                if arg == f"/run/user/{uid}":
                    return _RealPath(xdg_dir)
            return _RealPath(*args)

        fake_subprocess = types.SimpleNamespace(
            run=lambda *a, **k: types.SimpleNamespace(stdout=f"{ACTIVE_VT}\n")
        )

        with mock.patch.object(
            self.mod, "Path", fake_path
        ), mock.patch.object(
            self.mod, "subprocess", fake_subprocess
        ), mock.patch.object(
            self.mod, "query_sock_peercred", lambda _sock_path: peercred
        ), mock.patch.object(
            self.mod, "kloak_env_save_str", out_path
        ):
            self.mod.scan(False)

        if not os.path.exists(out_path):
            return uid, None
        ## Decode without newline translation so a raw CR/backslash in a value is
        ## observable, not silently normalized.
        text = _RealPath(out_path).read_bytes().decode("utf-8", "surrogateescape")
        return uid, text

    def _assert_malicious_socket_yields_no_file(self, *, socket_name):
        ## A correct scan() rejects the tainted socket name at validation and, with no other
        ## compositor present, writes nothing. Any file at all -- the injected line, or a
        ## truncated file from write_env_line's assert tripping mid-write -- means the taint
        ## reached the write path: a regression, caught regardless of python3 -O.
        _uid, text = self._run_scan(socket_name=socket_name)
        self.assertIsNone(
            text,
            f"malicious socket name produced an EnvironmentFile "
            f"(socket={socket_name!r}): {text!r}",
        )

    def test_benign_compositor_writes_expected_keys(self):
        uid, text = self._run_scan(socket_name="wayland-0")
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
        ## The written XDG_RUNTIME_DIR is the DERIVED /run/user/<uid>, not any on-disk path.
        self.assertIn(f"XDG_RUNTIME_DIR=/run/user/{uid}", text.splitlines())
        self.assertIn("WAYLAND_DISPLAY=wayland-0", text.splitlines())

    def test_socket_name_newline_not_injected(self):
        self._assert_malicious_socket_yields_no_file(
            socket_name="wayland-0\nKLOAK_INJECTED=from-wayland-socket",
        )

    def test_socket_name_cr_not_injected(self):
        self._assert_malicious_socket_yields_no_file(
            socket_name="wayland-0\rKLOAK_INJECTED=from-wayland-socket",
        )

    def test_socket_name_backslash_not_injected(self):
        self._assert_malicious_socket_yields_no_file(
            socket_name="wayland-0\\continues",
        )

    def test_malicious_environ_xdg_is_ignored(self):
        ## A compositor owner plants a newline-injecting XDG_RUNTIME_DIR in their own environ.
        ## scan() no longer reads environ (it derives /run/user/<uid>), so the written value
        ## is the derived path and the injected assignment never appears. This is the direct
        ## regression guard for the Whonix/kloak#59 environ vector.
        uid, text = self._run_scan(
            socket_name="wayland-0",
            environ_xdg=b"/run/user/0\nKLOAK_INJECTED=from-user-environ",
        )
        self.assertIsNotNone(text, "scan() wrote nothing for a valid compositor")
        self.assertIn(f"XDG_RUNTIME_DIR=/run/user/{uid}", text.splitlines())
        self.assertNotIn("KLOAK_INJECTED", text)
        self.assertNotIn("/run/user/0", text)

    def test_peercred_uid_mismatch_rejected(self):
        ## The socket's kernel SO_PEERCRED uid does not match the compositor's /proc owner uid
        ## (the uid the runtime dir was derived from): reject the candidate, write nothing.
        _uid, text = self._run_scan(
            socket_name="wayland-0",
            peercred=(COMPOSITOR_PID, os.getuid() + 1),
        )
        self.assertIsNone(text, f"uid-mismatched socket was accepted: {text!r}")

    def test_peercred_pid_mismatch_rejected(self):
        ## The socket's listening peer is not one of the active-VT compositors: reject it.
        _uid, text = self._run_scan(
            socket_name="wayland-0",
            peercred=("9999", os.getuid()),
        )
        self.assertIsNone(text, f"pid-mismatched socket was accepted: {text!r}")


if __name__ == "__main__":
    unittest.main()
