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
as root. The two written values have DIFFERENT trust origins; the test pins both,
and pins that the values come from the KERNEL, not the owner:

  * XDG_RUNTIME_DIR is DERIVED as /run/user/<uid>, where <uid> is the compositor's
    kernel owner uid (os.stat(/proc/<pid>).st_uid). The fake /proc/<pid> reports a
    uid (COMPOSITOR_UID) that is deliberately NEITHER the test-runner uid NOR 0, so a
    scanner that used os.getuid() instead of st_uid, or searched /run/user/0, derives
    the wrong directory and fails the benign case. A malicious XDG_RUNTIME_DIR planted
    in the compositor's environ is proven inert two ways: (a) when a valid socket exists
    in the derived dir, the written value is the derived path and the injected token
    never appears; (b) when the derived dir has NO socket but a real malicious-named
    socket dir is named in environ, a correct scanner writes NOTHING -- only a scanner
    that still falls back to environ would emit the injected line.
  * WAYLAND_DISPLAY is the basename of a socket file the user created, so it is
    user-controlled and charset-validated (wayland_display_re). A newline / carriage
    return / backslash is a legal byte in a UNIX socket name, so each vector is a
    GENUINE socket whose name carries that byte; a correct scanner rejects it and, with
    no other compositor, writes nothing (the file is unlinked at entry). Requiring
    ABSENCE catches a .match()-for-.fullmatch() regression regardless of python3 -O.

scan() also cross-checks the socket's kernel SO_PEERCRED uid against the compositor's
/proc owner uid; the test pins that a pid or uid mismatch is rejected, and exercises the
REAL query_sock_peercred (kernel credential extraction) against a live socket so the
extraction is not merely mocked away.

This drives the REAL scan() of find_wl_compositor end to end (imported from the
KLOAK_REPO checkout, never a copy). Only /proc and the derived /run/user/<uid> are
redirected; the runtime directories and sockets are genuine on-disk objects.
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
## The compositor's kernel owner uid, reported by the fake /proc/<pid>.st_uid. Chosen to be
## neither 0 (so a root test run is still correct) nor the test-runner uid (so a scanner that
## used os.getuid() in place of st_uid derives the wrong /run/user/<uid> and fails).
COMPOSITOR_UID = 31337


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


class _FakeProcPidPath:
    ## Stand-in for Path("/proc/<pid>"): scan() only calls .stat().st_uid on it, and this lets
    ## the fixture report an owner uid distinct from the test-runner uid without needing root to
    ## chown a real file.
    def __init__(self, uid: int):
        self._uid = uid

    def stat(self):
        return types.SimpleNamespace(st_uid=self._uid)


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

    def _bind_socket(self, directory: str, name: str):
        ## Bind a REAL AF_UNIX socket named `name` inside `directory`. Bind relative from inside
        ## the dir so the path stays within AF_UNIX's ~108-byte limit even with a newline in it.
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(sock.close)
        cwd = os.getcwd()
        try:
            os.chdir(directory)
            sock.bind(name)
        finally:
            os.chdir(cwd)
        return sock

    def _run_scan(
        self, *, derived_socket=None, environ_socket_dirname=None, peercred=None
    ):
        """
        Drive the REAL scan() against one compositor on the active VT owned by COMPOSITOR_UID.

        derived_socket: socket name to bind in the DERIVED runtime dir /run/user/COMPOSITOR_UID
            (None leaves that dir empty). environ_socket_dirname: if set, a real directory with
            that (possibly malicious) name gets a 'wayland-0' socket and is planted as
            XDG_RUNTIME_DIR in the fake /proc/<pid>/environ -- which a correct scanner must IGNORE.
            peercred: the (pid, uid) the socket's SO_PEERCRED reports (default: a match).

        Returns the decoded EnvironmentFile, or None if scan() wrote nothing.
        """
        if peercred is None:
            peercred = (COMPOSITOR_PID, COMPOSITOR_UID)

        base = tempfile.mkdtemp(prefix="kloak59-", dir=_clean_tmp_base())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)

        ## The genuine runtime directory scan() reaches at the DERIVED path /run/user/<uid>.
        derived_dir = os.path.join(base, "runtime")
        os.mkdir(derived_dir)
        if derived_socket is not None:
            self._bind_socket(derived_dir, derived_socket)

        ## Optional attacker-controlled runtime dir named in environ (a correct scanner never
        ## reads environ, so it never reaches this socket).
        environ_xdg = None
        if environ_socket_dirname is not None:
            environ_dir = os.path.join(base, environ_socket_dirname)
            os.mkdir(environ_dir)
            self._bind_socket(environ_dir, "wayland-0")
            environ_xdg = environ_dir.encode("utf-8")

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
        if environ_xdg is not None:
            ## scan() must NOT read this; it is planted to catch a regression that re-adds the
            ## environ read, which was the Whonix/kloak#59 vector.
            _RealPath(pid_dir, "environ").write_bytes(
                b"XDG_RUNTIME_DIR=" + environ_xdg + b"\0PATH=/usr/bin\0"
            )

        def fake_path(*args):
            ## Redirect /proc (fake tree), the exact /proc/<pid> (controlled owner uid), and the
            ## DERIVED /run/user/<uid> (to the genuine fixture dir). Everything else is on-disk.
            if len(args) == 1 and isinstance(args[0], str):
                arg = args[0]
                if arg == "/proc":
                    return _RealPath(proc_root)
                if arg == f"/proc/{COMPOSITOR_PID}":
                    return _FakeProcPidPath(COMPOSITOR_UID)
                if arg.startswith("/proc/"):
                    return _RealPath(proc_root + arg[len("/proc"):])
                if arg == f"/run/user/{COMPOSITOR_UID}":
                    return _RealPath(derived_dir)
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
            return None
        ## Decode without newline translation so a raw CR/backslash in a value is
        ## observable, not silently normalized.
        return _RealPath(out_path).read_bytes().decode("utf-8", "surrogateescape")

    def _assert_malicious_socket_yields_no_file(self, *, socket_name):
        ## A correct scan() rejects the tainted socket name at validation and, with no other
        ## compositor present, writes nothing. Any file at all -- the injected line, or a
        ## truncated file from write_env_line's assert tripping mid-write -- means the taint
        ## reached the write path: a regression, caught regardless of python3 -O.
        text = self._run_scan(derived_socket=socket_name)
        self.assertIsNone(
            text,
            f"malicious socket name produced an EnvironmentFile "
            f"(socket={socket_name!r}): {text!r}",
        )

    def test_benign_compositor_writes_derived_keys(self):
        text = self._run_scan(derived_socket="wayland-0")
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
        ## The written XDG_RUNTIME_DIR is DERIVED from the compositor owner uid (COMPOSITOR_UID),
        ## not the runner uid and not any on-disk fixture path.
        self.assertIn(
            f"XDG_RUNTIME_DIR=/run/user/{COMPOSITOR_UID}", text.splitlines()
        )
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

    def test_environ_value_not_written(self):
        ## A valid socket exists in the derived dir, AND the owner plants a newline-injecting
        ## XDG_RUNTIME_DIR in environ. scan() derives /run/user/<uid>, so the written value is the
        ## derived path and the injected token never appears.
        text = self._run_scan(
            derived_socket="wayland-0",
            environ_socket_dirname="evil\nKLOAK_INJECTED=from-environ",
        )
        self.assertIsNotNone(text, "scan() wrote nothing for a valid compositor")
        self.assertIn(
            f"XDG_RUNTIME_DIR=/run/user/{COMPOSITOR_UID}", text.splitlines()
        )
        self.assertNotIn("KLOAK_INJECTED", text)

    def test_environ_fallback_would_inject(self):
        ## The derived dir has NO socket, but a real malicious-named socket dir is named in
        ## environ. A correct scanner finds nothing in the derived dir and writes NOTHING; only a
        ## scanner that falls back to the environ value (the #59 vector) would emit the injection.
        text = self._run_scan(
            derived_socket=None,
            environ_socket_dirname="evil\nKLOAK_INJECTED=from-environ",
        )
        self.assertIsNone(
            text, f"environ fallback produced an EnvironmentFile: {text!r}"
        )

    def test_peercred_uid_mismatch_rejected(self):
        ## The socket's kernel SO_PEERCRED uid does not match the compositor's /proc owner uid
        ## (the uid the runtime dir was derived from): reject the candidate, write nothing.
        text = self._run_scan(
            derived_socket="wayland-0",
            peercred=(COMPOSITOR_PID, COMPOSITOR_UID + 1),
        )
        self.assertIsNone(text, f"uid-mismatched socket was accepted: {text!r}")

    def test_peercred_pid_mismatch_rejected(self):
        ## The socket's listening peer is not one of the active-VT compositors: reject it.
        text = self._run_scan(
            derived_socket="wayland-0",
            peercred=("9999", COMPOSITOR_UID),
        )
        self.assertIsNone(text, f"pid-mismatched socket was accepted: {text!r}")

    def test_query_sock_peercred_reads_kernel_uid(self):
        ## Exercise the REAL query_sock_peercred (not the mock): it connects to a listening socket
        ## and reads SO_PEERCRED, which reports the listener's (this process's) kernel pid + uid.
        ## Pins that the extraction returns the uid (struct field 2), not the gid, and the pid.
        base = tempfile.mkdtemp(prefix="kloak59-", dir=_clean_tmp_base())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        sock_path = os.path.join(base, "wayland-0")
        srv.bind(sock_path)
        srv.listen(1)
        cred = self.mod.query_sock_peercred(sock_path)
        self.assertIsNotNone(cred, "query_sock_peercred returned None for a live socket")
        pid, uid = cred
        self.assertEqual(uid, os.getuid())
        self.assertEqual(pid, str(os.getpid()))


if __name__ == "__main__":
    unittest.main()
