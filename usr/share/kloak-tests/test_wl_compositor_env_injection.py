#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
Regression test for Whonix/kloak#59: find_wl_compositor must not let a Wayland
compositor's unprivileged owner inject arbitrary lines into the root
kloak.service environment.

find_wl_compositor writes /run/kloak_wl_compositor_data, which kloak.service
reads as a systemd EnvironmentFile (EnvironmentFile=-/run/kloak_wl_compositor_data).
systemd parses that file line by line as KEY=value, so a line break embedded in a
written value starts a second, attacker-chosen assignment in a service that runs
as root. Both written values are user-controlled:

  * XDG_RUNTIME_DIR is read from the compositor's /proc/<pid>/environ, by design. A
    value with a line break is refused. Without a usable value, scan() falls back to
    /run/user/<uid>, where <uid> is the owner of /proc/<pid>. The fake /proc/<pid>
    reports a uid (COMPOSITOR_UID) that is NEITHER the test-runner uid NOR 0, so a
    fallback to the wrong uid fails.
  * WAYLAND_DISPLAY is the basename of a socket file the user created, and is
    charset-validated (wayland_display_re). A newline / carriage return / backslash is
    a legal byte in a UNIX socket name, so each vector is a GENUINE socket whose name
    carries that byte.

A refused value must leave NO file: that also catches an assert in write_env_line
tripping mid-write, regardless of python3 -O.

scan() selects the socket by its kernel SO_PEERCRED pid: the listener must be one of the
active-VT compositors. Symlinked sockets are followed, by design. The REAL query_sock_pid
is exercised against a live socket, so it is not merely mocked away.

This drives the REAL scan() of find_wl_compositor end to end (imported from the
KLOAK_REPO checkout, never a copy). Only /proc and the fallback /run/user/<uid> are
redirected; the runtime directories and sockets are genuine on-disk objects.
"""

import os
import shutil
import socket
import subprocess
import sys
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
SECOND_COMPOSITOR_PID = "4343"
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


def _load_module() -> types.ModuleType:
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
    if spec is None:
        ## Unreachable: a loader was passed explicitly, so a spec is always produced.
        raise RuntimeError(f"cannot create import spec for {path}")
    module = importlib.util.module_from_spec(spec)
    ## Use the named loader directly, not spec.loader (typed Optional).
    loader.exec_module(module)
    return module


def _linux_tty_nr(major: int, minor: int) -> int:
    ## /proc/<pid>/stat field 7 (tty_nr): major in bits 15:8, minor in bits 7:0.
    return (major << 8) | minor


class _FakeProcPidPath:
    ## Stand-in for Path("/proc/<pid>"): scan() only calls .stat().st_uid on it, and this lets
    ## the fixture report an owner uid distinct from the test-runner uid without needing root to
    ## chown a real file.
    def stat(self):
        return types.SimpleNamespace(st_uid=COMPOSITOR_UID)


class TestWlCompositorEnvInjection(unittest.TestCase):
    ## The REAL find_wl_compositor module, loaded once in setUpClass.
    mod: types.ModuleType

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

    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="kloak59-", dir=_clean_tmp_base())
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        ## The genuine directory scan() reaches at the fallback path /run/user/<uid>.
        self.fallback_dir = self._make_dir("runtime")

    def _make_dir(self, name: str) -> str:
        path = os.path.join(self.base, name)
        os.mkdir(path)
        return path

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

    @staticmethod
    def _make_fake_proc(proc_root: str, pid: str, environ_xdg):
        ## Fake /proc/<pid> for one compositor on the active VT.
        pid_dir = os.path.join(proc_root, pid)
        os.makedirs(pid_dir)
        tty_nr = _linux_tty_nr(4, ACTIVE_VT)
        _RealPath(pid_dir, "stat").write_text(
            f"{pid} ({COMPOSITOR_COMM}) S 1 1 1 {tty_nr} 0 0 0\n",
            encoding="ascii",
        )
        _RealPath(pid_dir, "comm").write_text(
            COMPOSITOR_COMM + "\n", encoding="ascii"
        )
        environ = b"PATH=/usr/bin\0"
        if environ_xdg is not None:
            environ += b"XDG_RUNTIME_DIR=" + environ_xdg + b"\0"
        _RealPath(pid_dir, "environ").write_bytes(environ)

    def _run_scan(
        self, *, environ_xdg=None, second_environ_xdg=None, socket_pid=COMPOSITOR_PID
    ):
        """
        Drive the REAL scan() against a compositor on the active VT owned by COMPOSITOR_UID.

        environ_xdg: XDG_RUNTIME_DIR in the compositor's environ, as bytes (None: not set).
        second_environ_xdg: the same for a second compositor (None: no second compositor).
        socket_pid: the pid that SO_PEERCRED reports for every socket.

        Returns the decoded EnvironmentFile, or None if scan() wrote nothing.
        """
        out_path = os.path.join(self.base, "kloak_wl_compositor_data")

        proc_root = os.path.join(self.base, "proc")
        self._make_fake_proc(proc_root, COMPOSITOR_PID, environ_xdg)
        if second_environ_xdg is not None:
            self._make_fake_proc(
                proc_root, SECOND_COMPOSITOR_PID, second_environ_xdg
            )

        def fake_path(*args):
            ## Redirect /proc (fake tree), the exact /proc/<pid> (controlled owner uid), and the
            ## fallback /run/user/<uid> (genuine fixture dir). Everything else is on-disk.
            if len(args) == 1 and isinstance(args[0], str):
                arg = args[0]
                if arg == "/proc":
                    return _RealPath(proc_root)
                if arg == f"/proc/{COMPOSITOR_PID}":
                    return _FakeProcPidPath()
                if arg.startswith("/proc/"):
                    return _RealPath(proc_root + arg[len("/proc"):])
                if arg == f"/run/user/{COMPOSITOR_UID}":
                    return _RealPath(self.fallback_dir)
            return _RealPath(*args)

        def fake_query_sock_pid(sock_path):
            ## Like the real one, no pid for a path that has no socket.
            directory, name = os.path.split(sock_path)
            if directory == f"/run/user/{COMPOSITOR_UID}":
                directory = self.fallback_dir
            if not _RealPath(directory, name).is_socket():
                return None
            return socket_pid

        fake_subprocess = types.SimpleNamespace(
            run=lambda *a, **k: types.SimpleNamespace(stdout=f"{ACTIVE_VT}\n")
        )

        with mock.patch.object(
            self.mod, "Path", fake_path
        ), mock.patch.object(
            self.mod, "subprocess", fake_subprocess
        ), mock.patch.object(
            self.mod, "query_sock_pid", fake_query_sock_pid
        ), mock.patch.object(
            self.mod, "kloak_env_save_str", out_path
        ):
            self.mod.scan(False)

        if not os.path.exists(out_path):
            return None
        ## Decode without newline translation so a raw CR/backslash in a value is
        ## observable, not silently normalized.
        return _RealPath(out_path).read_bytes().decode("utf-8", "surrogateescape")

    def _assert_written(self, text, *, xdg_runtime_dir, wayland_display="wayland-0"):
        ## The WHOLE file is compared, so any extra assignment fails.
        self.assertEqual(
            text,
            f"XDG_RUNTIME_DIR={xdg_runtime_dir}\n"
            f"WAYLAND_DISPLAY={wayland_display}\n"
            "KLOAK_EXIT_ON_WL_CONNECT_FAILURE=1\n",
        )

    def _assert_malicious_socket_yields_no_file(self, *, socket_name):
        self._bind_socket(self.fallback_dir, socket_name)
        text = self._run_scan()
        self.assertIsNone(
            text,
            f"malicious socket name produced an EnvironmentFile "
            f"(socket={socket_name!r}): {text!r}",
        )

    def _assert_malicious_environ_yields_no_file(self, *, dir_name):
        ## The named directory and its socket are real, so only the refusal of the value
        ## keeps it out of the file.
        runtime_dir = self._make_dir(dir_name)
        self._bind_socket(runtime_dir, "wayland-0")
        ## A refused value must not lead to the fallback either.
        self._bind_socket(self.fallback_dir, "wayland-0")
        text = self._run_scan(environ_xdg=os.fsencode(runtime_dir))
        self.assertIsNone(
            text,
            f"malicious XDG_RUNTIME_DIR produced an EnvironmentFile "
            f"(dir={dir_name!r}): {text!r}",
        )

    def test_environ_runtime_dir_is_used(self):
        ## A non-standard runtime dir is supported, so it wins over /run/user/<uid>.
        runtime_dir = self._make_dir("custom")
        self._bind_socket(runtime_dir, "wayland-0")
        self._bind_socket(self.fallback_dir, "wayland-1")
        text = self._run_scan(environ_xdg=os.fsencode(runtime_dir))
        self._assert_written(text, xdg_runtime_dir=runtime_dir)

    def test_unset_environ_falls_back_to_owner_uid(self):
        self._bind_socket(self.fallback_dir, "wayland-0")
        text = self._run_scan()
        self._assert_written(text, xdg_runtime_dir=f"/run/user/{COMPOSITOR_UID}")

    def test_empty_environ_falls_back_to_owner_uid(self):
        self._bind_socket(self.fallback_dir, "wayland-0")
        text = self._run_scan(environ_xdg=b"")
        self._assert_written(text, xdg_runtime_dir=f"/run/user/{COMPOSITOR_UID}")

    def test_undecodable_environ_falls_back_to_owner_uid(self):
        self._bind_socket(self.fallback_dir, "wayland-0")
        text = self._run_scan(environ_xdg=b"/run/user/\xff")
        self._assert_written(text, xdg_runtime_dir=f"/run/user/{COMPOSITOR_UID}")

    def test_environ_newline_not_injected(self):
        self._assert_malicious_environ_yields_no_file(
            dir_name="evil\nKLOAK_INJECTED=from-environ",
        )

    def test_environ_cr_not_injected(self):
        self._assert_malicious_environ_yields_no_file(
            dir_name="evil\rKLOAK_INJECTED=from-environ",
        )

    def test_environ_systemd_syntax_rejected(self):
        ## systemd reads a trailing backslash as a line continuation, drops other
        ## backslashes and quotes, and strips outer whitespace.
        for dir_name in ("evil\\", "ev\\il", "evil ", "evil\t", 'ev"il', "ev'il"):
            with self.subTest(dir_name=dir_name):
                try:
                    self._assert_malicious_environ_yields_no_file(
                        dir_name=dir_name
                    )
                finally:
                    shutil.rmtree(os.path.join(self.base, "proc"))
                    os.unlink(os.path.join(self.fallback_dir, "wayland-0"))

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

    def test_socket_name_trailing_space_rejected(self):
        ## systemd strips it, so kloak would connect to another socket.
        self._assert_malicious_socket_yields_no_file(socket_name="wayland-0 ")

    def test_malicious_socket_does_not_hide_valid_socket(self):
        self._bind_socket(self.fallback_dir, "wayland-0\nKLOAK_INJECTED=1")
        self._bind_socket(self.fallback_dir, "wayland-1")
        text = self._run_scan()
        self._assert_written(
            text,
            xdg_runtime_dir=f"/run/user/{COMPOSITOR_UID}",
            wayland_display="wayland-1",
        )

    def test_malicious_environ_does_not_hide_valid_compositor(self):
        evil_dir = self._make_dir("evil\nKLOAK_INJECTED=1")
        self._bind_socket(evil_dir, "wayland-0")
        valid_dir = self._make_dir("valid")
        self._bind_socket(valid_dir, "wayland-0")
        text = self._run_scan(
            environ_xdg=os.fsencode(evil_dir),
            second_environ_xdg=os.fsencode(valid_dir),
            socket_pid=SECOND_COMPOSITOR_PID,
        )
        self._assert_written(text, xdg_runtime_dir=valid_dir)

    def test_peercred_pid_mismatch_rejected(self):
        ## The socket's listening peer is not one of the active-VT compositors.
        self._bind_socket(self.fallback_dir, "wayland-0")
        text = self._run_scan(socket_pid="9999")
        self.assertIsNone(text, f"pid-mismatched socket was accepted: {text!r}")

    def test_symlinked_socket_is_followed(self):
        socket_dir = self._make_dir("elsewhere")
        self._bind_socket(socket_dir, "wayland-0")
        os.symlink(
            os.path.join(socket_dir, "wayland-0"),
            os.path.join(self.fallback_dir, "wayland-0"),
        )
        text = self._run_scan()
        self._assert_written(text, xdg_runtime_dir=f"/run/user/{COMPOSITOR_UID}")

    def test_query_sock_pid_reads_kernel_pid(self):
        ## Exercise the REAL query_sock_pid (not the mock): it reads SO_PEERCRED, which reports
        ## the listener. The listener is another process, so its own pid is a wrong answer.
        sock_path = os.path.join(self.base, "wayland-0")
        listener = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import socket, sys\n"
                "srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "srv.bind(sys.argv[1])\n"
                "srv.listen(1)\n"
                "print('ready', flush=True)\n"
                "sys.stdin.read()\n",
                sock_path,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        ## Leaving the context closes stdin, which ends the listener, and waits for it.
        with listener:
            assert listener.stdout is not None
            self.assertEqual(listener.stdout.readline(), "ready\n")
            pid = self.mod.query_sock_pid(sock_path)
        self.assertEqual(pid, str(listener.pid))


if __name__ == "__main__":
    unittest.main()
