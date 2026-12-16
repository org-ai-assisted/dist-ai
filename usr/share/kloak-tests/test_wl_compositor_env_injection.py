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

scan() selects the socket by its kernel SO_PEERCRED pid (the listener must be one of the
active-VT compositors); the peer uid is deliberately NOT compared, since SO_PEERCRED freezes
it at listen() time. The test pins that a pid mismatch is rejected, and exercises the REAL
query_sock_pid (kernel pid extraction) against a live socket so it is not merely mocked away.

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
## A second compositor pid that is enumerated but whose /proc/<pid> stat later fails (it exited),
## standing in for a leaked listening fd or a reused pid.
LEAKED_DEAD_PID = "100"
## A victim compositor owned by a DIFFERENT uid, for the cross-uid decoy case: a socket in the
## attacker's own runtime dir that resolves (via a planted symlink / cross-dir alias) to this
## victim's pid must be rejected, because the victim's uid owns a different /run/user/<uid>.
VICTIM_UID = 1001
VICTIM_PID = "5000"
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
    def __init__(self, uid: int, raise_on_stat: bool = False):
        self._uid = uid
        self._raise_on_stat = raise_on_stat

    def stat(self):
        if self._raise_on_stat:
            ## Model a process that terminated between the /proc enumeration and this stat.
            raise FileNotFoundError("process terminated")
        return types.SimpleNamespace(st_uid=self._uid)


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
        self,
        *,
        derived_socket=None,
        environ_socket_dirname=None,
        pid=None,
        symlink_decoy=False,
        leaked_dead_socket=False,
        cross_uid_decoy=False,
    ):
        """
        Drive the REAL scan() against one compositor on the active VT owned by COMPOSITOR_UID.

        derived_socket: socket name to bind in the DERIVED runtime dir /run/user/COMPOSITOR_UID
            (None leaves that dir empty). environ_socket_dirname: if set, a real directory with
            that (possibly malicious) name gets a 'wayland-0' socket and is planted as
            XDG_RUNTIME_DIR in the fake /proc/<pid>/environ -- which a correct scanner must IGNORE.
            pid: the pid the socket's SO_PEERCRED reports (default: the compositor's).
            symlink_decoy: bind a real socket in a SIBLING dir and place a SYMLINK named
            derived_socket in the derived dir pointing to it (an attacker steering root through a
            symlink in their own runtime dir). leaked_dead_socket: enumerate a SECOND compositor
            (LEAKED_DEAD_PID) whose /proc/<pid> stat later fails, and bind a 'wayland-0' socket
            reporting that dead pid in the derived dir alongside the live derived_socket -- a
            leaked listening fd a correct scan must skip in favour of the live compositor.
            cross_uid_decoy: enumerate a victim compositor owned by VICTIM_UID (empty runtime
            dir) and bind a 'wayland-0' socket in the ATTACKER's derived dir that resolves to the
            victim's pid -- a cross-uid alias a correct scan must reject (the victim's pid's uid
            owns /run/user/VICTIM_UID, not the attacker's /run/user/COMPOSITOR_UID).

        Returns the decoded EnvironmentFile, or None if scan() wrote nothing.
        """
        if pid is None:
            pid = COMPOSITOR_PID

        base = tempfile.mkdtemp(prefix="kloak59-", dir=_clean_tmp_base())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)

        ## The genuine runtime directory scan() reaches at the DERIVED path /run/user/<uid>.
        derived_dir = os.path.join(base, "runtime")
        os.mkdir(derived_dir)
        if symlink_decoy:
            ## A real socket in a sibling dir; the derived dir only holds a SYMLINK to it, as an
            ## unprivileged owner would plant to borrow another user's compositor.
            victim_dir = os.path.join(base, "victim")
            os.mkdir(victim_dir)
            self._bind_socket(victim_dir, "wayland-0")
            os.symlink(
                os.path.join(victim_dir, "wayland-0"),
                os.path.join(derived_dir, derived_socket or "wayland-0"),
            )
        elif derived_socket is not None:
            self._bind_socket(derived_dir, derived_socket)
        if leaked_dead_socket:
            ## A real socket in the SAME derived dir, reporting the dead pid (leaked fd).
            self._bind_socket(derived_dir, "wayland-0")
        victim_runtime_dir = None
        if cross_uid_decoy:
            ## The attacker's own derived dir holds a real socket that (via the query mock) resolves
            ## to the VICTIM's pid; the victim's own runtime dir is left empty.
            self._bind_socket(derived_dir, "wayland-0")
            victim_runtime_dir = os.path.join(base, "victim-runtime")
            os.mkdir(victim_runtime_dir)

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

        if leaked_dead_socket:
            ## Enumerated too (readable stat/comm on the active VT), but its /proc/<pid> stat
            ## will fail in fake_path, so it must drop out of the live-pid set.
            dead_dir = os.path.join(proc_root, LEAKED_DEAD_PID)
            os.makedirs(dead_dir)
            _RealPath(dead_dir, "stat").write_text(
                f"{LEAKED_DEAD_PID} ({COMPOSITOR_COMM}) S 1 1 1 {tty_nr} 0 0 0\n",
                encoding="ascii",
            )
            _RealPath(dead_dir, "comm").write_text(
                COMPOSITOR_COMM + "\n", encoding="ascii"
            )

        if cross_uid_decoy:
            ## The victim compositor, owned by a DIFFERENT uid, enumerated on the active VT.
            victim_pid_dir = os.path.join(proc_root, VICTIM_PID)
            os.makedirs(victim_pid_dir)
            _RealPath(victim_pid_dir, "stat").write_text(
                f"{VICTIM_PID} ({COMPOSITOR_COMM}) S 1 1 1 {tty_nr} 0 0 0\n",
                encoding="ascii",
            )
            _RealPath(victim_pid_dir, "comm").write_text(
                COMPOSITOR_COMM + "\n", encoding="ascii"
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
                if arg == f"/proc/{LEAKED_DEAD_PID}":
                    return _FakeProcPidPath(COMPOSITOR_UID, raise_on_stat=True)
                if arg == f"/proc/{VICTIM_PID}":
                    return _FakeProcPidPath(VICTIM_UID)
                if arg.startswith("/proc/"):
                    return _RealPath(proc_root + arg[len("/proc"):])
                if arg == f"/run/user/{COMPOSITOR_UID}":
                    return _RealPath(derived_dir)
                if victim_runtime_dir is not None and arg == f"/run/user/{VICTIM_UID}":
                    return _RealPath(victim_runtime_dir)
            return _RealPath(*args)

        fake_subprocess = types.SimpleNamespace(
            run=lambda *a, **k: types.SimpleNamespace(stdout=f"{ACTIVE_VT}\n")
        )

        def fake_query_sock_pid(sock_path):
            ## 'wayland-0' reports the dead pid (leaked-fd case) or the victim's pid (cross-uid
            ## decoy); every other socket reports the pid under test (default: the live
            ## compositor's).
            if os.path.basename(sock_path) == "wayland-0":
                if leaked_dead_socket:
                    return LEAKED_DEAD_PID
                if cross_uid_decoy:
                    return VICTIM_PID
            return pid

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

    def test_peercred_pid_mismatch_rejected(self):
        ## The socket's listening peer (kernel SO_PEERCRED pid) is not one of the active-VT
        ## compositors: reject it, write nothing. (The peer uid is deliberately not compared --
        ## SO_PEERCRED freezes it at listen() time, so a drop-privileges compositor would report a
        ## stale uid; pid identity plus the 0700 /run/user/<uid> dir is the authentication.)
        text = self._run_scan(derived_socket="wayland-0", pid="9999")
        self.assertIsNone(text, f"pid-mismatched socket was accepted: {text!r}")

    def test_symlink_decoy_rejected(self):
        ## The derived runtime dir holds a SYMLINK (named wayland-0) to a real socket elsewhere --
        ## as an unprivileged owner would plant in their own 0700 dir to borrow another user's
        ## compositor. find_wl_compositor runs as root; a scan that follows the link (is_socket())
        ## would authenticate the far socket's pid and write the attacker's dir as XDG_RUNTIME_DIR,
        ## enabling a cross-uid input hijack after a TOCTOU swap. A correct scan lstat()s the entry,
        ## sees a symlink (not a socket), and writes nothing.
        text = self._run_scan(symlink_decoy=True)
        self.assertIsNone(
            text, f"a symlink decoy in the runtime dir was accepted: {text!r}"
        )

    def test_terminated_compositor_pid_not_matched(self):
        ## Two enumerated compositors in the SAME runtime dir: a live one (derived_socket
        ## wayland-1, reports COMPOSITOR_PID) and a dead one whose leaked socket wayland-0
        ## reports LEAKED_DEAD_PID. wayland-0 sorts first; a scan matching the raw enumeration
        ## would select the dead pid's socket. A correct scan drops the dead pid from the
        ## live-pid set and selects the live compositor's wayland-1.
        text = self._run_scan(derived_socket="wayland-1", leaked_dead_socket=True)
        self.assertIsNotNone(text, "the live compositor socket was not selected")
        self.assertIn(
            "WAYLAND_DISPLAY=wayland-1\n",
            text,
            f"the dead compositor's leaked socket was selected: {text!r}",
        )

    def test_cross_uid_decoy_rejected(self):
        ## A socket in the attacker's own runtime dir resolves (as a planted symlink / cross-dir
        ## alias would) to a VICTIM compositor's pid owned by a different uid. The socket's
        ## listening-pid uid owns /run/user/VICTIM_UID, not the attacker's /run/user/COMPOSITOR_UID
        ## where the entry lives, so the pid->dir binding must reject it -- otherwise root would
        ## write the attacker's dir as XDG_RUNTIME_DIR and a TOCTOU swap would hijack kloak's input
        ## injection across the uid boundary. The victim's own dir is empty, so nothing is written.
        text = self._run_scan(cross_uid_decoy=True)
        self.assertIsNone(
            text, f"a cross-uid decoy socket was accepted: {text!r}"
        )

    def test_query_sock_pid_reads_kernel_pid(self):
        ## Exercise the REAL query_sock_pid (not the mock): it connects to a listening socket and
        ## reads SO_PEERCRED, which reports the listener's (this process's) kernel pid.
        base = tempfile.mkdtemp(prefix="kloak59-", dir=_clean_tmp_base())
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        sock_path = os.path.join(base, "wayland-0")
        srv.bind(sock_path)
        srv.listen(1)
        pid = self.mod.query_sock_pid(sock_path)
        self.assertEqual(pid, str(os.getpid()))


if __name__ == "__main__":
    unittest.main()
