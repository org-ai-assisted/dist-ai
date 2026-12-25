#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Unit tests for remote_times run_command + its bounded pipe drainer
read_process_output.

read_process_output must be safe on all three axes a hostile url_to_unixtime child
could attack, each driven against a REAL child process:
  * floods both pipes          -> capture capped, no deadlock, no OOM
  * outlives via a grandchild  -> bounded by the deadline, never hangs forever
  * normal small output + exit -> captured in full, no timeout

run_command's outcome classification (done / timeout / error / decode guard /
KeyboardInterrupt propagation) is tested with read_process_output + Popen stubbed.
The subject is imported for real via sdwdate_testlib (SDWDATE_REPO).
"""

import os
import shlex
import signal
import subprocess
import sys
import time
import unittest
from typing import Any

import sdwdate_testlib


def _spawn(python_code, *, new_session=False):
    return subprocess.Popen(
        [sys.executable, '-c', python_code],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=new_session)


class ReadProcessOutputTest(unittest.TestCase):
    """Drive the real read_process_output against real children."""

    mod: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = sdwdate_testlib.import_sdwdate_submodule('remote_times')

    def test_normal_exit_captures_full_small_output(self) -> None:
        proc = _spawn(
            "import sys; sys.stdout.write('1700000000'); "
            "sys.stderr.write('note')")
        out, err, timed_out = self.mod.read_process_output(proc, 10)
        proc.wait(timeout=5)
        proc.stdout.close()
        proc.stderr.close()
        self.assertFalse(timed_out)
        self.assertEqual(out, b'1700000000')
        self.assertEqual(err, b'note')

    def test_flood_is_capped_and_does_not_deadlock(self) -> None:
        ## ~1 MiB on each stream, far over the 64 KiB OS pipe buffer and the
        ## capture cap. A non-draining wait() would let the child block on a
        ## full pipe; read_process_output drains concurrently and caps memory.
        proc = _spawn(
            "import sys\n"
            "sys.stdout.buffer.write(b'O' * 1000000)\n"
            "sys.stderr.buffer.write(b'E' * 1000000)\n")
        start = time.monotonic()
        out, err, timed_out = self.mod.read_process_output(proc, 10)
        elapsed = time.monotonic() - start
        proc.wait(timeout=5)
        proc.stdout.close()
        proc.stderr.close()
        cap = self.mod.OUTPUT_CAP_BYTES
        self.assertFalse(timed_out, 'child exited; must not report timeout')
        self.assertLessEqual(len(out), cap, 'stdout capture exceeded the cap')
        self.assertLessEqual(len(err), cap, 'stderr capture exceeded the cap')
        self.assertLess(elapsed, 5, 'flood drain stalled (deadlock?)')

    def test_grandchild_holding_pipe_does_not_hang(self) -> None:
        ## Child double-forks a grandchild that inherits the pipes and sleeps,
        ## then the direct child exits. The pipe never reaches EOF, so an
        ## untimed drain would block forever; read_process_output stops on the
        ## deadline. new_session + killpg cleans up the reparented grandchild.
        code = (
            "import os, sys, time\n"
            "if os.fork() == 0:\n"
            "    time.sleep(30)\n"
            "    os._exit(0)\n"
            "sys.stdout.write('x')\n"
            "sys.stdout.flush()\n"
            "os._exit(0)\n")
        proc = _spawn(code, new_session=True)
        start = time.monotonic()
        _out, _err, timed_out = self.mod.read_process_output(proc, 2)
        elapsed = time.monotonic() - start
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            ## Whole group already gone.
            pass
        proc.wait(timeout=5)
        proc.stdout.close()
        proc.stderr.close()
        self.assertTrue(timed_out, 'grandchild held the pipe; must time out')
        self.assertLess(elapsed, 6, 'capture hung on a grandchild-held pipe')


class RunCommandClassifyTest(unittest.TestCase):
    """run_command outcome mapping, with read_process_output + Popen stubbed."""

    mod: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = sdwdate_testlib.import_sdwdate_submodule('remote_times')

    _MISSING = object()

    def setUp(self) -> None:
        self._saved: list[tuple] = []
        ## Deterministic took_time; value is not asserted.
        self._stub(self.mod.time, 'time', lambda: 1000.0)

    def tearDown(self) -> None:
        for owner, name, value in reversed(self._saved):
            if value is self._MISSING:
                delattr(owner, name)
            else:
                setattr(owner, name, value)

    def _stub(self, owner, name, value) -> None:
        self._saved.append((owner, name, getattr(owner, name, self._MISSING)))
        setattr(owner, name, value)

    def _run(self, proc, capture):
        ## capture: a (stdout, stderr, timed_out) tuple to return, OR an
        ## exception instance for the stubbed read_process_output to raise.
        self._stub(
            self.mod.subprocess, 'Popen',
            lambda argv, stdout=None, stderr=None: proc)

        def fake_capture(process, timeout_seconds):
            if isinstance(capture, BaseException):
                raise capture
            return capture

        self._stub(self.mod, 'read_process_output', fake_capture)
        return self.mod.run_command(0, 'url_to_unixtime x', 'x.onion')

    def test_normal_exit_is_done(self) -> None:
        proc = FakeProcess()
        _p, status, _end, _took, stdout, stderr = self._run(
            proc, (b'1700000000', b'', False))
        self.assertEqual(status, 'done')
        self.assertIs(_p, proc)
        self.assertEqual(stdout, '1700000000')
        self.assertEqual(stderr, '')
        self.assertFalse(proc.killed)
        self.assertEqual(proc.wait_calls, 1)

    def test_timeout_is_timeout_and_kills(self) -> None:
        proc = FakeProcess()
        _p, status, _end, _took, _out, _err = self._run(proc, (b'', b'', True))
        self.assertEqual(status, 'timeout')
        self.assertTrue(proc.killed, 'timed-out process was not killed')
        self.assertEqual(proc.wait_calls, 1)

    def test_capture_exception_is_error_and_kills(self) -> None:
        proc = FakeProcess()
        _p, status, _end, _took, _out, _err = self._run(
            proc, RuntimeError('boom'))
        self.assertEqual(status, 'error')
        self.assertTrue(proc.killed)
        self.assertEqual(proc.wait_calls, 1)

    def test_keyboardinterrupt_propagates(self) -> None:
        ## A SystemExit / KeyboardInterrupt must NOT be swallowed and
        ## misclassified as a network error -- the daemon has to stay
        ## interruptible.
        proc = FakeProcess()
        with self.assertRaises(KeyboardInterrupt):
            self._run(proc, KeyboardInterrupt())

    def test_non_utf8_output_hits_decode_guard(self) -> None:
        ## Invalid UTF-8 must be caught, not crash the daemon; stdout/stderr
        ## fall back to "".
        proc = FakeProcess()
        _p, status, _end, _took, stdout, stderr = self._run(
            proc, (b'\xff\xfe', b'\xff', False))
        self.assertEqual(status, 'done')
        self.assertEqual(stdout, '')
        self.assertEqual(stderr, '')


class RunCommandRealChildTest(unittest.TestCase):
    """End-to-end run_command against real children."""

    mod: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = sdwdate_testlib.import_sdwdate_submodule('remote_times')

    def test_real_normal_run_is_done(self) -> None:
        code = "import sys; sys.stdout.write('1700000000')"
        command = sys.executable + ' -c ' + shlex.quote(code)
        _p, status, _end, _took, stdout, _stderr = self.mod.run_command(
            0, command, 'x.onion')
        self.assertEqual(status, 'done')
        self.assertEqual(stdout, '1700000000')

    def test_real_stderr_flood_is_capped_and_no_deadlock(self) -> None:
        ## A hostile time server can make url_to_unixtime emit a diagnostic far
        ## larger than the ~64 KiB OS pipe buffer. The bounded concurrent drain
        ## returns at once (no wait()-first deadlock) with capture capped (no
        ## unbounded buffering / OOM).
        flood = 500000
        code = "import sys; sys.stderr.buffer.write(b'x' * %d)" % flood
        command = sys.executable + ' -c ' + shlex.quote(code)
        start = time.monotonic()
        _p, status, _end, _took, _stdout, stderr = self.mod.run_command(
            0, command, 'x.onion')
        elapsed = time.monotonic() - start
        self.assertEqual(status, 'done')
        self.assertLess(elapsed, 10, 'run_command stalled on a flooded pipe')
        self.assertLessEqual(
            len(stderr), self.mod.OUTPUT_CAP_BYTES,
            'flooded stderr was not capped')


class _FakeStream:
    def close(self) -> None:
        pass


class FakeProcess:
    """
    Stand-in for the url_to_unixtime child. Models exactly what run_command
    touches once read_process_output is stubbed: kill(), wait(timeout), returncode,
    and closable stdout/stderr.
    """

    def __init__(self, *, returncode=0) -> None:
        self.returncode = returncode
        self.killed = False
        self.wait_calls = 0
        self.stdout = _FakeStream()
        self.stderr = _FakeStream()

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout=None):
        self.wait_calls += 1
        return self.returncode


if __name__ == '__main__':
    unittest.main()
