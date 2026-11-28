#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Unit tests for remote_times.run_command -- runs url_to_unixtime against one
remote and classifies the outcome from a single concurrent-draining
communicate(timeout):
  * normal exit               -> status "done"
  * communicate() timeout     -> kill + status "timeout"
  * other communicate() error -> kill + status "error"
  * non-UTF8 stdout/stderr    -> decode guard returns "" (never crashes)

Plus a real-subprocess test proving a child that floods the stderr pipe does
NOT deadlock run_command (the Popen.wait()-before-drain bug).

The classification tests stub subprocess.Popen and time.time with a fake
process; the deadlock test drives a REAL child. The subject is imported for
real via sdwdate_testlib (SDWDATE_REPO).
"""

import shlex
import time
import unittest
from typing import Any

import sdwdate_testlib


class FakeProcess:
    """
    Stand-in for the url_to_unixtime child. Models exactly what run_command
    touches: communicate(timeout), kill(), and returncode. wait() is present as
    a regression trap. Any later communicate() is the post-kill reap.
    """

    def __init__(self, *, communicate_result=(b'', b''),
                 communicate_raises=None, returncode=0) -> None:
        self._communicate_result = communicate_result
        self._communicate_raises = communicate_raises
        self._communicate_calls = 0
        self.communicate_timeouts = []
        self.wait_calls = 0
        self.returncode = returncode
        self.killed = False

    def communicate(self, timeout=None):
        self._communicate_calls += 1
        self.communicate_timeouts.append(timeout)
        ## Only the first call (the drain) raises; the reap after kill returns.
        if self._communicate_calls == 1 and self._communicate_raises is not None:
            raise self._communicate_raises
        return self._communicate_result

    def wait(self, timeout=None):
        self.wait_calls += 1
        return self.returncode

    def kill(self) -> None:
        self.killed = True


class RunCommandTest(unittest.TestCase):
    mod: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = sdwdate_testlib.import_sdwdate_submodule('remote_times')

    def setUp(self) -> None:
        self._saved: list[tuple] = []
        ## Deterministic took_time; value is not asserted.
        self._stub(self.mod.time, 'time', lambda: 1000.0)

    _MISSING = object()

    def tearDown(self) -> None:
        for owner, name, value in reversed(self._saved):
            if value is self._MISSING:
                delattr(owner, name)
            else:
                setattr(owner, name, value)

    def _stub(self, owner, name, value) -> None:
        self._saved.append((owner, name, getattr(owner, name, self._MISSING)))
        setattr(owner, name, value)

    def _run(self, process):
        self._stub(
            self.mod.subprocess, 'Popen',
            lambda argv, stdout=None, stderr=None: process)
        return self.mod.run_command(
            0, 'url_to_unixtime 127.0.0.1 9050 http://x.onion true', 'x.onion')

    def test_normal_exit_is_done(self) -> None:
        proc = FakeProcess(communicate_result=(b'1700000000', b''))
        returned_proc, status, _end, _took, stdout, stderr = self._run(proc)
        self.assertEqual(status, 'done')
        self.assertIs(returned_proc, proc)
        self.assertEqual(stdout, '1700000000')
        self.assertEqual(stderr, '')
        self.assertFalse(proc.killed)
        self.assertEqual(proc.communicate_timeouts, [120])
        self.assertEqual(proc.wait_calls, 0)

    def test_communicate_timeout_is_timeout_and_kills(self) -> None:
        proc = FakeProcess(
            communicate_raises=self.mod.subprocess.TimeoutExpired('cmd', 120))
        _p, status, _end, _took, _out, _err = self._run(proc)
        self.assertEqual(status, 'timeout')
        self.assertTrue(proc.killed, 'timed-out process was not killed')
        self.assertEqual(proc.communicate_timeouts, [120, None])
        self.assertEqual(proc.wait_calls, 0)

    def test_communicate_other_exception_is_error_and_kills(self) -> None:
        proc = FakeProcess(communicate_raises=RuntimeError('boom'))
        _p, status, _end, _took, _out, _err = self._run(proc)
        self.assertEqual(status, 'error')
        self.assertTrue(proc.killed)
        self.assertEqual(proc.communicate_timeouts, [120, None])
        self.assertEqual(proc.wait_calls, 0)

    def test_keyboardinterrupt_propagates(self) -> None:
        ## A SystemExit / KeyboardInterrupt must NOT be swallowed and
        ## misclassified as a network error -- the daemon has to stay
        ## interruptible. Regression for the former `except BaseException`.
        proc = FakeProcess(communicate_raises=KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self._run(proc)

    def test_non_utf8_output_hits_decode_guard(self) -> None:
        ## Invalid UTF-8 must be caught, not crash the daemon; stdout/stderr
        ## fall back to "".
        proc = FakeProcess(communicate_result=(b'\xff\xfe', b'\xff'))
        _p, status, _end, _took, stdout, stderr = self._run(proc)
        self.assertEqual(status, 'done')
        self.assertEqual(stdout, '')
        self.assertEqual(stderr, '')


class RunCommandNoDeadlockTest(unittest.TestCase):
    """A child that floods the stderr pipe must not stall run_command."""

    mod: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = sdwdate_testlib.import_sdwdate_submodule('remote_times')

    def test_stderr_flood_does_not_deadlock(self) -> None:
        ## A hostile time server can make url_to_unixtime emit a diagnostic far
        ## larger than the ~64 KiB OS pipe buffer (ascii() escaping roughly
        ## doubles it). With Popen.wait() (no concurrent drain) the child blocked
        ## on its full stderr pipe and run_command stalled for the whole 120s
        ## timeout -- a repeatable time-sync DoS. communicate() drains while it
        ## waits, so this returns at once with the full output captured.
        flood = 200000
        child = (
            "import sys; sys.stderr.write('x' * %d); sys.stderr.flush()" % flood)
        command = 'python3 -c ' + shlex.quote(child)
        start = time.time()
        _p, status, _end, _took, stdout, stderr = self.mod.run_command(
            0, command, 'x.onion')
        elapsed = time.time() - start
        self.assertLess(
            elapsed, 30, 'run_command stalled on a flooded pipe (deadlock?)')
        self.assertEqual(status, 'done')
        self.assertEqual(stdout, '')
        self.assertEqual(len(stderr), flood, 'flooded stderr was not drained')


if __name__ == '__main__':
    unittest.main()
