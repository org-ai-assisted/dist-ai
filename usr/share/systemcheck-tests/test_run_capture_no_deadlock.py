#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: _run_capture must not be held hostage by a lingering grandchild.

systemcheck-tests-bwrap wedged because our bwrap runs without --unshare-pid: a
backgrounded grandchild (a daemon a check spawns) is reparented into the host pid
namespace and keeps the stdout/stderr write-end open after the direct child
exits. A plain subprocess.run then reads that pipe until EOF, so it waits out the
ENTIRE per-call timeout (up to 150s) on a run that already finished -- repeated
across the suite, that reads as a hang. It also LEAKS the grandchild.

_run_capture drains the pipes in threads, waits for the DIRECT child, then SIGKILLs
the whole session group so lingering write-ends close at once. These pin that: a
clean run with a lingering grandchild returns PROMPTLY (not after the timeout), and
a genuine overrun REAPS the subtree instead of leaking it. Both FAIL on the old
communicate-based capture.
"""

import os
import shlex
import subprocess
import tempfile
import time
import unittest

from systemcheck_testlib import _run_capture, orch_exec_timeout


def _pid_alive(pid: int) -> bool:
    ## A killed-but-unreaped ZOMBIE is dead, yet os.kill(pid, 0) still succeeds for
    ## it -- so under a slow-reaping container PID 1 a correctly-reaped grandchild
    ## flakes as a false survivor. Read /proc/<pid>/stat and count a zombie (state
    ## Z) or dead (X/x) process as gone. Mirrors proc_dead in
    ## dist-ai-tests-common/proc-lib.bash.
    try:
        with open(f'/proc/{pid}/stat', 'rb') as handle:
            data = handle.read()
    except (FileNotFoundError, ProcessLookupError):
        return False
    ## Field 3 is the state char; it follows comm (field 2), which is parenthesized
    ## and may itself contain ')', so take everything after the LAST ')'.
    fields = data.rpartition(b')')[2].split()
    if not fields:
        return False
    return fields[0] not in (b'Z', b'X', b'x')


class TestRunCaptureNoDeadlock(unittest.TestCase):

    def test_clean_exit_with_lingering_grandchild_returns_promptly(self):
        ## bash prints, backgrounds a 30s sleep that INHERITS stdout, then exits 0
        ## immediately. The grandchild holds the pipe; a communicate-based capture
        ## would read until EOF and only unblock at the timeout (20s), raising
        ## TimeoutExpired on a run that finished instantly. _run_capture waits the
        ## direct child, kills the group, and returns at once with the real result.
        start = time.monotonic()
        proc = _run_capture(['bash', '-c', 'echo hello; sleep 30 & exit 0'],
                            timeout=20)
        elapsed = time.monotonic() - start
        self.assertEqual(proc.returncode, 0)
        self.assertIn('hello', proc.stdout)
        self.assertLess(
            elapsed, 10.0,
            f"_run_capture waited on a lingering grandchild's pipe ({elapsed:.1f}s) "
            "instead of returning when the direct child exited")

    def test_timeout_reaps_the_subtree(self):
        ## A genuine overrun whose grandchild records its PID. After TimeoutExpired
        ## the whole session group must be dead -- the old capture leaks it.
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = os.path.join(tmp, 'gc.pid')
            script = (f'(sleep 300 & echo $! > {shlex.quote(pidfile)}); '
                      'echo up; sleep 300')
            with self.assertRaises(subprocess.TimeoutExpired):
                _run_capture(['bash', '-c', script], timeout=3)
            ## The grandchild's pid file is written before the parent blocks.
            deadline = time.monotonic() + 5
            while not os.path.exists(pidfile) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(os.path.exists(pidfile), 'grandchild never recorded its pid')
            with open(pidfile, encoding='utf-8') as handle:
                gc_pid = int(handle.read().strip())
            ## Give the group-kill a moment to land, then assert the grandchild died.
            for _ in range(40):
                if not _pid_alive(gc_pid):
                    break
                time.sleep(0.1)
            self.assertFalse(
                _pid_alive(gc_pid),
                f"grandchild pid {gc_pid} survived the timeout -- the session group "
                "was not reaped (leak)")

    def test_normal_completion_captures_output_and_rc(self):
        proc = _run_capture(['bash', '-c', 'printf out; printf err >&2; exit 3'],
                            timeout=10)
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(proc.stdout, 'out')
        self.assertEqual(proc.stderr, 'err')

    def test_timeout_exposes_captured_output(self):
        with self.assertRaises(subprocess.TimeoutExpired) as ctx:
            _run_capture(['bash', '-c', 'echo partial; sleep 30'], timeout=2)
        self.assertIn('partial', ctx.exception.output)


class OrchExecTimeout(unittest.TestCase):
    """exec_orchestrator's per-check budget must stay generous by DEFAULT (a dist-ai --all run
    serializes many suites, so 45s proved too tight under ovh load) and honor an env override,
    with a malformed value falling back to the default rather than crashing the suite."""

    def setUp(self) -> None:
        self._saved = os.environ.pop('SYSTEMCHECK_TEST_ORCH_TIMEOUT', None)

    def tearDown(self) -> None:
        if self._saved is None:
            os.environ.pop('SYSTEMCHECK_TEST_ORCH_TIMEOUT', None)
        else:
            os.environ['SYSTEMCHECK_TEST_ORCH_TIMEOUT'] = self._saved

    def test_generous_default(self) -> None:
        ## Floor well above the old tight 45s cap that timed out under ovh load.
        self.assertGreaterEqual(orch_exec_timeout(), 90)

    def test_env_override(self) -> None:
        os.environ['SYSTEMCHECK_TEST_ORCH_TIMEOUT'] = '240'
        self.assertEqual(orch_exec_timeout(), 240)

    def test_malformed_env_falls_back(self) -> None:
        ## A malformed override must fall back to the EXACT default, not merely clear a floor: a
        ## wrong fallback (e.g. 100 when the default is 120) would slip past a lower-bound assert.
        os.environ.pop('SYSTEMCHECK_TEST_ORCH_TIMEOUT', None)
        default = orch_exec_timeout()
        for bad in ('bogus', '0', '-5', '', chr(0xb2)):  ## chr(0xb2) superscript two: isdigit() True, int() raises
            with self.subTest(value=bad):
                os.environ['SYSTEMCHECK_TEST_ORCH_TIMEOUT'] = bad
                self.assertEqual(orch_exec_timeout(), default)


if __name__ == '__main__':
    unittest.main()
