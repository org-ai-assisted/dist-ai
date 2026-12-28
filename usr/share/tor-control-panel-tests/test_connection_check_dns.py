#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for the clearnet DNS handling of the basic-mode connection check.

InternetConnectionChecker.run() runs anon-dns-add, the network test, then
anon-dns-remove. The remove must run even if the test raises, is best-effort (its
failure does not change the connection result), and must not run at all when
/etc/resolv.conf already names a nameserver.

Drives the REAL run() with resolv.conf content and the privileged layer stubbed.
"""

import copy
import io
import subprocess
from pathlib import Path
from unittest import TestCase, main, mock

import tcp_testlib
from tor_control_panel import tor_control_panel_lib as tcpl
from tor_control_panel import tcp_basic_mode

tcp_testlib.require_app()


def _ok(task_name: str) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=[task_name], returncode=0, stdout='', stderr=''
    )


def _fail(task_name: str) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=[task_name], returncode=1, stdout='', stderr='dns remove failed'
    )


class _NetTestProc:
    """Stand-in for the async tcp-network-test process (reports success)."""

    returncode = 0

    def __init__(self) -> None:
        self.stdin = io.StringIO()

    def communicate(self, input=None, timeout=None):
        # pylint: disable=redefined-builtin
        del input, timeout
        return ('', '')

    def wait(self, timeout=None):
        del timeout
        return 0


class TestConnectionCheckDns(TestCase):
    def test_dns_restored_when_network_test_launch_raises(self):
        calls: list = []

        def rec_sync(task_name: str, timeout=None) -> subprocess.CompletedProcess:
            del timeout
            calls.append(task_name)
            return _ok(task_name)

        def raising_async(task_name: str):
            raise RuntimeError('network test launch failed')

        checker = tcp_basic_mode.InternetConnectionChecker()
        with mock.patch.object(tcp_basic_mode, 'tcpl_run_privileged_task_sync',
                               rec_sync), \
             mock.patch.object(tcp_basic_mode,
                               'tcpl_run_privileged_task_async',
                               raising_async), \
             mock.patch.object(Path, 'read_text', return_value=''):
            with self.assertRaises(RuntimeError):
                checker.run()

        self.assertIn('anon-dns-add', calls)
        ## The whole point: remove ran despite the launch exception.
        self.assertIn('anon-dns-remove', calls)

    def _run_check(self, resolv_conf: str, remove_result=_ok) -> tuple:
        """Run a check whose network test succeeds; return (calls, emitted)."""
        calls: list = []
        emitted: list = []

        def rec_sync(task_name: str, timeout=None):
            del timeout
            calls.append(task_name)
            if task_name == 'anon-dns-remove':
                return remove_result(task_name)
            return _ok(task_name)

        checker = tcp_basic_mode.InternetConnectionChecker()
        checker.connectionPresent.connect(lambda: emitted.append('present'))
        checker.connectionAbsent.connect(lambda msg: emitted.append(msg))
        ## run() reads the module-global tor_conf_info (no proxy configured).
        with mock.patch.object(tcp_basic_mode, 'tor_conf_info',
                               copy.deepcopy(tcpl.tcpl_blank_tor_conf_info)), \
             mock.patch.object(tcp_basic_mode, 'tcpl_run_privileged_task_sync',
                               rec_sync), \
             mock.patch.object(tcp_basic_mode, 'tcpl_run_privileged_task_async',
                               lambda name: _NetTestProc()), \
             mock.patch.object(Path, 'read_text', return_value=resolv_conf):
            checker.run()
        return calls, emitted

    def test_remove_failure_is_best_effort(self):
        calls, emitted = self._run_check('', remove_result=_fail)
        self.assertEqual(calls, ['anon-dns-add', 'anon-dns-remove'])
        self.assertEqual(emitted, ['present'])

    def test_existing_nameserver_is_left_alone(self):
        for resolv_conf in (
            'nameserver 10.0.0.1\n',
            '## comment\nnameserver 10.0.0.1\n',
            'search example\n\nnameserver\t10.0.0.1',
        ):
            with self.subTest(resolv_conf=resolv_conf):
                calls, emitted = self._run_check(resolv_conf)
                self.assertEqual(calls, [])
                self.assertEqual(emitted, ['present'])

    def test_ignored_nameserver_does_not_count(self):
        ## glibc skips these lines too.
        for resolv_conf in (
            '#nameserver 10.0.0.1\n',
            '  nameserver 10.0.0.1\n',
            'nameserver #10.0.0.1\n',
            'nameserver\n10.0.0.1\n',
        ):
            with self.subTest(resolv_conf=resolv_conf):
                calls, _ = self._run_check(resolv_conf)
                self.assertEqual(calls, ['anon-dns-add', 'anon-dns-remove'])


if __name__ == '__main__':
    main()
