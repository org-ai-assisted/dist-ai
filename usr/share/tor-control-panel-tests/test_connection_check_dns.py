#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test: the basic-mode connection check must always restore clearnet
DNS it temporarily enabled, even if the test raises partway through.

InternetConnectionChecker.run() runs anon-dns-add, then launches the network
test, then anon-dns-remove -- originally with no try/finally, so any exception
between add and remove left temporary clearnet DNS enabled on the Gateway. The
remove now lives in a finally, and a nonzero remove return code is surfaced as
connectionAbsent instead of being ignored.

Drives the REAL run(): resolv.conf is forced to look like no clearnet nameserver
is set (so the add/remove path runs), the privileged sync layer is recorded, and
the async network-test launch is made to raise. anon-dns-remove must still run.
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

        def rec_sync(task_name: str) -> subprocess.CompletedProcess:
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

    def test_remove_failure_reported_as_connection_absent(self):
        emitted: list = []

        def sync_remove_fails(task_name: str) -> subprocess.CompletedProcess:
            if task_name == 'anon-dns-remove':
                return _fail(task_name)
            return _ok(task_name)

        checker = tcp_basic_mode.InternetConnectionChecker()
        checker.connectionPresent.connect(
            lambda: emitted.append(('present', None))
        )
        checker.connectionAbsent.connect(
            lambda msg: emitted.append(('absent', msg))
        )
        saved_conf = tcp_basic_mode.tor_conf_info
        ## run() reads the module-global tor_conf_info (proxy_type None -> the
        ## proxy branch is skipped and the network-test stub needs no payload).
        tcp_basic_mode.tor_conf_info = copy.deepcopy(
            tcpl.tcpl_blank_tor_conf_info
        )
        try:
            with mock.patch.object(tcp_basic_mode,
                                   'tcpl_run_privileged_task_sync',
                                   sync_remove_fails), \
                 mock.patch.object(tcp_basic_mode,
                                   'tcpl_run_privileged_task_async',
                                   lambda name: _NetTestProc()), \
                 mock.patch.object(Path, 'read_text', return_value=''):
                ## A working test with a failed DNS restore must NOT read as a
                ## healthy connection; the user has to learn DNS stayed enabled.
                checker.run()
        finally:
            tcp_basic_mode.tor_conf_info = saved_conf

        self.assertEqual(emitted, [('absent', 'dns remove failed')])

    def test_remove_failure_with_no_output_still_reported(self):
        ## A nonzero anon-dns-remove with EMPTY stdout/stderr (signal kill,
        ## silent failure) must still be reported, keyed off the return code --
        ## not swallowed because the message happened to be empty.
        emitted: list = []

        def sync_remove_fails_silent(
            task_name: str,
        ) -> subprocess.CompletedProcess:
            if task_name == 'anon-dns-remove':
                return subprocess.CompletedProcess(
                    args=[task_name], returncode=1, stdout='', stderr=''
                )
            return _ok(task_name)

        checker = tcp_basic_mode.InternetConnectionChecker()
        checker.connectionPresent.connect(
            lambda: emitted.append(('present', None))
        )
        checker.connectionAbsent.connect(
            lambda msg: emitted.append(('absent', msg))
        )
        saved_conf = tcp_basic_mode.tor_conf_info
        tcp_basic_mode.tor_conf_info = copy.deepcopy(
            tcpl.tcpl_blank_tor_conf_info
        )
        try:
            with mock.patch.object(tcp_basic_mode,
                                   'tcpl_run_privileged_task_sync',
                                   sync_remove_fails_silent), \
                 mock.patch.object(tcp_basic_mode,
                                   'tcpl_run_privileged_task_async',
                                   lambda name: _NetTestProc()), \
                 mock.patch.object(Path, 'read_text', return_value=''):
                checker.run()
        finally:
            tcp_basic_mode.tor_conf_info = saved_conf

        ## connectionAbsent, with a non-empty fallback message -- never present.
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0][0], 'absent')
        self.assertNotEqual(emitted[0][1], '')


if __name__ == '__main__':
    main()
