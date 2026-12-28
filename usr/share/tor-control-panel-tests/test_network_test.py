#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test: tcp-network-test reports a failed connection on stderr, the only
stream the GUI shows. Runs the REAL script; only the network client is stubbed.
"""

import os
import subprocess
import tempfile
from pathlib import Path
from unittest import TestCase, main

import tcp_testlib

_SCRIPT = Path(
    os.environ.get('TCP_REPO', '').strip() or '/',
    'usr/libexec/tor-control-panel/tcp-network-test',
)

tcp_testlib.require_app()


class TestNetworkTest(TestCase):
    def _run(self, curl_rc: int) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory(prefix='tcp-test-') as tmp:
            curl = Path(tmp, 'curl.anondist-orig')
            curl.write_text(f'#!/bin/bash\nexit {curl_rc}\n', encoding='utf-8')
            curl.chmod(0o755)
            return subprocess.run(
                ['/bin/bash', str(_SCRIPT)],
                input='', capture_output=True, text=True, timeout=30, check=False,
                env={**os.environ, 'PATH': f"{tmp}:{os.environ['PATH']}"},
            )

    def test_failure_is_reported_on_stderr(self):
        proc = self._run(7)
        self.assertEqual(proc.returncode, 1)
        self.assertIn('Could not contact', proc.stderr)
        self.assertEqual(proc.stdout, '')

    def test_success_is_silent(self):
        proc = self._run(0)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, '', ''))


if __name__ == '__main__':
    main()
