#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests: tcp-network-test reports a failed connection on stderr, the only
stream the GUI shows, and accepts only the reply of the real server. Runs the REAL script; only the network client is stubbed.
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
    def _run(self, curl_rc: int, reply: str = '', config: str = '') -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory(prefix='tcp-test-') as tmp:
            curl = Path(tmp, 'curl.anondist-orig')
            curl.write_text(
                f"#!/bin/bash\nprintf '%s' '{reply}'\nexit {curl_rc}\n", encoding='utf-8')
            curl.chmod(0o755)
            return subprocess.run(
                ['/bin/bash', str(_SCRIPT)],
                input=config, capture_output=True, text=True, timeout=30, check=False,
                env={**os.environ, 'PATH': f"{tmp}:{os.environ['PATH']}"},
            )

    def test_failure_is_reported_on_stderr(self):
        proc = self._run(7)
        self.assertEqual(proc.returncode, 1)
        self.assertIn('Could not contact', proc.stderr)
        self.assertEqual(proc.stdout, '')

    def test_success_is_silent(self):
        proc = self._run(0, 'NetworkManager is online')
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, '', ''))

    def test_other_reply_is_a_failure(self):
        ## curl does not follow a redirect to a login page: status 0, no body.
        for reply in ('', '<html>Please log in</html>'):
            with self.subTest(reply):
                proc = self._run(0, reply)
                self.assertEqual(proc.returncode, 1)
                self.assertIn('Unexpected reply', proc.stderr)

    def test_proxy_host_cannot_change_the_url(self):
        for host in ('user@127.0.0.1', '127.0.0.1:22#', 'a/b', '[::1]@x', 'a?b'):
            with self.subTest(host):
                proc = self._run(
                    0, 'NetworkManager is online',
                    f'PROXY_TYPE=http\nPROXY_HOST={host}\nPROXY_PORT=9\n')
                self.assertEqual(proc.returncode, 1)
                self.assertIn('Invalid proxy host', proc.stderr)

    def test_proxy_hosts_from_the_gui_are_accepted(self):
        for host in ('127.0.0.1', 'proxy.example.org', '[2001:db8::1]'):
            with self.subTest(host):
                proc = self._run(
                    0, 'NetworkManager is online',
                    f'PROXY_TYPE=http\nPROXY_HOST={host}\nPROXY_PORT=9\n')
                self.assertEqual((proc.returncode, proc.stderr), (0, ''))


if __name__ == '__main__':
    main()
