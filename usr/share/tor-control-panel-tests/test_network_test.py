#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests: tcp-network-test reports a failed connection on stderr, the only
stream the GUI shows, and accepts only the reply of the real server. Runs the REAL
script, with a stub as network client or with curl and a proxy on localhost.
"""

import base64
import os
import shlex
import shutil
import socketserver
import subprocess
import tempfile
import threading
from pathlib import Path
from unittest import TestCase, main

import tcp_testlib

_SCRIPT = Path(
    os.environ.get('TCP_REPO', '').strip() or '/',
    'usr/libexec/tor-control-panel/tcp-network-test',
)

tcp_testlib.require_app()

_REPLY = b'HTTP/1.0 200 OK\r\n\r\nNetworkManager is online\n'


class _ProxyServer(socketserver.TCPServer):
    """A proxy on a free localhost port."""

    def __init__(self, handler: type) -> None:
        super().__init__(('127.0.0.1', 0), handler)
        self.logins: list = []


class _HttpProxy(socketserver.StreamRequestHandler):
    """Records the login of one request, as 'user:password'."""

    server: _ProxyServer

    def handle(self):
        login = None
        while (line := self.rfile.readline().strip()):
            name, _, value = line.partition(b': ')
            if name.lower() == b'proxy-authorization':
                login = base64.b64decode(value.split()[1]).decode()
        self.server.logins.append(login)
        self.wfile.write(_REPLY)


class _Socks5Proxy(socketserver.StreamRequestHandler):
    """Records the login of one request, as (user, password)."""

    server: _ProxyServer

    def _field(self) -> bytes:
        return self.rfile.read(self.rfile.read(1)[0])

    def handle(self):
        self.rfile.read(1)
        login = None
        if 2 in self._field():
            self.wfile.write(b'\x05\x02')
            self.rfile.read(1)
            login = (self._field().decode(), self._field().decode())
            self.wfile.write(b'\x01\x00')
        else:
            self.wfile.write(b'\x05\x00')
        self.server.logins.append(login)
        self.rfile.read(4)
        self._field()
        self.rfile.read(2)
        self.wfile.write(b'\x05\x00\x00\x01' + bytes(6))
        while self.rfile.readline().strip():
            pass
        self.wfile.write(_REPLY)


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

    def _run_curl(self, handler, proxy_type: str, user: str, password: str) -> tuple:
        """Returns (result of the script, recorded logins, curl's arguments)."""
        with tempfile.TemporaryDirectory(prefix='tcp-test-') as tmp, \
             _ProxyServer(handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            curl = Path(tmp, 'curl.anondist-orig')
            real_curl = shutil.which('curl')
            assert real_curl is not None
            curl.write_text(
                f'#!/bin/bash\nprintf "%s\\n" "$@" > {shlex.quote(tmp)}/args\n'
                f'exec {shlex.quote(real_curl)} "$@"\n', encoding='utf-8')
            curl.chmod(0o755)
            config = (f'PROXY_TYPE={proxy_type}\nPROXY_HOST=127.0.0.1\n'
                      f'PROXY_PORT={server.server_address[1]}\n')
            if user:
                config += f'PROXY_USER={user}\n'
            if password:
                config += f'PROXY_PASS={password}\n'
            try:
                proc = subprocess.run(
                    ['/bin/bash', str(_SCRIPT)], input=config, capture_output=True,
                    text=True, timeout=30, check=False,
                    env={**os.environ, 'PATH': f"{tmp}:{os.environ['PATH']}"})
            finally:
                server.shutdown()
            return proc, server.logins, Path(tmp, 'args').read_text(encoding='utf-8')

    def test_login_reaches_the_proxy_unchanged(self):
        password = 'a:b@c/d%41"\\\' $x?&=+e'
        for handler, proxy_type, user, given_password, login in (
            (_Socks5Proxy, 'socks5', 'corp:alice', password, ('corp:alice', password)),
            (_Socks5Proxy, 'socks5', '', '', None),
            (_HttpProxy, 'http', 'al@ice', password, f'al@ice:{password}'),
            (_HttpProxy, 'http', 'alice ', 'secret ', 'alice :secret '),
            (_HttpProxy, 'http', 'alice', '', 'alice:'),
            (_HttpProxy, 'http', '', password, f':{password}'),
            (_HttpProxy, 'http', '', '', None),
        ):
            with self.subTest(proxy_type=proxy_type, user=user, password=given_password):
                proc, logins, args = self._run_curl(
                    handler, proxy_type, user, given_password)
                self.assertEqual((proc.returncode, proc.stderr), (0, ''))
                self.assertEqual(logins, [login])
                ## Every user can read the arguments of a process.
                self.assertNotIn('127.0.0.1', args)

    def test_control_character_does_not_bypass_the_proxy(self):
        ## curl ignores such a proxy and connects directly.
        for proxy_type in ('socks5', 'http'):
            for user, password in (
                    ('alice', 'sec\tret'), ('al\x01ice', 'secret'), ('alice', 'secret\t')):
                with self.subTest(proxy_type=proxy_type, user=user, password=password):
                    proc = self._run(
                        0, 'NetworkManager is online',
                        f'PROXY_TYPE={proxy_type}\nPROXY_HOST=127.0.0.1\nPROXY_PORT=9\n'
                        f'PROXY_USER={user}\nPROXY_PASS={password}\n')
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn('non-printable', proc.stderr)

    def test_http_user_with_a_colon_is_rejected(self):
        proc = self._run(
            0, 'NetworkManager is online',
            'PROXY_TYPE=http\nPROXY_HOST=127.0.0.1\nPROXY_PORT=9\nPROXY_USER=a:b\n')
        self.assertEqual(proc.returncode, 1)
        self.assertIn('contains a colon', proc.stderr)


if __name__ == '__main__':
    main()
