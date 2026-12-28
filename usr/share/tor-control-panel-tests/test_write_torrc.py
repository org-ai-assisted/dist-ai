#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Tests for tor_control_panel_lib.tcpl_write_torrc() and the parse<->write
round-trip. The panel builds the torrc text with tcpl_gen_torrc_contents() and
pushes it to tcpl_write_torrc(); the privileged helper is stubbed by
tcp_testlib.sandbox(), which runs the REAL validation gate (unicode-show +
tcp-validate-torrc) on the pushed text and, on success, lands it in the fake
torrc file -- reproducing the real tcp-write-torrc helper's effect without root.
"""

import copy
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tcp_testlib
from tor_control_panel import tor_control_panel_lib as tcpl

tcp_testlib.require_app()


def _blank():
    return copy.deepcopy(tcpl.tcpl_blank_tor_conf_info)


class _RecordingWriteProc:
    """Records how tcpl_write_torrc pushes the payload to the helper.

    The bounded write sends the torrc via communicate(input=...), so the single
    timeout covers the whole exchange; a pre-fix client did a separate blocking
    stdin write first (self.stdin) and called communicate() with no input.
    """

    returncode = 0

    def __init__(self) -> None:
        import io
        self.stdin = io.StringIO()
        self.input_arg = None
        self.terminated = False

    def communicate(self, input=None, timeout=None):
        # pylint: disable=redefined-builtin
        del timeout
        self.input_arg = input
        return ('', '')

    def wait(self, timeout=None):
        del timeout
        return 0

    def terminate(self) -> None:
        self.terminated = True


class TestWriteTorrc(unittest.TestCase):
    def test_timeout_of_a_root_helper_is_reported(self):
        ## pkexec runs as root, so the user may not signal it.
        proc = mock.Mock()
        proc.communicate.side_effect = subprocess.TimeoutExpired('pkexec', 15)
        proc.terminate.side_effect = PermissionError
        with mock.patch.object(tcpl, 'tcpl_run_privileged_task_async',
                               return_value=proc), \
             self.assertRaisesRegex(RuntimeError, 'timed out'):
            tcpl.tcpl_write_torrc('DisableNetwork 0\n')

    def test_write_lands_in_torrc_file(self):
        info = _blank()
        info.network_enabled = True
        with tcp_testlib.sandbox() as torrc_file:
            tcpl.tcpl_write_torrc(tcpl.tcpl_gen_torrc_contents(info))
            written = torrc_file.read_text(encoding='utf-8')
        self.assertIn('DisableNetwork 0', written)
        self.assertIn('UseBridges 0', written)
        self.assertIn('tor-control-panel', written)

    def test_disabled_network_written(self):
        info = _blank()
        info.network_enabled = False
        with tcp_testlib.sandbox() as torrc_file:
            tcpl.tcpl_write_torrc(tcpl.tcpl_gen_torrc_contents(info))
            written = torrc_file.read_text(encoding='utf-8')
        self.assertIn('DisableNetwork 1', written)

    def test_socks5_proxy_round_trip(self):
        info = _blank()
        info.network_enabled = True
        info.proxy_type = 'SOCKS5'
        info.proxy_host = '10.0.0.9'
        info.proxy_port = 1080
        info.proxy_username = 'alice'
        info.proxy_password = 'wonderland'
        with tcp_testlib.sandbox():
            tcpl.tcpl_write_torrc(tcpl.tcpl_gen_torrc_contents(info))
            reparsed = tcpl.tcpl_parse_torrc()
        self.assertIsInstance(reparsed, tcpl.TcplTorConfInfo)
        self.assertEqual(reparsed.proxy_type, 'SOCKS5')
        self.assertEqual(reparsed.proxy_host, '10.0.0.9')
        self.assertEqual(reparsed.proxy_username, 'alice')
        self.assertEqual(reparsed.proxy_password, 'wonderland')

    def test_obfs4_bridge_round_trip(self):
        info = _blank()
        info.network_enabled = True
        info.bridge_type_set = {'obfs4'}
        info.bridge_line_list = [
            'Bridge obfs4 10.0.0.1:443 ABCDEF cert=x iat-mode=0'
        ]
        with tcp_testlib.sandbox():
            tcpl.tcpl_write_torrc(tcpl.tcpl_gen_torrc_contents(info))
            written = tcpl.tcpl_torrc_file.read_text(encoding='utf-8')
            reparsed = tcpl.tcpl_parse_torrc()
        self.assertIn('ClientTransportPlugin obfs4', written)
        self.assertIn('Bridge obfs4 10.0.0.1:443', written)
        self.assertIsInstance(reparsed, tcpl.TcplTorConfInfo)
        self.assertIn('obfs4', reparsed.bridge_type_set)

    def test_http_proxy_auth_round_trip(self):
        info = _blank()
        info.network_enabled = True
        info.proxy_type = 'HTTP / HTTPS'
        info.proxy_host = '10.0.0.8'
        info.proxy_port = 8080
        info.proxy_username = 'bob'
        info.proxy_password = 'hunter2'
        with tcp_testlib.sandbox():
            tcpl.tcpl_write_torrc(tcpl.tcpl_gen_torrc_contents(info))
            reparsed = tcpl.tcpl_parse_torrc()
        self.assertIsInstance(reparsed, tcpl.TcplTorConfInfo)
        self.assertEqual(reparsed.proxy_type, 'HTTP / HTTPS')
        self.assertEqual(reparsed.proxy_username, 'bob')
        self.assertEqual(reparsed.proxy_password, 'hunter2')

    def test_socks5_proxy_credentials_with_space_round_trip(self):
        ## A Socks5 username/password containing a space must survive a write ->
        ## reload cycle. Tor's Socks5ProxyUsername / Socks5ProxyPassword take the
        ## rest of the line as the value, and tcpl_parse_torrc joins the tokens
        ## (' '.join(...)) to match, so the spaced credential reads back exactly.
        ## This is the correct resolution of the former blank-on-reload bug
        ## (org-ai-assisted/tor-control-panel#6): accept the valid value instead
        ## of the old reader dropping it.
        info = _blank()
        info.network_enabled = True
        info.proxy_type = 'SOCKS5'
        info.proxy_host = '10.0.0.9'
        info.proxy_port = 1080
        info.proxy_username = 'alice smith'
        info.proxy_password = 'open sesame'
        with tcp_testlib.sandbox():
            tcpl.tcpl_write_torrc(tcpl.tcpl_gen_torrc_contents(info))
            reparsed = tcpl.tcpl_parse_torrc()
        self.assertIsInstance(reparsed, tcpl.TcplTorConfInfo)
        self.assertEqual(reparsed.proxy_username, 'alice smith')
        self.assertEqual(reparsed.proxy_password, 'open sesame')


    def test_write_pushes_payload_via_bounded_communicate(self):
        ## Regression: the 15s deadline must cover the stdin write. The client
        ## must hand the torrc to communicate(input=...), not pre-write stdin
        ## and then communicate() (where a non-reading helper could hang the
        ## write unbounded). Drives the REAL tcpl_write_torrc.
        proc = _RecordingWriteProc()
        contents = 'DisableNetwork 0\n'
        saved_async = tcpl.tcpl_run_privileged_task_async
        tcpl.tcpl_run_privileged_task_async = lambda name: proc
        try:
            tcpl.tcpl_write_torrc(contents)
        finally:
            tcpl.tcpl_run_privileged_task_async = saved_async
        self.assertEqual(proc.input_arg, contents)
        ## Nothing is pre-written to stdin on the bounded path.
        self.assertEqual(proc.stdin.getvalue(), '')
        self.assertTrue(proc.terminated)


class TestHelper(unittest.TestCase):
    """Runs the REAL tcp-write-torrc, with only its two absolute paths redirected."""

    def test_result_is_readable_despite_a_strict_umask(self):
        self._check_modes()

    def test_leftover_file_does_not_pass_on_its_mode(self):
        for mode in (0o600, 0o666):
            with self.subTest(oct(mode)):
                self._check_modes(leftover_mode=mode)

    def _check_modes(self, leftover_mode=None):
        ## privileged in production, so the GUI and Tor are other users.
        script = tcp_testlib.libexec_cli('tcp-write-torrc').read_text(
            encoding='utf-8')
        validator = '/usr/libexec/tor-control-panel/tcp-validate-torrc'
        with tempfile.TemporaryDirectory() as tmp:
            torrc_d = Path(tmp, 'torrc.d')
            for old, new in (
                ('/usr/local/etc/torrc.d', str(torrc_d)),
                (validator, str(tcp_testlib.libexec_cli('tcp-validate-torrc'))),
            ):
                self.assertEqual(script.count(old), 1)
                script = script.replace(old, new)
            copy_path = Path(tmp, 'tcp-write-torrc')
            copy_path.write_text(script, encoding='utf-8')
            ## The lock helper executes it again.
            copy_path.chmod(0o755)
            torrc = torrc_d / '40_tor_control_panel.conf'
            if leftover_mode is not None:
                torrc_d.mkdir()
                torrc_d.chmod(0o755)
                leftover = Path(f'{torrc}.tcp-tmp')
                leftover.touch()
                leftover.chmod(leftover_mode)
            result = subprocess.run(
                [str(copy_path)], input=tcp_testlib.DEFAULT_TORRC,
                env={**tcp_testlib.package_env(), 'XDG_RUNTIME_DIR': tmp},
                capture_output=True, text=True, check=False, umask=0o077)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(os.listdir(torrc_d), [torrc.name])
            self.assertEqual(torrc_d.stat().st_mode & 0o777, 0o755)
            self.assertEqual(torrc.stat().st_mode & 0o777, 0o644)


if __name__ == '__main__':
    unittest.main()
