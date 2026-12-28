#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Tests for tor_control_panel_privlib.TcpTorMonitor.emit_bootstrap_event_maybe().

This parses untrusted 'status/bootstrap-phase' data from the Tor control port,
so it must reject malformed / out-of-range / oversized fields and only emit a
torBootstrapChanged signal for well-formed input. Driven directly (no control
socket, no live Tor) by feeding argument dicts and recording the signal.

Also covers the initial status: the GETINFO reply parser, and that the event
listener is registered before that query so no event is lost in between.
"""

import unittest
from unittest import mock

import tcp_testlib
from tor_control_panel import tor_control_panel_lib as tcpl
from tor_control_panel import tor_control_panel_privlib as tcp_priv
from tor_control_panel.tor_control_panel_privlib import TcpTorMonitor

tcp_testlib.require_app()


class TestEmitBootstrapEventMaybe(unittest.TestCase):
    def setUp(self):
        self.monitor = TcpTorMonitor()
        self.events: list[tuple[int, str, str]] = []
        self.monitor.torBootstrapChanged.connect(
            lambda pct, tag, summary: self.events.append((pct, tag, summary))
        )

    def _feed(self, args):
        self.monitor.emit_bootstrap_event_maybe(args)

    def test_valid_event_is_emitted(self):
        self._feed({'PROGRESS': '50', 'TAG': 'conn', 'SUMMARY': 'Connecting'})
        self.assertEqual(self.events, [(50, 'conn', 'Connecting')])

    def test_missing_progress_suppressed(self):
        self._feed({'TAG': 'conn', 'SUMMARY': 'x'})
        self.assertEqual(self.events, [])

    def test_missing_tag_suppressed(self):
        self._feed({'PROGRESS': '50', 'SUMMARY': 'x'})
        self.assertEqual(self.events, [])

    def test_non_numeric_progress_suppressed(self):
        self._feed({'PROGRESS': 'abc', 'TAG': 't', 'SUMMARY': 's'})
        self.assertEqual(self.events, [])

    def test_out_of_range_progress_suppressed(self):
        self._feed({'PROGRESS': '150', 'TAG': 't', 'SUMMARY': 's'})
        self.assertEqual(self.events, [])

    def test_overlong_progress_field_suppressed(self):
        ## len(PROGRESS) > 3 is rejected before the int() parse.
        self._feed({'PROGRESS': '0050', 'TAG': 't', 'SUMMARY': 's'})
        self.assertEqual(self.events, [])

    def test_overlong_tag_suppressed(self):
        self._feed({'PROGRESS': '50', 'TAG': 'x' * 101, 'SUMMARY': 's'})
        self.assertEqual(self.events, [])

    def test_overlong_summary_suppressed(self):
        self._feed({'PROGRESS': '50', 'TAG': 't', 'SUMMARY': 'x' * 2049})
        self.assertEqual(self.events, [])

    def test_boundary_progress_zero_and_hundred(self):
        self._feed({'PROGRESS': '0', 'TAG': 'a', 'SUMMARY': 's'})
        self._feed({'PROGRESS': '100', 'TAG': 'b', 'SUMMARY': 's'})
        self.assertEqual([e[0] for e in self.events], [0, 100])


class _FakeController:
    """Control connection that delivers 'done' right after the status query."""

    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.listener = None

    def authenticate(self, _path: str) -> None:
        return None

    def add_event_listener(self, listener, _event_type) -> None:
        self.listener = listener

    def get_info(self, _key: str) -> str:
        if self.listener is not None:
            self.listener(mock.Mock(
                action='BOOTSTRAP',
                arguments={'PROGRESS': '100', 'TAG': 'done', 'SUMMARY': 'Done'},
            ))
        return self.reply

    def is_alive(self) -> bool:
        return True

    def close(self) -> None:
        return None


class TestInitialBootstrapStatus(unittest.TestCase):
    def test_quoted_summary_is_one_field(self):
        reply = (
            'NOTICE BOOTSTRAP PROGRESS=10 TAG=conn_done '
            'SUMMARY="Connected to a relay, a=b"'
        )
        self.assertEqual(
            tcpl.tcpl_get_tor_bootstrap_info(_FakeController(reply)),
            {'PROGRESS': '10', 'TAG': 'conn_done',
             'SUMMARY': 'Connected to a relay, a=b'},
        )

    def test_status_during_connection_trouble(self):
        controller = mock.Mock()
        controller.get_info.return_value = (
            'WARN BOOTSTRAP PROGRESS=3 TAG=conn_proxy '
            'SUMMARY="Connecting to proxy" WARNING="Connection refused"')
        info = tcpl.tcpl_get_tor_bootstrap_info(controller)
        self.assertEqual(
            (info.get('PROGRESS'), info.get('TAG')), ('3', 'conn_proxy'))

    def test_malformed_reply_yields_no_info(self):
        for reply in ('', 'NOTICE', 'NOTICE BOOTSTRAP PROGRESS',
                      'NOTICE BOOTSTRAP SUMMARY="unterminated'):
            with self.subTest(reply=reply):
                self.assertEqual(
                    tcpl.tcpl_get_tor_bootstrap_info(_FakeController(reply)), {})

    def test_event_during_initial_query_is_not_lost(self):
        monitor = TcpTorMonitor()
        progress: list[int] = []
        monitor.torBootstrapChanged.connect(
            lambda pct, tag, summary: progress.append(pct))
        controller = _FakeController(
            'NOTICE BOOTSTRAP PROGRESS=95 TAG=circuit_create SUMMARY="x"')
        with mock.patch.object(tcp_priv.Controller, 'from_socket_file',
                               lambda path: controller):
            monitor.try_connect_to_tor()
        ## The older reply must not replace the event either.
        self.assertEqual(progress, [100])


if __name__ == '__main__':
    unittest.main()
