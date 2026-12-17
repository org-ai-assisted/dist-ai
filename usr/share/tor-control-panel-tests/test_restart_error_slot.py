#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test: TcpTorRestarter.torStartFailed is a one-argument signal
(pyqtSignal(str)), but tcp_show_tor_restart_error(parent, error_str) needs two
positional args. The basic-mode disable path and the expert-mode restart path
must bind the parent with functools.partial so the emitted log reaches
error_str; wiring the bare two-arg function to the one-arg signal raised a
TypeError and the restart-failure dialog never appeared.

Drives the REAL connection code: patch tcp_show_tor_restart_error to a variadic
recorder, construct / arm the real dialogs, emit the real signal, and assert the
recorder received exactly (parent, emitted_log). The recorder takes *args so the
arity bug surfaces as a clean value mismatch -- on the pre-fix wiring it receives
only (emitted_log,) -- rather than a TypeError, which PyQt6 turns into a process
abort that would take the whole suite down instead of failing one test.
"""

import unittest
from unittest import mock

import tcp_testlib
from tor_control_panel import tor_control_panel_privlib as tcp_priv
from tor_control_panel import tcp_basic_mode
from tor_control_panel import tcp_expert_mode

tcp_testlib.require_app()


class TestRestartErrorSlot(unittest.TestCase):
    def test_basic_disable_restart_error_gets_parent_and_message(self):
        recorded: list = []
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(
                 tcp_basic_mode, 'tcp_show_tor_restart_error',
                 lambda *args: recorded.append(args)):
            dialog = tcp_basic_mode.BasicModeDialog()
            dialog.disable_tor_restarter.torStartFailed.emit('boom-basic')
        self.assertEqual(recorded, [(dialog, 'boom-basic')])

    def test_expert_restart_error_gets_parent_and_message(self):
        recorded: list = []
        ## Do not spin up a real worker thread; the bug is in the signal/slot
        ## wiring built inside restart_tor(), not in the thread.
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None), \
             mock.patch.object(tcp_expert_mode, 'tcp_create_thread_for_object',
                               lambda obj: None), \
             mock.patch.object(
                 tcp_expert_mode, 'tcp_show_tor_restart_error',
                 lambda *args: recorded.append(args)):
            dialog = tcp_expert_mode.ExpertModeDialog()
            dialog.restart_tor()
            dialog.tor_restarter.torStartFailed.emit('boom-expert')
        self.assertEqual(recorded, [(dialog, 'boom-expert')])


if __name__ == '__main__':
    unittest.main()
