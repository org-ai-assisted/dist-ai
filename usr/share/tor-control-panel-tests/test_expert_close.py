#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test: closing expert mode during a Tor restart waits for the restart
thread, so it is not still running when the application exits.
"""

import subprocess
import time
from unittest import TestCase, main, mock

import tcp_testlib
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from tor_control_panel import tor_control_panel_privlib as tcp_priv
from tor_control_panel.tcp_expert_mode import ExpertModeDialog

tcp_testlib.require_app()


def _slow_restart(task_name, timeout=None):
    del timeout
    time.sleep(0.3)
    return subprocess.CompletedProcess([task_name], 0, '', '')


class TestExpertClose(TestCase):
    def _check(self, close_dialog):
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(tcp_priv, 'tcpl_run_privileged_task_sync',
                               _slow_restart), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = ExpertModeDialog()
            dialog.show()
            dialog.restart_tor()
            thread = dialog.tor_restarter_thread
            try:
                self.assertTrue(thread.isRunning())
                close_dialog(dialog)
                self.assertFalse(dialog.isVisible())
                self.assertTrue(thread.isFinished())
            finally:
                ## Without this, a failing assertion would abort the whole suite.
                thread.quit()
                thread.wait()
                tcp_testlib.APP.processEvents()

    def test_escape(self):
        self._check(lambda dialog: QTest.keyClick(dialog, Qt.Key.Key_Escape))

    def test_exit_button(self):
        self._check(lambda dialog: dialog.exit_button.click())

    def test_window_close(self):
        self._check(lambda dialog: dialog.close())


if __name__ == '__main__':
    main()
