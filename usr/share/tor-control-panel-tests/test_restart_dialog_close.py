#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test: Escape and closing the window of the Restart Tor dialog must stop
the restart thread. Qt aborts the process when a running QThread is destroyed.

Drives the REAL dialog with a real worker thread and a stubbed restart.
"""

import subprocess
from unittest import TestCase, main, mock

import tcp_testlib
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from tor_control_panel import restart_tor_gui
from tor_control_panel import tor_control_panel_privlib as tcp_priv

tcp_testlib.require_app()


def _restart_ok(task_name: str, timeout=None) -> subprocess.CompletedProcess:
    del timeout
    return subprocess.CompletedProcess([task_name], 0, '', '')


class TestRestartDialogClose(TestCase):
    def _check(self, close_dialog) -> None:
        with mock.patch.object(tcp_priv, 'tcpl_run_privileged_task_sync',
                               _restart_ok), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = restart_tor_gui.RestartTorDialog()
            thread = dialog.tor_restarter_thread
            try:
                dialog.show()
                self.assertTrue(thread.isRunning())
                close_dialog(dialog)
                self.assertFalse(dialog.isVisible())
                self.assertTrue(thread.isFinished())
            finally:
                ## Without this, a failing assertion would abort the whole suite.
                thread.quit()
                thread.wait()

    def test_escape(self):
        self._check(lambda dialog: QTest.keyClick(dialog, Qt.Key.Key_Escape))

    def test_window_close(self):
        self._check(lambda dialog: dialog.close())


if __name__ == '__main__':
    main()
