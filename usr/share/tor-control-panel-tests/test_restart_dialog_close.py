#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test: Escape and closing the window of the Restart Tor dialog must stop
the restart thread. Qt aborts the process when a running QThread is destroyed.

Drives the REAL dialog with a real worker thread and a stubbed restart.
"""

import os
import subprocess
import time
from unittest import TestCase, main, mock

import tcp_testlib
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QDialog
from tor_control_panel import restart_tor_gui
from tor_control_panel import tor_control_panel_privlib as tcp_priv

tcp_testlib.require_app()


def _restart(returncode: int):
    def run(task_name: str, timeout=None) -> subprocess.CompletedProcess:
        del timeout
        ## Long enough that the dialog is closed while the restart is running.
        time.sleep(0.3)
        return subprocess.CompletedProcess([task_name], returncode, '', 'boom')

    return run


class TestRestartDialogClose(TestCase):
    def _check(self, close_dialog, returncode: int = 0) -> None:
        late: list = []
        with mock.patch.object(tcp_priv, 'tcpl_run_privileged_task_sync',
                               _restart(returncode)), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: late.append('start_watch')), \
             mock.patch.object(restart_tor_gui, 'tcp_show_tor_restart_error',
                               lambda *args: late.append(args)):
            dialog = restart_tor_gui.RestartTorDialog()
            thread = dialog.tor_restarter_thread
            try:
                dialog.show()
                self.assertTrue(thread.isRunning())
                close_dialog(dialog)
                self.assertFalse(dialog.isVisible())
                self.assertTrue(thread.isFinished())
                self.assertEqual(dialog.result(), QDialog.DialogCode.Rejected)
                ## Deliver what the restart thread queued before it ended.
                tcp_testlib.APP.processEvents()
                self.assertEqual(late, [])
            finally:
                ## Without this, a failing assertion would abort the whole suite.
                thread.quit()
                thread.wait()
                ## A leftover signal would run in the next test.
                tcp_testlib.APP.processEvents()

    def test_escape(self):
        self._check(lambda dialog: QTest.keyClick(dialog, Qt.Key.Key_Escape))

    def test_window_close(self):
        self._check(lambda dialog: dialog.close())

    def test_failed_restart_is_silent_after_close(self):
        self._check(lambda dialog: dialog.close(), returncode=1)

    def test_crash_message_is_shown_only_once(self):
        with mock.patch.object(tcp_priv, 'tcpl_run_privileged_task_sync',
                               _restart(0)), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = restart_tor_gui.RestartTorDialog()
            monitor = dialog.tor_monitor
            controller = monitor.tor_controller = mock.Mock()
            watched = []
            with mock.patch.object(restart_tor_gui, 'tcp_show_message_box') as box:
                ## Tor must no longer be watched while the box is open.
                ## Checked below: an assertion that fails in a slot aborts the process.
                box.side_effect = lambda *args: \
                    watched.append(monitor.tor_controller)
                monitor.torActiveChanged.emit(False)
            self.assertEqual(watched, [None])
            box.assert_called_once()
            controller.close.assert_called_once()
            tcp_testlib.APP.processEvents()

    def test_late_connection_keeps_the_dialog_open(self):
        with mock.patch.object(tcp_priv, 'tcpl_run_privileged_task_sync',
                               _restart(0)), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = restart_tor_gui.RestartTorDialog()
            try:
                dialog.tor_monitor.torControllerConnectFailed.emit()
                self.assertTrue(dialog.terminate_timer.isActive())
                dialog.tor_monitor.torBootstrapChanged.emit(10, 'conn', 'x')
                self.assertFalse(dialog.terminate_timer.isActive())
                dialog.tor_monitor.torBootstrapChanged.emit(100, 'done', 'x')
                self.assertTrue(dialog.terminate_timer.isActive())
            finally:
                dialog.reject()
                tcp_testlib.APP.processEvents()

    def test_exits_cleanly_without_a_display(self):
        with mock.patch.dict(os.environ, clear=True), \
             mock.patch.object(restart_tor_gui.os, 'geteuid',
                               return_value=1000), \
             mock.patch.object(restart_tor_gui, 'QApplication',
                               side_effect=AssertionError('no display')), \
             self.assertRaises(SystemExit) as caught:
            restart_tor_gui.main()
        self.assertEqual(caught.exception.code, 0)


if __name__ == '__main__':
    main()
