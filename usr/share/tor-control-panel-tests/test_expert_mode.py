#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for expert mode: errors are shown instead of raised (an exception
in a PyQt6 slot aborts the application), and the status is right after a restart.
"""

import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from unittest import TestCase, main, mock

import tcp_testlib
from tcp_testlib import tcpl
from tor_control_panel import tcp_expert_mode as expert
from tor_control_panel import tor_control_panel_privlib as tcp_priv

tcp_testlib.require_app()


class TestExpertMode(TestCase):
    def setUp(self):
        self.torrc = self.enterContext(tcp_testlib.sandbox())
        self.enterContext(tcp_testlib.no_modal())
        self.enterContext(mock.patch.object(
            tcp_priv.TcpTorMonitor, 'start_watch', lambda self: None))

    def test_missing_onion_circuits_is_reported(self):
        dialog = expert.ExpertModeDialog()
        with mock.patch.dict(os.environ, {'PATH': '/nonexistent'}), \
             mock.patch.object(expert, 'tcp_show_message_box') as box:
            dialog.show_onion_circuits()
        box.assert_called_once()

    def test_log_with_invalid_utf8_is_shown(self):
        dialog = expert.ExpertModeDialog()
        with tempfile.NamedTemporaryFile() as log:
            log.write(b'before \xff after\n')
            log.flush()
            with mock.patch.object(expert, 'tcpl_tor_log_path', Path(log.name)):
                dialog.load_logs()
        self.assertRegex(dialog.logs_text_edit.toPlainText(), 'before .* after')

    def test_torrc_with_invalid_utf8_is_reported(self):
        self.torrc.write_bytes(b'DisableNetwork 0\n# caf\xe9\n')
        self.assertIsInstance(tcpl.tcpl_parse_torrc(), str)
        expert.ExpertModeDialog()

    def test_stop_timeout_names_the_right_action(self):
        timeout = tcp_priv.subprocess.TimeoutExpired('stop', 15)
        with mock.patch.object(tcp_priv, 'tcpl_run_privileged_task_sync',
                               side_effect=timeout), \
             mock.patch.object(tcp_priv, 'tcp_show_message_box') as box:
            self.assertFalse(tcp_priv.tcp_stop_tor(None))
        self.assertNotIn('restart', box.call_args.args[2])

    def test_unreadable_torrc_directory_is_reported(self):
        with mock.patch.object(Path, 'stat', side_effect=PermissionError), \
             mock.patch.object(Path, 'read_text', side_effect=PermissionError):
            self.assertIsInstance(tcpl.tcpl_parse_torrc(), str)

    def test_restart_failure_after_cleanup_is_not_shown(self):
        dialog = expert.ExpertModeDialog()
        with mock.patch.object(expert, 'tcp_create_thread_for_object',
                               return_value=None), \
             mock.patch.object(tcp_priv, 'tcp_show_message_box') as box:
            dialog.restart_tor()
            dialog.tor_restarter.torStartFailed.emit('shown')
            box.assert_called_once()
            dialog.cleanup_app()
            dialog.tor_restarter.torStartFailed.emit('late')
            box.assert_called_once()

    def test_clearnet_dns_only_with_network(self):
        for enabled, lines in ((True, ['meek_lite 192.0.2.1:80']), (False, [])):
            with self.subTest(enabled):
                dialog = expert.ExpertModeDialog()

                def sync(dialog=dialog, enabled=enabled):
                    dialog.tor_conf_info.network_enabled = enabled
                    dialog.tor_conf_info.bridge_line_list = [
                        'Bridge meek_lite 192.0.2.1:80']
                    return True
                with mock.patch.object(
                        dialog, 'sync_config_ui_to_tor_conf_info', sync), \
                     mock.patch.object(dialog, 'sync_config_info'), \
                     mock.patch.object(dialog, 'restart_tor'), \
                     mock.patch.object(expert, 'tcpl_write_torrc'), \
                     mock.patch.object(expert, 'tcpl_adjust_etc_resolv_conf',
                                       return_value=None) as adjust:
                    dialog.accept_tor_config()
                adjust.assert_called_once_with(lines)


class TestMonitor(TestCase):
    """Drives the REAL monitor against a fake run directory and controller."""

    def setUp(self):
        self.enterContext(tcp_testlib.sandbox())
        self.enterContext(tcp_testlib.no_modal())
        run = Path(self.enterContext(tempfile.TemporaryDirectory()), 'tor')
        self.run_dir = run
        self.create_run_dir()
        self.controller = mock.Mock()
        self.controller.is_alive.return_value = True
        self.set_bootstrap(100, 'done')
        control = mock.Mock(**{'is_socket.return_value': True})
        for name, value in {
            'tcpl_tor_run_path': run,
            'tcpl_tor_run_path_str': str(run),
            'tcpl_tor_pid_path': run / 'tor.pid',
            'tcpl_tor_auth_path': run / 'control.authcookie',
            'tcpl_tor_control_path': control,
        }.items():
            self.enterContext(mock.patch.object(tcp_priv, name, value))
        self.enterContext(mock.patch.object(
            tcp_priv.Controller, 'from_socket_file',
            return_value=self.controller))
        self.dialog = expert.ExpertModeDialog()
        self.addCleanup(self.dialog.cleanup_app)

    def create_run_dir(self):
        self.run_dir.mkdir()
        (self.run_dir / 'tor.pid').touch()
        (self.run_dir / 'control.authcookie').touch()

    def wait_for_status(self, status):
        end = time.monotonic() + 5
        while time.monotonic() < end and self.dialog.tor_status != status:
            tcp_testlib.APP.processEvents()
            time.sleep(0.01)
        self.assertEqual(self.dialog.tor_status, status)

    def test_run_directory_disappears_and_returns(self):
        shutil.rmtree(self.run_dir)
        self.wait_for_status(tcpl.TcplTorStatus.STOPPED)
        self.create_run_dir()
        self.wait_for_status(tcpl.TcplTorStatus.RUNNING)

    def test_start_without_run_directory(self):
        self.dialog.cleanup_app()
        shutil.rmtree(self.run_dir)
        self.dialog = expert.ExpertModeDialog()
        self.addCleanup(self.dialog.cleanup_app)
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.STOPPED)
        self.create_run_dir()
        self.wait_for_status(tcpl.TcplTorStatus.RUNNING)

    def set_bootstrap(self, progress, tag):
        self.controller.get_info.return_value = (
            f'NOTICE BOOTSTRAP PROGRESS={progress} TAG={tag} SUMMARY="{tag}"')

    def finish_restart(self):
        with mock.patch.object(expert, 'tcp_create_thread_for_object',
                               return_value=None):
            self.dialog.restart_tor()
        self.dialog.tor_restarter.torStarted.emit()
        tcp_testlib.APP.processEvents()

    def test_restart_keeps_a_finished_connection(self):
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.RUNNING)
        self.finish_restart()
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.RUNNING)
        self.assertTrue(self.dialog.restart_tor_button.isEnabled())

    def test_restart_of_a_tor_that_stopped_again(self):
        (self.run_dir / 'tor.pid').unlink()
        self.wait_for_status(tcpl.TcplTorStatus.STOPPED)
        self.finish_restart()
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.STOPPED)
        self.assertTrue(self.dialog.restart_tor_button.isEnabled())

    def test_restart_replaces_a_connection_that_ends_during_the_query(self):
        self.dialog.tor_monitor.tor_controller = self.closing_controller()
        self.finish_restart()
        self.assertIs(self.dialog.tor_monitor.tor_controller, self.controller)
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.RUNNING)

    def closing_controller(self):
        controller = mock.Mock()
        controller.is_alive.return_value = True

        def closed(_key):
            controller.is_alive.return_value = False
            raise OSError('closed')
        controller.get_info.side_effect = closed
        return controller

    def test_new_connection_that_ends_during_the_query_is_retried(self):
        with mock.patch.object(tcp_priv.Controller, 'from_socket_file',
                               side_effect=[self.closing_controller(),
                                            self.controller]):
            self.dialog.tor_monitor.try_connect_to_tor()
        self.assertIs(self.dialog.tor_monitor.tor_controller, self.controller)

    def test_refresh_waits_for_the_control_socket(self):
        monitor = self.dialog.tor_monitor
        monitor.tor_controller = self.closing_controller()
        tcp_priv.tcpl_tor_control_path.is_socket.return_value = False
        with mock.patch.object(monitor, 'try_connect_to_tor') as connect:
            monitor.refresh()
        connect.assert_not_called()
        ## Its events would still be reported.
        self.assertIsNone(monitor.tor_controller)

    def test_inaccessible_run_directory_counts_as_stopped(self):
        ## Not chmod: root ignores the mode.
        pid_path = mock.Mock(spec=Path)
        pid_path.is_file.side_effect = PermissionError
        with mock.patch.object(tcp_priv, 'tcpl_tor_pid_path', pid_path):
            self.dialog.tor_monitor.tor_run_changed(str(self.run_dir))
        pid_path.is_file.assert_called()
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.STOPPED)

    def send_event_from_stem(self):
        """Queues an event on the GUI thread, as stem does."""
        listener = self.controller.add_event_listener.call_args.args[0]
        thread = threading.Thread(target=listener, args=(mock.Mock(
            action='BOOTSTRAP', arguments={
                'PROGRESS': '85', 'TAG': 'ap_conn_done', 'SUMMARY': 'x'}),))
        thread.start()
        thread.join()

    def test_event_is_reported(self):
        self.send_event_from_stem()
        self.wait_for_status(tcpl.TcplTorStatus.ACQUIRING)

    def test_late_event_does_not_revive_a_stopped_tor(self):
        self.send_event_from_stem()
        (self.run_dir / 'tor.pid').unlink()
        self.dialog.tor_monitor.tor_run_changed(str(self.run_dir))
        tcp_testlib.APP.processEvents()
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.STOPPED)

    def test_late_event_is_not_reported_after_the_watch_ended(self):
        reported = []
        monitor = self.dialog.tor_monitor
        monitor.torBootstrapChanged.connect(lambda *args: reported.append(args))
        self.send_event_from_stem()
        monitor.stop_watch()
        tcp_testlib.APP.processEvents()
        self.assertEqual(reported, [])

    def test_changes_next_to_the_run_directory_are_ignored(self):
        with mock.patch.object(tcp_priv.TcpTorMonitor, 'try_connect_to_tor') \
                as connect:
            self.controller.is_alive.return_value = False
            (self.run_dir.parent / 'unrelated').touch()
            end = time.monotonic() + 0.5
            while time.monotonic() < end:
                tcp_testlib.APP.processEvents()
                time.sleep(0.01)
        connect.assert_not_called()

    def test_restart_shows_an_unfinished_connection(self):
        self.set_bootstrap(10, 'conn_done')
        self.finish_restart()
        self.assertEqual(self.dialog.tor_status, tcpl.TcplTorStatus.ACQUIRING)

    def test_controller_is_closed_on_cleanup(self):
        self.dialog.cleanup_app()
        self.controller.close.assert_called_once()

    def test_restart_result_after_cleanup_does_not_reconnect(self):
        self.finish_restart()
        self.dialog.cleanup_app()
        self.controller.get_info.reset_mock()
        self.dialog.tor_restarter.torStarted.emit()
        tcp_testlib.APP.processEvents()
        self.controller.get_info.assert_not_called()


if __name__ == '__main__':
    main()
