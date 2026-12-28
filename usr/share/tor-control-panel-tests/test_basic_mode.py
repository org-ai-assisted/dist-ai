#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for basic mode: proxy settings survive the Back button, no Tor
controller connection or log process is left behind, and every bootstrap stage Tor
reports moves the connection state on.
"""

import re
import subprocess
import time
from unittest import TestCase, main, mock

import tcp_testlib
from tcp_testlib import tcpl
from tor_control_panel import tcp_basic_mode as basic
from tor_control_panel import tor_control_panel_privlib as tcp_priv

tcp_testlib.require_app()

_SOCKS5 = tcpl.tcpl_proxy_type_socks5_str


def _restart(returncode):
    def run(task_name, timeout=None):
        del timeout
        return subprocess.CompletedProcess([task_name], returncode, '', '')
    return run


def _spin_until(condition, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end and not condition():
        tcp_testlib.APP.processEvents()
        time.sleep(0.01)


def _page(dialog):
    return dialog.core_layout.itemAt(0).widget()


class TestProxyAndBack(TestCase):
    def _check(self, button_name):
        with tcp_testlib.sandbox(), tcp_testlib.no_modal():
            dialog = basic.BasicModeDialog()
            dialog.show_select_scenario_configure_proxy_page()
            page = _page(dialog)
            page.proxy_type_combo_box.setCurrentText(_SOCKS5)
            page.handle_proxy_type_change(_SOCKS5)
            page.proxy_config_widget.set_host('127.0.0.1')
            page.proxy_config_widget.set_port('9050')
            page.continue_button.click()
            getattr(_page(dialog), button_name).click()
            _page(dialog).back_button.click()
            self.assertEqual(
                (basic.tor_conf_info.proxy_type, basic.tor_conf_info.proxy_port),
                (_SOCKS5, 9050))

    def test_connect_now(self):
        self._check('connect_now_button')

    def test_configure_bridges(self):
        self._check('configure_bridges_button')

    def test_forgotten_proxy_stays_forgotten(self):
        torrc = 'DisableNetwork 0\nSocks5Proxy 127.0.0.1:9050\n'
        with tcp_testlib.sandbox(torrc), tcp_testlib.no_modal():
            dialog = basic.BasicModeDialog()
            _page(dialog).clear_proxy_settings_button.click()
            dialog.show_select_scenario_page(False)
            _page(dialog).connect_now_button.click()
            _page(dialog).back_button.click()
            self.assertIsNone(basic.tor_conf_info.proxy_type)

    def test_bridge_choice_is_undone(self):
        with tcp_testlib.sandbox(), tcp_testlib.no_modal():
            dialog = basic.BasicModeDialog()
            dialog.show_builtin_bridge_ready_to_connect_page('obfs4')
            self.assertTrue(basic.tor_conf_info.bridges_enabled)
            dialog.show_select_scenario_page(True)
            self.assertEqual(basic.tor_conf_info.bridge_line_list, [])


class TestConnectionCheckPage(TestCase):
    def test_controller_is_closed(self):
        controller = mock.MagicMock()
        controller.__enter__.return_value = controller
        controller.__exit__.side_effect = lambda *a: controller.close()
        controller.get_info.return_value = 'NOTICE BOOTSTRAP PROGRESS=0'
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(basic.Controller, 'from_socket_file',
                               return_value=controller):
            basic.BasicModeDialog().show_connect_check_page()
        controller.authenticate.assert_called_once()
        controller.close.assert_called_once()

    def test_names_the_host_it_contacts(self):
        script = tcp_testlib.libexec_cli('tcp-network-test').read_text(
            encoding='utf-8')
        page = basic.ConnectCheckPage()
        text = page.technical_details_label.text()
        host = text.split('<code>')[1].split('</code>')[0]
        self.assertRegex(script, f'http://{re.escape(host)}[/"]')

    def test_result_after_leaving_the_page_is_ignored(self):
        with tcp_testlib.sandbox(), tcp_testlib.no_modal():
            page = basic.ConnectCheckPage()
            results: list = []
            page.connectionAbsent.connect(results.append)
            page.internet_check_obj.connectionAbsent.emit('shown')
            page.cleanup()
            page.internet_check_obj.connectionAbsent.emit('late')
        self.assertEqual(results, ['shown'])


class TestDisableTor(TestCase):
    TORRC = ('DisableNetwork 0\nUseBridges 1\n'
             'ClientTransportPlugin meek_lite exec /usr/bin/obfs4proxy\n'
             'Bridge meek_lite 192.0.2.1:80\n')

    def _disable(self, write):
        with tcp_testlib.sandbox(self.TORRC), tcp_testlib.no_modal(), \
             mock.patch.object(basic, 'tcpl_write_torrc', write), \
             mock.patch.object(tcp_priv.TcpTorRestarter, 'run'), \
             mock.patch.object(basic, 'tcpl_adjust_etc_resolv_conf',
                               return_value=None) as adjust:
            basic.BasicModeDialog().disable_tor()
        return adjust

    def test_clearnet_dns_is_removed(self):
        self._disable(mock.Mock()).assert_called_once_with([])
        self.assertIs(basic.tor_conf_info.network_enabled, False)

    def test_failed_write_changes_nothing(self):
        self._disable(mock.Mock(side_effect=RuntimeError)).assert_not_called()
        self.assertIs(basic.tor_conf_info.network_enabled, True)


class TestConnectingPage(TestCase):
    def _open(self, returncode):
        self.processes: list = []

        class RecordingStream(basic.TorLogStream):
            def __init__(stream):
                super().__init__()
                self.processes.append(stream.tor_log_process)
        for patcher in (
            mock.patch.object(basic, 'TorLogStream', RecordingStream),
            tcp_testlib.sandbox(), tcp_testlib.no_modal(),
            mock.patch.object(tcp_priv, 'tcpl_run_privileged_task_sync',
                              _restart(returncode)),
            mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                              lambda self: None),
        ):
            self.enterContext(patcher)
        basic.tor_conf_info = tcpl.tcpl_parse_torrc()
        page = basic.ConnectingToTorPage()
        self.addCleanup(self._reap)
        return page

    def _reap(self):
        for process in self.processes:
            process.kill()
            process.wait()

    def test_log_process_ends_after_failed_restart(self):
        page = self._open(1)
        try:
            _spin_until(lambda: page.connect_state
                        == basic.TorConnectState.DIED_PREPARING)
            self.assertEqual(
                page.connect_state, basic.TorConnectState.DIED_PREPARING)
        finally:
            page.cleanup()
        self.assertNotIn(None, [p.poll() for p in self.processes])

    def test_log_process_ends_after_successful_restart(self):
        page = self._open(0)
        try:
            _spin_until(lambda: page.tor_log_thread is not None)
            self.assertIsNotNone(page.tor_log_thread)
        finally:
            page.cleanup()
        self.assertEqual(len(self.processes), 1)
        self.assertNotIn(None, [p.poll() for p in self.processes])

    def test_log_is_not_read_before_the_restart(self):
        ## The restart replaces the log file of the previous Tor process.
        page = self._open(0)
        self.addCleanup(page.cleanup)
        self.assertEqual(self.processes, [])

    def test_timer_is_stopped(self):
        page = self._open(0)
        page.cleanup()
        self.assertFalse(page.track_timer.isActive())

    def test_offers_bridges_when_it_recommends_them(self):
        page = self._open(0)
        self.addCleanup(page.cleanup)
        page.connect_state = basic.TorConnectState.DIED_SETTING_UP
        page.sync_ui_state()
        self.assertIn('Configure Bridges', page.guidance_label.text())
        self.assertFalse(page.configure_bridges_button.isHidden())

    def test_failure_after_leaving_the_page_is_ignored(self):
        page = self._open(1)
        page.cleanup()
        with mock.patch.object(basic, 'tcp_get_tor_journal_logs') as journal:
            page.tor_restart_failed('late')
        journal.assert_not_called()

    def test_monitor_is_stopped(self):
        page = self._open(0)
        controller = page.tor_monitor.tor_controller = mock.Mock()
        page.cleanup()
        controller.close.assert_called_once()

    def test_every_bootstrap_stage_is_known(self):
        ## Tags from Tor's control-spec, "Bootstrap phases".
        stages = {
            'CONNECTING': ('conn_pt', 'conn_done_pt', 'conn_proxy',
                           'conn_done_proxy', 'conn'),
            'SETTING_UP': (
                'conn_done', 'handshake', 'handshake_done', 'onehop_create',
                'requesting_status', 'loading_status', 'loading_keys',
                'requesting_descriptors', 'loading_descriptors',
                'enough_dirinfo', 'ap_conn_pt', 'ap_conn_done_pt',
                'ap_conn_proxy', 'ap_conn_done_proxy', 'ap_conn',
                'ap_conn_done', 'ap_handshake', 'ap_handshake_done',
                'circuit_create'),
            'CONNECTED': ('done',),
        }
        page = self._open(0)
        self.addCleanup(page.cleanup)
        for state, tags in stages.items():
            for tag in tags:
                with self.subTest(tag):
                    page.connect_state = basic.TorConnectState.PREPARING
                    page.tor_bootstrap_changed(50, tag, tag)
                    self.assertEqual(page.connect_state.name, state)


if __name__ == '__main__':
    main()
