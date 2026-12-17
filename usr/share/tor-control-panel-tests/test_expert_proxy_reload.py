#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test: reopening expert mode with a saved SOCKS5 proxy must show the
proxy fields populated and editable.

ExpertModeDialog.sync_config_info() set the proxy-type combo text but did not
call proxy_config_widget.set_proxy_type(); setCurrentText emits no textActivated,
so the widget's internal proxy_type stayed "None" and set_user/set_pass then
cleared and disabled host/port/user/pass. Here the dialog is constructed against
a sandbox torrc that already holds a SOCKS5 proxy; the fields must come back with
the saved values and enabled. On the pre-fix code they are blank and disabled.
"""

import copy
from unittest import TestCase, main, mock

import tcp_testlib
from tor_control_panel import tor_control_panel_lib as tcpl
from tor_control_panel import tor_control_panel_privlib as tcp_priv
from tor_control_panel.tcp_expert_mode import ExpertModeDialog

tcp_testlib.require_app()


def _socks5_torrc() -> str:
    info = copy.deepcopy(tcpl.tcpl_blank_tor_conf_info)
    info.network_enabled = True
    info.proxy_type = tcpl.tcpl_proxy_type_socks5_str
    info.proxy_host = '10.0.0.9'
    info.proxy_port = 1080
    info.proxy_username = 'alice'
    info.proxy_password = 'wonderland'
    return tcpl.tcpl_gen_torrc_contents(info)


class TestExpertProxyReload(TestCase):
    def test_saved_socks5_proxy_fields_populated_and_enabled(self):
        with tcp_testlib.sandbox(initial_torrc=_socks5_torrc()), \
             tcp_testlib.no_modal(), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = ExpertModeDialog()
            widget = dialog.proxy_config_widget
            proxy_type = widget.proxy_type
            host = widget.get_host()
            user = widget.get_user()
            host_enabled = widget.proxy_host_line_edit.isEnabled()
            user_enabled = widget.proxy_user_line_edit.isEnabled()

        self.assertEqual(proxy_type, tcpl.tcpl_proxy_type_socks5_str)
        self.assertEqual(host, '10.0.0.9')
        self.assertEqual(user, 'alice')
        self.assertTrue(host_enabled)
        self.assertTrue(user_enabled)

    def test_none_proxy_resets_widget_clearing_stale_fields(self):
        ## With tor_conf_info.proxy_type None, sync_config_info must reset the
        ## widget's internal type too, so stale host/credentials from a
        ## cancelled/rejected proxy edit are cleared and disabled -- not left
        ## populated (a credential-hygiene gap, mirror of the saved-proxy bug).
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = ExpertModeDialog()
            self.assertIsNone(dialog.tor_conf_info.proxy_type)
            ## Simulate a user having configured a SOCKS5 proxy in the widget.
            widget = dialog.proxy_config_widget
            widget.set_proxy_type(tcpl.tcpl_proxy_type_socks5_str)
            widget.set_host('10.0.0.9')
            widget.set_user('alice')
            ## Reloading from the (proxyless) config must clear it.
            dialog.sync_config_info()
            proxy_type = widget.proxy_type
            host = widget.get_host()
            host_enabled = widget.proxy_host_line_edit.isEnabled()

        self.assertEqual(proxy_type, tcpl.tcpl_proxy_type_none_str)
        self.assertEqual(host, '')
        self.assertFalse(host_enabled)


if __name__ == '__main__':
    main()
