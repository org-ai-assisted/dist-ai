#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Headless smoke tests for the PyQt6 GUI dialogs. The Qt6 rewrite splits the panel
into a BasicModeDialog (guided flow) and an ExpertModeDialog (full controls);
the expert dialog owns the bridge / proxy selectors. Construct both offscreen
with the torrc / privileged layer sandboxed and assert their startup wiring: the
config is parsed and the expert selectors are populated from the shared tcpl_*
data.

The expert dialog starts a TcpTorMonitor that would retry a real Tor control
connection; start_watch() is stubbed to a no-op so the dialog builds without a
live Tor. The basic dialog handles an absent controller internally (try/except),
so it needs no stub.
"""

import unittest
from unittest import mock

import tcp_testlib
from tor_control_panel import tor_control_panel_lib as tcpl
from tor_control_panel import tor_control_panel_privlib as tcp_priv
from tor_control_panel.tcp_expert_mode import ExpertModeDialog
from tor_control_panel.tcp_basic_mode import BasicModeDialog

tcp_testlib.require_app()


def _combo_texts(combo):
    ## The combos interleave QComboBox separators (empty-text items) between the
    ## groups; return only the real, selectable entries.
    return [
        combo.itemText(i)
        for i in range(combo.count())
        if combo.itemText(i) != ''
    ]


class TestGuiSmoke(unittest.TestCase):
    def test_expert_dialog_constructs_and_parses_config(self):
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = ExpertModeDialog()
            self.assertIsInstance(dialog.tor_conf_info, tcpl.TcplTorConfInfo)

    def test_expert_bridge_type_selector_populated(self):
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = ExpertModeDialog()
            items = _combo_texts(dialog.bridges_type_combo_box)
        expected = (
            [tcpl.tcpl_bridge_type_none_str]
            + list(tcpl.tcpl_bridge_name_dict.values())
            + [tcpl.tcpl_bridge_type_custom_str]
        )
        self.assertEqual(items, expected)

    def test_expert_proxy_type_selector_populated(self):
        with tcp_testlib.sandbox(), tcp_testlib.no_modal(), \
             mock.patch.object(tcp_priv.TcpTorMonitor, 'start_watch',
                               lambda self: None):
            dialog = ExpertModeDialog()
            items = _combo_texts(dialog.proxy_type_combo_box)
        self.assertEqual(items, tcpl.tcpl_proxy_type_list)

    def test_basic_dialog_constructs(self):
        ## BasicModeDialog connects to the Tor controller in a try/except, so it
        ## builds even with no live Tor; this is a pure construct smoke test.
        with tcp_testlib.sandbox(), tcp_testlib.no_modal():
            dialog = BasicModeDialog()
            self.assertIsInstance(dialog, BasicModeDialog)


if __name__ == '__main__':
    unittest.main()
