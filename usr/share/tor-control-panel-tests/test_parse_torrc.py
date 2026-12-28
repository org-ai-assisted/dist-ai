#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Feature + regression tests for tor_control_panel_lib.tcpl_parse_torrc().

Drives the real logic layer: a torrc is written to the sandbox's fake drop-in
and parsed. A valid torrc yields a TcplTorConfInfo; an invalid one yields a str
describing the problem (the function's documented contract).
"""

import ipaddress
import unittest
import unittest.mock

import tcp_testlib
from PyQt6.QtWidgets import QComboBox
from tor_control_panel import tor_control_panel_lib as tcpl
from tor_control_panel import tor_control_panel_privlib as tcp_priv

tcp_testlib.require_app()


def _parse(torrc_text):
    with tcp_testlib.sandbox(initial_torrc=torrc_text):
        return tcpl.tcpl_parse_torrc()


class TestParseTorrcValid(unittest.TestCase):
    def test_network_enabled_no_bridges_no_proxy(self):
        info = _parse('DisableNetwork 0\n')
        self.assertIsInstance(info, tcpl.TcplTorConfInfo)
        self.assertTrue(info.network_enabled)
        self.assertEqual(info.bridge_line_list, [])
        self.assertIsNone(info.proxy_type)

    def test_network_disabled(self):
        info = _parse('DisableNetwork 1\n')
        self.assertIsInstance(info, tcpl.TcplTorConfInfo)
        self.assertFalse(info.network_enabled)

    def test_commented_disablenetwork_is_ignored(self):
        ## A commented directive must NOT flip the parsed state.
        info = _parse('DisableNetwork 0\n# DisableNetwork 1\n')
        self.assertIsInstance(info, tcpl.TcplTorConfInfo)
        self.assertTrue(info.network_enabled)

    def test_obfs4_bridges(self):
        torrc = (
            'DisableNetwork 0\n'
            'UseBridges 1\n'
            'ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n'
            'Bridge obfs4 10.0.0.1:443 ABCDEF cert=x iat-mode=0\n'
        )
        info = _parse(torrc)
        self.assertIsInstance(info, tcpl.TcplTorConfInfo)
        self.assertIn('obfs4', info.bridge_type_set)
        self.assertEqual(len(info.bridge_line_list), 1)

    def test_https_proxy_with_auth(self):
        torrc = (
            'DisableNetwork 0\n'
            'HTTPSProxy 10.0.0.9:8080\n'
            'HTTPSProxyAuthenticator user:secretpass\n'
        )
        info = _parse(torrc)
        self.assertIsInstance(info, tcpl.TcplTorConfInfo)
        self.assertEqual(info.proxy_type, 'HTTP / HTTPS')
        self.assertEqual(info.proxy_host, '10.0.0.9')
        self.assertEqual(info.proxy_port, 8080)
        self.assertEqual(info.proxy_username, 'user')
        self.assertEqual(info.proxy_password, 'secretpass')

    def test_socks5_proxy_with_credentials(self):
        torrc = (
            'DisableNetwork 0\n'
            'Socks5Proxy 10.0.0.9:1080\n'
            'Socks5ProxyUsername alice\n'
            'Socks5ProxyPassword wonderland\n'
        )
        info = _parse(torrc)
        self.assertIsInstance(info, tcpl.TcplTorConfInfo)
        self.assertEqual(info.proxy_type, 'SOCKS5')
        self.assertEqual(info.proxy_username, 'alice')
        self.assertEqual(info.proxy_password, 'wonderland')

    def test_socks4_proxy_no_auth(self):
        info = _parse('DisableNetwork 0\nSocks4Proxy 10.0.0.9:1080\n')
        self.assertIsInstance(info, tcpl.TcplTorConfInfo)
        self.assertEqual(info.proxy_type, 'SOCKS4')


class TestParseTorrcInvalid(unittest.TestCase):
    """An invalid torrc must return a str, never raise."""

    def test_missing_file_returns_str(self):
        with tcp_testlib.sandbox() as torrc_file:
            torrc_file.unlink()
            result = tcpl.tcpl_parse_torrc()
        self.assertIsInstance(result, str)

    def test_bad_disablenetwork_value_returns_str(self):
        self.assertIsInstance(_parse('DisableNetwork 7\n'), str)

    def test_double_disablenetwork_returns_str(self):
        self.assertIsInstance(
            _parse('DisableNetwork 0\nDisableNetwork 1\n'), str
        )

    def test_multiple_proxies_returns_str(self):
        torrc = (
            'DisableNetwork 0\n'
            'Socks5Proxy 10.0.0.9:1080\n'
            'HTTPSProxy 10.0.0.8:8080\n'
        )
        self.assertIsInstance(_parse(torrc), str)

    def test_socks4_proxy_after_a_login_returns_str(self):
        for login in ('Socks5ProxyUsername user',
                      'HTTPSProxyAuthenticator user:pass'):
            with self.subTest(login):
                self.assertIsInstance(_parse(
                    f'DisableNetwork 0\n{login}\n'
                    'Socks4Proxy 127.0.0.1:1080\n'), str)

    def test_bare_bridge_line_returns_str(self):
        self.assertIsInstance(_parse('DisableNetwork 0\nBridge\n'), str)

    def test_client_transport_plugin_exec_injection_returns_str(self):
        ## Read-path hardening (org-ai-assisted/tor-control-panel#17): a
        ## ClientTransportPlugin exec path the panel never emits must be
        ## rejected, so a tampered on-disk torrc cannot feed the GUI a bogus
        ## transport binary.
        torrc = (
            'DisableNetwork 0\n'
            'UseBridges 1\n'
            'ClientTransportPlugin obfs4 exec /tmp/evil\n'
            'Bridge obfs4 10.0.0.1:443 ABCDEF cert=x iat-mode=0\n'
        )
        self.assertIsInstance(_parse(torrc), str)

    def test_client_transport_plugin_unknown_transport_returns_str(self):
        self.assertIsInstance(
            _parse('DisableNetwork 0\nClientTransportPlugin evil exec /x\n'),
            str,
        )


class TestParseTorrcProxyPort(unittest.TestCase):
    """The privileged validator enforces the same port range as the GUI."""

    def test_port_range(self):
        for option in ('HTTPSProxy', 'Socks4Proxy', 'Socks5Proxy'):
            for port, valid in (
                ('0', False), ('-1', False), ('65536', False),
                ('1', True), ('65535', True),
            ):
                with self.subTest(option=option, port=port):
                    result = _parse(f'{option} 10.0.0.9:{port}\n')
                    if valid:
                        self.assertIsInstance(result, tcpl.TcplTorConfInfo)
                        self.assertEqual(result.proxy_port, int(port))
                    else:
                        self.assertIsInstance(result, str)

    def test_omitted_port_uses_default(self):
        result = _parse('Socks5Proxy proxy.example\n')
        self.assertIsInstance(result, tcpl.TcplTorConfInfo)
        self.assertEqual(result.proxy_port, 1080)


class TestProxyAddressColons(unittest.TestCase):
    """The panel splits host and port at the same place as Tor."""

    def test_bare_ipv6_address_has_no_port(self):
        for address in ('2001:db8::0', '::1', '2001:db8::1:1080'):
            with self.subTest(address=address):
                info = _parse(f'DisableNetwork 0\nSocks5Proxy {address}\n')
                self.assertIsInstance(info, tcpl.TcplTorConfInfo)
                self.assertEqual(info.proxy_port, 1080)
                host = ipaddress.ip_address(info.proxy_host.strip('[]'))
                self.assertEqual(host, ipaddress.ip_address(address))
                ## Written back, the port must not become part of the address.
                self.assertIn(f'Socks5Proxy {info.proxy_host}:1080\n',
                              tcpl.tcpl_gen_torrc_contents(info))
                self.assertTrue(info.proxy_host.startswith('['))

    def test_ipv6_address_and_port(self):
        for value, port in (
            ('[2001:db8::1]', 1080), ('[2001:db8::1]:9', 9),
            ('2001:db8::1:10000', 10000), ('2001:db8:0:0:0:0:0:1:9', 9),
        ):
            with self.subTest(value=value):
                info = _parse(f'DisableNetwork 0\nSocks5Proxy {value}\n')
                self.assertIsInstance(info, tcpl.TcplTorConfInfo)
                self.assertEqual(info.proxy_host, '[2001:db8::1]')
                self.assertEqual(info.proxy_port, port)

    def _from_gui(self, host):
        """Pass a host through the real proxy widget, as Accept does."""
        combo = QComboBox()
        combo.addItem(tcpl.tcpl_proxy_type_socks5_str)
        widget = tcp_priv.TcpProxyConfigWidget(
            tcpl.tcpl_proxy_type_socks5_str)
        widget.set_host(host)
        widget.set_port('9')
        with unittest.mock.patch.object(tcp_priv, 'tcp_show_proxy_validate_error'):
            return tcp_priv.tcp_validate_and_extract_proxy_config(
                widget, combo, widget)

    def test_host_from_the_gui(self):
        for host, expected in (
            ('2001:db8::1', '[2001:db8::1]'),
            ('[2001:db8::1]', '[2001:db8::1]'),
            ('proxy.example', 'proxy.example'),
        ):
            with self.subTest(host=host):
                self.assertEqual(self._from_gui(host)[1], expected)

    def test_invalid_host_from_the_gui_is_rejected(self):
        ## With the port appended, the first two are valid IPv6 addresses.
        for host in ('2001:db8:0:0:0:0:1', '2001:db8:', '[127.0.0.1]',
                     '127.0.0.1:8080', 'fe80::1%eth0'):
            with self.subTest(host=host):
                self.assertIsNone(self._from_gui(host))

    def test_what_tor_rejects_is_rejected(self):
        for value in (
            '[2001:db8::1]:0', '2001:db8::99999', '2001:db8::-1',
            'host:extra:70000', 'host:extra:80', '127.0.0.1:8080:0',
            '[::1]:9:9', '127.0.0.1:abc', 'localhost:', ':80',
            '[::1]:80]', '::1]', '::1]:80', '[foo:bar]:80', '[::1]]:80',
            '[localhost]:80', 'fe80::1%eth0;x',
        ):
            with self.subTest(value=value):
                self.assertIsInstance(
                    _parse(f'DisableNetwork 0\nSocks5Proxy {value}\n'), str)


class TestBridgeAddressRequired(unittest.TestCase):
    """A bridge line needs an address, in the privileged parser and in the GUI."""

    def _parse_bridge(self, bridge_line):
        return _parse(
            'UseBridges 1\n'
            'ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n'
            f'Bridge {bridge_line}\n'
        )

    def test_missing_address_rejected(self):
        for bridge_line in ('obfs4', 'obfs4 ', 'obfs4   ', 'obfs4 \t'):
            with self.subTest(bridge_line=bridge_line):
                self.assertIsInstance(self._parse_bridge(bridge_line), str)
                self.assertIsInstance(
                    tcpl.tcpl_validate_bridge_lines([bridge_line]), str)

    def test_tab_is_not_a_field(self):
        self.assertIsInstance(_parse('UseBridges 0\nBridge \t obfs4\n'), str)

    def test_direct_bridge_accepted_while_bridges_are_off(self):
        self.assertIsInstance(
            _parse('UseBridges 0\nBridge 192.0.2.1:443\n'), tcpl.TcplTorConfInfo)

    def test_repeated_spaces_accepted(self):
        for bridge_line in ('obfs4 10.0.0.1:1', 'obfs4   10.0.0.1:1  AA cert=x'):
            with self.subTest(bridge_line=bridge_line):
                self.assertIsInstance(
                    self._parse_bridge(bridge_line), tcpl.TcplTorConfInfo)
                self.assertIsNone(
                    tcpl.tcpl_validate_bridge_lines([bridge_line]))

    def test_address_is_checked_like_tor_does(self):
        ## As in 'tor --verify-config'.
        for address, valid in (
            ('127.0.0.1:443', True),
            ('127.0.0.1', True),
            ('127.0.0.1:00443', True),
            ('[2001:db8::1]:443', True),
            ('[2001:db8::1]', True),
            ('2001:db8::1', True),
            ('127.0.0.1:99999', False),
            ('127.0.0.1:0', False),
            ('127.0.0.1:', False),
            ('999.1.1.1:443', False),
            ('example.com:443', False),
            ('127.0.0.1:443\xa0', False),
            ('\x1c127.0.0.1:443', False),
        ):
            with self.subTest(address=address):
                self.assertEqual(
                    tcpl.tcpl_validate_bridge_lines([f'obfs4 {address} AA cert=x']) is None,
                    valid)
                for bridge_line in (f'obfs4 {address} AA cert=x', f'{address} AA'):
                    parsed = _parse(
                        'UseBridges 0\n'
                        f'Bridge {bridge_line}\n')
                    self.assertEqual(isinstance(parsed, tcpl.TcplTorConfInfo), valid)

    def test_first_argument_is_a_transport_or_the_address(self):
        ## As in 'tor --verify-config'.
        for bridge_line, valid in (
            ('foo_1 127.0.0.1:443', True),
            ('foo-1 127.0.0.1:443', False),
            ('1foo 127.0.0.1:443', False),
            ('"obfs4" 127.0.0.1:443', False),
            ('example.com:443 127.0.0.1:443', False),
        ):
            with self.subTest(bridge_line=bridge_line):
                parsed = _parse(f'UseBridges 0\nBridge {bridge_line}\n')
                self.assertEqual(isinstance(parsed, tcpl.TcplTorConfInfo), valid)

    def test_shipped_default_bridges_accepted(self):
        with tcp_testlib.sandbox():
            bridges = tcpl.tcpl_load_bridges_default_dict()
        checked = 0
        for bridge_type in tcpl.tcpl_bridge_transport_dict:
            if bridge_type in bridges:
                lines = tcpl.tcpl_get_default_bridges_for_type(
                    bridges, bridge_type)
                self.assertIsNone(tcpl.tcpl_validate_bridge_lines(lines))
                checked += len(lines)
        self.assertGreater(checked, 0)


if __name__ == '__main__':
    unittest.main()
