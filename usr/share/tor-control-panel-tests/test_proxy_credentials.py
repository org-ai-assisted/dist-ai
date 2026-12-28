#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests: proxy credentials that Tor would misread are rejected, both by
the GUI check and by the torrc parser that tcp-write-torrc relies on.
"""

import copy
from unittest import TestCase, main, mock

import tcp_testlib
from tcp_testlib import tcpl
from tor_control_panel import tor_control_panel_privlib as tcp_priv

_ERR = tcpl.TcplProxyValidateError
_HTTP = tcpl.tcpl_proxy_type_http_str
_SOCKS5 = tcpl.tcpl_proxy_type_socks5_str

## Not covered by the parser: it cannot see these.
_GUI_ONLY = ('line break', 'trailing space')

_BAD = {
    'hash': ('pa#ss', 'PROXY_AUTH_HASH'),
    'line break': ('pa\nss', 'PROXY_AUTH_NOT_PRINTABLE_ASCII'),
    'not ASCII': ('caf\xe9', 'PROXY_AUTH_NOT_PRINTABLE_ASCII'),
    'quoted': ('"pass"', 'PROXY_AUTH_LEADING_QUOTE'),
    'one quote': ('"pass', 'PROXY_AUTH_LEADING_QUOTE'),
    'trailing backslash': ('pass\\', 'PROXY_AUTH_TRAILING_BACKSLASH'),
    'leading space': (' pass', 'PROXY_AUTH_OUTER_WHITESPACE'),
    'trailing space': ('pass ', 'PROXY_AUTH_OUTER_WHITESPACE'),
}


def _validate(proxy_type, user, password):
    return tcpl.tcpl_validate_proxy_info(
        proxy_type, '127.0.0.1', '1080', user, password)


def _parse(user, password):
    info = copy.deepcopy(tcpl.tcpl_blank_tor_conf_info)
    info.proxy_type, info.proxy_host, info.proxy_port = _SOCKS5, '127.0.0.1', 1080
    info.proxy_username, info.proxy_password = user, password
    with tcp_testlib.sandbox(tcpl.tcpl_gen_torrc_contents(info)):
        return tcpl.tcpl_parse_torrc()


class TestProxyCredentials(TestCase):
    def test_gui_rejects(self):
        for name, (value, error) in _BAD.items():
            for proxy_type in (_HTTP, _SOCKS5):
                for user, password in ((value, 'good'), ('good', value)):
                    with self.subTest(name, proxy_type=proxy_type, user=user):
                        self.assertEqual(
                            getattr(_validate(proxy_type, user, password),
                                    'name', None), error)

    def test_parser_rejects(self):
        for name, (value, _) in _BAD.items():
            if name in _GUI_ONLY:
                continue
            for user, password in ((value, 'good'), ('good', value)):
                with self.subTest(name, user=user):
                    self.assertIsInstance(_parse(user, password), str)

    def test_colon_in_http_user(self):
        self.assertEqual(
            getattr(_validate(_HTTP, 'u:x', 'pass'), 'name', None),
            'PROXY_HTTP_USER_COLON')
        self.assertIsNone(_validate(_HTTP, 'u', 'x:pass'))
        self.assertIsNone(_validate(_SOCKS5, 'u:x', 'pass'))

    def test_http_length_limit(self):
        self.assertIsNone(_validate(_HTTP, 'a' * 255, 'b' * 255))
        self.assertEqual(
            getattr(_validate(_HTTP, 'a' * 256, 'b' * 255), 'name', None),
            'PROXY_HTTP_AUTH_LEN_BAD')

    def test_parser_enforces_the_http_length_limit(self):
        for length, accepted in ((255, True), (256, False)):
            with self.subTest(length), tcp_testlib.sandbox(initial_torrc=(
                    'DisableNetwork 0\nHTTPSProxy 127.0.0.1:8080\n'
                    f"HTTPSProxyAuthenticator {'a' * length}:{'b' * 255}\n")):
                self.assertEqual(
                    isinstance(tcpl.tcpl_parse_torrc(), tcpl.TcplTorConfInfo),
                    accepted)

    def test_http_length_limit_with_only_one_of_the_two(self):
        for user, password in (('a' * 511, None), (None, 'a' * 511)):
            with self.subTest(user=user is not None):
                info = tcpl.tcpl_make_tor_conf_info_sane(tcpl.TcplTorConfInfo(
                    network_enabled=True, bridges_enabled=False,
                    bridge_type_set=set(), bridge_line_list=[],
                    proxy_type=_HTTP, proxy_host='127.0.0.1', proxy_port=8080,
                    proxy_username=user, proxy_password=password))
                self.assertIsInstance(info, str)

    def test_harmless_characters_are_kept(self):
        for value in ('DOMAIN\\user', 'pa"ss', 'two words'):
            with self.subTest(value):
                self.assertIsNone(_validate(_SOCKS5, value, value))
                info = _parse(value, value)
                self.assertEqual(
                    (info.proxy_username, info.proxy_password), (value, value))

    def test_every_error_has_a_message(self):
        for error in _ERR:
            with self.subTest(error.name), \
                 mock.patch.object(tcp_priv, 'tcp_show_message_box') as box:
                tcp_priv.tcp_show_proxy_validate_error(None, error)
                box.assert_called_once()


if __name__ == '__main__':
    main()
