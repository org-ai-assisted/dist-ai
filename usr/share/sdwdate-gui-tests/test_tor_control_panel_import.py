#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
The client reads the Tor state with the REAL tor_control_panel package.

sdwdate_gui_client imports from tor_control_panel only if
/usr/bin/tor-control-panel exists, which is not the case on a build/test host.
These tests report that program as present, so the import runs against the
tor-control-panel checkout on PYTHONPATH. No fake package: a fake one keeps
passing after tor-control-panel removes or renames what the client imports.

They import sdwdate_gui_client directly (no Qt / X server required).
"""

# pylint: disable=import-outside-toplevel

import asyncio
import functools
import importlib.util
import os
import tempfile
import unittest
import unittest.mock as mock
from pathlib import Path

_TCP_BINARY: str = '/usr/bin/tor-control-panel'
_CLIENT: str = 'sdwdate_gui.sdwdate_gui_client'


def _load_client(tooling_present: bool):
    """
    Import a fresh sdwdate_gui_client with the presence of _TCP_BINARY set to
    tooling_present, whatever the test host has installed.
    """

    real_exists = os.path.exists

    def fake_exists(path):
        if path == _TCP_BINARY:
            return tooling_present
        return real_exists(path)

    ## Not registered anywhere: other tests must not get this copy.
    spec = importlib.util.find_spec(_CLIENT)
    assert spec is not None and spec.loader is not None
    client = importlib.util.module_from_spec(spec)
    with mock.patch('os.path.exists', side_effect=fake_exists):
        spec.loader.exec_module(client)
    return client


try:
    _load_client(False)
except ModuleNotFoundError as exc:  # pragma: no cover
    import subject_guard  # pylint: disable=import-outside-toplevel

    subject_guard.skip_if_subject_absent(exc)


class TorControlPanelImportTests(unittest.TestCase):
    """The client reports the Tor state that the torrc file sets."""

    def _reported(self, torrc: str | None, running: bool) -> list[str]:
        """
        Run tor_status_changed() on a torrc file with this text (None: no such
        file) and return what the client sends to the server.
        """

        client = _load_client(True)
        sent: list[str] = []

        async def record(status: str) -> None:
            sent.append(status)

        with tempfile.TemporaryDirectory() as tmp:
            torrc_path = Path(tmp, '40_tor_control_panel.conf')
            if torrc is not None:
                torrc_path.write_text(torrc, encoding='utf-8')
            pid_path = Path(tmp, 'tor.pid')
            if running:
                pid_path.touch()
            with (
                mock.patch.object(
                    client,
                    'tcpl_parse_torrc',
                    functools.partial(client.tcpl_parse_torrc, torrc_path),
                ),
                mock.patch.object(
                    client.GlobalData, 'tor_running_path', str(pid_path)
                ),
                mock.patch.object(client, 'set_tor_status', record),
            ):
                asyncio.run(client.tor_status_changed())
        return sent

    def test_gate_false_when_tooling_absent(self) -> None:
        """No tor-control-panel: nothing is imported from it."""
        client = _load_client(False)
        self.assertFalse(client.GlobalData.tor_control_panel_installed)
        self.assertFalse(hasattr(client, 'tcpl_parse_torrc'))

    def test_enabled(self) -> None:
        """DisableNetwork 0: running or stopped."""
        self.assertEqual(self._reported('DisableNetwork 0\n', True), ['running'])
        self.assertEqual(
            self._reported('DisableNetwork 0\n', False), ['stopped']
        )

    def test_disabled(self) -> None:
        """DisableNetwork 1: disabled, also while Tor still runs."""
        self.assertEqual(
            self._reported('DisableNetwork 1\n', True), ['disabled_running']
        )
        self.assertEqual(
            self._reported('DisableNetwork 1\n', False), ['disabled']
        )

    def test_enabled_by_default(self) -> None:
        """No setting, no file, or a file that is not valid: enabled."""
        for torrc in ('# only a comment\n', None, 'NoSuchOption 1\n'):
            with self.subTest(torrc=torrc):
                self.assertEqual(self._reported(torrc, True), ['running'])


if __name__ == '__main__':
    unittest.main()
