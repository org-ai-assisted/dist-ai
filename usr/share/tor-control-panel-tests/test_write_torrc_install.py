#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for tcp-write-torrc's generate-and-install seam.

tcp-write-torrc is source-able (sourceable skill): this sources the REAL script
under bash and calls tcp_generate_and_install_torrc(payload, torrc, generator)
directly -- no root, no FIFO -- to prove the fail-CLOSED contract end to end
against the REAL tcp-generate-torrc:
  - a valid payload installs the torrc (a regression guard: the earlier
    `unicode-show --` call read '--' as a file and failed EVERY install);
  - a generator rejection, an empty payload, and malicious Unicode in the
    generated file each leave the live torrc untouched.
"""

import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path


def _repo() -> Path:
    repo = os.environ.get('TCP_REPO', '').strip()
    return Path(repo) if repo else Path('/')


_SCRIPT = _repo() / 'usr/libexec/tor-control-panel/tcp-write-torrc'
_GENERATOR = _repo() / 'usr/libexec/tor-control-panel/tcp-generate-torrc'
for _needed in (_SCRIPT, _GENERATOR):
    if not _needed.is_file():
        raise SystemExit(
            f"required helper not found: {_needed} "
            f"(set TCP_REPO to the tor-control-panel checkout)"
        )


def _helper_scripts_path() -> str:
    env_path = os.environ.get('HELPER_SCRIPTS_PATH', '').strip()
    if env_path:
        return env_path
    sibling = _repo().parent / 'helper-scripts'
    if (sibling / 'usr/libexec/helper-scripts/check_runtime.bsh').is_file():
        return str(sibling)
    return ''


_VALID_PAYLOAD = (
    '{"network_enabled":true,"bridge_line_list":[],"proxy_type":"SOCKS5",'
    '"proxy_host":"10.0.0.9","proxy_port":1080,"proxy_username":"alice",'
    '"proxy_password":"wonderland"}'
)


def _install(payload_text, torrc_out, generator):
    """Source tcp-write-torrc and call its generate-and-install function."""
    with tempfile.TemporaryDirectory(prefix='tcp-write-torrc-test-') as tmp:
        payload = Path(tmp) / 'payload'
        payload.write_text(payload_text, encoding='utf-8')
        env = dict(os.environ)
        hsp = _helper_scripts_path()
        env['HELPER_SCRIPTS_PATH'] = hsp
        ## Resolve both helpers from the checkout, matching the installed layout
        ## production relies on: the generator imports tor_control_panel, and
        ## tcp-write-torrc calls `unicode-show` (a helper-scripts binary) whose
        ## own module must import too. In CI neither is installed system-wide.
        pythonpath = [str(_repo() / 'usr/lib/python3/dist-packages')]
        if hsp:
            env['PATH'] = (
                str(Path(hsp) / 'usr/bin') + os.pathsep + env.get('PATH', '')
            )
            pythonpath.append(str(Path(hsp) / 'usr/lib/python3/dist-packages'))
        env['PYTHONPATH'] = os.pathsep.join(pythonpath)
        program = (
            f'source {shlex.quote(str(_SCRIPT))}; '
            f'tcp_generate_and_install_torrc "$@"'
        )
        return subprocess.run(
            ['bash', '-c', program, 'bash',
             str(payload), str(torrc_out), str(generator)],
            capture_output=True, text=True, env=env, timeout=30, check=False,
        )


class TestWriteTorrcInstall(unittest.TestCase):
    def test_valid_payload_installs_torrc(self):
        ## Regression: the former `unicode-show --` read '--' as a missing file
        ## and failed EVERY install; a valid payload must now install.
        with tempfile.TemporaryDirectory() as out_dir:
            torrc = Path(out_dir) / 'torrc'
            proc = _install(_VALID_PAYLOAD, torrc, _GENERATOR)
            self.assertEqual(
                proc.returncode, 0, f"install failed: {proc.stdout}{proc.stderr}"
            )
            self.assertTrue(torrc.is_file(), "torrc not installed")
            self.assertIn(
                'Socks5ProxyUsername alice\n',
                torrc.read_text(encoding='utf-8'),
            )

    def test_generator_rejection_leaves_no_torrc(self):
        payload = (
            '{"network_enabled":true,'
            '"bridge_line_list":["ClientTransportPlugin obfs4 exec /tmp/evil"],'
            '"proxy_type":null,"proxy_host":null,"proxy_port":null,'
            '"proxy_username":null,"proxy_password":null}'
        )
        with tempfile.TemporaryDirectory() as out_dir:
            torrc = Path(out_dir) / 'torrc'
            proc = _install(payload, torrc, _GENERATOR)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(torrc.exists(), "live torrc written on rejection")

    def test_empty_payload_leaves_no_torrc(self):
        with tempfile.TemporaryDirectory() as out_dir:
            torrc = Path(out_dir) / 'torrc'
            proc = _install('', torrc, _GENERATOR)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(torrc.exists())

    def test_malicious_unicode_in_generated_file_rejected(self):
        ## Force the belt-and-suspenders branch: a stub generator that exits 0
        ## but emits a right-to-left override (U+202E). The install must refuse
        ## it, leaving no live torrc.
        with tempfile.TemporaryDirectory() as out_dir:
            stub_gen = Path(out_dir) / 'evil-generator'
            ## Raw UTF-8 bytes of U+202E (right-to-left override), emitted with
            ## \\x escapes so the stub does not depend on the runner's locale.
            stub_gen.write_text(
                '#!/bin/bash\n'
                'printf "Socks5Proxy 10.0.0.9\\xe2\\x80\\xae:1080\\n"\n',
                encoding='utf-8',
            )
            stub_gen.chmod(0o755)
            torrc = Path(out_dir) / 'torrc'
            proc = _install(_VALID_PAYLOAD, torrc, stub_gen)
            self.assertNotEqual(
                proc.returncode, 0, "malicious Unicode torrc was installed"
            )
            self.assertFalse(torrc.exists())


if __name__ == '__main__':
    unittest.main()
