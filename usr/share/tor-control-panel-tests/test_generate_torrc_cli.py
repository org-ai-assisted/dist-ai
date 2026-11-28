#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for the real tcp-generate-torrc CLI -- the privileged side of
the structured-IPC write path. The unprivileged client sends only a structured
JSON payload over the comm FIFO; tcp-generate-torrc validates it and BUILDS the
torrc, so no client-chosen torrc directive can be installed.

Drives the ACTUAL helper from the checkout as a subprocess -- no stub, no root:
  * TCP_REPO/usr/libexec/tor-control-panel/tcp-generate-torrc is the entry point;
  * TCP_REPO/usr/lib/python3/dist-packages puts tor_control_panel on the path.
The CLI reads the JSON payload on stdin; exit 0 = accepted (torrc on stdout),
non-zero = rejected (nothing written).

This is the gate that closes org-ai-assisted/tor-control-panel#17: the exec path
in a ClientTransportPlugin line is produced by the privileged side from
tcpl_bridge_transport_dict, never carried across the boundary, and every
client-supplied field is rejected if it carries a control character.
"""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path


def _repo() -> Path:
    ## TCP_REPO points at the tor-control-panel checkout under test; unset means
    ## the installed helper at the same path under '/'. The dist-ai runner always
    ## sets it, matching the other suites.
    repo = os.environ.get('TCP_REPO', '').strip()
    return Path(repo) if repo else Path('/')


## Resolve the real CLI once. A missing helper is an ENVIRONMENT bug (the suite
## cannot gate without it), so fail loud rather than skip.
_GENERATE_CLI = _repo() / 'usr/libexec/tor-control-panel/tcp-generate-torrc'
if not _GENERATE_CLI.is_file():
    raise SystemExit(
        f"required helper not found: {_GENERATE_CLI} "
        f"(set TCP_REPO to the tor-control-panel checkout)"
    )


def _blank_payload() -> dict:
    return {
        'network_enabled': True,
        'bridge_line_list': [],
        'proxy_type': None,
        'proxy_host': None,
        'proxy_port': None,
        'proxy_username': None,
        'proxy_password': None,
    }


def _generate(payload_text: str) -> subprocess.CompletedProcess:
    """Run the real CLI with the given raw stdin payload; return the result."""
    env = dict(os.environ)
    env['PYTHONPATH'] = str(_repo() / 'usr/lib/python3/dist-packages')
    return subprocess.run(
        [sys.executable, '-Bsu', str(_GENERATE_CLI)],
        input=payload_text, capture_output=True, text=True, env=env,
        timeout=30, check=False,
    )


class TestGenerateTorrcCli(unittest.TestCase):
    def test_valid_obfs4_payload_accepted(self):
        payload = _blank_payload()
        payload['bridge_line_list'] = [
            'Bridge obfs4 10.0.0.1:443 ABCDEF cert=x iat-mode=0'
        ]
        result = _generate(json.dumps(payload))
        self.assertEqual(
            result.returncode, 0,
            f"valid obfs4 payload rejected: {result.stdout}{result.stderr}",
        )
        ## The privileged side, not the client, chooses the exec path.
        self.assertIn(
            'ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy',
            result.stdout,
        )
        self.assertIn('Bridge obfs4 10.0.0.1:443', result.stdout)

    def test_valid_socks5_payload_accepted(self):
        payload = _blank_payload()
        payload.update(
            proxy_type='SOCKS5', proxy_host='10.0.0.9', proxy_port=1080,
            proxy_username='alice', proxy_password='wonderland',
        )
        result = _generate(json.dumps(payload))
        self.assertEqual(
            result.returncode, 0,
            f"valid socks5 payload rejected: {result.stdout}{result.stderr}",
        )
        self.assertIn('Socks5Proxy 10.0.0.9:1080\n', result.stdout)
        self.assertIn('Socks5ProxyUsername alice\n', result.stdout)

    def test_exec_path_is_never_client_controlled(self):
        ## Even when the client names a non-obfs4 binary somewhere in a bridge
        ## line, the generated ClientTransportPlugin exec path is fixed to the
        ## panel's own value -- the exec path never crosses the boundary.
        payload = _blank_payload()
        payload['bridge_line_list'] = [
            'Bridge obfs4 10.0.0.1:443 exec /tmp/evil'
        ]
        result = _generate(json.dumps(payload))
        self.assertEqual(result.returncode, 0)
        self.assertIn(
            'ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy',
            result.stdout,
        )
        self.assertNotIn('exec /tmp/evil\n', result.stdout.replace(
            'Bridge obfs4 10.0.0.1:443 exec /tmp/evil\n', ''
        ))

    def test_bridge_line_must_be_a_bridge_directive(self):
        ## A bridge line is re-emitted verbatim, so a client could otherwise
        ## smuggle a directive whose 2nd token is a known transport -- most
        ## dangerously a second ClientTransportPlugin with an attacker exec
        ## path. The line must start with 'Bridge'.
        payload = _blank_payload()
        payload['bridge_line_list'] = [
            'ClientTransportPlugin obfs4 exec /tmp/evil arg1'
        ]
        result = _generate(json.dumps(payload))
        self.assertNotEqual(
            result.returncode, 0,
            "non-Bridge directive accepted as a bridge line (injection)",
        )
        self.assertNotIn('/tmp/evil', result.stdout)

    def test_malformed_bridge_token_list_rejected(self):
        ## After collapsing ASCII-space runs and dropping empty tokens (Tor's
        ## tokenization), a line must still be a real 'Bridge' directive with at
        ## least three tokens: an empty token must neither inflate the count nor
        ## shift the transport index. These are addressless, bare, or not a
        ## Bridge directive, and must be rejected.
        for bad in (
            'Bridge obfs4 ',
            'Bridge  ',
            ' obfs4 1.2.3.4:443 FINGERPRINT',
        ):
            with self.subTest(value=bad):
                payload = _blank_payload()
                payload['bridge_line_list'] = [bad]
                result = _generate(json.dumps(payload))
                self.assertNotEqual(
                    result.returncode, 0,
                    f"malformed bridge line {bad!r} accepted",
                )

    def test_interior_double_space_in_bridge_line_accepted(self):
        ## Tor collapses runs of whitespace (SPLIT_IGNORE_BLANK), so a bridge
        ## line with an interior double space is a valid directive the GUI can
        ## produce. The panel must accept it and canonicalize it to single
        ## spaces (make-sane), so that a double space AFTER 'Bridge' does not
        ## leave token[1] empty at a downstream split -- a raw split would read
        ## 'Unrecognized bridge type' for token[1]. Both positions canonicalize
        ## to the same line. RED before the whitespace-collapse tokenization.
        fp = '00112233445566778899AABBCCDDEEFF00112233'
        canonical = f'Bridge obfs4 192.0.2.1:443 {fp}'
        for bridge in (
            f'Bridge  obfs4 192.0.2.1:443 {fp}',
            f'Bridge obfs4  192.0.2.1:443 {fp}',
        ):
            with self.subTest(bridge=bridge):
                payload = _blank_payload()
                payload['bridge_line_list'] = [bridge]
                result = _generate(json.dumps(payload))
                self.assertEqual(
                    result.returncode, 0,
                    f"valid double-space bridge rejected: "
                    f"{result.stdout}{result.stderr}",
                )
                ## Stored canonicalized to single spaces.
                self.assertIn(f'{canonical}\n', result.stdout)

    def test_space_in_proxy_credentials_rejected(self):
        ## A space splits a single-token directive value, which Tor accepts but
        ## the panel's reader cannot parse back -- refuse it at the write
        ## boundary instead of installing an unreadable file.
        for field in ('proxy_username', 'proxy_password', 'proxy_host'):
            with self.subTest(field=field):
                payload = _blank_payload()
                payload.update(
                    proxy_type='SOCKS5', proxy_host='10.0.0.9',
                    proxy_port=1080, proxy_username='alice',
                    proxy_password='wonderland',
                )
                payload[field] = 'has a space'
                result = _generate(json.dumps(payload))
                self.assertNotEqual(
                    result.returncode, 0,
                    f"{field} with a space accepted",
                )

    def test_torrc_metachar_in_proxy_fields_rejected(self):
        ## '#' starts a torrc comment (truncating the value -- a host loses its
        ## port, a credential is cut short) and a trailing '\' is a line
        ## continuation (splicing the next line in). Tor accepts the file but
        ## reads a different value than typed, so reject both at the boundary.
        for field in ('proxy_username', 'proxy_password', 'proxy_host'):
            for bad in ('al#ice', 'tail\\', '"quoted'):
                with self.subTest(field=field, value=bad):
                    payload = _blank_payload()
                    payload.update(
                        proxy_type='SOCKS5', proxy_host='10.0.0.9',
                        proxy_port=1080, proxy_username='alice',
                        proxy_password='wonderland',
                    )
                    payload[field] = bad
                    result = _generate(json.dumps(payload))
                    self.assertNotEqual(
                        result.returncode, 0,
                        f"{field}={bad!r} accepted (torrc metachar)",
                    )

    def test_torrc_metachar_in_bridge_line_rejected(self):
        ## '#' comments out a bridge's trailing options; a trailing '\' splices
        ## the next line in, giving Tor a file it refuses to load. The last case
        ## ends '\' + space: the panel strips the line before writing, so the
        ## space falls away and the '\' becomes the real trailing char -- it must
        ## be judged on the stripped form, not accepted because the raw value
        ## happens to end in whitespace.
        for bad in (
            'Bridge obfs4 1.2.3.4:443 FINGERPRINT cert=abc#dropped iat-mode=0',
            'Bridge obfs4 1.2.3.4:443 FINGERPRINT cert=abc iat-mode=0\\',
            'Bridge obfs4 1.2.3.4:443 FINGERPRINT cert=abc iat-mode=0\\ ',
        ):
            with self.subTest(value=bad):
                payload = _blank_payload()
                payload['bridge_line_list'] = [bad]
                result = _generate(json.dumps(payload))
                self.assertNotEqual(
                    result.returncode, 0,
                    f"bridge line {bad!r} accepted (torrc metachar)",
                )

    def test_interior_metachar_in_proxy_fields_accepted(self):
        ## Tor treats '\' specially only at end-of-line and '"' only at the
        ## start of a value, so an INTERIOR one is literal and must round-trip
        ## (e.g. a DOMAIN\user SOCKS5 name). Do not over-reject it.
        for username in ('DOMAIN\\user', 'ab"cd'):
            with self.subTest(username=username):
                payload = _blank_payload()
                payload.update(
                    proxy_type='SOCKS5', proxy_host='10.0.0.9',
                    proxy_port=1080, proxy_username=username,
                    proxy_password='wonderland',
                )
                result = _generate(json.dumps(payload))
                self.assertEqual(
                    result.returncode, 0,
                    f"interior-metachar {username!r} wrongly rejected",
                )
                ## Match the COMPLETE directive line (trailing newline) so a
                ## trailing-garbage regression (DOMAIN\user-extra) cannot pass.
                self.assertIn(
                    f'Socks5ProxyUsername {username}\n', result.stdout
                )

    def test_unicode_space_padded_hazard_in_proxy_fields_rejected(self):
        ## A proxy value is round-tripped through str.strip() -- make-sane on the
        ## way out, the reloader on the way back -- and str.strip() drops U+00A0,
        ## which Tor does NOT treat as whitespace. So 'secret\' + U+00A0 reloads
        ## as the bare trailing-backslash 'secret\' (a line-continuation splice)
        ## and U+00A0 + '"alice' reloads as the leading-quote '"alice'. The check
        ## must reject the STRIPPED hazard at the boundary (the writer's
        ## unicode-show also refuses the non-ASCII byte, so judging the raw form
        ## would only accept here what the pipeline rejects or corrupts later).
        ## chr(0xA0) keeps the source ASCII while exercising a real U+00A0.
        nbsp = chr(0xA0)
        for field, value in (
            ('proxy_username', nbsp + '"alice'),
            ('proxy_password', 'secret\\' + nbsp),
        ):
            with self.subTest(field=field, value=value):
                payload = _blank_payload()
                payload.update(
                    proxy_type='SOCKS5', proxy_host='10.0.0.9',
                    proxy_port=1080, proxy_username='alice',
                    proxy_password='wonderland',
                )
                payload[field] = value
                result = _generate(json.dumps(payload))
                self.assertNotEqual(
                    result.returncode, 0,
                    f"{field}={value!r} accepted (stripped hazard): "
                    f"{result.stdout}{result.stderr}",
                )

    def test_newline_in_bridge_line_rejected(self):
        ## A newline in a bridge line would smuggle a second directive
        ## (e.g. a ClientTransportPlugin exec of an attacker binary).
        payload = _blank_payload()
        payload['bridge_line_list'] = [
            'Bridge obfs4 10.0.0.1:443 FP\nClientTransportPlugin obfs4 '
            'exec /tmp/evil'
        ]
        result = _generate(json.dumps(payload))
        self.assertNotEqual(
            result.returncode, 0,
            "bridge line with embedded newline accepted (directive injection)",
        )
        self.assertNotIn('/tmp/evil', result.stdout)

    def test_newline_in_proxy_password_rejected(self):
        payload = _blank_payload()
        payload.update(
            proxy_type='SOCKS5', proxy_host='10.0.0.9', proxy_port=1080,
            proxy_username='alice',
            proxy_password='x\nSocks5Proxy 192.0.2.6:9',
        )
        result = _generate(json.dumps(payload))
        self.assertNotEqual(
            result.returncode, 0,
            "proxy password with embedded newline accepted (injection)",
        )
        self.assertNotIn('192.0.2.6', result.stdout)

    def test_unknown_bridge_transport_rejected(self):
        payload = _blank_payload()
        payload['bridge_line_list'] = [
            'Bridge eviltransport 10.0.0.1:443 FP'
        ]
        result = _generate(json.dumps(payload))
        self.assertNotEqual(result.returncode, 0)

    def test_malformed_json_rejected(self):
        result = _generate('not json at all')
        self.assertNotEqual(result.returncode, 0)

    def test_unexpected_field_rejected(self):
        payload = _blank_payload()
        payload['injected'] = 'x'
        result = _generate(json.dumps(payload))
        self.assertNotEqual(result.returncode, 0)

    def test_wrong_type_rejected(self):
        payload = _blank_payload()
        payload['proxy_port'] = 'not-a-number'
        result = _generate(json.dumps(payload))
        self.assertNotEqual(result.returncode, 0)

    def test_empty_payload_rejected(self):
        result = _generate('')
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
