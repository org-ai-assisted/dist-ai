#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for the tcp-tor-control privileged helper's dispatch logic.

tcp-tor-control is source-able (sourceable skill): this test sources the REAL
script under bash with a stubbed systemctl (via the SYSTEMCTL_BIN seam) and
asserts the argument -> systemctl-action mapping plus the rejection of an
unknown or missing argument -- no root, no systemd, no real Tor. An invalid
argument must NOT reach systemctl.
"""

import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


## Resolve the interpreter + a PATH from TRUSTED directories only, so a poisoned
## inherited PATH cannot substitute a fake `bash` and forge the probe's output,
## making the source-safety regression pass without running the real script.
_TRUSTED_PATH = '/usr/bin:/bin'
_BASH = shutil.which('bash', path=_TRUSTED_PATH)
if _BASH is None:
    raise SystemExit(f"bash not found on {_TRUSTED_PATH}")


def _repo() -> Path:
    ## TCP_REPO points at the tor-control-panel checkout under test; unset means
    ## the installed helper at the same path under '/'.
    repo = os.environ.get('TCP_REPO', '').strip()
    return Path(repo) if repo else Path('/')


_SCRIPT = _repo() / 'usr/libexec/tor-control-panel/tcp-tor-control'
if not _SCRIPT.is_file():
    raise SystemExit(
        f"required helper not found: {_SCRIPT} "
        f"(set TCP_REPO to the tor-control-panel checkout)"
    )


def _helper_scripts_path() -> str:
    ## tcp-tor-control sources check_runtime.bsh (the was_executed provider)
    ## from helper-scripts. Prefer the wired env (dist-ai-tests-all / CI sets
    ## it), else the sibling checkout, else the installed /usr/libexec.
    env_path = os.environ.get('HELPER_SCRIPTS_PATH', '').strip()
    if env_path:
        return env_path
    sibling = _repo().parent / 'helper-scripts'
    if (sibling / 'usr/libexec/helper-scripts/check_runtime.bsh').is_file():
        return str(sibling)
    return ''


def _dispatch(verb_args):
    """Source tcp-tor-control and call tcp_tor_control with verb_args.

    Returns (CompletedProcess, recorded_systemctl_calls_text).
    """
    with tempfile.TemporaryDirectory(prefix='tcp-tor-control-test-') as tmp:
        record = Path(tmp) / 'systemctl-calls'
        stub = Path(tmp) / 'systemctl-stub'
        stub.write_text(
            '#!/bin/bash\n'
            f'printf "%s\\n" "$*" >> {shlex.quote(str(record))}\n'
        )
        stub.chmod(0o755)

        env = dict(os.environ)
        env['HELPER_SCRIPTS_PATH'] = _helper_scripts_path()
        env['SYSTEMCTL_BIN'] = str(stub)

        program = (
            f'source {shlex.quote(str(_SCRIPT))}; tcp_tor_control "$@"'
        )
        proc = subprocess.run(
            ['bash', '-c', program, 'bash', *verb_args],
            capture_output=True, text=True, env=env, timeout=30, check=False,
        )
        recorded = record.read_text() if record.exists() else ''
        return proc, recorded


class TestTorControlDispatch(unittest.TestCase):
    def test_each_verb_maps_to_systemctl_action(self):
        for verb in ('reload', 'restart', 'stop', 'status'):
            with self.subTest(verb=verb):
                proc, recorded = _dispatch([verb])
                self.assertEqual(
                    proc.returncode, 0,
                    f"{verb} rejected: {proc.stdout}{proc.stderr}",
                )
                self.assertEqual(
                    recorded.strip(),
                    f"--no-pager {verb} tor@default",
                )

    def test_unknown_argument_rejected_and_no_systemctl(self):
        proc, recorded = _dispatch(['bogus'])
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(recorded, '', "systemctl ran for an invalid argument")

    def test_missing_argument_rejected_and_no_systemctl(self):
        proc, recorded = _dispatch([])
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(recorded, '', "systemctl ran for a missing argument")

    def test_source_without_check_runtime_bsh_does_not_kill_caller(self):
        ## When check_runtime.bsh cannot be sourced, was_executed is undefined
        ## and the script must bail. It is source-able (unit tests source it), so
        ## that bail must RETURN nonzero to the caller, never 'exit' -- an exit
        ## in a sourced file terminates the sourcing shell (here, this test).
        with tempfile.TemporaryDirectory(prefix='tcp-no-helper-') as tmp:
            ## Minimal env: a polluted BASH_ENV or an exported shell function
            ## (e.g. `source`) in an inherited environment could print the
            ## sentinel or short-circuit the real `source`, making this pass
            ## WITHOUT tcp-tor-control running. Pass only PATH (so bash resolves)
            ## and HELPER_SCRIPTS_PATH pointing where no check_runtime.bsh exists,
            ## so the script's `source ... || true` leaves was_executed undefined.
            env = {
                'PATH': _TRUSTED_PATH,
                'HELPER_SCRIPTS_PATH': tmp,
            }
            program = (
                f'source {shlex.quote(str(_SCRIPT))}; '
                f'echo "ALIVE src_rc=$?"'
            )
            proc = subprocess.run(
                [_BASH, '--noprofile', '--norc', '-c', program, 'bash'],
                capture_output=True, text=True, env=env, timeout=30, check=False,
            )
        ## The REAL script ran and reached its bail -- its own error on stderr
        ## proves it, so a vacuous pass (env echoing the sentinel without the
        ## script running) is ruled out.
        self.assertIn(
            'cannot source check_runtime.bsh', proc.stderr,
            f"tcp-tor-control bail did not run: {proc.stdout}{proc.stderr}",
        )
        ## Shell survived the failed source: the sentinel after it still ran.
        self.assertIn(
            'ALIVE', proc.stdout,
            f"sourcing killed the caller shell: {proc.stdout}{proc.stderr}",
        )
        ## ...and the bail still reported failure, not a false success.
        self.assertNotIn(
            'src_rc=0', proc.stdout,
            f"missing check_runtime.bsh reported success: {proc.stdout}",
        )


if __name__ == '__main__':
    unittest.main()
