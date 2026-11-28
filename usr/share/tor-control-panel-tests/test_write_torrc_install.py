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
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


## Resolve the interpreter + a PATH from TRUSTED directories only, so a poisoned
## inherited PATH cannot substitute a fake `bash` (or helper) and forge a probe's
## output, making a security regression pass without running the real script.
_TRUSTED_PATH = '/usr/bin:/bin'
_BASH = shutil.which('bash', path=_TRUSTED_PATH)
if _BASH is None:
    raise SystemExit(f"bash not found on {_TRUSTED_PATH}")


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


def _helper_scripts_root() -> Path:
    ## tcp-write-torrc sources check_runtime.bsh (the was_executed provider) and
    ## lockfile.sh as ${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/... --
    ## so an unset HELPER_SCRIPTS_PATH means the installed root '/'. Return an
    ## ABSOLUTE root (a relative one would symlink-to a dangling target below):
    ## the wired env first, then a sibling checkout, then the installed tree.
    env_path = os.environ.get('HELPER_SCRIPTS_PATH', '').strip()
    if env_path:
        return Path(env_path).resolve()
    sibling = _repo().parent / 'helper-scripts'
    if (sibling / 'usr/libexec/helper-scripts/check_runtime.bsh').is_file():
        return sibling.resolve()
    installed = Path('/')
    if (installed / 'usr/libexec/helper-scripts/check_runtime.bsh').is_file():
        return installed
    raise SystemExit(
        "check_runtime.bsh not found; set HELPER_SCRIPTS_PATH, place a "
        "helper-scripts checkout beside the tor-control-panel checkout, or "
        "install helper-scripts under /usr/libexec"
    )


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
        ## The tor-control-panel-tests runner exports HELPER_SCRIPTS_PATH and
        ## derives PATH/PYTHONPATH from it, so tcp-write-torrc sources
        ## check_runtime.bsh and its bare `unicode-show` resolves. Only the
        ## generator's own tor_control_panel package is suite-specific; prepend
        ## TCP_REPO's dist-packages to the inherited PYTHONPATH for it.
        tcp_packages = str(_repo() / 'usr/lib/python3/dist-packages')
        inherited = env.get('PYTHONPATH', '')
        env['PYTHONPATH'] = (
            os.pathsep.join([tcp_packages, inherited]) if inherited
            else tcp_packages
        )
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

    def test_source_without_check_runtime_bsh_does_not_kill_caller(self):
        ## tcp-write-torrc is source-able (this suite sources it). If
        ## check_runtime.bsh cannot be sourced, the bail must RETURN nonzero,
        ## never 'exit' -- an exit in a sourced file kills the sourcing shell.
        with tempfile.TemporaryDirectory(prefix='tcp-wt-no-helper-') as tmp:
            ## Minimal, TRUSTED env (no BASH_ENV / exported functions and no
            ## inherited PATH can fake a pass); HELPER_SCRIPTS_PATH points where
            ## no check_runtime.bsh exists.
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
        ## The REAL script ran and reached its bail (its own stderr error proves
        ## it), then returned without killing the sourcing shell.
        self.assertIn(
            'cannot source check_runtime.bsh', proc.stderr,
            f"tcp-write-torrc bail did not run: {proc.stdout}{proc.stderr}",
        )
        self.assertIn(
            'ALIVE', proc.stdout,
            f"sourcing killed the caller shell: {proc.stdout}{proc.stderr}",
        )
        self.assertNotIn(
            'src_rc=0', proc.stdout,
            f"missing check_runtime.bsh reported success: {proc.stdout}",
        )

    def test_missing_lockfile_aborts_before_running_unlocked(self):
        ## The lock (lockfile.sh re-execs under flock) is sourced in the
        ## executed-only block, and errexit lives inside main(), so without
        ## `|| exit 1` a missing lockfile.sh would fall through to main() and
        ## write the shared FIFO + temp files UNLOCKED. Executing with
        ## check_runtime.bsh present but lockfile.sh absent must abort BEFORE
        ## main() runs.
        real_check_runtime = (
            _helper_scripts_root()
            / 'usr/libexec/helper-scripts/check_runtime.bsh'
        )
        if not real_check_runtime.is_file():
            raise SystemExit(f"check_runtime.bsh not found: {real_check_runtime}")
        with tempfile.TemporaryDirectory(prefix='tcp-no-lock-') as tmp:
            ## A helper dir with the REAL check_runtime.bsh (symlink, not a copy)
            ## so was_executed is defined and the auto-run block is entered, but
            ## NO lockfile.sh.
            helper_dir = Path(tmp) / 'usr/libexec/helper-scripts'
            helper_dir.mkdir(parents=True)
            ## _helper_scripts_root() is absolute, so this symlink resolves from
            ## any CWD -- a dangling (relative) one would make the writer bail at
            ## the runtime-helper check instead, never reaching the lockfile.
            (helper_dir / 'check_runtime.bsh').symlink_to(real_check_runtime)
            env = {
                'PATH': _TRUSTED_PATH,
                'HELPER_SCRIPTS_PATH': tmp,
            }
            ## PRIVLEAP_CALLER_UID is intentionally unset: if the bail is
            ## dropped, main() reaches its 'Cannot get client UID!' check -- the
            ## tell that it fell through unlocked. The fixed script exits at the
            ## lockfile source, before main(), so that message never appears.
            proc = subprocess.run(
                [_BASH, '--noprofile', '--norc', str(_SCRIPT)],
                capture_output=True, text=True, env=env, timeout=30, check=False,
            )
        ## check_runtime.bsh MUST have sourced (so was_executed is defined and
        ## the auto-run block is entered); otherwise the writer bailed at the
        ## runtime-helper check and never exercised the lockfile guard -- a
        ## vacuous pass this asserts against.
        self.assertNotIn(
            'cannot source check_runtime.bsh', proc.stderr,
            f"check_runtime.bsh did not source; lockfile guard untested: "
            f"{proc.stdout}{proc.stderr}",
        )
        self.assertNotEqual(
            proc.returncode, 0,
            f"writer did not abort on missing lockfile: "
            f"{proc.stdout}{proc.stderr}",
        )
        self.assertNotIn(
            'Cannot get client UID', proc.stderr,
            f"main() ran despite missing lock (fell through): {proc.stderr}",
        )


if __name__ == '__main__':
    unittest.main()
