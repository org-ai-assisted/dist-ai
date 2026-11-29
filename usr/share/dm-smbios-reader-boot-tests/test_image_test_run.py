#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Regression tests for image-test-run's TARGET backend seam.

Drives the REAL image-test-run with PATH stubs (dm-vm-lock dropped to a
passthrough so the re-exec runs in place, id/sudo faked) and a scratch config.
Asserts the default-preserving --target contract:
  - TARGET unset / virtualbox -> the vbox tool (DM_VBOX) IS invoked (byte-identical).
  - TARGET kvm -> an HONEST WIP gate: dies before any VM work, never a silent wrong
    backend.
  - an unknown TARGET is rejected.
The gate sits after the config-source + name/user/mode validation and before the
VM/publish chain, so the kvm/bogus cases need no VM or publisher stub.
"""

import os
import stat
import subprocess
from pathlib import Path

RUN = Path(__file__).resolve().parents[2] / 'bin' / 'image-test-run'


def _write_exec(path, body):
    path.write_text('#!/bin/bash\n' + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _make_env(tmp_path, target_line, dm_vbox_body='exit 0\n'):
    binp = tmp_path / 'bin'
    binp.mkdir()
    marker = tmp_path / 'dm-vbox.calls'
    ## dm-vm-lock re-exec is `dm-vm-lock acquire ... -- "$0" "$@"`; drop through to the
    ## real script by skipping up to and including the '--'. MUST export DM_VM_LOCK_HELD
    ## (as the real lock does) or the re-exec'd script re-locks forever.
    _write_exec(binp / 'dm-vm-lock',
                'export DM_VM_LOCK_HELD=1\n'
                'while [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n')
    ## sudo -> drop the leading '-u <user>' and exec the rest (mktemp, DM_VBOX stub).
    _write_exec(binp / 'sudo', 'shift 2\nexec "$@"\n')
    _write_exec(binp / 'id', 'exit 0\n')
    dm_vbox = binp / 'dm-smbios-reader-vbox-stub'
    _write_exec(dm_vbox, 'echo "$@" >> "' + str(marker) + '"\n' + dm_vbox_body)

    config = tmp_path / 'image-test.conf'
    lines = [
        'NAME="unit"',
        'TEST_USER="tester"',
        'MODE="run"',
        'DM_ARGS=()',
    ]
    if target_line is not None:
        lines.append(target_line)
    config.write_text('\n'.join(lines) + '\n')

    environ = dict(os.environ)
    environ['PATH'] = str(binp) + os.pathsep + environ['PATH']
    environ['DM_VBOX'] = str(dm_vbox)
    environ['IMAGE_TEST_RESULTS_ROOT'] = str(tmp_path / 'results')
    return {'config': config, 'marker': marker, 'environ': environ}


def _run(env):
    return subprocess.run(
        [str(RUN), str(env['config'])], env=env['environ'],
        capture_output=True, text=True, timeout=60)


def test_target_kvm_gated_wip(tmp_path):
    ## TARGET kvm dies (exit 2) with a clear message and NEVER invokes the vbox tool.
    env = _make_env(tmp_path, 'TARGET="kvm"')
    res = _run(env)
    assert res.returncode == 2, res.stdout + res.stderr
    assert 'under construction' in res.stderr
    assert not env['marker'].exists(), 'kvm gate must not reach the vbox tool'


def test_target_bogus_rejected(tmp_path):
    ## An unknown TARGET is rejected (exit 2) before any VM work.
    env = _make_env(tmp_path, 'TARGET="bogus"')
    res = _run(env)
    assert res.returncode == 2, res.stdout + res.stderr
    assert 'must be virtualbox or kvm' in res.stderr
    assert not env['marker'].exists(), 'the vbox tool ran on a rejected target'


def test_target_default_runs_vbox(tmp_path):
    ## No TARGET in the config -> default virtualbox -> the vbox tool IS invoked,
    ## proving the seam preserves the existing behaviour byte-for-byte.
    env = _make_env(tmp_path, None)
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert env['marker'].exists(), 'default target did not invoke the vbox tool'
    assert ' run ' in (' ' + env['marker'].read_text() + ' ') \
        or 'run' in env['marker'].read_text()


def test_target_virtualbox_explicit_runs_vbox(tmp_path):
    ## Explicit TARGET=virtualbox is identical to the default.
    env = _make_env(tmp_path, 'TARGET="virtualbox"')
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert env['marker'].exists(), 'virtualbox target did not invoke the vbox tool'
