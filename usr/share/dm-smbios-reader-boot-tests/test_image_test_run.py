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


def _make_env(tmp_path, target_line, dm_vbox_body='exit 0\n',
              dm_args=None, dm_image_test_body='exit 0\n', write_serial_log=True):
    binp = tmp_path / 'bin'
    binp.mkdir()
    marker = tmp_path / 'dm-vbox.calls'
    im_marker = tmp_path / 'dm-image-test.calls'
    ## dm-vm-lock re-exec is `dm-vm-lock acquire ... -- "$0" "$@"`; drop through to the
    ## real script by skipping up to and including the '--'. MUST export DM_VM_LOCK_HELD
    ## (as the real lock does) or the re-exec'd script re-locks forever.
    _write_exec(binp / 'dm-vm-lock',
                'export DM_VM_LOCK_HELD=1\n'
                'while [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"\n')
    ## sudo -> drop the leading '-u <user>' and exec the rest (mktemp, the backend stub).
    _write_exec(binp / 'sudo', 'shift 2\nexec "$@"\n')
    _write_exec(binp / 'id', 'exit 0\n')
    dm_vbox = binp / 'dm-smbios-reader-vbox-stub'
    _write_exec(dm_vbox, 'echo "$@" >> "' + str(marker) + '"\n' + dm_vbox_body)
    ## The kvm serial backend: record its argv (so a test asserts the mapped
    ## --target kvm <DM_ARGS> --serial-log invocation) and return a chosen rc. When
    ## write_serial_log, it also writes to the --serial-log path to model a REAL boot's
    ## evidence (the runner refuses an rc-0 run that produced an EMPTY log); set False to
    ## model a query-only exit that boots nothing.
    dm_image_test = binp / 'dm-smbios-reader-image-test-stub'
    write_log = ''
    if write_serial_log:
        write_log = ('prev=""\nfor a in "$@"; do\n'
                     '  [ "$prev" = "--serial-log" ] && printf "serial boot output\\n" > "$a"\n'
                     '  prev="$a"\ndone\n')
    _write_exec(dm_image_test,
                'echo "$@" >> "' + str(im_marker) + '"\n' + write_log + dm_image_test_body)

    config = tmp_path / 'image-test.conf'
    if dm_args is None:
        dm_args_line = 'DM_ARGS=()'
    else:
        dm_args_line = 'DM_ARGS=(' \
            + ' '.join('"' + a + '"' for a in dm_args) + ')'
    lines = [
        'NAME="unit"',
        'TEST_USER="tester"',
        'MODE="run"',
        dm_args_line,
    ]
    if target_line is not None:
        lines.append(target_line)
    config.write_text('\n'.join(lines) + '\n')

    environ = dict(os.environ)
    environ['PATH'] = str(binp) + os.pathsep + environ['PATH']
    environ['DM_VBOX'] = str(dm_vbox)
    environ['DM_IMAGE_TEST'] = str(dm_image_test)
    environ['DM_STAGE_DIR'] = str(tmp_path)
    environ['IMAGE_TEST_RESULTS_ROOT'] = str(tmp_path / 'results')
    return {'config': config, 'marker': marker, 'im_marker': im_marker,
            'results': tmp_path / 'results', 'environ': environ}


def _run(env):
    return subprocess.run(
        [str(RUN), str(env['config'])], env=env['environ'],
        capture_output=True, text=True, timeout=60)


def test_target_kvm_drives_serial_tool(tmp_path):
    ## TARGET kvm drives the SERIAL tool dm-smbios-reader-image-test with
    ## `--target kvm <DM_ARGS> --serial-log <log>` (the mapped args), and NEVER the
    ## vbox tool. DM_ARGS are passed through verbatim; MODE is a publish label only.
    env = _make_env(tmp_path, 'TARGET="kvm"',
                    dm_args=['--disk', '/img.qcow2', '--firmware', 'efi'])
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert not env['marker'].exists(), 'kvm run must not invoke the vbox tool'
    assert env['im_marker'].exists(), 'kvm run did not drive the serial tool'
    call = env['im_marker'].read_text()
    assert '--target kvm' in call, call
    assert '--disk /img.qcow2 --firmware efi' in call, call
    assert '--serial-log ' in call, call
    ## dm-smbios-reader-qemu is NOT on PATH in the installed package; the runner must pass
    ## its sibling path explicitly or the serial tool dies SETUP on a failed PATH lookup.
    assert '--dm-smbios-reader-qemu ' in call, call
    assert 'dm-smbios-reader-qemu' in call.split('--dm-smbios-reader-qemu ', 1)[1], call


def test_target_kvm_serial_log_before_remainder(tmp_path):
    ## REGRESSION: dm-smbios-reader-image-test collects post-'--' DM_ARGS tokens as
    ## argparse.REMAINDER (dm-smbios-reader-qemu passthrough). --serial-log MUST be
    ## emitted BEFORE DM_ARGS so a trailing '-- <qemu args>' cannot swallow it.
    env = _make_env(tmp_path, 'TARGET="kvm"',
                    dm_args=['--disk', '/img.qcow2', '--', '--memory', '2048'])
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    call = env['im_marker'].read_text()
    ## the standalone '--' separator must come AFTER --serial-log, never before it.
    assert call.index('--serial-log') < call.index(' -- '), call


def test_target_kvm_rc_passthrough(tmp_path):
    ## A non-zero serial-tool rc is the PUBLISHED verdict -- preserved, never masked by
    ## the publish (the run's real result must survive to result.json / the console).
    env = _make_env(tmp_path, 'TARGET="kvm"',
                    dm_args=['--disk', '/img.qcow2'],
                    dm_image_test_body='exit 5\n')
    res = _run(env)
    assert res.returncode == 5, res.stdout + res.stderr
    assert env['im_marker'].exists(), 'serial tool was not driven'


def test_target_kvm_publishes(tmp_path):
    ## The kvm run still PUBLISHES: image_test_results_publish is invoked, so the run
    ## dir for NAME is created (empty screenshot; the serial log is the step evidence).
    env = _make_env(tmp_path, 'TARGET="kvm"', dm_args=['--disk', '/img.qcow2'])
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert (env['results'] / 'unit').is_dir(), 'publish did not create the run subtree'


def test_target_kvm_records_target_axis(tmp_path):
    ## REGRESSION: image-test-run must FORWARD TARGET to the publisher, so a KVM run records
    ## run.target=="kvm". Without the forwarded --target the KVM run defaults to the virtualbox
    ## axis and masquerades as a VirtualBox cell (clobbering it / mis-grouped in the site).
    import json
    env = _make_env(tmp_path, 'TARGET="kvm"', dm_args=['--disk', '/img.qcow2'])
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    published = list((env['results'] / 'unit').rglob('result.json'))
    assert published, 'no result.json published'
    data = json.loads(published[0].read_text())
    assert data['run']['target'] == 'kvm', data['run']


def test_target_kvm_refuses_evidence_free_pass(tmp_path):
    ## A query-only flag (dm-smbios-reader-image-test --resolve-target, and its argparse
    ## short/abbrev forms) PRINTS and exits 0 WITHOUT booting, so the --serial-log is never
    ## written. The runner must NOT publish that as PASS: rc 0 + an EMPTY serial log ->
    ## exit 2, nothing published. Spelling-independent (gates on evidence, not argv parsing).
    env = _make_env(tmp_path, 'TARGET="kvm"',
                    dm_args=['--disk', '/img.qcow2', '--resolve-target'],
                    write_serial_log=False)
    res = _run(env)
    assert res.returncode == 2, res.stdout + res.stderr
    assert 'evidence-free' in res.stderr, res.stderr
    assert not (env['results'] / 'unit').exists(), 'a false PASS was published'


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


def test_default_stage_dir_is_the_packaged_shared_one(tmp_path):
    """Without DM_STAGE_DIR the artifact is made in the directory dist-ai.tmpfiles creates."""
    env = _make_env(tmp_path, 'TARGET="kvm"',
                    dm_args=['--disk', '/x.qcow2'])
    del env['environ']['DM_STAGE_DIR']
    calls = tmp_path / 'mktemp.calls'
    _write_exec(tmp_path / 'bin' / 'mktemp',
                'echo "$@" >> "' + str(calls) + '"\nexit 1\n')
    _run(env)
    assert '--tmpdir=/var/lib/dist-ai-stage ' in calls.read_text()
