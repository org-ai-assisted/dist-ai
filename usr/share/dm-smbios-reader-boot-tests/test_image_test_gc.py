#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Regression tests for image-test-gc's fail-closed VM cleanup.

Guards the reviewdrain/CodeRabbit finding: a `VBoxManage list vms` failure inside a
process substitution did NOT propagate (errexit/pipefail could not see it), so the
script wiped the VM folder and printed "done" while registrations survived; the
unregister failure was also swallowed. The fix rc-checks the list via an assignment
(not <(...)) and makes unregister strict. These tests drive the REAL image-test-gc
with PATH stubs (sudo dropped to a passthrough, VBoxManage/virsh/getent/id/safe-rm
faked) and assert it aborts BEFORE the folder wipe when list or unregister fails.

The kvm (`--target kvm`) backend mirrors the fail-closed goal against libvirt
qemu:///session: an rc-checked `virsh list` (a broken list aborts before any wipe),
BEST-EFFORT `undefine` with every metadata flag (a quirky/transient domain never wedges
the GC), a GUARANTEED images-dir wipe run AS THE EPH USER (so a planted intermediate
symlink cannot escape to a protected target), and a post-wipe re-list so "done" never
masks a surviving domain. It NEVER issues `--remove-all-storage` -- storage is reclaimed
by wiping only the eph user's PRIVATE images dir, so a shared pool base (a persist-*
account's volume) can never be in scope.
"""

import os
import stat
import subprocess
from pathlib import Path

import pytest

GC = Path(__file__).resolve().parents[2] / 'bin' / 'image-test-gc'


def _write_exec(path, body):
    path.write_text('#!/bin/bash\n' + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture
def env(tmp_path):
    """A stub PATH + env so the real image-test-gc runs unprivileged.

    sudo -> drop the leading '-u <user>' and exec the rest (so VBoxManage/virsh resolve
    to the stubs below); id -> user exists; getent -> a home under tmp; safe-rm (vbox arm)
    AND rm (kvm images wipe, run `sudo -u <user> -- rm`) -> record their args to a marker
    so a test can assert the wipe target; virsh -> record its args to a marker (the kvm
    backend) so a test can assert destroy/undefine ran and NO `--remove-all-storage` (the
    shared-base safety crux) was ever issued.
    """
    binp = tmp_path / 'bin'
    binp.mkdir()
    home = tmp_path / 'ephhome'
    home.mkdir()
    marker = tmp_path / 'safe-rm.calls'
    virsh_marker = tmp_path / 'virsh.calls'
    _write_exec(binp / 'sudo', 'shift 2\nexec "$@"\n')
    ## vbox-exec-local VM as-owner --host-user USER -- CMD...
    _write_exec(binp / 'vbox-exec-local', 'shift 5\nexec "$@"\n')
    _write_exec(binp / 'id', 'exit 0\n')
    ## getent echoes the home path; build it plainly to avoid quoting games.
    _write_exec(binp / 'getent',
                'echo "eph-inst-kicksecure-built:x:9999:9999::' + str(home) + ':/bin/bash"\n')
    ## Record each removal invocation's argv LOSSLESSLY: args joined by NUL, invocation
    ## terminated by newline. `echo "$@"` would be LOSSY -- it joins with spaces, so a
    ## single operand that CONTAINS a space is indistinguishable from several operands, and
    ## a boundary-blind safety assertion would then accept a dangerous multi-operand wipe.
    ## NUL is the one byte a filesystem path cannot contain, so it frames argv exactly.
    rec = ('printf \'%s\\0\' "$@" >> "' + str(marker) + '"\n'
           'printf \'\\n\' >> "' + str(marker) + '"\n')
    _write_exec(binp / 'safe-rm', rec)
    ## plain rm: the kvm images wipe runs `sudo -u <user> -- rm` (NOT safe-rm, whose
    ## per-user denylist the untrusted eph user could use to skip the wipe). Record only
    ## (non-deleting) so a test can assert the post-wipe reclaim check and the exact argv.
    _write_exec(binp / 'rm', rec)
    ## Default virsh stub: record every call; `list` emits nothing. The kvm tests
    ## override it to emit domains / inject a list/undefine failure.
    _write_exec(binp / 'virsh',
                'echo "$@" >> "' + str(virsh_marker) + '"\n')
    environ = dict(os.environ)
    environ['PATH'] = str(binp) + os.pathsep + environ['PATH']
    return {'bin': binp, 'home': home, 'marker': marker,
            'virsh_marker': virsh_marker, 'environ': environ}


def _run(env, user='eph-inst-kicksecure-built'):
    return subprocess.run(
        [str(GC), user], env=env['environ'],
        capture_output=True, text=True, timeout=60)


def test_list_failure_aborts_before_wipe(env):
    ## VBoxManage `list vms` fails -> the script must abort non-zero and NEVER reach
    ## the folder wipe or print "done" (the exact silent-pass the fix closes).
    _write_exec(env['bin'] / 'VBoxManage',
                'case "$1" in list) exit 1 ;; *) exit 0 ;; esac\n')
    res = _run(env)
    assert res.returncode != 0, res.stdout + res.stderr
    assert not env['marker'].exists(), 'safe-rm ran despite the list failure'
    assert 'done' not in res.stdout


def test_unregister_failure_aborts(env):
    ## list returns a VM but unregister fails -> strict: script aborts non-zero.
    _write_exec(env['bin'] / 'VBoxManage',
                'case "$1" in\n'
                '  list) echo \'"vm1" {00000000-0000-0000-0000-000000000001}\' ;;\n'
                '  unregistervm) exit 1 ;;\n'
                '  *) exit 0 ;;\n'
                'esac\n')
    res = _run(env)
    assert res.returncode != 0, res.stdout + res.stderr


def test_unreachable_running_vm_is_not_deleted(env):
    ## vbox-exec-local refuses a running VM that VBoxManage cannot reach -> no unregister by
    ## another way, no folder wipe. Canary: a plain `sudo VBoxManage` deletes it.
    deleted = env['home'] / 'unregistered'
    _write_exec(env['bin'] / 'VBoxManage',
                'case "$1" in\n'
                '  list) echo \'"vm1" {00000000-0000-0000-0000-000000000001}\' ;;\n'
                '  unregistervm) touch "' + str(deleted) + '" ;;\n'
                'esac\n')
    _write_exec(env['bin'] / 'vbox-exec-local', 'exit 1\n')
    res = _run(env)
    assert res.returncode != 0, res.stdout + res.stderr
    assert not deleted.exists(), 'the running VM was unregistered'
    assert not env['marker'].exists(), 'safe-rm ran despite the refusal'


def test_happy_path_wipes_and_reports_done(env):
    ## canary: list ok + unregister ok -> exits 0, wipes the folder, prints "done".
    ## (If this passed while the failure cases above also "passed", the stubs would
    ## be inert -- so this proves the harness actually exercises the script.)
    _write_exec(env['bin'] / 'VBoxManage',
                'case "$1" in\n'
                '  list) echo \'"vm1" {00000000-0000-0000-0000-000000000001}\' ;;\n'
                '  *) exit 0 ;;\n'
                'esac\n')
    res = _run(env)
    assert res.returncode == 0, res.stdout + res.stderr
    assert 'done' in res.stdout
    assert env['marker'].exists(), 'safe-rm was not invoked on the happy path'


def test_persist_leak_refused(env):
    ## The dedicated leak account (persist-leak-) is PERSISTENT -- gc must refuse it
    ## exactly like the golden fleet (persist-*), never wiping the pre-imported
    ## clean-live Whonix pair that restore_fresh depends on each run.
    _write_exec(env['bin'] / 'VBoxManage', 'exit 0\n')
    res = _run(env, 'persist-leak-whonix')
    assert res.returncode != 0, res.stdout + res.stderr
    assert not env['marker'].exists(), 'safe-rm ran on a persist-leak- account'


def test_persist_refused(env):
    ## persist-* is the golden fleet: refused BEFORE any VBox call or folder wipe.
    _write_exec(env['bin'] / 'VBoxManage', 'exit 0\n')
    res = _run(env, 'persist-inst-whonix')
    assert res.returncode != 0, res.stdout + res.stderr
    assert not env['marker'].exists(), 'safe-rm ran on a persist- account'


def test_unknown_prefix_refused(env):
    ## default-deny: a name in neither the install nor the leak namespace is refused.
    _write_exec(env['bin'] / 'VBoxManage', 'exit 0\n')
    res = _run(env, 'random-user')
    assert res.returncode != 0, res.stdout + res.stderr
    assert not env['marker'].exists(), 'safe-rm ran on an unknown-prefix account'


def _run_target(env, *args, user='eph-inst-kicksecure-built'):
    ## Drive the REAL image-test-gc with leading --target args before the user.
    return subprocess.run(
        [str(GC), *args, user], env=env['environ'],
        capture_output=True, text=True, timeout=60)


def test_target_bogus_rejected(env):
    ## An unknown --target is rejected (exit 2) before any wipe.
    _write_exec(env['bin'] / 'VBoxManage', 'exit 0\n')
    res = _run_target(env, '--target', 'bogus')
    assert res.returncode == 2, res.stdout + res.stderr
    assert 'must be virtualbox or kvm' in res.stderr
    assert not env['marker'].exists(), 'safe-rm ran on a rejected target'


def _kvm_images_dir(env):
    ## Where the kvm arm wipes: the eph user's PRIVATE session-pool images dir under the
    ## (stubbed) home. The shared base is never here (it is a persist-* pool volume).
    return str(env['home'] / '.local' / 'share' / 'libvirt' / 'images')


def _removal_argvs(env):
    ## Parse the NUL-framed removal marker back into one argv list per invocation (args
    ## joined by NUL, invocations by newline -- see the fixture). Exact for every path the
    ## wipe can produce: a spaced operand stays ONE operand, an extra operand changes the
    ## list, and a GENUINE empty operand is preserved -- split drops ONLY the trailing framing
    ## NUL ([:-1]: the fixture terminates every invocation with a NUL, so the final split field
    ## is always empty framing, never a real operand; an `if a != ''` filter would instead drop
    ## a real '' and let `rm -- '' <dir>` masquerade as the safe form). SCOPE: the newline
    ## invocation framing is unambiguous because images_dir is a getent passwd field-6 home,
    ## which cannot hold a newline/CR/NUL (passwd is newline-delimited, colon-separated) and
    ## the script emits a fixed single operand -- so a control-byte path is unreachable, and a
    ## non-UTF8 path fails closed: read_text(encoding='utf-8') raises REGARDLESS of locale
    ## (the bare default decodes under the locale charset and would not raise under latin-1).
    raw = env['marker'].read_text(encoding='utf-8')
    return [inv.split('\0')[:-1] for inv in raw.split('\n') if inv]


## The undefine flags the kvm arm now passes (every metadata class, so a managed-save /
## snapshot / checkpoint domain can actually be removed) plus the '--' options terminator.
_UNDEFINE_FLAGS = '--nvram --managed-save --snapshots-metadata --checkpoints-metadata --'


def _seed_virsh(env, domains, undefine='ok', destroy='noop'):
    """Write a STATEFUL virsh stub so the gc's post-wipe re-list sees real state.

    `list` prints the live domain set; `undefine` (and, for a transient, `destroy`)
    removes its target domain from that set; so after the loop the re-list reflects
    what truly survived. undefine='fail' makes undefine exit 1 WITHOUT removing (a
    domain that refuses to undefine); destroy='remove' models a transient domain that
    `destroy` deletes entirely (its later undefine then "fails" harmlessly).
    """
    state = env['bin'].parent / 'virsh-state'
    state.write_text(''.join(d + '\n' for d in domains))
    rm_dom = (
        'dom="${@: -1}"\n'
        'grep -vxF -- "$dom" "' + str(state) + '" > "' + str(state) + '.new" 2>/dev/null || true\n'
        'mv -- "' + str(state) + '.new" "' + str(state) + '" 2>/dev/null || true\n'
        'exit 0')
    und = 'exit 1' if undefine == 'fail' else rm_dom
    des = rm_dom if destroy == 'remove' else 'exit 0'
    _write_exec(env['bin'] / 'virsh',
                'echo "$@" >> "' + str(env['virsh_marker']) + '"\n'
                'case "$3" in\n'
                '  list) grep -v "^$" "' + str(state) + '" 2>/dev/null; exit 0 ;;\n'
                '  destroy) ' + des + ' ;;\n'
                '  undefine) ' + und + ' ;;\n'
                '  *) exit 0 ;;\n'
                'esac\n')
    return state


def test_target_kvm_wipes_domains_then_images(env):
    ## kvm happy path: list returns two defined domains -> destroy + undefine each, the
    ## undefine removing it, then safe-rm the PRIVATE images dir; the post-wipe re-list is
    ## empty -> exit 0, prints "done". Canary that the stubs are live: both undefine calls
    ## AND the images-dir safe-rm must be recorded.
    _seed_virsh(env, ['eph-dom-a', 'eph-dom-b'])
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode == 0, res.stdout + res.stderr
    assert 'done' in res.stdout
    calls = env['virsh_marker'].read_text()
    assert 'undefine ' + _UNDEFINE_FLAGS + ' eph-dom-a' in calls, calls
    assert 'undefine ' + _UNDEFINE_FLAGS + ' eph-dom-b' in calls, calls
    assert 'destroy -- eph-dom-a' in calls and 'destroy -- eph-dom-b' in calls, calls
    assert env['marker'].exists(), 'images-dir safe-rm did not run'
    assert _kvm_images_dir(env) in env['marker'].read_text()


def test_target_kvm_undefine_metadata_flags(env):
    ## REGRESSION: undefine must carry EVERY metadata flag -- a bare `undefine --nvram`
    ## REFUSES a domain with a managed-save image, snapshot, or checkpoint metadata and
    ## (pre-fix, when strict) wedged the GC. '--' guards a '-'-leading domain name.
    _seed_virsh(env, ['eph-dom-a'])
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode == 0, res.stdout + res.stderr
    calls = env['virsh_marker'].read_text()
    for flag in ('--nvram', '--managed-save', '--snapshots-metadata', '--checkpoints-metadata'):
        assert flag in calls, (flag, calls)
    assert 'undefine ' + _UNDEFINE_FLAGS + ' eph-dom-a' in calls, calls


def test_target_kvm_never_removes_shared_storage(env):
    ## SAFETY CRUX: the kvm wipe must NEVER issue a command that could delete a shared
    ## pool base -- no `--remove-all-storage` in any virsh call, and the ONLY removal is
    ## the exact safe argv wiping just the eph user's private images dir. Any extra operand
    ## (a shared base anywhere on the line), any second removal, or any other path fails.
    _seed_virsh(env, ['eph-dom-a'])
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode == 0, res.stdout + res.stderr
    assert '--remove-all-storage' not in env['virsh_marker'].read_text()
    images_dir = _kvm_images_dir(env)
    ## The kvm arm issues EXACTLY ONE removal, with the exact argv
    ## `rm --recursive --force -- <images_dir>`. Compare the BOUNDARY-EXACT argv list (from
    ## the NUL-framed marker), never a string split of a space-joined line: `rm` deletes
    ## every operand wherever placed (even before '--', options are permuted), so any extra
    ## operand ANYWHERE, any second invocation, or any other path changes this list and
    ## fails -- and a spaced path stays a single operand, so no false fail either.
    argvs = _removal_argvs(env)
    assert argvs == [['--recursive', '--force', '--', images_dir]], argvs
    assert 'VirtualBox' not in env['marker'].read_text()


def test_target_kvm_removal_argv_boundaries_preserved(env, tmp_path):
    ## REGRESSION (boundary-preserving record): a home path CONTAINING SPACES must stay a
    ## SINGLE rm operand, not fragment. The marker frames argv by NUL, so the spaced images
    ## dir records as ONE operand -- `echo "$@"` recording would collapse it and let a
    ## dangerous multi-operand wipe (`-- /tmp/eph home/...` as two operands deleting
    ## /tmp/eph) masquerade as the safe single-operand form. The script quotes
    ## "${images_dir}", so the real argv is exactly one operand even under a spaced home.
    spaced_home = tmp_path / 'eph home dir'
    spaced_home.mkdir()
    _write_exec(env['bin'] / 'getent',
                'echo "eph-inst-kicksecure-built:x:9999:9999::' + str(spaced_home) + ':/bin/bash"\n')
    _seed_virsh(env, [])
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode == 0, res.stdout + res.stderr
    images_dir = str(spaced_home / '.local' / 'share' / 'libvirt' / 'images')
    assert ' ' in images_dir, images_dir
    argvs = _removal_argvs(env)
    assert argvs == [['--recursive', '--force', '--', images_dir]], argvs


def test_removal_argv_preserves_empty_operand(tmp_path):
    ## REGRESSION (exact-argv fidelity): a GENUINE empty operand must be preserved, not
    ## dropped. A prior `[a for a in inv.split(NUL) if a != '']` filter silently discarded
    ## empty operands, so `rm -- '' <dir>` parsed to just `[dir]` and the exact-argv safety
    ## assertion ACCEPTED a two-operand wipe as the safe single-operand form. [:-1] drops only
    ## the trailing framing NUL and keeps a real ''. Craft the exact NUL-framed bytes the
    ## fixture writes (one invocation: rm -- '' /images) and parse them back.
    marker = tmp_path / 'marker'
    marker.write_bytes(b'--\x00\x00/images\x00\n')
    assert _removal_argvs({'marker': marker}) == [['--', '', '/images']]


def test_target_kvm_list_failure_aborts_before_wipe(env):
    ## A `virsh list` failure must abort non-zero BEFORE any wipe (the exact silent-pass
    ## the rc-checked assignment closes) -- no safe-rm, no "done". Mirrors the vbox arm.
    _write_exec(env['bin'] / 'virsh',
                'echo "$@" >> "' + str(env['virsh_marker']) + '"\n'
                'case "$3" in list) exit 1 ;; esac\n')
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode != 0, res.stdout + res.stderr
    assert not env['marker'].exists(), 'images wipe ran despite the list failure'
    assert 'done' not in res.stdout


def test_target_kvm_undefine_failure_still_wipes_then_fails(env):
    ## A per-domain undefine failure is BEST-EFFORT: it must NOT abort before the images
    ## wipe (strict undefine wedged the GC -> unbounded disk growth). The wipe still runs
    ## (storage reclaimed) and a WARNING is emitted -- but because the domain truly
    ## SURVIVED (undefine='fail' leaves it in the live set), the post-wipe re-list catches
    ## it and the gc exits non-zero with no false "done".
    _seed_virsh(env, ['eph-dom-a'], undefine='fail')
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode != 0, res.stdout + res.stderr
    assert env['marker'].exists(), 'images wipe must still run on a best-effort undefine failure'
    assert _kvm_images_dir(env) in env['marker'].read_text()
    assert 'survived' in res.stderr, res.stderr
    assert 'done' not in res.stdout


def test_target_kvm_transient_undefine_miss_tolerated(env):
    ## A TRANSIENT domain is removed entirely by `destroy`; its subsequent undefine then
    ## fails "not found". Best-effort tolerates that (pre-fix strict undefine ABORTED here,
    ## the false-fatal). The domain is genuinely gone, so the re-list is empty: exit 0,
    ## wipe ran, "done".
    _seed_virsh(env, ['eph-transient'], undefine='fail', destroy='remove')
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode == 0, res.stdout + res.stderr
    assert 'done' in res.stdout
    assert env['marker'].exists() and _kvm_images_dir(env) in env['marker'].read_text()


def test_target_kvm_no_domains_still_wipes_images(env):
    ## No defined domains (empty list) is NOT an error: the arm still wipes the private
    ## images dir and reports "done" -- defensive cleanup, like the vbox empty-list path.
    _seed_virsh(env, [])
    res = _run_target(env, '--target', 'kvm')
    assert res.returncode == 0, res.stdout + res.stderr
    assert 'done' in res.stdout
    assert env['marker'].exists() and _kvm_images_dir(env) in env['marker'].read_text()
    ## no domain -> no destroy/undefine issued.
    assert 'undefine' not in env['virsh_marker'].read_text()


def test_target_virtualbox_is_default_path(env):
    ## Explicit --target virtualbox is byte-identical to the default: it drives the
    ## VBox wipe (safe-rm runs, "done" printed), proving the default-preserving seam.
    _write_exec(env['bin'] / 'VBoxManage',
                'case "$1" in list) echo ;; *) exit 0 ;; esac\n')
    res = _run_target(env, '--target', 'virtualbox')
    assert res.returncode == 0, res.stdout + res.stderr
    assert env['marker'].exists(), 'virtualbox target did not run the VBox wipe'
    assert 'done' in res.stdout
