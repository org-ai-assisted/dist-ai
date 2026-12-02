#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: privleapd reads THREE config dirs (/usr/lib, /etc, /usr/local/etc of
privleap/conf.d) and aborts its WHOLE initial config load on the first file that
fails to parse -- a [persistent-users] entry for a user that does not exist is
such a failure. In a full dist-ai run a sibling package installs its own config
into the shared /usr/lib/privleap/conf.d, naming a persistent user the file-tree
install never created via adduser; privleapd then refuses to start and every
privleap suite fails at daemon launch.

The suites now empty the auxiliary config dirs (e2e_lib.isolate_aux_config_dirs)
so only the /etc test config reaches the daemon. This pins the core of that --
_clear_confdir -- without root or a live daemon: it must empty a polluted
directory, and it must NOT follow a symlink (neither a symlinked dir itself nor a
child symlink), or as root it would wipe an unrelated tree.

The namespace path (tmpfs mode=0755) and the end-to-end daemon-start behaviour
are exercised by the e2e / session_fuzz / e2e_systemd suites under a real sandbox.
"""

import os
import sys

import pytest

HERE: str = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import e2e_lib  # noqa: E402


def test_clear_confdir_empties_polluted_dir(tmp_path):
    confdir = tmp_path / 'conf.d'
    confdir.mkdir()
    ## A sibling package's config whose persistent user does not exist -- the
    ## exact shape that aborts privleapd's config load -- plus privleap's own
    ## base config and a junk subdirectory.
    (confdir / 'systemcheck.conf').write_text(
        '[persistent-users]\nUser=nonexistent-sibling-user\n', encoding='utf-8')
    (confdir / 'privleap.conf').write_text(
        '[persistent-users]\nUser=0\n', encoding='utf-8')
    junk = confdir / 'junk.d'
    junk.mkdir()
    (junk / 'x.conf').write_text('[persistent-users]\nUser=nobody2\n',
                                 encoding='utf-8')

    e2e_lib._clear_confdir(str(confdir))

    assert os.listdir(confdir) == [], (
        'config survived clearing: %r' % os.listdir(confdir))


def test_clear_confdir_missing_dir_is_noop(tmp_path):
    ## /usr/local/etc/privleap/conf.d usually does not exist; clearing it must
    ## not fail.
    e2e_lib._clear_confdir(str(tmp_path / 'does-not-exist'))


def test_clear_confdir_refuses_symlinked_dir(tmp_path):
    ## A symlinked config dir must be refused, not cleared through -- otherwise
    ## as root this would wipe the symlink's target.
    real = tmp_path / 'real'
    real.mkdir()
    (real / 'keep.conf').write_text('precious\n', encoding='utf-8')
    link = tmp_path / 'conf.d'
    link.symlink_to(real)

    with pytest.raises(RuntimeError):
        e2e_lib._clear_confdir(str(link))
    assert (real / 'keep.conf').exists(), 'target of a symlinked dir was cleared'


def test_clear_confdir_does_not_follow_child_symlink(tmp_path):
    ## A child symlink is unlinked, never followed into its target.
    confdir = tmp_path / 'conf.d'
    confdir.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'precious').write_text('x\n', encoding='utf-8')
    (confdir / 'evil').symlink_to(outside)

    e2e_lib._clear_confdir(str(confdir))

    assert os.listdir(confdir) == [], 'child symlink not removed'
    assert (outside / 'precious').exists(), (
        'followed a child symlink and wiped its target')
