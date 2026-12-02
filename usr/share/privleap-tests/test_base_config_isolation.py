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

The suites now isolate the auxiliary config dirs
(e2e_lib.isolate_aux_config_dirs) so only privleap's own privleap.conf is exposed.
This pins the disposable-env core of that isolation -- _reduce_confdir_to_base --
without root or a live daemon: given a dir polluted with a foreign config, it must
end up holding EXACTLY the authoritative privleap.conf. On the pre-fix code there
was no such reduction and the foreign config reached the daemon.

The namespace path (bind/tmpfs) and the end-to-end daemon-start behaviour are
exercised by the e2e / session_fuzz / e2e_systemd suites under a real sandbox.
"""

import os
import sys

HERE: str = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import e2e_lib  # noqa: E402


def test_reduce_confdir_drops_foreign_and_keeps_base(tmp_path):
    confdir = tmp_path / 'conf.d'
    confdir.mkdir()
    ## A sibling package's config whose persistent user does not exist -- the exact
    ## shape that aborts privleapd's config load.
    (confdir / 'systemcheck.conf').write_text(
        '[persistent-users]\nUser=nonexistent-sibling-user\n', encoding='utf-8')
    ## A stale privleap.conf already present: it must be REPLACED by the
    ## authoritative source, not merged with.
    (confdir / 'privleap.conf').write_text('stale\n', encoding='utf-8')
    ## A subdirectory of junk: reduction must clear directories too, not just files.
    junk = confdir / 'junk.d'
    junk.mkdir()
    (junk / 'x.conf').write_text('[persistent-users]\nUser=nobody2\n',
                                 encoding='utf-8')

    base_src = tmp_path / 'base-privleap.conf'
    base_content = '[persistent-users]\n[socket]\n'
    base_src.write_text(base_content, encoding='utf-8')

    e2e_lib._reduce_confdir_to_base(str(confdir), str(base_src))

    ## Exactly privleap.conf remains, carrying the authoritative content.
    assert sorted(os.listdir(confdir)) == ['privleap.conf'], (
        'foreign config survived reduction: %r' % os.listdir(confdir))
    assert (confdir / 'privleap.conf').read_text(encoding='utf-8') == base_content
    ## Readable 0644 (ownership is validated in the root e2e lane).
    assert (os.stat(confdir / 'privleap.conf').st_mode & 0o777) == 0o644


def test_reduce_confdir_on_empty_dir_installs_base(tmp_path):
    confdir = tmp_path / 'conf.d'
    confdir.mkdir()
    base_src = tmp_path / 'base.conf'
    base_src.write_text('ok\n', encoding='utf-8')

    e2e_lib._reduce_confdir_to_base(str(confdir), str(base_src))

    assert os.listdir(confdir) == ['privleap.conf']
    assert (confdir / 'privleap.conf').read_text(encoding='utf-8') == 'ok\n'
