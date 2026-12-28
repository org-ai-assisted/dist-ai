#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
The PAM session hook tb-home-remount-exec is disarmed (see the FIXME in it): it
remounts as root on login and is not safe to run yet.

These fail when the hook or its PAM profile gets active content. Whoever re-arms
it must replace them with tests for the properties that make it safe:

  * it remounts only in a mount namespace unshared from init, with propagation
    to init's peer group cut before the remount;
  * it creates directories in the home as their owner, never as root.
"""

import os

import tb_updater_testlib as T


def _active_lines(path):
    return [line for line in T.read(path).splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def test_hook_has_no_active_code():
    active = _active_lines(T.home_remount_hook())
    assert active in ([], ["exit 0"]), active


def test_pam_profile_has_no_active_lines():
    hook = T.home_remount_hook()
    usr = os.path.dirname(os.path.dirname(os.path.dirname(hook)))
    assert _active_lines(
        os.path.join(usr, "share/pam-configs/tb-home-exec")) == []
