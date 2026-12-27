#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Static lint of privleapd.service -- runs in the core lane (no root, no systemd).

By design privleapd carries NO W^X seccomp/exec hardening (MemoryDenyWriteExecute,
SystemCallArchitectures, LockPersonality, NoExecPaths, a memfd_create
SystemCallFilter): it must execute arbitrary applications with elevated
privileges, including ones that require W+X. See the "No W^X hardening by design"
note in privleapd.service. privleapd's actual function -- executing elevated
actions, including the SUID path -- is exercised by e2e_systemd.py's live-daemon
phases; W^X is not part of its contract and is not asserted here.

The one invariant this static lint locks:

  * NoNewPrivileges must NOT be declared yes. privleapd is a root service WITH
    CAP_SYS_ADMIN, so NoNewPrivileges=false is HONORED (NoNewPrivs=0) and
    intentional: an escalated action may still exec a SUID helper, matching the
    sudo-like role. Flipping it to yes would silently break SUID/file-cap actions.
    (A user-scope service, lacking CAP_SYS_ADMIN, would have no_new_privs forced
    on regardless.)

Resolves the unit via PRIVLEAP_REPO (dist-ai/CLAUDE.md), else the installed path.
"""

import os
import sys

HERE: str = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
## The [Service] directive parser is the single-source dist_ai_seccomp, shared with the W^X
## static lint in systemcheck-tests. Insert its dist-packages dir relative to this file (the
## dm_test_results idiom) so this suite imports the same code -- no hand-synced copy to drift.
_LIB: str = os.path.join(
    os.path.dirname(os.path.dirname(HERE)), 'lib', 'python3', 'dist-packages')
if os.path.isdir(_LIB) and _LIB not in sys.path:
    sys.path.insert(0, _LIB)

# pylint: disable=wrong-import-position
from pl_testlib import Results  # noqa: E402
from dist_ai_seccomp import (  # noqa: E402
    service_lines,
    service_values,
    systemd_fields,
)

## systemd's parse_boolean true spellings (case-insensitive).
TRUE_VALUES = {'1', 'yes', 'y', 'true', 't', 'on'}


def service_path() -> str:
    repo = os.environ.get('PRIVLEAP_REPO')
    base = repo if repo else '/'
    return os.path.join(
        base, 'usr', 'lib', 'systemd', 'system', 'privleapd.service')


def leapctl_service_path() -> str:
    repo = os.environ.get('PRIVLEAP_REPO')
    base = repo if repo else '/'
    return os.path.join(
        base, 'usr', 'lib', 'systemd', 'system', 'leapctl@.service')


def main() -> int:
    path = service_path()
    if not os.path.isfile(path):
        if os.environ.get('PRIVLEAP_REPO'):
            ## A real checkout always ships the unit; its absence is a broken
            ## subject, not an optional target -- FAIL, never a silent skip.
            print(f"FAIL: PRIVLEAP_REPO set but {path} is missing.",
                  file=sys.stderr)
            return 1
        ## style-ok: allow-skip: installed-only run without PRIVLEAP_REPO and no
        ## privleapd installed -- an optional target genuinely absent.
        print(f"SKIP: {path} not found -- set PRIVLEAP_REPO or install privleap.")
        return 77

    with open(path, encoding='utf-8') as handle:
        text = handle.read()
    lines = service_lines(text)
    results = Results()

    ## NoNewPrivileges must stay false: it is HONORED (root+CAP_SYS_ADMIN,
    ## NoNewPrivs=0) and intentional, so an escalated action can use a SUID helper
    ## (sudo-like role). Declaring yes would silently break SUID/file-cap actions.
    ## Section-aware: a directive outside [Service] is inert.
    ## systemd's effective value is the LAST assignment; absent ('') is the
    ## by-design state. Only an effective-true value breaks SUID actions.
    nnp = service_values(lines, 'NoNewPrivileges')
    effective = nnp[-1].lower() if nnp else ''
    results.check(
        'NoNewPrivileges not effectively yes (would break SUID actions on this '
        'root+CAP_SYS_ADMIN service)',
        effective not in TRUE_VALUES)

    ## Actions run in the cgroup of privleapd. With the systemd default 'stop', an
    ## action killed for its memory use would take the whole service down.
    results.check(
        'OOMPolicy is continue',
        service_values(lines, 'OOMPolicy')[-1:] == ['continue'])

    ## leapctl@.service runs `leapctl --create %i` with Restart=on-failure, so
    ## every PERMANENT-failure exit code (one a retry cannot fix) must be in
    ## RestartPreventExitStatus, or systemd restart-loops it forever. leapctl
    ## --create exits 2 for a nonexistent user and 3 for a disallowed user; both
    ## are permanent. (1 is transient, e.g. the daemon not up yet, and SHOULD
    ## retry, so it is deliberately absent.)
    leapctl_path = leapctl_service_path()
    if not os.path.isfile(leapctl_path):
        results.check(f'leapctl@.service present at {leapctl_path}', False)
    else:
        with open(leapctl_path, encoding='utf-8') as handle:
            leapctl_lines = service_lines(handle.read())
        ## Model systemd: RestartPreventExitStatus= ACCUMULATES across repeated
        ## assignments and an empty value clears the set. Tokenize exactly as
        ## systemd does (ASCII whitespace only, via systemd_fields) -- Python's
        ## str.split() also splits on U+00A0/form-feed, which systemd treats as
        ## one invalid, ignored token, so a naive split would pass a unit
        ## systemd actually rejects. The lint asserts the two NUMERIC permanent-
        ## failure codes leapctl --create returns; spelling them as LSB status
        ## names would need a name table and is out of scope (ours uses digits).
        prevent_tokens: list[str] = []
        for value in service_values(leapctl_lines, 'RestartPreventExitStatus'):
            value_tokens = systemd_fields(value)
            if not value_tokens:
                prevent_tokens = []
            else:
                prevent_tokens += value_tokens
        results.check(
            'leapctl@.service prevents restart on exit 2 (nonexistent user)',
            '2' in prevent_tokens)
        results.check(
            'leapctl@.service prevents restart on exit 3 (disallowed user)',
            '3' in prevent_tokens)

    return results.report('privleap unit static lint')


if __name__ == '__main__':
    raise SystemExit(main())
