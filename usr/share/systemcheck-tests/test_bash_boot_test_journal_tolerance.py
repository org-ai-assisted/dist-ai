#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Unit tests for systemcheck_boot_test_journal_tolerance (preparation.bsh) -- the
--boot-test tolerance that drops the ONE benign privleap handshake artifact the
image boot-test leaves in the journal.

WHY this exists: dm-smbios-reader-image-test runs systemcheck via
`su - <login_user>` from a root debug-shell, not a normal login. That session
leaves a privleap comm client that closes before its first message, so privleapd
logs 'get_client_initial_msg: ERROR: Could not get message from client run by
account '<login_user>'' and rejects it -- graceful, privleap-tested, NOT an image
defect. The tolerance lets check_journal pass over exactly that line.

It MUST stay narrow. These tests pin that it fires ONLY under --boot-test
(systemcheck_boot_test=true) AND for a NON-root current login, that the dropped
string is SCOPED to the current account (so another account's abort, or root's,
is never masked), and that it is idempotent (the harness calls it once per
check_journal; a double call must not duplicate the entry). The account is taken
from `id -un` (the orchestrator runs as the login_user), so the tolerance needs
no account argument -- the test stubs `id` to drive the account.
"""

import os
import unittest
from unittest import mock

from systemcheck_testlib import (
    SystemcheckTestBase,
    fragment_sources,
    run_sourced,
)

HANDSHAKE = "get_client_initial_msg: ERROR: Could not get message from client run by account"


def _env(boot_test, current_user) -> str:
    """Stub `id -un` to current_user and prime the injection var + flag."""
    setup = (
        'systemcheck_journal_ignore_fixed_cli=""\n'
        f'id() {{ case "$1" in -un) printf "%s\\n" {current_user!r} ;; '
        '*) command id "$@" ;; esac; }\n'
    )
    if boot_test is not None:
        setup += f'systemcheck_boot_test={boot_test!r}\n'
    else:
        ## _run_capture inherits the parent env (no env=), so an ambient
        ## systemcheck_boot_test would leak into this "never set" case and defeat
        ## the test. Clear it so the unset path is genuinely unset (unset of an
        ## already-unset var is clean under errexit, no nounset).
        setup += 'unset systemcheck_boot_test\n'
    return setup


class TestBootTestJournalTolerance(SystemcheckTestBase):
    def _inject(self, boot_test, current_user, calls=1) -> str:
        call = ('systemcheck_boot_test_journal_tolerance; ' * calls) + \
            'printf "JRN=[%s]\\n" "$systemcheck_journal_ignore_fixed_cli"'
        return run_sourced(
            fragment_sources(),
            call,
            setup=_env(boot_test, current_user),
        )

    def test_boot_test_nonroot_injects_scoped_handshake(self) -> None:
        out = self._inject('true', 'user')
        self.assertIn(HANDSHAKE, out)
        ## Scoped to the CURRENT account: the trailing account is part of the
        ## fixed string, so only this login's handshake line is dropped.
        self.assertIn("account 'user'!", out)

    def test_boot_test_scopes_to_the_actual_login(self) -> None:
        ## A different login -> a different fixed string; 'user' is NOT dropped.
        out = self._inject('true', 'sysmaint')
        self.assertIn("account 'sysmaint'!", out)
        self.assertNotIn("account 'user'!", out)

    def test_root_is_not_tolerated(self) -> None:
        ## root runs check 8 directly (no su session, no benign artifact), so a
        ## genuine root handshake error must surface -> no injection.
        self.assertEqual("JRN=[]", self._inject('true', 'root'))

    def test_without_boot_test_does_not_inject(self) -> None:
        ## Default (no --boot-test): the tolerance is inert on a normal system.
        self.assertEqual("JRN=[]", self._inject('false', 'user'))

    def test_unset_boot_test_does_not_inject(self) -> None:
        ## Var never set at all (older default path) -> inert, no nounset abort.
        self.assertEqual("JRN=[]", self._inject(None, 'user'))

    def test_unset_ignores_inherited_boot_test_env(self) -> None:
        ## _run_capture inherits the parent env; an ambient systemcheck_boot_test
        ## must NOT leak into the "never set" path. Canary: fails on the old _env
        ## (which omitted the assignment, letting an inherited true leak in and
        ## inject); the explicit `unset` keeps the None case genuinely unset.
        with mock.patch.dict(os.environ, {'systemcheck_boot_test': 'true'}):
            self.assertEqual("JRN=[]", self._inject(None, 'user'))

    def test_idempotent_no_duplicate_on_second_call(self) -> None:
        ## check_journal may call it more than once across both-boot handling;
        ## the applied-guard must keep a single entry.
        out = self._inject('true', 'user', calls=2)
        self.assertEqual(1, out.count(HANDSHAKE))


if __name__ == '__main__':
    unittest.main()
