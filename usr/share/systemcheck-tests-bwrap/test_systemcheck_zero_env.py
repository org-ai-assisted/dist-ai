#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
systemcheck launched with a COMPLETELY EMPTY environment (env -i).

A serial console or a minimal init can spawn systemcheck with no environment at
all -- no PATH, HOME, XDG/DBUS session, nothing. Full functionality is then
impossible (empty PATH leaves every external tool unresolved), but the strict
preamble (errexit/nounset/pipefail) means an unguarded read of any optional
env override, cross-check global or diagnostic-dump variable would ABORT the run
with 'unbound variable'. The guarantee: it must EXIT WITH A REAL STATUS, not
crash -- an error exit is acceptable, a nounset/signal crash is not.

This is the broadest nounset catch-net: env -i is the single harshest input,
exercising the launcher's self-confine path (no user manager -> runs unconfined)
and then the orchestrator with every global at its unset default. It runs the
REAL /usr/bin/systemcheck launcher (not the orchestrator directly) under
bubblewrap -- see exec_launcher_clean_env().
"""

import unittest

from systemcheck_testlib import exec_launcher_clean_env


class TestZeroEnvNounsetSurvival(unittest.TestCase):
    def test_launcher_survives_empty_environment(self) -> None:
        proc = exec_launcher_clean_env(['--verbose', '--leak-tests', '--ci'])
        out = proc.stdout + proc.stderr
        ## The load-bearing assertion: no nounset abort. errexit+nounset turns an
        ## unset read into 'bash: line N: <var>: unbound variable' + exit 1; a
        ## bare-env spawn must never hit that.
        self.assertNotIn(
            'unbound variable', out,
            f'nounset abort under empty env (rc={proc.returncode}):\n{out}')
        ## No hard crash either. A clean error exit (0..127 -- missing tools under empty
        ## PATH) is fine; a crash is not. Reject >=128 (bwrap translates a signal-killed
        ## grandchild into 128+N) AND a NEGATIVE code (Python's subprocess reports -N when
        ## the direct child -- bwrap itself -- is signal-killed); both are crashes.
        self.assertTrue(
            0 <= proc.returncode < 128,
            f'not a clean exit (rc={proc.returncode}); signal kill or crash:\n{out}')


if __name__ == '__main__':
    unittest.main()
