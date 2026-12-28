#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: ownership checks read the UNCONFINED privleapd facts under confinement.

systemcheck runs inside a seccomp + mount user namespace (hardening.conf) that UNMAPS
root, so a direct `stat` of a root-owned path there returns the overflow uid
(nobody:nogroup, 65534). Before the fix, check_tempdir / check_su_access /
check_warrant_canary stat'd those paths in-process and FALSE-FAILED on a healthy system.

The fix centralizes every ownership read in systemcheck_stat_critical (preparation.bsh):
under SYSTEMCHECK_HARDENED=true it reads the facts the UNCONFINED privleapd emits (leaprun
stat-critical-paths), NOT a direct stat; unconfined it stats directly. These tests pin
that contract AND one end-to-end consumer (check_su_access).

Locked here:
  * confined: the facts win over a (remapped) direct stat -- the exact regression. A
    stat stub returning nobody is IGNORED; the result is the leaprun-reported root owner.
  * confined: the result reflects the REAL facts (a non-root owner in the facts yields a
    non-root result -- not a hardcoded pass).
  * confined: a MISSING path, or leaprun unavailable, returns indeterminate (exit 1) so
    the caller reports a problem rather than a false pass/fail.
  * unconfined: a direct stat is used (no namespace to distort it).
  * end-to-end: check_su_access reports "Locked down" under confinement when the trusted
    facts say /usr/bin/su is 744 root:root, DESPITE a direct stat showing nobody -- the
    old direct-stat code reported "Not locked down" here, so this fails on the old code.

leaprun is the only external stubbed (the privleap socket client); systemcheck_stat_critical
and the check are the REAL fragments, sourced via run_check_scenario (which sources
preparation.bsh). The subject is resolved by systemcheck_testlib (SYSTEMCHECK_REPO).
"""

import os
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    run_check_scenario,
    systemcheck_dir,
)

SU = '/usr/bin/su'

## leaprun stat-critical-paths emits one TAB line per path: <path>\t%U\t%u\t%G\t%g\t%a
## (or <path>\tMISSING). The \t lives in printf's FORMAT so bash emits real tabs (a
## pre-tabbed `printf %s` arg would carry literal backslash-t and break the parse).
## These stubs shadow the real leaprun AFTER the source.
def _leaprun_facts(owner: str, uid: str, group: str, gid: str, mode: str) -> str:
    return (
        'leaprun() { case "$1" in\n'
        "  stat-critical-paths) printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n'"
        f" {SU} {owner} {uid} {group} {gid} {mode} ;;\n"
        '  *) return 0 ;;\n'
        'esac; }\n'
    )


LEAPRUN_SU_ROOT = _leaprun_facts('root', '0', 'root', '0', '744')
LEAPRUN_SU_NONROOT = _leaprun_facts('user', '1000', 'user', '1000', '4755')
LEAPRUN_SU_MISSING = (
    'leaprun() { case "$1" in\n'
    f"  stat-critical-paths) printf '%s\\t%s\\n' {SU} MISSING ;;\n"
    '  *) return 0 ;;\n'
    'esac; }\n'
)
LEAPRUN_DEAD = 'leaprun() { return 1; }\n'

## A direct stat that simulates the FS-confinement userns root-unmap: the path shows
## as the overflow uid. If an ownership read consults THIS under confinement (the old
## bug), it gets nobody and false-fails. \t in the format -> real tabs.
STAT_REMAPPED = "stat() { printf '%s\\t%s\\t%s\\t%s\\t%s\\n' nobody 65534 nogroup 65534 744; }\n"
## A direct stat reporting the real on-disk owner -- for the unconfined path.
STAT_REAL_ROOT = "stat() { printf '%s\\t%s\\t%s\\t%s\\t%s\\n' root 0 root 0 744; }\n"

## Emit the st_* globals systemcheck_stat_critical sets, as one scenario record, so the
## test can assert on them; on indeterminate (non-zero) emit a marker instead.
_PROBE_CALL = (
    f'if systemcheck_stat_critical {SU}; then '
    'printf "%s\\t%s\\t%s\\t%s\\n" REC - info '
    '"owner=${st_owner} uid=${st_uid} group=${st_group} gid=${st_gid} mode=${st_mode}"; '
    'else printf "%s\\t%s\\t%s\\t%s\\n" REC - info indeterminate; fi'
)


class TrustedPathFactsBase(ScenarioTestBase):
    def _prep(self) -> str:
        ## Any check fragment triggers sourcing preparation.bsh (fragment_sources),
        ## where systemcheck_stat_critical lives; check_su_access is the end-to-end
        ## consumer these tests also exercise.
        return self.check('check_su_access.bsh')

    def _probe(self, stubs: str, hardened: bool) -> str:
        env = 'SYSTEMCHECK_HARDENED=true' if hardened else 'unset SYSTEMCHECK_HARDENED'
        r = run_check_scenario(self._prep(), _PROBE_CALL, env_setup=env, stubs=stubs)
        self.assertCleanRun(r)
        self.assertEqual(r.exit_code, '0')
        msgs = [m for _, _, m in r.records]
        self.assertEqual(len(msgs), 1, f"expected one record, got {msgs!r}")
        return msgs[0]

    def _su_access(self, stubs: str, hardened: bool):
        env = 'SYSTEMCHECK_HARDENED=true' if hardened else 'unset SYSTEMCHECK_HARDENED'
        r = run_check_scenario(self._prep(), 'check_su_access',
                               env_setup=env, stubs=stubs)
        self.assertCleanRun(r)
        return r


class TestStatTrustedContract(TrustedPathFactsBase):
    def test_confined_facts_win_over_remapped_stat(self) -> None:
        ## THE regression: under confinement the leaprun facts are authoritative; a
        ## direct stat (here returning the userns overflow uid) must NOT be consulted.
        msg = self._probe(LEAPRUN_SU_ROOT + STAT_REMAPPED, hardened=True)
        self.assertEqual(msg, 'owner=root uid=0 group=root gid=0 mode=744')

    def test_confined_result_reflects_real_facts(self) -> None:
        ## Not a hardcoded pass: a non-root owner in the facts yields a non-root result.
        msg = self._probe(LEAPRUN_SU_NONROOT + STAT_REMAPPED, hardened=True)
        self.assertEqual(msg, 'owner=user uid=1000 group=user gid=1000 mode=4755')

    def test_confined_missing_path_is_indeterminate(self) -> None:
        msg = self._probe(LEAPRUN_SU_MISSING + STAT_REMAPPED, hardened=True)
        self.assertEqual(msg, 'indeterminate')

    def test_confined_leaprun_unavailable_is_indeterminate(self) -> None:
        ## A failed leaprun leaves the cache empty; the accessor signals unavailable
        ## rather than falling through to the (remapped) direct stat.
        msg = self._probe(LEAPRUN_DEAD + STAT_REMAPPED, hardened=True)
        self.assertEqual(msg, 'indeterminate')

    def test_unconfined_uses_direct_stat(self) -> None:
        ## No namespace to distort ownership: stat directly, do not call leaprun.
        msg = self._probe(LEAPRUN_DEAD + STAT_REAL_ROOT, hardened=False)
        self.assertEqual(msg, 'owner=root uid=0 group=root gid=0 mode=744')


class TestCheckSuAccessUnderConfinement(TrustedPathFactsBase):
    def test_locked_down_despite_remapped_stat(self) -> None:
        ## End-to-end: the old direct-stat code read nobody here and reported "Not
        ## locked down"; the trusted-facts code reports "Locked down".
        r = self._su_access(LEAPRUN_SU_ROOT + STAT_REMAPPED, hardened=True)
        joined = ' '.join(m for _, _, m in r.records)
        self.assertIn('Locked down', joined)
        self.assertNotIn('Not locked down', joined)

    def test_not_locked_down_when_facts_show_nonroot(self) -> None:
        ## The facts drive the verdict: a non-root / setuid su is reported open.
        r = self._su_access(LEAPRUN_SU_NONROOT + STAT_REMAPPED, hardened=True)
        joined = ' '.join(m for _, _, m in r.records)
        self.assertIn('Not locked down', joined)


if __name__ == '__main__':
    assert os.path.isdir(systemcheck_dir())
    unittest.main()
