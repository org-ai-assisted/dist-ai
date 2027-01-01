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
exercising the launcher's self-confine path (no user manager) and then the
orchestrator with every global at its unset default. It runs the REAL
/usr/bin/systemcheck launcher (not the orchestrator directly) under bubblewrap --
see exec_launcher_clean_env().

With no user session, the self-confine FAILS CLOSED (it cannot build the W^X
sandbox), so the nounset catch-net passes --allow-unconfined to reach the
orchestrator deliberately unconfined. A second test pins the fail-closed default:
WITHOUT the override the launcher refuses and exits non-zero before the
orchestrator ever runs.
"""

import unittest

from systemcheck_testlib import (
    LAUNCHER_ORCH_SENTINEL,
    exec_launcher_clean_env,
    exec_launcher_forced_fallback,
)


class TestZeroEnvNounsetSurvival(unittest.TestCase):
    def test_launcher_survives_empty_environment(self) -> None:
        ## --allow-unconfined: env -i has no user manager, so the self-confine would
        ## otherwise refuse (fail closed) before reaching the orchestrator. The
        ## override opts into the unconfined run so the nounset catch-net still
        ## exercises the orchestrator under every-global-unset. The launcher strips
        ## the flag before forwarding, so the orchestrator never sees it.
        proc = exec_launcher_clean_env(
            ['--allow-unconfined', '--verbose', '--leak-tests', '--ci'])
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
        ## This path does NOT prove --allow-unconfined reaches the orchestrator: with
        ## env -i there is no XDG_RUNTIME_DIR (and the --setenv is stripped), so
        ## lockfile.sh aborts creating its lock dir BEFORE the re-exec and the
        ## orchestrator never starts. The re-exec carry is covered honestly by
        ## TestForcedFallbackReexec below (a provisioned XDG_RUNTIME_DIR + stub
        ## orchestrator). Here the guarantee is only nounset survival.

    def test_launcher_fails_closed_without_override(self) -> None:
        ## Fail-closed default: no user manager + no --allow-unconfined -> the
        ## launcher REFUSES (exit non-zero) with an explanation + the override, and
        ## never reaches the orchestrator, rather than running silently unconfined.
        proc = exec_launcher_clean_env(['--verbose', '--leak-tests', '--ci'])
        out = proc.stdout + proc.stderr
        self.assertNotEqual(
            proc.returncode, 0,
            f'must refuse (non-zero) when it cannot confine and no override:\n{out}')
        self.assertIn(
            'cannot start sandbox', out,
            f'the refusal must explain the cause:\n{out}')
        self.assertIn(
            '--allow-unconfined', out,
            f'the refusal must show the override:\n{out}')


class TestForcedFallbackReexec(unittest.TestCase):
    """--allow-unconfined must survive the lockfile.sh self-lock re-exec and reach
    the orchestrator. Driven on a minimal-but-VALID env (a provisioned
    XDG_RUNTIME_DIR so lockfile.sh locks + re-execs; a systemctl stub forcing the
    no-manager fallback) with a stub orchestrator, so reaching it past the re-exec is
    OBSERVABLE."""

    def test_allow_unconfined_reaches_orchestrator_across_reexec(self) -> None:
        proc = exec_launcher_forced_fallback(
            ['--allow-unconfined', '--verbose', '--ci'])
        out = proc.stdout + proc.stderr
        ## The load-bearing proof: the stub orchestrator's sentinel is present, so
        ## the run reached it AFTER the lockfile.sh re-exec (not merely warned then
        ## died at the lock step). Regression for '--allow-unconfined defeated by the
        ## re-exec' -- the marker must ride SYSTEMCHECK_ALLOW_UNCONFINED across it.
        self.assertIn(
            LAUNCHER_ORCH_SENTINEL, out,
            f'--allow-unconfined did not reach the orchestrator past the lockfile.sh '
            f're-exec (rc={proc.returncode}):\n{out}')
        self.assertEqual(
            proc.returncode, 0,
            f'the unconfined run should complete via the stub orchestrator:\n{out}')
        ## The launcher-only flag is stripped before the orchestrator (and the
        ## confined re-exec) -- neither accepts it.
        sentinel_line = next(
            (ln for ln in out.splitlines() if LAUNCHER_ORCH_SENTINEL in ln), '')
        self.assertNotIn(
            '--allow-unconfined', sentinel_line,
            f'the launcher must strip --allow-unconfined before the orchestrator:\n{out}')
        ## Warn exactly ONCE across the two passes (first pass warns; the re-exec'd
        ## pass finds FLOCKER set and does not repeat it).
        self.assertEqual(
            out.count('running unconfined'), 1,
            f'the unconfined warning must print exactly once, not per pass:\n{out}')
        self.assertNotIn(
            'cannot start sandbox', out,
            f'with the override it must not refuse:\n{out}')

    def test_forced_fallback_refuses_without_override(self) -> None:
        ## Same unconfinable env, NO override -> fail closed: refuse, and the stub
        ## orchestrator is never reached.
        proc = exec_launcher_forced_fallback(['--verbose', '--ci'])
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn('cannot start sandbox', out, out)
        self.assertNotIn(
            LAUNCHER_ORCH_SENTINEL, out,
            f'the orchestrator must NOT run when confinement is refused:\n{out}')

    def test_inherited_flocker_does_not_break_the_override(self) -> None:
        ## An outer flock/lockfile.sh user EXPORTS FLOCKER (its own $0), so a
        ## descendant systemcheck sees FLOCKER already set on its first pass. The
        ## --allow-unconfined override must still reach the orchestrator: the flag
        ## rides the lockfile re-exec in argv, so the re-run re-authorizes. Regression
        ## for the FLOCKER-gated marker, which dropped the authorization across the
        ## re-exec under an inherited FLOCKER and fail-closed exit 1'd despite the flag.
        proc = exec_launcher_forced_fallback(
            ['--allow-unconfined', '--verbose', '--ci'],
            extra_env={'FLOCKER': '/usr/bin/some-parent-wrapper'})
        out = proc.stdout + proc.stderr
        self.assertIn(
            LAUNCHER_ORCH_SENTINEL, out,
            f'inherited FLOCKER broke --allow-unconfined (rc={proc.returncode}):\n{out}')
        self.assertEqual(proc.returncode, 0, out)
        self.assertNotIn('cannot start sandbox', out, out)
        self.assertEqual(
            out.count('running unconfined'), 1,
            f'the unconfined warning must print exactly once:\n{out}')

    def test_preset_env_marker_cannot_bypass_fail_closed(self) -> None:
        ## No --allow-unconfined flag, but a caller presets both FLOCKER and the
        ## internal marker SYSTEMCHECK_ALLOW_UNCONFINED. Fail-closed must HOLD: the
        ## authorization is argv-only, so the env cannot flip it. Regression for the
        ## FLOCKER-gated marker, which this exact input bypassed (ran unconfined,
        ## silently). (Not a real boundary gain either way -- SYSTEMCHECK_CONFINE=false is
        ## the documented opt-out -- but the fail-closed default must not be
        ## env-flippable through the internal marker.)
        proc = exec_launcher_forced_fallback(
            ['--verbose', '--ci'],
            extra_env={'FLOCKER': 'x',
                       'SYSTEMCHECK_ALLOW_UNCONFINED': 'true',
                       'systemcheck_allow_unconfined': 'true'})
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn('cannot start sandbox', out, out)
        self.assertNotIn(
            LAUNCHER_ORCH_SENTINEL, out,
            f'preset env marker reached the orchestrator unconfined:\n{out}')


class TestSingleInstance(unittest.TestCase):
    """The autostart unit runs its checks after the systemcheck that the user has
    open. Giving up would fail the unit and lose its warnings. Running beside it
    would mix up the messages: both use the same msgcollector identifier."""

    ## The other instance holds the lock until the launcher has exited or the kernel
    ## lists it as waiting for the lock. Exit status: that of the launcher.
    OTHER_INSTANCE = (
        'mkfifo /tmp/release && exec 5<>/tmp/release\n'
        'exec 3< <(/usr/libexec/helper-scripts/lockfile.sh /usr/bin/systemcheck'
        ' -- bash -c "echo LOCKED; read -r -t 60 -u 5")\n'
        'read -r -u 3 state\n'
        '[ "${state}" = LOCKED ] || exit 99\n'
        'lock="${XDG_RUNTIME_DIR}/flocker-temp-folder/'
        '_slash_usr_slash_bin_slash_systemcheck"\n'
        'inode="$(stat --format=%i -- "${lock}")"\n'
        '"$@" &\n'
        'launcher="$!"\n'
        'while [ -n "$(jobs -rp)" ]'
        ' && ! grep --quiet -- "-> FLOCK .*:${inode} 0 EOF" /proc/locks; do\n'
        '  [ "${SECONDS}" -lt 50 ] || exit 98\n'
        '  sleep 0.1\n'
        'done\n'
        'echo RELEASED\n'
        'echo >&5\n'
        'wait "${launcher}"\n')

    def _run_while_locked(self, args: list):
        return exec_launcher_forced_fallback(
            ['--allow-unconfined', *args],
            wrapper=['/bin/bash', '-c', self.OTHER_INSTANCE, 'bash'])

    def test_second_instance_is_refused(self) -> None:
        proc = self._run_while_locked(['--verbose'])
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 75, out)
        self.assertNotIn(LAUNCHER_ORCH_SENTINEL, out)

    def test_autostart_runs_after_the_other_instance(self) -> None:
        proc = self._run_while_locked(['--autostart'])
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertEqual(
            proc.stdout.splitlines(),
            ['RELEASED', f'{LAUNCHER_ORCH_SENTINEL} args=[--autostart]'], out)


if __name__ == '__main__':
    unittest.main()
