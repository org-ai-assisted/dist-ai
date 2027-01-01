#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Path-exercising scenario tests for individual systemcheck check functions.

Each check is run in isolation via run_check_scenario, which points the
$output_x / $output_cli emission variables at a recorder and stubs the external
commands a check calls (leaprun, dpkg, hostname, man, ...). The tests then
assert on the SEVERITY of what the check emits (info vs warning vs error) and on
$EXIT_CODE, driving each check down its info / warning / error branches to
exercise as many code paths as possible.

Checks gated on absolute-path files (e.g. `[ -f /usr/share/qubes/marker-vm ]`)
cannot be steered this way; those run in a bubblewrap mount namespace in the
systemcheck-tests-bwrap sub-suite (test_check_scenarios_isolated.py).
"""

import os
import shlex
import tempfile
import unittest

from systemcheck_testlib import (
    ScenarioTestBase,
    qubes_setup,
    run_check_scenario,
)


class TestEnvironmentVariablesScenarios(ScenarioTestBase):
    FILE = 'check_environment_variables.bsh'

    def test_gateway_missing_whonix_env_warns_and_fails(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='vm_lower_case_short=gateway\nWHONIX=0')
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')

    def test_workstation_missing_whonix_env_warns(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='vm_lower_case_short=workstation\nWHONIX=0')
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')

    def test_machine_missing_kicksecure_env_warns_and_fails(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='vm_lower_case_short=machine\nKICKSECURE=0')
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')

    def test_gateway_unset_whonix_reports_not_crash(self) -> None:
        ## Regression: WHONIX entirely UNSET (not WHONIX=0) under nounset -- the state a
        ## confined run hits when the var is not forwarded. ${WHONIX} (no default) aborted
        ## the whole run with 'unbound variable' (exit 127); ${WHONIX-} must REPORT the
        ## missing var (the check's job) instead. 'unset' explicitly: the test env may
        ## inherit a real WHONIX on a Whonix host. nounset=True reproduces the orchestrator.
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='unset WHONIX\nvm_lower_case_short=gateway', nounset=True)
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')

    def test_machine_unset_kicksecure_reports_not_crash(self) -> None:
        ## Same regression for the Kicksecure branch: KICKSECURE unset must report, not
        ## abort under nounset. 'unset' explicitly -- the test env inherits KICKSECURE=1 on
        ## a Kicksecure host, which would mask the unset case.
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='unset KICKSECURE\nvm_lower_case_short=machine', nounset=True)
        self.assertTrue(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '1')

    def test_machine_ok_emits_info_no_failure(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='vm_lower_case_short=machine\nKICKSECURE=1\nverbose=1')
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '0')

    def test_gateway_ok_emits_info(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='vm_lower_case_short=gateway\nWHONIX=1\nverbose=1')
        self.assertTrue(r.has_severity('info'))
        self.assertEqual(r.exit_code, '0')

    def test_ok_info_is_verbose_gated(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='vm_lower_case_short=machine\nKICKSECURE=1\nverbose=0')
        self.assertCleanRun(r)
        self.assertEqual(r.records, [])
        self.assertEqual(r.exit_code, '0')

    def test_emits_to_both_channels(self) -> None:
        ## The warning path is not verbose-gated, so emit_message must reach
        ## BOTH the GUI (x) and CLI channels.
        r = run_check_scenario(
            self.check(self.FILE), 'check_environment_variables',
            env_setup='vm_lower_case_short=machine\nKICKSECURE=0')
        channels = {channel for channel, _s, _m in r.records}
        self.assertEqual(channels, {'x', 'cli'})


class TestManScenarios(ScenarioTestBase):
    FILE = 'check_man.bsh'

    def _run_man(self, man_body: str, env_setup: str = ''):
        """check_man runs `setsid --wait man ...`, which EXECs the real man and so
        bypasses a shell-FUNCTION stub (a function cannot survive an exec). Install
        `man` as a real PATH EXECUTABLE instead: write `man_body` to a temp dir,
        make it executable, and prepend that dir to PATH so setsid resolves it."""
        with tempfile.TemporaryDirectory() as stub_dir:
            man = os.path.join(stub_dir, 'man')
            with open(man, 'w', encoding='utf-8') as handle:
                handle.write('#!/bin/bash\n%s' % man_body)
            ## 0o700 (owner-exec only) keeps the Bandit B103 gate quiet.
            os.chmod(man, 0o700)
            path_setup = 'PATH=%s:"${PATH}"\n' % shlex.quote(stub_dir)
            return run_check_scenario(self.check(self.FILE), 'check_man',
                                      env_setup=path_setup + env_setup)

    def test_broken_man_warns(self) -> None:
        r = self._run_man('exit 1\n')
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('Broken', r.joined())

    def test_working_man_info_when_verbose(self) -> None:
        r = self._run_man('exit 0\n', env_setup='verbose=1\n')
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))

    def test_working_man_silent_when_not_verbose(self) -> None:
        r = self._run_man('exit 0\n', env_setup='verbose=0\n')
        self.assertCleanRun(r)
        self.assertEqual(r.records, [])


class TestDpkgScenarios(ScenarioTestBase):
    FILE = 'check_dpkg.bsh'
    ENV = ('booted_in_sysmaint_session=false\n'
           'user_sysmaint_split_installed=false\n'
           'start_menu_instructions_system_first_part="Start Menu"')

    def test_broken_dpkg_state_errors_and_fails_regardless_of_verbosity(self) -> None:
        ## A real dpkg-audit failure must fail the run even when not verbose.
        r = run_check_scenario(
            self.check(self.FILE), 'check_dpkg',
            env_setup=self.ENV + '\nverbose=0',
            stubs='dpkg() { echo "pkg half-installed; needs configure"; }')
        self.assertTrue(r.has_severity('error'))
        self.assertEqual(r.exit_code, '1')

    def test_clean_dpkg_state_info_when_verbose(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_dpkg',
            env_setup=self.ENV + '\nverbose=1',
            stubs='dpkg() { return 0; }')
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('error'))
        self.assertEqual(r.exit_code, '0')

    def test_clean_dpkg_state_silent_when_not_verbose(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_dpkg',
            env_setup=self.ENV + '\nverbose=0',
            stubs='dpkg() { return 0; }')
        self.assertCleanRun(r)
        self.assertEqual(r.records, [])
        self.assertEqual(r.exit_code, '0')


class TestHostnameScenarios(ScenarioTestBase):
    FILE = 'check_hostname.bsh'
    ## Stub 'hostname' to return the Kicksecure defaults for every flag.
    GOOD = ('hostname() { case "$1" in '
            '--fqdn) echo host.localdomain;; '
            '--ip-address) echo 127.0.0.1;; '
            '--domain) echo localdomain;; '
            '*) echo host;; esac; }')

    def test_all_defaults_ok_info(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_hostname',
                               env_setup='vm_lower_case_short=gateway\nverbose=1',
                               stubs=self.GOOD)
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('error'))
        self.assertEqual(r.exit_code, '0')

    def test_all_wrong_errors_and_fails(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_hostname',
                               env_setup='vm_lower_case_short=gateway\nverbose=1',
                               stubs='hostname() { echo wronghost; }')
        self.assertTrue(r.has_severity('error'))
        self.assertEqual(r.exit_code, '1')

    def test_single_field_wrong_errors(self) -> None:
        ## Only --fqdn wrong; the rest correct. Must still error + fail.
        stub = ('hostname() { case "$1" in '
                '--fqdn) echo not.the.default;; '
                '--ip-address) echo 127.0.0.1;; '
                '--domain) echo localdomain;; '
                '*) echo host;; esac; }')
        r = run_check_scenario(self.check(self.FILE), 'check_hostname',
                               env_setup='vm_lower_case_short=gateway\nverbose=1',
                               stubs=stub)
        self.assertTrue(r.has_severity('error'))
        self.assertEqual(r.exit_code, '1')

    def test_skipped_on_machine(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_hostname',
                               env_setup='vm_lower_case_short=machine',
                               stubs=self.GOOD)
        self.assertCleanRun(r)
        self.assertEqual(r.records, [])


class TestUserSysmaintSplitScenarios(ScenarioTestBase):
    FILE = 'check_user_sysmaint_split.bsh'

    def test_installed_reports_installed(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_user_sysmaint_split',
            env_setup='booted_in_sysmaint_session=false',
            stubs='leaprun() { return 0; }')
        joined = r.joined()
        self.assertIn('>Yes<', joined)
        self.assertNotIn('>No<', joined)

    def test_absent_reports_not_installed(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_user_sysmaint_split',
            env_setup='booted_in_sysmaint_session=false',
            stubs='leaprun() { return 1; }')
        self.assertIn('>No<', r.joined())

    def test_boot_mode_reports_user_session(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_user_sysmaint_split',
            env_setup='booted_in_sysmaint_session=false',
            stubs='leaprun() { return 0; }')
        self.assertIn('USER Session', r.joined())

    def test_boot_mode_reports_sysmaint_session(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_user_sysmaint_split',
            env_setup='booted_in_sysmaint_session=true\nwho_ami=sysmaint',
            stubs='leaprun() { return 0; }')
        self.assertIn('SYSMAINT Session', r.joined())
        self.assertNotIn('standard user', r.joined())


class TestMetaPackagesScenarios(ScenarioTestBase):
    FILE = 'check_packages.bsh'
    ENV = 'qubes_detected=false\nvm_lower_case_short=machine'

    def test_a_meta_package_installed_info(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_meta_packages',
                               env_setup=self.ENV + '\nverbose=1',
                               stubs='dpkg() { return 0; }')
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))

    def test_no_meta_package_installed_warns(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_meta_packages',
                               env_setup=self.ENV,
                               stubs='dpkg() { return 1; }')
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('No meta package', r.joined())


class TestUnwantedPackagesScenarios(ScenarioTestBase):
    FILE = 'check_packages.bsh'

    def test_none_installed_info(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_unwanted_packages',
                               env_setup='systemcheck_unwanted_package="somepkg"\nverbose=1',
                               stubs='dpkg-query() { :; }')
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))

    def test_unwanted_package_installed_warns(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_unwanted_packages',
                               env_setup='systemcheck_unwanted_package="badpkg"\n'
                                         'qubes_detected=false',
                               stubs='dpkg-query() { echo "install ok installed badpkg"; }')
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('unwanted package', r.joined())

    def test_warning_names_the_packages_inline(self) -> None:
        ## The summary line NAMES the installed packages, not only the purge
        ## command (which always carried them): the old code read
        ## "...installed. It is recommended..." with no inline names.
        r = run_check_scenario(self.check(self.FILE), 'check_unwanted_packages',
                               env_setup='systemcheck_unwanted_package="badpkg otherpkg"\n'
                                         'qubes_detected=false',
                               stubs='dpkg-query() { printf "install ok installed %s\\n"'
                                     ' badpkg otherpkg; }')
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('installed: <code>badpkg otherpkg</code>', r.joined())

    ## Answers like dpkg-query: for a pattern, also packages that are not installed.
    MATCH_STUB = ('dpkg-query() {\n'
                  '  case "$*" in\n'
                  '    *binary:Package*" -- stardict star* moon*")\n'
                  '      printf "%s\\n" "install ok installed stardict"'
                  ' "unknown ok not-installed starplugin"'
                  ' "deinstall ok config-files moonold"'
                  ' "install ok installed star-gtk"'
                  ' "install ok installed starlib:i386" ;;\n'
                  '    *) printf "%s\\n" "UNEXPECTED: $*" >&2 ;;\n'
                  '  esac\n'
                  '}')

    def test_pattern_reports_installed_packages_once(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_unwanted_packages',
            env_setup='systemcheck_unwanted_package="stardict"\n'
                      'systemcheck_unwanted_package_match=" star* moon* "\n'
                      'qubes_detected=false',
            stubs=self.MATCH_STUB)
        self.assertCleanRun(r)
        self.assertNotIn('UNEXPECTED', r.stderr)
        self.assertIn('installed: <code>stardict star-gtk starlib:i386</code>', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_no_pattern_does_not_query_all_packages(self) -> None:
        r = run_check_scenario(
            self.check(self.FILE), 'check_unwanted_packages',
            env_setup='systemcheck_unwanted_package=""\n'
                      'systemcheck_unwanted_package_match=""\nverbose=1',
            stubs='dpkg-query() { echo "install ok installed bash"; }')
        self.assertCleanRun(r)
        self.assertFalse(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '0')


class TestTemplateInstructionsScenarios(ScenarioTestBase):
    """The messages that send the user to the Template, as a whole."""

    def _updates(self, setup: str):
        with tempfile.TemporaryDirectory() as tmp:
            return run_check_scenario(
                self.check('check_operating_system.bsh'), 'check_operating_system',
                env_setup='systemcheck_external_network_found=true\n'
                          f'TEMP_DIR={shlex.quote(tmp)}\n' + setup,
                stubs='leaprun() { case "$1" in apt-get-update-simulate) '
                      'echo "3 upgraded, 0 newly installed" ;; esac; }')

    def _packages(self, setup: str):
        return run_check_scenario(
            self.check('check_packages.bsh'), 'check_unwanted_packages',
            env_setup='systemcheck_unwanted_package=badpkg\n' + setup,
            stubs='dpkg-query() { echo "install ok installed badpkg"; }')

    def test_disposable(self) -> None:
        for run in (self._updates, self._packages):
            with self.subTest(run=run.__name__):
                r = run(qubes_setup('disp1234', 'default-dvm', 'none'))
                self.assertCleanRun(r)
                text = r.joined()
                self.assertIn("'<code>default-dvm</code>' is based on", text)
                self.assertIn('itself if it is a StandaloneVM - Terminal', text)
                self.assertNotIn('Template: <code>default-dvm</code>', text)
                self.assertNotIn("right click '<code>default-dvm</code>'", text)
                self.assertIn('4. Shutdown this disposable. Then start it again', text)

    def test_app_qube(self) -> None:
        for run in (self._updates, self._packages):
            with self.subTest(run=run.__name__):
                r = run(qubes_setup('work', 'deb', 'rw-only'))
                self.assertCleanRun(r)
                text = r.joined()
                self.assertIn('Template: <code>deb</code> - Terminal', text)
                self.assertIn("3. Shutdown your TemplateVM. (dom0 - Qubes VM Manager - "
                              "right click '<code>deb</code>'", text)
                self.assertIn('4. Shutdown and restart this TemplateBased', text)


class TestTempdirScenarios(ScenarioTestBase):
    FILE = 'check_tempdir.bsh'

    ## id -> uid 1000, so the expected per-user tmpdir is /tmp/user/1000. The
    ## four temp-dir variables are set to it; verbose=1 so the OK info line is
    ## emitted (it is verbose-gated).
    GOOD_ENV = ('TMPDIR=/tmp/user/1000\nTMP=/tmp/user/1000\n'
                'TEMP=/tmp/user/1000\nTEMPDIR=/tmp/user/1000\nverbose=1\n')
    ## id stub. `test`/`stat` are stubbed per scenario; `test` and `[` are
    ## different builtins, so stubbing a `test` function steers only the
    ## directory probes, not the emit helpers' `[`.
    ID = 'id() { printf "1000\\n"; }\n'
    ## Safe layout, read through systemcheck_stat_critical's UNCONFINED branch (no
    ## SYSTEMCHECK_HARDENED): one combined `stat --format=%U<tab>%u<tab>%G<tab>%g<tab>%a`
    ## per path -- /tmp root-owned (uid 0) mode 1777, /tmp/user root-owned mode 711.
    ## The per-user /tmp/user/1000 mode still comes from a single `stat --format=%a`
    ## (check_tempdir line ~73); nothing is a symlink (-h false), dirs present and
    ## owned (-d/-O true). Longest path matched first so /tmp does not shadow /tmp/user.
    STAT_OK = ('stat() { case "$*" in '
               '*--format=%U*/tmp/user) printf "root\\t0\\troot\\t0\\t711\\n" ;; '
               '*--format=%U*/tmp) printf "root\\t0\\troot\\t0\\t1777\\n" ;; '
               '*--format=%a*/tmp/user/*) printf "700\\n" ;; esac; }\n')
    TEST_OK = ('test() { case "$1" in -L) return 1 ;; -d|-O) return 0 ;; '
               '*) builtin test "$@" ;; esac; }\n')

    def test_all_correct_emits_info_no_failure(self) -> None:
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=self.GOOD_ENV,
                               stubs=self.ID + self.STAT_OK + self.TEST_OK)
        self.assertTrue(r.has_severity('info'))
        self.assertFalse(r.has_severity('warning'))
        self.assertEqual(r.exit_code, '0')

    def test_ok_info_is_verbose_gated(self) -> None:
        env = self.GOOD_ENV.replace('verbose=1', 'verbose=0')
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=env,
                               stubs=self.ID + self.STAT_OK + self.TEST_OK)
        ## assertCleanRun first: a Bash error would also leave records empty and
        ## make the empty-record assertion pass vacuously.
        self.assertCleanRun(r)
        self.assertEqual(r.records, [])
        self.assertEqual(r.exit_code, '0')

    def test_variable_wrong_warns_and_fails(self) -> None:
        env = ('TMPDIR=/tmp/user/1000\nTMP=/tmp/user/1000\n'
               'TEMP=/tmp/user/1000\nTEMPDIR=/tmp/elsewhere\n')
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=env, stubs=self.ID)
        self.assertTrue(r.has_severity('warning'))
        ## Only the variable NAME is reported, never its (user-controlled) value.
        self.assertIn('but should be: TEMPDIR', r.joined())
        self.assertNotIn('/tmp/elsewhere', r.joined())  # nosec B108
        self.assertEqual(r.exit_code, '1')

    def test_wrong_variable_and_unsafe_directory_are_both_reported(self) -> None:
        env = self.GOOD_ENV.replace('TEMPDIR=/tmp/user/1000',
                                    'TEMPDIR=/tmp/elsewhere')
        r = run_check_scenario(
            self.check(self.FILE), 'check_tempdir', env_setup=env,
            stubs=self.ID + self.TEST_OK
            + self.STAT_OK.replace('root\\t0\\troot\\t0\\t711',
                                   'user\\t1000\\tuser\\t1000\\t711'))
        self.assertCleanRun(r)
        self.assertIn('but should be: TEMPDIR', r.joined())
        self.assertIn('base directory', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_wrong_variable_alone_does_not_also_report_ok(self) -> None:
        env = self.GOOD_ENV.replace('TEMPDIR=/tmp/user/1000',
                                    'TEMPDIR=/tmp/elsewhere')
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=env,
                               stubs=self.ID + self.STAT_OK + self.TEST_OK)
        self.assertCleanRun(r)
        self.assertIn('but should be: TEMPDIR', r.joined())
        self.assertFalse(r.has_severity('info'))
        self.assertEqual(r.exit_code, '1')

    def test_variable_unset_warns_and_fails(self) -> None:
        env = ('TMPDIR=/tmp/user/1000\nTMP=/tmp/user/1000\n'
               'TEMP=/tmp/user/1000\nunset TEMPDIR\n')
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=env, stubs=self.ID)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('but should be: TEMPDIR', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_hostile_value_is_not_rendered(self) -> None:
        ## A user-set TMP containing markup must NOT reach the HTML message
        ## (else it could forge a green result); only the name is reported.
        env = ("TMPDIR=/tmp/user/1000\nTEMP=/tmp/user/1000\n"
               "TEMPDIR=/tmp/user/1000\n"
               "TMP='<font color=\"green\">OK</font>'\n")
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=env, stubs=self.ID)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('but should be: TMP', r.joined())
        self.assertNotIn('<font color="green">OK</font>', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_base_dir_not_root_owned_warns(self) -> None:
        ## Variables correct, per-user dir fine, but /tmp/user is not root-owned
        ## (uid 1000 in its combined trusted-facts read).
        stat_base_bad = ('stat() { case "$*" in '
                         '*--format=%U*/tmp/user) printf "user\\t1000\\tuser\\t1000\\t711\\n" ;; '
                         '*--format=%U*/tmp) printf "root\\t0\\troot\\t0\\t1777\\n" ;; '
                         '*--format=%a*/tmp/user/*) printf "700\\n" ;; esac; }\n')
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=self.GOOD_ENV,
                               stubs=self.ID + stat_base_bad + self.TEST_OK)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('base directory', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_symlink_peruser_dir_warns(self) -> None:
        ## Base fine; the per-user dir is a symlink (-h true only for it).
        test_symlink = ('test() { p="${!#}"; case "$1" in '
                        '-L) [ "$p" = /tmp/user/1000 ] ;; -d|-O) return 0 ;; '
                        '*) builtin test "$@" ;; esac; }\n')
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=self.GOOD_ENV,
                               stubs=self.ID + self.STAT_OK + test_symlink)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('owned by this account', r.joined())
        self.assertEqual(r.exit_code, '1')

    def test_wrong_mode_peruser_dir_warns(self) -> None:
        ## Base fine; the per-user dir is mode 0755, not 0700 (single %a read).
        stat_peruser_bad = ('stat() { case "$*" in '
                            '*--format=%U*/tmp/user) printf "root\\t0\\troot\\t0\\t711\\n" ;; '
                            '*--format=%U*/tmp) printf "root\\t0\\troot\\t0\\t1777\\n" ;; '
                            '*--format=%a*/tmp/user/*) printf "755\\n" ;; esac; }\n')
        r = run_check_scenario(self.check(self.FILE), 'check_tempdir',
                               env_setup=self.GOOD_ENV,
                               stubs=self.ID + stat_peruser_bad + self.TEST_OK)
        self.assertTrue(r.has_severity('warning'))
        self.assertIn('owned by this account', r.joined())
        self.assertEqual(r.exit_code, '1')


if __name__ == '__main__':
    unittest.main()
