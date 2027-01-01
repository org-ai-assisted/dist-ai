#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Functional tests for the pure bash helpers in preparation.bsh, run by sourcing
the real fragment.
"""

import unittest

from systemcheck_testlib import (
    SystemcheckTestBase,
    fragment_sources,
    qubes_setup,
    run_sourced,
)


class TestLeaprunCmdDescribe(SystemcheckTestBase):
    def test_privileged_form(self) -> None:
        out = run_sourced(
            fragment_sources(),
            'leaprun_cmd_describe "systemctl --wait is-system-running" '
            '"system-ready-check"',
        )
        self.assertIn('leaprun system-ready-check', out)
        self.assertIn('as root via privleap', out)
        self.assertIn('systemctl --wait is-system-running', out)

    def test_unprivileged_form(self) -> None:
        out = run_sourced(
            fragment_sources(),
            'leaprun_cmd_describe "systemctl --user --wait is-system-running"',
        )
        self.assertIn('systemctl --user --wait is-system-running', out)
        self.assertNotIn('leaprun', out)
        self.assertNotIn('privleap', out)


class TestRemediationInstructions(SystemcheckTestBase):
    def test_sysmaint_session(self) -> None:
        ## Working sysmaint session: requested at boot AND landed on 'sysmaint'.
        out = run_sourced(
            fragment_sources(),
            'remediation_instructions "dpkg --configure -a"',
            setup='booted_in_sysmaint_session=true\n'
                  'who_ami=sysmaint\n'
                  'user_sysmaint_split_installed=false',
        )
        self.assertIn('Open Terminal', out)
        self.assertIn('System Maintenance Panel', out)
        ## sysmaint is a sudo-capable session, so sudo is still shown.
        self.assertIn('sudo dpkg --configure -a', out)

    def test_booted_sysmaint_landed_as_user_still_panel_guidance(self) -> None:
        ## Booted into a sysmaint session but landed on an unprivileged account:
        ## an insecure GUI login that "shall not be taken into account"
        ## (preparation.bsh). The guidance keys on the SESSION
        ## (booted_in_sysmaint_session), not who_ami, so it is the same panel
        ## advice as a proper sysmaint login -- NOT a who_ami-specific reboot path.
        out = run_sourced(
            fragment_sources(),
            'remediation_instructions "dpkg --configure -a"',
            setup='booted_in_sysmaint_session=true\n'
                  'who_ami=user\n'
                  'user_sysmaint_split_installed=true',
        )
        self.assertIn('Open Terminal', out)
        self.assertIn('System Maintenance Panel', out)
        self.assertNotIn('reboot into', out)
        self.assertIn('sudo dpkg --configure -a', out)

    def test_sysmaint_account_without_boot_role_not_panel_guidance(self) -> None:
        ## sysmaint ACCOUNT reached without a 'boot-role=sysmaint' boot (console
        ## su, manual default-user): sudo works but the System Maintenance Panel
        ## session does not exist, so the guidance must NOT be the immediate
        ## "click Open Terminal in the panel, then run" branch. Gating on the
        ## account alone (not the session) regresses this.
        out = run_sourced(
            fragment_sources(),
            'remediation_instructions "dpkg --configure -a"',
            setup='booted_in_sysmaint_session=false\n'
                  'who_ami=sysmaint\n'
                  'user_sysmaint_split_installed=true',
        )
        self.assertIn('reboot into', out)

    def test_user_sysmaint_split(self) -> None:
        out = run_sourced(
            fragment_sources(),
            'remediation_instructions "dpkg --configure -a"',
            setup='booted_in_sysmaint_session=false\n'
                  'user_sysmaint_split_installed=true',
        )
        self.assertIn('SYSMAINT Session', out)
        self.assertIn('System Maintenance Panel', out)
        self.assertIn('sudo dpkg --configure -a', out)

    def test_plain_uses_sudo(self) -> None:
        out = run_sourced(
            fragment_sources(),
            'remediation_instructions "dpkg --configure -a"',
            setup='booted_in_sysmaint_session=false\n'
                  'user_sysmaint_split_installed=false\n'
                  'start_menu_instructions_system_first_part="Start Menu / System"',
        )
        self.assertIn('sudo dpkg --configure -a', out)

    def _persistent(self, setup: str) -> str:
        return run_sourced(
            fragment_sources(),
            'remediation_instructions_persistent "dpkg --configure -a" "Then reboot."',
            setup='booted_in_sysmaint_session=false\n'
                  'user_sysmaint_split_installed=false\n'
                  'start_menu_instructions_system_first_part="Start Menu - System -"\n'
                  + setup,
        )

    def test_persistent_fix_goes_to_the_qubes_template(self) -> None:
        ## Qubes discards a change to the root file system of these VMs at shutdown.
        for persistence in ('rw-only', ''):
            with self.subTest(persistence=persistence):
                out = self._persistent(qubes_setup('work', 'deb', persistence))
                self.assertIn('Template: <code>deb</code> - Terminal', out)
                self.assertIn('sudo dpkg --configure -a', out)
                self.assertIn('shut down the Template and restart <code>work</code>', out)
                self.assertNotIn('Domain: <code>work</code>', out)
                self.assertNotIn('Then reboot.', out)

    def test_persistent_fix_in_a_disposable(self) -> None:
        out = self._persistent(qubes_setup('disp1234', 'default-dvm', 'none'))
        self.assertNotIn('Template: <code>default-dvm</code>', out)
        self.assertIn("Start Menu - the Template that '<code>default-dvm</code>' is based on, or "
                      "'<code>default-dvm</code>' itself if it is a StandaloneVM - Terminal", out)
        self.assertIn('sudo dpkg --configure -a', out)
        self.assertIn('shut down that VM and this disposable', out)

    def test_persistent_fix_stays_in_a_vm_that_keeps_it(self) -> None:
        for setup, where in (
                ('qubes_detected=false', 'Start Menu - System - Terminal'),
                (qubes_setup('work', '', 'full'),
                 'Domain: <code>work</code> - Terminal')):
            with self.subTest(setup=setup):
                out = self._persistent(setup)
                self.assertIn(where, out)
                self.assertTrue(out.rstrip().endswith('Then reboot.'), out)


class TestQubesInstructions(SystemcheckTestBase):
    """A disposable only knows the name of its disposable template, an App Qube.
    No text may present that name as the Template."""

    VARIABLES = ('update_where',
                 'persistent_changes_start_menu_instructions_first_part',
                 'qubes_template_shutdown_help')

    def _texts(self, *args: str) -> dict[str, str]:
        return {name: run_sourced(fragment_sources(), f'printf "%s" "${{{name}}}"',
                                  setup=qubes_setup(*args))
                for name in self.VARIABLES}

    def test_disposable(self) -> None:
        texts = self._texts('disp1234', 'default-dvm', 'none')
        self.assertIn("disposable template '<code>default-dvm</code>' is based on",
                      texts['update_where'])
        self.assertIn('itself if it is a StandaloneVM', texts['update_where'])
        self.assertIn("'<code>default-dvm</code>' is based on",
                      texts['persistent_changes_start_menu_instructions_first_part'])
        self.assertNotIn('default-dvm', texts['qubes_template_shutdown_help'])
        self.assertIn('start a new one', texts['qubes_template_shutdown_help'])

    def test_app_qube(self) -> None:
        texts = self._texts('work', 'deb', 'rw-only')
        self.assertEqual("your '<code>deb</code>' TemplateVM", texts['update_where'])
        self.assertEqual(
            'dom0 - Start Menu - Template: <code>deb</code> -',
            texts['persistent_changes_start_menu_instructions_first_part'])
        self.assertIn("right click '<code>deb</code>'",
                      texts['qubes_template_shutdown_help'])
        self.assertIn("right click '<code>work</code>'",
                      texts['qubes_template_shutdown_help'])


if __name__ == '__main__':
    unittest.main()
