#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Static checks that systemcheck's configuration files agree with its code:

  * a command shown to the user is the command that the privleap action runs;
  * both listings of failed units pass --plain, so that the unit name is the
    first field, which --ignore-failed-unit compares;
  * sudoers contains only the rules that something uses;
  * the AppArmor profile allows the files that the checks read;
  * the journal ignore list hides only the known messages;
  * the autostart unit accepts the exit status of a busy lock;
  * the installed man page documents every option of its source.
"""

import os
import re
import shlex
import subprocess
import tempfile
import unittest

from systemcheck_testlib import (
    SystemcheckTestBase,
    has_bsh,
    read,
    run_sourced,
)

## Every rule in etc/sudoers.d/systemcheck needs an entry here that names its
## caller.
SUDO_RULES = {
    ## helper-scripts: usr/bin/onion-time-pre-script, without privleap
    'user ALL=(sdwdate) NOPASSWD: '
    '/usr/libexec/helper-scripts/onion-time-pre-script',
    ## helper-scripts: usr/libexec/helper-scripts/pkg_manager_running_check,
    ## without privleap
    'user ALL=NOPASSWD: '
    '/usr/bin/fuser /var/lib/dpkg/lock /var/cache/apt/archives/lock',
    ## privleap action check-sudo-user
    'user ALL=(root) NOPASSWD: /usr/bin/test -x /usr/bin/test',
    ## privleap action check-sudo-sysmaint (user-sysmaint-split)
    'sysmaint ALL=(root) NOPASSWD: /usr/bin/test -x /usr/bin/test',
}

## Actions of other packages, which run a wrapper script instead of the command.
FOREIGN_ACTIONS = {'system-ready-check'}


class ConfigTestBase(SystemcheckTestBase):
    def repo_file(self, path: str) -> str:
        return read(os.path.join(self.dir, '..', '..', '..', path))

    def action_command(self, action: str) -> str:
        match = re.search(
            r'^\[action:' + re.escape(action) + r'\]\n(?:#.*\n)*Command=(.*)$',
            self.repo_file('usr/lib/privleap/conf.d/systemcheck.conf'),
            re.MULTILINE)
        self.assertIsNotNone(match, f'privleap action {action!r} not found')
        assert match is not None
        return match.group(1)


class TestManPage(ConfigTestBase):
    def test_installed_man_page_has_every_option(self) -> None:
        source = self.repo_file('man/systemcheck.1.ronn')
        installed = self.repo_file(
            'auto-generated-man-pages/systemcheck.1').replace('\\-', '-')
        options = set(re.findall(r'--[a-z][a-z-]+', source))
        self.assertIn('--test-audio', options)
        self.assertLessEqual(
            options, set(re.findall(r'--[a-z][a-z-]+', installed)))


class TestShownCommands(ConfigTestBase):
    def test_shown_command_is_the_command_of_the_action(self) -> None:
        shown = []
        for path in self.files:
            shown += re.findall(
                r'leaprun_cmd_describe "([^"$]+)" "([^"]+)"', read(path))
        checked = [(c, a) for c, a in shown if a not in FOREIGN_ACTIONS]
        self.assertTrue(checked, 'no leaprun_cmd_describe call found')
        for command, action in checked:
            with self.subTest(action=action):
                self.assertEqual('/usr/bin/' + command,
                                 self.action_command(action))

    def test_anondate_actions_use_existing_options(self) -> None:
        anondate = read(os.path.join(
            os.environ.get('HELPER_SCRIPTS_PATH', '').strip() or '/',
            'usr/sbin/anondate'))
        existing = set(re.findall(r'^\s+(--[a-z-]+)\)$', anondate, re.MULTILINE))
        used = set('\n'.join(re.findall(
            r'^Command=/usr/sbin/anondate (.*)$',
            self.repo_file('usr/lib/privleap/conf.d/systemcheck.conf'),
            re.MULTILINE)).split())
        self.assertIn('--has-consensus', used)
        self.assertLessEqual(used, existing)

    def test_every_anondate_action_called_exists(self) -> None:
        code = read(os.path.join(self.dir, 'check_anondate.bsh'))
        called = set(re.findall(r'''leaprun ["']?(anondate-[\w${}-]+)''', code))
        self.assertTrue(called)
        for action in sorted(called):
            for status in ('verified', 'unverified'):
                name = action.replace('${tor_consensus_status}', status)
                with self.subTest(action=name):
                    self.action_command(name)

    def test_failed_unit_listings_are_plain(self) -> None:
        self.assertIn(
            '--plain',
            self.action_command('read-systemctl-logs-failed-units').split())
        user_command = re.search(
            r'machine_command_machine="(systemctl --user [^"]*)"',
            read(os.path.join(self.dir, 'check_services.bsh')))
        self.assertIsNotNone(user_command)
        assert user_command is not None
        self.assertIn('--plain', user_command.group(1).split())


class TestSudoers(ConfigTestBase):
    def test_only_rules_with_a_caller(self) -> None:
        ## Only '## ' is a comment here: sudo also reads '#1000 ALL=...' and
        ## '#include' as rules.
        rules = {line.strip()
                 for line in self.repo_file('etc/sudoers.d/systemcheck').splitlines()
                 if line.strip() and line != '##' and not line.startswith('## ')}
        self.assertEqual(SUDO_RULES, rules)


class TestAppArmor(ConfigTestBase):
    def test_files_read_by_checks_are_allowed(self) -> None:
        profile = self.repo_file('etc/apparmor.d/usr.bin.systemcheck')
        forwarding = read(
            os.path.join(self.dir, 'check_ip_forwarding_disabled.bsh'))
        paths = set(re.findall(r'/proc/sys/net/[\w/*]+', forwarding))
        paths |= {path.split('*')[0] for path in paths if '*' in path}
        self.assertEqual(6, len(paths), paths)
        sounds = re.findall(
            r'audio_file="([^"]+)"',
            read(os.path.join(self.dir, 'check_audio.bsh')))
        self.assertEqual(1, len(sounds), sounds)
        for path in [*paths, *sounds]:
            with self.subTest(path=path):
                self.assertIn(
                    f"\n  {path.replace('/proc/', '@{PROC}/', 1)} r,\n", profile)


class TestJournalIgnoreList(ConfigTestBase):
    """Filters with the real configuration and the same grep options as
    log-checker."""

    def _ignored(self, line: str) -> bool:
        conf = os.path.join(self.dir, '..', '..', '..',
                            'etc/systemcheck.d/30_default.conf')
        ## grep exits 1 if it keeps no line. Anything above is an error.
        kept = run_sourced(
            [conf],
            'printf "%s\\n" "${line}" '
            '| { grep --invert-match --fixed-strings --ignore-case '
            '"${journal_ignore_fixed_list[@]/#/--regexp=}" || [ "$?" = "1" ]; } '
            '| { grep --invert-match --extended-regexp --ignore-case '
            '"${journal_ignore_patterns_list[@]/#/--regexp=}" || [ "$?" = "1" ]; }',
            setup=f'line={shlex.quote(line)}')
        return kept == ''

    def test_known_messages_are_ignored(self) -> None:
        for line in (
                'tinyproxy[1]: WARNING: obsolete config item on line 12',
                'qubes-gui[1]: ERROR reading WM_HINTS',
                'qubes-gui[1]: error reading WM_NORMAL_HINTS',
                'qubes-gui[1]: WARNING handle_focus: FocusOut: Window 0x1',
                'qubes-gui[1]: Failed to get window dump for window 0x1'):
            with self.subTest(line=line):
                self.assertTrue(self._ignored(line))

    def test_similar_messages_are_reported(self) -> None:
        for line in (
                'example[1]: error: obsolete config item',
                'example[1]: error: invalid WM_HINTS',
                'example[1]: error: Failed to connect to bus: No such file'):
            with self.subTest(line=line):
                self.assertFalse(self._ignored(line))


class TestAutostartUnit(ConfigTestBase):
    def test_busy_lock_is_no_unit_failure(self) -> None:
        """A systemcheck that the user started first holds the lock. It would
        report the autostart unit as failed."""
        lockfile = os.path.join(os.path.dirname(has_bsh()), 'lockfile.sh')
        env = {key: value for key, value in os.environ.items()
               if key not in ('LOCK_NAME', 'FLOCKER')}
        with tempfile.TemporaryDirectory() as runtime_dir:
            env['XDG_RUNTIME_DIR'] = runtime_dir
            busy = subprocess.run(
                [lockfile, 'key', '--',
                 ## FLOCKER marks a process that holds the lock itself.
                 'env', '--unset=FLOCKER', lockfile, 'key', '--', 'true'],
                env=env,
                capture_output=True, text=True, timeout=60, check=False)
        self.assertIn('another instance is already running', busy.stderr)
        unit = self.repo_file(
            'usr/lib/systemd/user/systemcheck-autostart.service')
        accepted = re.findall(r'^SuccessExitStatus=(.*)$', unit, re.MULTILINE)
        self.assertIn(str(busy.returncode), ' '.join(accepted).split())


if __name__ == '__main__':
    unittest.main()
