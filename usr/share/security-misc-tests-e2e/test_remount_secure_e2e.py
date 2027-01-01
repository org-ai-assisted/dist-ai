#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""End-to-end test for security-misc remount-secure, on a REAL booted system.

Tests the level the system was booted with. To cover all levels, boot once per level
('remount-secure --set-level N', reboot).

Flags come from statvfs, so they are the kernel's answer for the path, and a program is
really started in every directory that can hold one. The policy and the tests of what an
account can really do are shared with security-misc-tests-root: mount_behaviour.py.

DESTRUCTIVE + root-only: creates and removes throwaway accounts, loosens a mount."""

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..', 'security-misc-tests-root'))
import mount_behaviour  # noqa: E402  # pylint: disable=wrong-import-position

QUBES = os.path.isfile('/usr/share/qubes/marker-vm')
POLICY = mount_behaviour.policy_for(QUBES)
## No regular file can be created here.
NO_FILES = ('/proc', '/sys')
INITRAMFS = '/run/initramfs'
USERS = ('smrse2e1', 'smrse2e2')
PROBE = 'dm-remount-secure-probe'
LOOSENED = '/srv'


def run(*argv):
    return subprocess.run(argv, capture_output=True, text=True, check=False)


def has_flag(path, flag):
    return bool(os.statvfs(path).f_flag & flag)


def can_execute(directory):
    ## Some of these directories are writable for everyone.
    private = tempfile.mkdtemp(prefix=PROBE + '.', dir=directory)
    probe = os.path.join(private, PROBE)
    try:
        shutil.copyfile('/usr/bin/true', probe)
        os.chmod(probe, 0o700)
        try:
            return subprocess.run([probe], check=False).returncode == 0
        except PermissionError:
            return False
    finally:
        shutil.rmtree(private)


def mount_count():
    with open('/proc/self/mounts', encoding='utf-8') as handle:
        return len(handle.readlines())


class RemountSecureE2E(unittest.TestCase):
    level: int
    created: list[str]

    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            ## style-ok: allow-skip: e2e needs root on the target system
            raise unittest.SkipTest('needs root')
        if not os.path.isdir('/run/systemd/system'):
            ## style-ok: allow-skip: not a booted systemd system
            raise unittest.SkipTest('not a booted systemd system')
        if shutil.which('remount-secure') is None:
            ## style-ok: allow-skip: security-misc not installed
            raise unittest.SkipTest('remount-secure not installed')
        cls.join_system_mounts()
        level = run('remount-secure', '--print-effective-level')
        level.check_returncode()
        cls.level = int(level.stdout)
        print('testing remount-secure level %d' % cls.level)
        existing = [u for u in USERS if run('id', '-u', u).returncode == 0]
        if existing:
            raise RuntimeError('refusing to run: accounts exist already: %s' % existing)
        cls.created = []
        cls.addClassCleanup(cls.remove_accounts)
        for user in USERS:
            subprocess.run(['useradd', '--create-home', '--shell', '/bin/bash', user],
                           check=True)
            cls.created.append(user)

    @classmethod
    def join_system_mounts(cls):
        """pam_namespace gives 'sudo' mounts of its own, where '--apply' is refused."""
        cls.addClassCleanup(os.chdir, os.getcwd())
        own = os.open('/proc/self/ns/mnt', os.O_RDONLY)
        cls.addClassCleanup(os.close, own)
        system = os.open('/proc/1/ns/mnt', os.O_RDONLY)
        cls.addClassCleanup(os.close, system)
        os.setns(system, os.CLONE_NEWNS)
        cls.addClassCleanup(os.setns, own, os.CLONE_NEWNS)

    @classmethod
    def remove_accounts(cls):
        for user in cls.created:
            run('loginctl', 'terminate-user', user)
            run('userdel', '--force', '--remove', user)

    def test_1_service_succeeded(self):
        state = run('systemctl', 'show', '--property=LoadState,ActiveState,Result',
                    'remount-secure.service').stdout.split()
        self.assertEqual(sorted(state),
                         ['ActiveState=active', 'LoadState=loaded', 'Result=success'])

    def test_2_every_directory_follows_the_policy(self):
        for directory, (nosuid, nodev, noexec_level) in POLICY.items():
            if directory in mount_behaviour.OPTIONAL and not os.path.isdir(directory):
                continue
            with self.subTest(directory=directory, level=self.level):
                if self.level == 0:
                    ## Only what remount-secure alone provides can be judged here.
                    if directory in ('/home', '/root', '/usr', '/etc', '/opt', '/srv'):
                        self.assertTrue(can_execute(directory))
                    continue
                noexec = self.level >= noexec_level
                if nosuid:
                    self.assertTrue(has_flag(directory, os.ST_NOSUID), 'nosuid missing')
                if nodev:
                    self.assertTrue(has_flag(directory, os.ST_NODEV), 'nodev missing')
                self.assertEqual(has_flag(directory, os.ST_NOEXEC), noexec, 'noexec')
                if directory not in NO_FILES:
                    self.assertEqual(can_execute(directory), not noexec, 'execution')

    def test_3_usr_keeps_setuid(self):
        """sudo and su stop working otherwise."""
        self.assertFalse(has_flag('/usr', os.ST_NOSUID))

    def test_4_initramfs_directory_stays_executable(self):
        """systemd starts the shutdown initramfs from here. With noexec, ram-wipe never
        runs and an encrypted root disk is not closed."""
        self.assertTrue(os.path.isdir(INITRAMFS))
        self.assertTrue(can_execute(INITRAMFS))
        if os.path.exists('/usr/libexec/ram-wipe/ram-wipe-lib.sh'):
            self.assertTrue(os.path.exists(INITRAMFS + '/.need_shutdown'),
                            'a mount hides the initramfs directory of the boot')

    def test_5_login_sessions(self):
        """First login, another account, and a repeated login."""
        script = (
            'for d in /tmp /dev/shm /var/tmp "$XDG_RUNTIME_DIR" "$HOME"; do'
            ' p="$d/%s"; cp /usr/bin/true "$p" || exit 9;'
            ' if "$p" 2>/dev/null; then echo "$d exec"; else echo "$d noexec"; fi;'
            ' rm "$p"; done' % PROBE)
        for user in (USERS[0], USERS[1], USERS[0]):
            uid = run('id', '-u', user).stdout.strip()
            run('loginctl', 'terminate-user', user)
            run('systemctl', 'stop', 'user@%s.service' % uid,
                'user-runtime-dir@%s.service' % uid)
            ## pam_systemd opens no session for a caller that is in one already.
            result = run('systemd-run', '--quiet', '--pipe', '--wait', '--collect',
                         'su', '-l', user, '-c', script)
            self.assertEqual(result.returncode, 0, result.stderr)
            seen = dict(line.rsplit(' ', 1) for line in result.stdout.splitlines())
            for directory in ('/tmp', '/dev/shm', '/var/tmp',  # nosec B108
                              '/run/user/' + uid):
                with self.subTest(user=user, directory=directory):
                    if self.level >= 2:
                        self.assertEqual(seen[directory], 'noexec')
            with self.subTest(user=user, directory='home'):
                self.assertEqual(seen['/home/' + user],
                                 'noexec' if self.level >= 3 else 'exec')

    def test_6_running_again_changes_nothing(self):
        before = mount_count()
        result = run('remount-secure', '--apply')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(mount_count(), before)

    def test_7_check_reports_a_loosened_mount(self):
        if self.level == 0:
            return
        clean = run('remount-secure', '--check')
        self.assertEqual(clean.returncode, 0, clean.stdout)
        subprocess.run(['mount', '--options', 'remount,bind,suid', LOOSENED], check=True)
        try:
            self.assertFalse(has_flag(LOOSENED, os.ST_NOSUID), 'test setup failed')
            loose = run('remount-secure', '--check')
            self.assertNotEqual(loose.returncode, 0)
            self.assertIn("DEVIATION: '%s' missing 'nosuid" % LOOSENED, loose.stdout)
        finally:
            restored = run('remount-secure', '--apply', '--force')
        self.assertEqual(restored.returncode, 0, restored.stdout)
        self.assertEqual(run('remount-secure', '--check').returncode, 0)

    def test_9_apply_from_sudo_is_refused(self):
        """pam_namespace gives sudo its own mounts. The markers would be shared."""
        if self.level == 0:
            return
        before = sorted(os.listdir('/run/remount-secure'))
        private = run('unshare', '--mount', 'remount-secure', '--apply', '--force')
        self.assertEqual(private.returncode, 1, private.stdout + private.stderr)
        self.assertIn('systemctl enable --now remount-secure.service', private.stderr)
        self.assertEqual(sorted(os.listdir('/run/remount-secure')), before)

    def test_8_what_an_account_can_really_do(self):
        """In a login session, in every folder that the account can write to."""
        if self.level == 0:
            return
        user = USERS[0]
        uid = int(run('id', '-u', user).stdout)
        with tempfile.TemporaryDirectory() as control:
            subprocess.run(['mount', '--types', 'tmpfs', '--options',
                            'suid,dev,exec,mode=755', 'tmpfs', control], check=True)
            try:
                self.assertEqual(mount_behaviour.plant_and_use(control, uid),
                                 (True, True, True),
                                 'without mount options all must work')
            finally:
                subprocess.run(['umount', control], check=True)
        report = mount_behaviour.Report()
        mount_behaviour.check_planted(report, self.level, uid, ('/',), QUBES)
        session = subprocess.run(
            ['su', '-l', user, '-c', shlex.join(mount_behaviour.account_argv(('/',)))],
            input=mount_behaviour.account_source(), capture_output=True, text=True,
            check=False)
        result = mount_behaviour.account_result(session)
        self.assertIn('/home/' + user, result)
        if QUBES and os.path.isdir('/rw/home/' + user):
            self.assertIn('/rw/home/' + user, result)
        mount_behaviour.check_account(report, self.level, result, QUBES)
        for note in report.notes:
            print('INFO: ' + note)
        self.assertEqual(report.failures, [])


if __name__ == '__main__':
    unittest.main()
