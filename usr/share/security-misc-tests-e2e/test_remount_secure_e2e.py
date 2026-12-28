#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""End-to-end test for security-misc remount-secure, on a REAL booted system.

Tests the level the system was booted with. To cover all levels, boot once per level
('remount-secure --set-level N', reboot).

The policy is written out here on purpose, and not read from remount-secure: it is what
the wiki page Noexec documents. Flags come from statvfs, so they are the kernel's answer
for the path, and a program is really started in every directory that can hold one.

DESTRUCTIVE + root-only: creates and removes throwaway accounts, loosens a mount."""

import os
import shutil
import subprocess
import tempfile
import unittest

NEVER = 9
## directory: (nosuid, nodev, lowest level with noexec)
POLICY = {
    '/boot': (True, True, 1),
    '/boot/efi': (True, True, 1),
    '/dev': (True, False, 1),
    '/proc': (True, True, 1),
    '/sys': (True, True, 1),
    '/var/log': (True, True, 1),
    '/run': (True, True, 2),
    '/dev/shm': (True, True, 2),  # nosec B108
    '/tmp': (True, True, 2),  # nosec B108
    '/var/tmp': (True, True, 2),  # nosec B108
    '/var/cache': (True, True, 2),
    '/srv': (True, True, 2),
    '/media': (True, True, 2),
    '/mnt': (True, True, 2),
    '/home': (True, True, 3),
    '/root': (True, True, 3),
    '/var': (True, True, NEVER),
    '/usr': (False, True, NEVER),
    '/etc': (True, True, NEVER),
    '/opt': (True, True, NEVER),
}
## No regular file can be created here.
NO_FILES = ('/proc', '/sys')
## Not present on every system.
OPTIONAL = ('/boot/efi',)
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
            if directory in OPTIONAL and not os.path.isdir(directory):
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
            result = run('su', '-l', user, '-c', script)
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
        result = run('remount-secure')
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
            restored = run('remount-secure', '--force')
        self.assertEqual(restored.returncode, 0, restored.stdout)
        self.assertEqual(run('remount-secure', '--check').returncode, 0)


if __name__ == '__main__':
    unittest.main()
