#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Runs the real remount-secure on the mounts of a Qubes App Qube, then tests what a
non-root account can still do. Usage: remount_secure_behaviour.py SCRIPT LEVEL|upgrade

Started by remount_secure_behaviour_test.sh in a mount namespace of its own. Needs no Qubes:
the mounts are made here."""

import os
import subprocess
import sys

import mount_behaviour

UID = 61999
MARKER = '/run/qubes-marker'
## As in Qubes: /rw/home is a source here.
FSTAB = '/run/qubes-fstab'
FSTAB_CONTENT = '/rw/home /home none noauto,bind,defaults 0 0\n'
CONTROL = '/rw/control'
STATUS_DIR = '/run/remount-secure'
## What the probe must say about a folder mounted with this option.
FAULT_MESSAGE = {'suid': 'a setuid-root program works', 'dev': 'a device node works',
                 'exec': 'a program runs', 'noexec': 'a program does not run'}
NESTED = '/rw/home/tester/disk'
LOGIN_MOUNT = '/var/tmp/tmp-inst'  # nosec B108
## Read now: the mounts made here can hide this folder.
ACCOUNT_SOURCE = mount_behaviour.account_source()
## The folders made here. The machine below can have writable folders of its own.
LAYOUT = ('/rw', '/home', '/usr/local', '/srv', '/run')
## The policy applies to these too, but they are the ones of the machine.
MACHINE = ('/dev', '/var', '/usr', '/etc', '/opt', '/tmp', '/root', '/media',  # nosec B108
           '/mnt', '/boot')


def mount(*argv):
    ## A remount would add the options from the fstab of the machine.
    subprocess.run(['mount', *argv], check=True,
                   env={**os.environ, 'LIBMOUNT_FSTAB': '/dev/null'})


def mounted_folders():
    return [folder for folder, _ in mount_behaviour.mounted_folders()]


def make_layout():
    ## Shared, as at boot: a mount on /rw/home then also lands on /home.
    mount('--make-rshared', '/')
    ## pam_namespace mounts it at login, with the options that /var/tmp has then. A login is
    ## after remount-secure at boot, but the one that started this test was before it.
    ## Other mounts of the machine would stay in the mount table, below the ones made here.
    os.chdir('/')
    for folder in (LOGIN_MOUNT, *LAYOUT):
        while folder in mounted_folders():
            if subprocess.run(['umount', '--recursive', '--lazy', folder], check=False,
                              capture_output=True).returncode != 0:
                ## Hidden below another mount.
                break
    ## The machine can be hardened already. remount-secure never loosens a mount, so a lower
    ## level would fail, and a higher one would prove nothing.
    for folder in mount_behaviour.POLICY:
        if mount_behaviour.in_roots(folder, MACHINE) and folder in mounted_folders():
            mount('-o', 'remount,bind,suid,dev,exec', '--target', folder)
    mount('-t', 'tmpfs', '-o', 'nosuid,nodev,mode=755', 'tmpfs', '/run')
    mount('-t', 'tmpfs', '-o', 'nosuid,nodev,mode=755', 'tmpfs', '/rw')
    ## Without any flag: remount-secure must add all.
    mount('-t', 'tmpfs', '-o', 'mode=755', 'tmpfs', '/srv')
    for folder in ('/run/initramfs', '/run/qubes-rpc', '/rw/home', '/rw/usrlocal',
                   '/rw/config', '/rw/bind-dirs/srv/store', '/srv/store', CONTROL):
        os.makedirs(folder, mode=0o755)
    os.mkdir('/rw/home/tester', 0o700)
    os.chown('/rw/home/tester', UID, UID)
    mount('--bind', '/rw/home', '/home')
    mount('--bind', '/rw/usrlocal', '/usr/local')
    mount('--bind', '/rw/bind-dirs/srv/store', '/srv/store')
    with open(MARKER, 'w', encoding='utf-8'):
        pass
    with open(FSTAB, 'w', encoding='utf-8') as handle:
        handle.write(FSTAB_CONTENT)


def remount_secure(script, *argv):
    ## By descriptor, because the mounts made here can hide the checkout.
    ## The mounts are made in a mount namespace of this test, which stands for the system.
    env = {**os.environ, 'remount_secure_qubes_marker': MARKER,
           'remount_secure_mounts_file': '/proc/self/mounts',
           'remount_secure_system_mount_namespace': '/proc/self/ns/mnt',
           'LIBMOUNT_FSTAB': FSTAB}
    env.pop('NEWROOT', None)
    return subprocess.run(['bash', '/proc/self/fd/%d' % script, *argv],
                          capture_output=True, text=True, check=False, env=env,
                          pass_fds=(script,))


def examine(level, roots):
    report = mount_behaviour.Report()
    mount_behaviour.check_planted(report, level, UID, roots, qubes=True)
    completed = subprocess.run(
        mount_behaviour.account_argv(LAYOUT), input=ACCOUNT_SOURCE,
        capture_output=True, text=True, check=False, cwd='/', user=UID, group=UID,
        extra_groups=[])
    result = mount_behaviour.account_result(completed)
    if '/rw/home/tester' not in result or '/home/tester' not in result:
        raise RuntimeError('the account did not find its home folder: %s' % result)
    mount_behaviour.check_account(report, level, result, qubes=True)
    return report


def hardened(folder):
    wanted = os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
    return os.statvfs(folder).f_flag & wanted


def check_upgrade(script):
    """A version that did only /home ran at boot. A plain run must not change /home."""
    failures = []
    for options in ('nosuid,nodev,noexec', 'nosuid,nodev,exec'):
        ## Anew for each case: a run leaves the mounts and status files of the new version.
        make_layout()
        os.mkdir(STATUS_DIR)
        with open(STATUS_DIR + '/_home', 'w', encoding='utf-8'):
            pass
        mounts = mounted_folders().count('/home')
        mount('-o', 'remount,bind,' + options, '--target', '/home')
        before = hardened('/home')
        completed = remount_secure(script, '--apply', '3')
        if completed.returncode != 0 or hardened('/home') != before:
            failures.append('/home with %s: a plain run exited %d, flags %d, then %d' % (
                options, completed.returncode, before, hardened('/home')))
        if mounted_folders().count('/home') != mounts:
            failures.append('/home with %s: a plain run put a new mount on it' % options)
    completed = remount_secure(script, '--apply', '--force', '3')
    for folder in ('/home', '/rw/home'):
        if completed.returncode != 0 or hardened(folder) != (
                os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC):
            failures.append('--force exited %d, flags of %s: %d' % (
                completed.returncode, folder, hardened(folder)))
    return failures


def main():
    script = os.open(sys.argv[1], os.O_RDONLY)
    if sys.argv[2] == 'upgrade':
        os.umask(0o022)
        found = check_upgrade(script)
        for failure in found:
            print('FAIL: upgrade: %s' % failure, file=sys.stderr)
        if not found:
            print('PASS: upgrade: a plain run leaves /home as it is')
        sys.exit(1 if found else 0)
    level = int(sys.argv[2])
    failures = []
    os.umask(0o022)
    make_layout()

    mount('-t', 'tmpfs', '-o', 'suid,dev,exec', 'tmpfs', CONTROL)
    control = mount_behaviour.plant_and_use(CONTROL, UID)
    if control != (True, True, True):
        raise RuntimeError('without mount options all must work, else this test proves '
                           'nothing: program, setuid, device = %s' % (control,))
    subprocess.run(['umount', CONTROL], check=True)
    ## From the filesystem of /usr, so that only the mount table shows it.
    mount('--bind', '/usr/share', '/usr/local')
    if '/usr/local' not in mount_behaviour.policy_for(True):
        failures.append('a bind mount on /usr/local is not recognized')
    subprocess.run(['umount', '/usr/local'], check=True)

    applied = remount_secure(script, '--apply', str(level))
    if applied.returncode != 0:
        failures.append('remount-secure %d exited %d:\n%s%s' % (
            level, applied.returncode, applied.stdout, applied.stderr))

    report = examine(level, LAYOUT + MACHINE)
    failures += report.failures
    for note in report.notes:
        print('INFO: level %d: %s' % (level, note))

    checked = remount_secure(script, '--check', str(level))
    if checked.returncode != 0:
        failures.append('--check exited %d:\n%s' % (checked.returncode, checked.stdout))
    before = len(mounted_folders())
    for argv in (('--apply', str(level)), ('--apply', '--force', str(level))):
        again = remount_secure(script, *argv)
        if again.returncode != 0:
            failures.append('running again with %s exited %d:\n%s%s' % (
                argv, again.returncode, again.stdout, again.stderr))
    after = len(mounted_folders())
    if after != before:
        failures.append('running again changed the mounts: %d, then %d' % (before, after))

    if level == 3:
        ## What the user relaxed stays relaxed, unless --force is used.
        relaxed = [folder for folder in ('/home', '/rw/home') if folder in mounted_folders()]
        for folder in relaxed:
            mount('-o', 'remount,bind,exec', '--target', folder)
        for argv, noexec in ((('--apply', str(level)), False),
                             (('--apply', '--force', str(level)), True)):
            again = remount_secure(script, *argv)
            if again.returncode != 0:
                failures.append('%s with relaxed folders exited %d:\n%s%s' % (
                    argv, again.returncode, again.stdout, again.stderr))
            for folder in relaxed:
                if bool(os.statvfs(folder).f_flag & os.ST_NOEXEC) != noexec:
                    failures.append('%s: relaxed %s, noexec afterwards should be %s' % (
                        argv, folder, noexec))

    ## Each fault must be found, else the probe for it is blind.
    faults = {1: (('suid', '/srv'), ('dev', '/srv')),
              2: (('exec', '/srv'), ('dev', '/home')),
              3: (('exec', '/home'), ('exec', '/rw/home'), ('noexec', '/rw/config'))}[level]
    for option, folder in faults:
        if folder not in mounted_folders():
            mount('--bind', folder, folder)
        mount('-o', 'remount,bind,' + option, '--target', folder)
        expected = '%s: %s' % (folder, FAULT_MESSAGE[option])
        found = [line for line in examine(level, LAYOUT).failures
                 if line not in report.failures and line.startswith(folder + ':')]
        if found != [expected]:
            failures.append('%s mounted with %s: expected only "%s", found %s' % (
                folder, option, expected, found))
        if option.startswith('no'):
            ## Not a folder of remount-secure.
            mount('-o', 'remount,bind,' + option[2:], '--target', folder)
            continue
        ## A hardened mount elsewhere that only names this folder as its source.
        mount('-t', 'tmpfs', '-o', 'nosuid,nodev,noexec', folder, CONTROL)
        repaired = remount_secure(script, '--apply', '--force', str(level))
        subprocess.run(['umount', CONTROL], check=True)
        if repaired.returncode != 0:
            failures.append('--force exited %d for %s mounted with %s:\n%s%s' % (
                repaired.returncode, folder, option, repaired.stdout, repaired.stderr))
        left = [line for line in examine(level, LAYOUT).failures
                if line not in report.failures]
        if left:
            failures.append('--force did not repair %s mounted with %s: %s' % (
                folder, option, left))
    if level == 3:
        ## A mount of the account inside its noexec home folder.
        os.mkdir(NESTED)
        mount('-t', 'tmpfs', '-o', 'nosuid,nodev,uid=%d' % UID, 'tmpfs', NESTED)
        if not any(line.startswith(NESTED) for line in examine(level, LAYOUT).failures):
            failures.append('not detected: %s mounted without noexec' % NESTED)

    for failure in failures:
        print('FAIL: level %d: %s' % (level, failure), file=sys.stderr)
    if not failures:
        print('PASS: level %d: a non-root account can do what the policy says' % level)
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
