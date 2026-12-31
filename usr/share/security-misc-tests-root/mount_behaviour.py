#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""What can a non-root account really do in each folder?

Shared by security-misc-tests-root and security-misc-tests-e2e. Tests behaviour, not mount
options: starts a program, starts a setuid-root program, opens a device node.

The folders are discovered as well as listed. remount-secure and its --check share one list
of folders, so a second path to the same files (/rw/home for /home in Qubes OS) is only
found by searching for what the account can write to.

Only a non-root attacker counts. A folder that only root can write to may be executable; it
is printed, not failed.

A setuid program cannot start on a noexec mount. So a missing nosuid shows only at a level
where the folder is executable: test all levels."""

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

NEVER = 9
## folder: (nosuid, nodev, lowest level with noexec)
## Written out on purpose, not read from remount-secure: it is what the wiki page Noexec
## documents.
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
## The private volume of an App Qube. /home is a bind mount of /rw/home.
QUBES_POLICY = {
    '/rw/home': (True, True, 3),
}
## Must stay executable at every level.
EXEC_KEPT = {
    ## systemd starts the shutdown initramfs from here.
    '/run/initramfs': (True, True, NEVER),
}
QUBES_EXEC_KEPT = {
    '/run/qubes-rpc': (True, True, NEVER),
    ## Qubes silently skips rc.local and the firewall script if they are not executable.
    '/rw/config': (True, True, NEVER),
    ## Administrator installed programs. Only root can write there.
    '/usr/local': (True, True, NEVER),
}
## Mounts that remount-secure leaves alone. Only root can write there (threat model C).
## Not for folders below them.
OTHER_MOUNTS = {
    '/': (False, False, NEVER),
    ## Qubes mounts it during early boot.
    '/usr/lib/modules': (False, False, NEVER),
}
## Not present on every system.
OPTIONAL = ('/boot/efi', '/run/qubes-rpc', '/rw/home', '/rw/config')
## No regular file (/proc, /sys) or no owner and device node (vfat) possible.
FLAGS_ONLY = ('/proc', '/sys', '/boot/efi')
## Containers need setuid and devices. Only root can enter.
CONTAINER_STORAGE = ('/var/lib/docker', '/var/lib/containers')
## A folder without any policy, for example a second path to a home folder.
UNKNOWN = (True, True, 3)
PREFIX = '.dm-mount-behaviour.'


def mounted_folders():
    """(folder, options) of each mount. os.path.ismount() misses a bind mount within one
    filesystem."""
    with open('/proc/self/mounts', encoding='utf-8', errors='surrogateescape') as handle:
        fields = [line.split(' ') for line in handle]
    ## The kernel writes a space as \040.
    return [(re.sub(r'\\([0-7]{3})', lambda octal: chr(int(octal[1], 8)), field[1]),
             field[3].split(',')) for field in fields]


def policy_for(qubes):
    policy = {**POLICY, **EXEC_KEPT}
    if qubes:
        policy.update({**QUBES_POLICY, **QUBES_EXEC_KEPT})
        ## An ordinary folder of /usr in a template.
        if not any(folder == '/usr/local' for folder, _ in mounted_folders()):
            del policy['/usr/local']
    return policy


def below(path, folder):
    return path == folder or path.startswith(folder.rstrip('/') + '/')


def rule_for(path, policy):
    """The rule of the closest folder that has one."""
    matches = [folder for folder in policy if below(path, folder)]
    return policy[max(matches, key=len)] if matches else UNKNOWN


def in_roots(path, roots):
    return any(below(path, root) for root in roots)


def plant_and_use(folder, uid):
    """Root plants, the account uses. Returns what worked: (program, setuid, device)."""
    private = tempfile.mkdtemp(prefix=PREFIX, dir=folder)
    try:
        ## Used by descriptor only: the owner of the folder can replace the path. A parent
        ## folder can also be closed for the account.
        handle = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.fstat(handle).st_uid != 0 or os.listdir(handle):
                raise RuntimeError('%s was replaced' % private)
            entry = '/proc/self/fd/%d/' % handle
            program, setuid, device = (entry + name for name in 'psd')
            ## The account must be able to use them, else the test proves nothing.
            shutil.copyfile('/usr/bin/true', program)
            # codeql[py/overly-permissive-file]
            os.chmod(program, 0o755)  # nosec B103
            shutil.copyfile('/usr/bin/id', setuid)
            # codeql[py/overly-permissive-file]
            os.chmod(setuid, 0o4755)  # nosec B103
            os.mknod(device, 0o020600, os.makedev(1, 3))
            # codeql[py/overly-permissive-file]
            os.chmod(device, 0o666)  # nosec B103
            ## The account can enter, but not replace what root wrote.
            os.fchown(handle, 0, uid)
            # codeql[py/overly-permissive-file]
            os.fchmod(handle, 0o750)  # nosec B103

            def use(*argv):
                try:
                    return subprocess.run(
                        argv, capture_output=True, text=True, check=False, cwd='/',
                        pass_fds=(handle,), user=uid, group=uid, extra_groups=[])
                except PermissionError:
                    return None

            started = use(entry + 'p')
            identity = use(entry + 's', '-u')
            ## Reads a regular file: /dev is under test too.
            written = use('/usr/bin/dd', 'if=/usr/bin/true', 'of=' + entry + 'd', 'bs=1',
                          'count=1', 'conv=notrunc')
        finally:
            os.close(handle)
        return (started is not None and started.returncode == 0,
                identity is not None and identity.stdout.strip() == '0',
                written is not None and written.returncode == 0)
    finally:
        shutil.rmtree(private)


def writable_mounts(roots):
    return {folder for folder, options in mounted_folders()
            if 'rw' in options and os.path.isdir(folder) and in_roots(folder, roots)
            and not any(below(folder, skip) for skip in FLAGS_ONLY)}


def use_as_account(roots):
    """Runs as the account: starts a program in every folder that it can write to."""
    ## Mounts are searched separately: find stops at a writable folder, and a mount below it
    ## has options of its own.
    found = subprocess.run(
        ['/usr/bin/find', *roots, *sorted(writable_mounts(roots)), '(', '-path', '/proc', '-o', '-path', '/sys', ')',
         '-prune', '-o', '-type', 'd', '-writable', '-print0', '-prune'],
        capture_output=True, encoding='utf-8', errors='surrogateescape', check=False).stdout
    result: dict[str, bool | None] = {}
    for folder in filter(None, found.split('\0')):
        try:
            private = tempfile.mkdtemp(prefix=PREFIX, dir=folder)
        except OSError:
            result[folder] = None
            continue
        try:
            program = os.path.join(private, 'p')
            shutil.copyfile('/usr/bin/true', program)
            os.chmod(program, 0o700)
            try:
                started = subprocess.run([program], check=False).returncode == 0
            except PermissionError:
                started = False
            result[folder] = started
        finally:
            shutil.rmtree(private)
    return result


def account_source():
    """The stdin for account_argv: the account may be unable to read this file."""
    with open(os.path.abspath(__file__), encoding='utf-8') as handle:
        return handle.read()


def account_argv(roots):
    """Runs use_as_account, with account_source on stdin."""
    return ['/usr/bin/python3', '-I', '-', *roots]


def account_result(completed):
    if completed.returncode != 0:
        raise RuntimeError('the probe of the account failed: ' + completed.stderr)
    result = json.loads(completed.stdout.splitlines()[-1])
    if not result:
        raise RuntimeError('the account can write nowhere; the probe tested nothing')
    return result


class Report:
    def __init__(self):
        self.failures = []
        self.notes = []

    def judge(self, folder, rule, level, used):
        nosuid, nodev, noexec_level = rule
        program, setuid, device = used
        if setuid and nosuid:
            self.failures.append('%s: a setuid-root program works' % folder)
        if device and nodev:
            self.failures.append('%s: a device node works' % folder)
        return program, level < noexec_level


def check_planted(report, level, uid, roots, qubes):
    """Folders with a policy, and every writable mount."""
    policy = policy_for(qubes)
    for folder in sorted(policy):
        if not in_roots(folder, roots):
            continue
        if folder in FLAGS_ONLY:
            report.notes.append('%s: NOT TESTED, no such files possible' % folder)
            continue
        if not os.path.isdir(folder):
            (report.notes if folder in OPTIONAL else report.failures).append(
                '%s: does not exist' % folder)
            continue
        rule = policy[folder]
        used = plant_and_use(folder, uid)
        program, expected = report.judge(folder, rule, level, used)
        if program != expected:
            report.failures.append('%s: a program %s' % (
                folder, 'runs' if program else 'does not run'))
        if used[1] is False and not rule[0] and expected:
            report.failures.append('%s: a setuid-root program does not work' % folder)
        if not used[2] and not rule[1]:
            report.failures.append('%s: a device node does not work' % folder)
    for folder in sorted(writable_mounts(roots) - set(policy)):
        if any(below(folder, storage) for storage in CONTAINER_STORAGE):
            report.notes.append('%s: container storage, not tested' % folder)
            continue
        try:
            found = os.stat(folder)
            if found.st_uid != 0 or (found.st_mode & 0o022
                                     and not found.st_mode & stat.S_ISVTX):
                ## An account could move away a setuid-root program planted here. Out of
                ## scope: an account that moves a parent folder during the test.
                flags = os.statvfs(folder).f_flag
                used = (not flags & os.ST_NOEXEC,
                        not flags & (os.ST_NOEXEC | os.ST_NOSUID),
                        not flags & os.ST_NODEV)
                report.notes.append('%s: an account can move files here, only mount options read' % folder)
            else:
                used = plant_and_use(folder, uid)
        except OSError as error:
            report.notes.append('%s: NOT TESTED, %s' % (folder, error.strerror))
            continue
        rule = OTHER_MOUNTS.get(folder) or rule_for(folder, policy)
        program, expected = report.judge(folder, rule, level, used)
        if program and not expected:
            report.notes.append('%s: a program of root runs' % folder)
        if used[2] and not rule[1]:
            report.notes.append('%s: a device node of root works' % folder)


def check_account(report, level, result, qubes):
    """Folders that the account can write to, from use_as_account."""
    policy = policy_for(qubes)
    for folder, started in sorted(result.items()):
        expected = level < rule_for(folder, policy)[2]
        if started is None:
            report.notes.append('%s: NOT TESTED, no file possible' % folder)
        elif started and not expected:
            report.failures.append('%s: the account can write and execute' % folder)


if __name__ == '__main__':
    print(json.dumps(use_as_account(sys.argv[1:])))
