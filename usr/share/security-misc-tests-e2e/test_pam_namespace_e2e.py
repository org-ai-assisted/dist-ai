#!/usr/bin/python3 -Bsu

## Copyright (C) 2025 - 2025 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
End-to-end test for security-misc pam_namespace polyinstantiation, on a REAL
booted systemd system (the VBox LXQt image lane, or any installed host).

Verifies the user-method-on-hardened-tmpfs design actually works at runtime:
  - the dedicated /run/pam_namespace tmpfs is mounted nosuid,nodev,noexec;
  - a logged-in account's /tmp, /dev/shm, /var/tmp are its own per-account
    instances with the expected mount options, and noexec is ENFORCED;
  - two accounts are isolated (neither sees the other's temp files);
  - the systemd --user manager shares the SAME /tmp instance as the login
    session (the no-split property that the 'user' method buys), and
    systemctl --user management still works.

DESTRUCTIVE + root-only: creates and removes throwaway accounts and toggles
linger. Runs as root on the target; an authorized skip off-target.
"""

import grp
import os
import subprocess
import time
import unittest

HARDENED_TMPFS = '/run/pam_namespace'
NS_CONF = '/etc/security/namespace.d/30_security-misc.conf'
USERS = ('smnse2e1', 'smnse2e2')
HARDEN_OPTS = ('nosuid', 'nodev', 'noexec')
## Temporary passwordless-sudo grant for the Option-B elevation test; swept in
## teardown. 'zzz-' sorts last so it overrides, no dot so sudo reads it.
ELEV_SUDOERS = '/etc/sudoers.d/zzz-sm-ns-e2e'


def sh(cmd):
    return subprocess.run(['bash', '-c', cmd], capture_output=True, text=True)


def login_sh(user, cmd):
    """Run cmd in a real login PAM session (triggers pam_namespace)."""
    return sh('su -l %s -c %s' % (user, _q(cmd)))


def _q(s):
    return "'" + s.replace("'", "'\\''") + "'"


def _uid(user):
    return sh('id -u %s' % user).stdout.strip()


class PamNamespaceE2E(unittest.TestCase):
    level: int
    _created: list[str]

    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            ## style-ok: allow-skip: e2e needs root on the target system
            raise unittest.SkipTest('needs root')
        if not os.path.isdir('/run/systemd/system'):
            ## style-ok: allow-skip: not a booted systemd system
            raise unittest.SkipTest('not a booted systemd system')
        if not os.path.exists(NS_CONF):
            ## style-ok: allow-skip: security-misc pam_namespace not installed
            raise unittest.SkipTest('pam_namespace config %s absent' % NS_CONF)
        ## Refuse to run if either throwaway name already exists: tearDownClass
        ## does 'userdel -rf', which would delete a REAL account and its home.
        ## Modify nothing in that case; only remove accounts we created.
        preexisting = [u for u in USERS if sh('id -u %s' % u).returncode == 0]
        if preexisting:
            raise RuntimeError(
                'refusing to run: test account(s) already exist and teardown '
                'would delete them: %s' % ', '.join(preexisting))
        ## /run/pam_namespace is noexec by itself. /var/tmp and /run/user/<uid> depend on
        ## the remount-secure level.
        level = sh('remount-secure --print-effective-level')
        level.check_returncode()
        cls.level = int(level.stdout)
        cls._created = []
        cls.addClassCleanup(cls.remove_accounts)
        for user in USERS:
            if sh('useradd --create-home --shell /bin/bash %s'
                  % user).returncode == 0:
                cls._created.append(user)
        ## What an account needs on Kicksecure: 'console' for
        ## 'systemd-run --machine USER@' (pam_access), and the group that owns sudo
        ## (user-sysmaint-split makes it non-executable for others).
        subprocess.run(['usermod', '--append', '--groups', 'console,%s'
                        % grp.getgrgid(os.stat('/usr/bin/sudo').st_gid).gr_name,
                        USERS[0]], check=True)

    @classmethod
    def remove_accounts(cls):
        if os.path.exists(ELEV_SUDOERS):
            os.remove(ELEV_SUDOERS)
        for user in cls._created:
            sh('loginctl disable-linger %s 2>/dev/null' % user)
            sh('pkill -u %s 2>/dev/null; sleep 1; userdel -rf %s 2>/dev/null'
               % (user, user))

    def test_1_hardened_tmpfs_mounted(self):
        res = sh('findmnt -no FSTYPE,OPTIONS %s' % HARDENED_TMPFS)
        self.assertEqual(res.returncode, 0,
                         '%s is not a mount: %s' % (HARDENED_TMPFS, res.stderr))
        self.assertIn('tmpfs', res.stdout)
        for opt in HARDEN_OPTS:
            self.assertIn(opt, res.stdout,
                          '%s missing %s (got %s)'
                          % (HARDENED_TMPFS, opt, res.stdout.strip()))

    def test_2_pam_weaving(self):
        for stack in ('common-session', 'common-session-noninteractive'):
            res = sh('grep -q pam_namespace /etc/pam.d/%s' % stack)
            self.assertEqual(res.returncode, 0,
                             'pam_namespace not woven into %s' % stack)

    def test_3_per_account_instance_and_options(self):
        user = USERS[0]
        checks = {  # nosec B108
            '/tmp': ('tmpfs[/tmp-inst/%s]' % user, HARDEN_OPTS),  # nosec B108
            '/dev/shm': ('tmpfs[/shm-inst/%s]' % user, HARDEN_OPTS),  # nosec B108
            ## The part before depends on whether /var or /var/tmp is a separate partition.
            '/var/tmp': ('/tmp-inst/%s]' % user,
                         HARDEN_OPTS[:{0: 0, 1: 2}.get(self.level, 3)]),  # nosec B108
        }
        for polydir, (want_src, want_opts) in checks.items():
            ## Mounts stack here. The last one listed is on top, so it is the one in use.
            res = login_sh(user, 'findmnt --raw -no SOURCE,OPTIONS --mountpoint %s | tail -1'
                           % polydir)
            out = res.stdout.strip()
            self.assertIn(want_src, out,
                          '%s is not the per-account instance: %s'
                          % (polydir, out))
            for opt in want_opts:
                self.assertIn(opt, out,
                              '%s missing %s: %s' % (polydir, opt, out))

    def test_4_noexec_enforced(self):
        for polydir in ('/tmp', '/dev/shm', '/var/tmp'):  # nosec B108
            if polydir == '/var/tmp' and self.level < 2:  # nosec B108
                continue
            res = login_sh(USERS[0],
                           'p=%s/x.sh; printf "#!/bin/sh\\necho RAN\\n" > "$p"; '
                           'chmod +x "$p"; "$p"' % polydir)
            self.assertNotEqual(res.returncode, 0,
                                '%s/x.sh executed - noexec NOT enforced' % polydir)
            self.assertNotIn('RAN', res.stdout)

    def test_5_cross_account_isolation(self):
        login_sh(USERS[0], 'umask 077; echo secret > /tmp/isolation-probe')
        res = login_sh(USERS[1], 'test -e /tmp/isolation-probe && echo LEAK || echo isolated')
        self.assertIn('isolated', res.stdout,
                      '%s saw %s /tmp file - not isolated' % (USERS[1], USERS[0]))

    def test_6_systemd_user_shares_instance(self):
        """The whole point of the 'user' method: the systemd --user manager and
        the login session agree on /tmp (no split)."""
        user = USERS[0]
        uid = _uid(user)
        self.assertEqual(sh('loginctl enable-linger %s' % user).returncode, 0)
        ## wait for user@<uid>.service to come up
        up = sh('for i in $(seq 1 30); do '
                'systemctl is-active user@%s.service >/dev/null 2>&1 && exit 0; '
                'sleep 1; done; exit 1' % uid)
        self.assertEqual(up.returncode, 0, 'user@%s.service did not start' % uid)
        ## a file written in the login session's /tmp must be visible to the
        ## systemd --user manager's /tmp (same per-account instance). Check each
        ## probe command FIRST, so a failed write/systemd-run is reported as the
        ## command error it is, not misdiagnosed as a namespace split.
        wrote = login_sh(user, 'echo manager-visible > /tmp/split-check')
        self.assertEqual(wrote.returncode, 0,
                         'login write to /tmp/split-check failed: %s'
                         % wrote.stderr)
        seen = sh('systemd-run --user --machine %s@ --pipe --quiet --wait '
                  'cat /tmp/split-check' % user)
        self.assertEqual(seen.returncode, 0,
                         'systemd-run --user probe failed (rc=%d): %s'
                         % (seen.returncode, seen.stderr))
        self.assertIn('manager-visible', seen.stdout,
                      'systemd --user sees a DIFFERENT /tmp than the login '
                      'session (split not closed): %r' % seen.stdout)

    def test_7_systemctl_user_management_works(self):
        user = USERS[0]
        uid = _uid(user)
        sh('loginctl enable-linger %s' % user)
        sh('for i in $(seq 1 30); do '
           'systemctl is-active user@%s.service >/dev/null 2>&1 && break; '
           'sleep 1; done' % uid)
        run = sh('systemd-run --user --machine %s@ --unit=sm-e2e-probe '
                 '--quiet /bin/sleep 5' % user)
        self.assertEqual(run.returncode, 0,
                         'systemd-run --user failed: %s' % run.stderr)
        active = sh('systemctl --user --machine %s@ is-active sm-e2e-probe.service'
                    % user)
        self.assertEqual(active.stdout.strip(), 'active',
                         'transient --user unit not active: %s' % active.stdout)
        sh('systemctl --user --machine %s@ stop sm-e2e-probe.service' % user)

    def test_8_elevated_root_gets_system_tmp(self):
        """Option B: root reached by elevation (sudo) must see the SYSTEM /tmp,
        not the calling user's polyinstantiated instance. The pam-config runs a
        second, uid-0-gated `pam_namespace.so unmnt_only` that unmounts the
        inherited per-user binds in the elevated process's fresh namespace;
        without it an unprivileged user could prime a /tmp view that root then
        operates in (a categorical privilege-escalation surface). The documented
        accepted consequence is that a `echo x >/tmp/f; sudo cat /tmp/f` handoff
        no longer works -- which is exactly what this asserts."""
        user = USERS[0]
        with open(ELEV_SUDOERS, 'w', encoding='utf-8') as handle:
            handle.write('%s ALL=(root) NOPASSWD: ALL\n' % user)
        ## sudoers.d requires 0440; a looser mode makes sudo ignore the file.
        os.chmod(ELEV_SUDOERS, 0o440)
        try:
            ## The user writes a sentinel into its OWN polyinstantiated /tmp.
            wrote = login_sh(
                user, 'umask 077; echo elevated-secret > /tmp/elev-probe && echo OK')
            self.assertIn('OK', wrote.stdout,
                          'user write to its poly /tmp failed: %s' % wrote.stderr)
            ## Root reached by sudo FROM that user session must NOT see the file:
            ## it operates in the system /tmp. Check sudo itself worked first, so
            ## a broken sudo grant is reported as such, not as a false pass.
            probe = login_sh(
                user, 'sudo --non-interactive sh -c '
                "'id -u; cat /tmp/elev-probe 2>&1 || true'")
            self.assertEqual(probe.returncode, 0,
                             'sudo elevation failed: %s' % probe.stderr)
            self.assertTrue(probe.stdout.lstrip().startswith('0'),
                            'sudo did not elevate to uid 0: %r' % probe.stdout)
            self.assertNotIn('elevated-secret', probe.stdout,
                             'elevated root saw the caller user poly /tmp file - '
                             'Option B unmnt_only NOT effective: %r' % probe.stdout)
            ## The elevated root /tmp must resolve to the SYSTEM /tmp. Capture the
            ## system source OUTSIDE any login session (the test's own root
            ## context runs no pam_namespace), then require the elevated probe to
            ## resolve to that SAME source. Equality -- not merely "not the
            ## caller's tmp-inst" -- also rejects any OTHER per-account instance
            ## (e.g. a tmp-inst/root), which a caller-only exclusion would pass.
            system_src = sh('findmnt -no SOURCE --target /tmp')
            self.assertEqual(system_src.returncode, 0,
                             'could not read system /tmp source: %s'
                             % system_src.stderr)
            self.assertTrue(system_src.stdout.strip(),
                            'system /tmp source came back empty')
            ## No `| head` pipeline: head exits 0 even when findmnt fails, which
            ## would feed an EMPTY source into the comparison and pass vacuously.
            ## Require rc 0 and nonempty output before comparing.
            probe_src = login_sh(
                user, 'sudo --non-interactive findmnt -no SOURCE --target /tmp')
            self.assertEqual(probe_src.returncode, 0,
                             'elevated findmnt failed: %s' % probe_src.stderr)
            self.assertTrue(probe_src.stdout.strip(),
                            'elevated /tmp source came back empty')
            self.assertEqual(
                probe_src.stdout.strip(), system_src.stdout.strip(),
                'elevated root /tmp is not the system instance (got %r, system %r)'
                % (probe_src.stdout.strip(), system_src.stdout.strip()))
        finally:
            if os.path.exists(ELEV_SUDOERS):
                os.remove(ELEV_SUDOERS)

    def test_8b_sudoedit_editor_gets_the_file(self):
        """The editor of sudoedit must see the temporary file, which is in the
        per-account /var/tmp of the caller. Otherwise it opens an empty file
        and the changes are lost."""
        user = USERS[0]
        target = '/etc/zzz-sm-ns-e2e-sudoedit'
        with open(ELEV_SUDOERS, 'w', encoding='utf-8') as handle:
            handle.write('%s ALL=(root) NOPASSWD: sudoedit %s\n' % (user, target))
        os.chmod(ELEV_SUDOERS, 0o440)
        try:
            with open(target, 'w', encoding='utf-8') as handle:
                handle.write('before\n')
            result = login_sh(
                user, "SUDO_EDITOR='sed -i s/before/after/' "
                'sudoedit --non-interactive -- %s' % target)
            with open(target, encoding='utf-8') as handle:
                self.assertEqual(handle.read(), 'after\n',
                                 'sudoedit lost the change: %s' % result.stderr)
        finally:
            for path in (ELEV_SUDOERS, target):
                if os.path.exists(path):
                    os.remove(path)

    def test_9_run_shared_run_user_noexec_in_session(self):
        """Regression (greetd autologin + exec surface). remount-secure leaves /run
        MS_SHARED (stock systemd), so logind's per-login /run/user/<uid> tmpfs
        propagates into the pam_namespace-unshared session: XDG_RUNTIME_DIR is
        populated, greetd autologin's compositor lives, Calamares appears. The exec
        surface a shared /run would otherwise leave open is closed at the two points
        only a per-session/per-mount mechanism can reach: /run/user/<uid> is remounted
        noexec PER SESSION by the runtime-dir-noexec pam_exec hook (asserted here, on
        THIS session's own namespace -- a namespace that unshared before logind mounted
        the per-user dir keeps it executable, a documented kernel-level gap), and
        udisks-mounted media (under /media on Debian) by the UDisks2 noexec mount
        options (test_10). Asserted on a live login session's own mount namespace.

        History: a private /run broke autologin (empty XDG); a blanket-shared /run
        fixed autologin but left /run/user and /run/media exec-capable. The shared-/run
        + per-session-noexec + UDisks2-noexec split satisfies both."""
        ## /run is MS_SHARED (stock systemd) -- this is what lets logind's per-login
        ## runtime dir reach sessions. A private /run would empty XDG, kill autologin.
        run_prop = sh('findmnt -no PROPAGATION /run')
        self.assertEqual(run_prop.returncode, 0,
                         'could not read /run propagation: %s' % run_prop.stderr)
        self.assertIn('shared', run_prop.stdout.strip(),
                      '/run propagation is %r, expected shared; a private /run '
                      'empties XDG_RUNTIME_DIR and kills greetd autologin'
                      % run_prop.stdout.strip())
        ## /run keeps its noexec hardening (independent of propagation).
        self.assertEqual('noexec' in sh('findmnt -no OPTIONS /run').stdout,
                         self.level >= 2,
                         '/run noexec does not match level %d: %s'
                         % (self.level, sh('findmnt -no OPTIONS /run').stdout.strip()))

        ## Live-session checks. Hold a real login session open (pam_namespace unshares
        ## its mount ns; the pam_exec hook remounts /run/user/<uid> noexec inside it)
        ## and inspect it via nsenter. USERS[1] so an earlier test's lingering
        ## user@.service on USERS[0] cannot interfere; clear any prior session first.
        user = USERS[1]
        uid = _uid(user)
        sh('loginctl terminate-user %s 2>/dev/null; '
           'loginctl disable-linger %s 2>/dev/null' % (user, user))
        time.sleep(1)
        ## setsid + '&': the login session survives the launching bash's exit, so
        ## its sleep keeps the unshared mount ns open for inspection.
        sh('setsid su -l %s -c %s >/dev/null 2>&1 &'
           % (user, _q('exec sleep 60')))
        runtime = '/run/user/%s' % uid
        probe = '%s/sm-e2e-x.sh' % runtime
        sess_pid = ''
        try:
            for _ in range(20):
                time.sleep(0.5)
                found = sh('pgrep -u %s -x sleep' % user).stdout.strip()
                if found:
                    sess_pid = found.split()[0]
                    break
            self.assertTrue(sess_pid, 'login session did not start for %s' % user)
            host_ns = os.readlink('/proc/self/ns/mnt')
            sess_ns = sh('readlink /proc/%s/ns/mnt' % sess_pid).stdout.strip()
            self.assertNotEqual(sess_ns, host_ns,
                                'session %s did not unshare its mount namespace '
                                '(pam_namespace inactive) -- test invalid' % user)
            ## XDG: the per-login runtime dir reached the session (shared /run).
            xdg = sh('nsenter -t %s -m -- findmnt -no TARGET %s'
                     % (sess_pid, runtime))
            self.assertEqual(
                xdg.returncode, 0,
                '%s did not propagate into the session: XDG_RUNTIME_DIR empty, '
                'greetd autologin would die' % runtime)
            ## /run/user/<uid> is noexec INSIDE the session (the pam_exec hook ran).
            opts = sh('nsenter -t %s -m -- findmnt -no OPTIONS %s'
                      % (sess_pid, runtime)).stdout
            self.assertEqual('noexec' in opts, self.level >= 2,
                             '%s noexec does not match level %d (runtime-dir-noexec pam '
                             'hook; opts %r)' % (runtime, self.level, opts.strip()))
            ## Enforcement + valid control. The file is root-written into the shared
            ## tmpfs so the session sees it. QRyRRW: first prove it is a GENUINE
            ## executable by interpreting it explicitly (noexec does not block a
            ## reader), so the direct-exec failure below cannot be a vacuous "never
            ## was runnable"; THEN assert direct execve is refused by noexec.
            sh('printf "#!/bin/sh\\necho RAN\\n" > %s && chmod 0755 %s'
               % (_q(probe), _q(probe)))
            interp = sh('nsenter -t %s -m -- /bin/sh %s' % (sess_pid, _q(probe)))
            self.assertEqual(interp.stdout.strip(), 'RAN',
                             'control failed: probe %s is not a valid script '
                             '(stdout %r stderr %r)'
                             % (probe, interp.stdout, interp.stderr))
            direct = sh('nsenter -t %s -m -- %s' % (sess_pid, _q(probe)))
            self.assertEqual(
                direct.returncode != 0, self.level >= 2,
                '%s inside the session: execution does not match level %d'
                % (probe, self.level))
        finally:
            sh('rm --force -- %s 2>/dev/null' % _q(probe))
            if sess_pid:
                sh('kill %s 2>/dev/null' % sess_pid)
            sh('pkill -u %s -x sleep 2>/dev/null' % user)
            sh('loginctl terminate-user %s 2>/dev/null' % user)

    def test_10_udisks_mount_options_noexec(self):
        """Removable media auto-mounted by udisks (under /media on Debian) is a NEW
        mount at runtime with udisks' own flags -- it does not inherit /media's
        noexec -- so the shipped /etc/udisks2/mount_options.conf forces it noexec:
        the global 'defaults' carries noexec, and NO allow-list ('allow=' or a
        per-filesystem '<fs>_allow=') permits 'exec', so a file manager cannot turn
        execution back on. Independent of /run propagation (udisks mounts under
        /media, not /run)."""
        conf = '/etc/udisks2/mount_options.conf'
        ## security-misc-shared always ships this file; setUpClass already gated on
        ## the sibling pam config, so its absence here is a packaging regression.
        self.assertTrue(os.path.exists(conf),
                        '%s not installed (security-misc-shared packaging regression)'
                        % conf)
        with open(conf, encoding='utf-8') as fh:
            lines = [l.strip() for l in fh.read().splitlines()]
        defaults = [l for l in lines if l.startswith('defaults=')]
        self.assertTrue(defaults, 'no defaults= line in %s' % conf)
        self.assertIn('noexec', defaults[0].split('=', 1)[1].split(','),
                      'udisks defaults= missing noexec: %s' % defaults[0])
        ## Every allow-list, not only the global 'allow=': udisks merges a
        ## per-filesystem '<fs>_allow=' (vfat_allow, ntfs_allow, exfat_allow, ...) with
        ## the common set, so 'exec' in any of them would re-enable execution. The
        ## invariant the hardening relies on is that NO allow-list permits exec.
        allow_lines = []
        for line in lines:
            if line.startswith('#') or '=' not in line:
                continue
            key = line.split('=', 1)[0]
            if key == 'allow' or key.endswith('_allow'):
                allow_lines.append(line)
        self.assertTrue(allow_lines, 'no allow= line in %s' % conf)
        for line in allow_lines:
            values = [v.strip() for v in line.split('=', 1)[1].split(',')]
            self.assertNotIn('exec', values,
                             'udisks %r permits exec (media stays executable)' % line)

    def test_11_instance_parents_are_closed(self):
        """Mode 0000: an account cannot enter the directory that holds the instances of
        the others."""
        for parent in ('%s/tmp-inst' % HARDENED_TMPFS, '%s/shm-inst' % HARDENED_TMPFS,
                       '/var/tmp/tmp-inst'):  # nosec B108
            with self.subTest(parent=parent):
                state = os.stat(parent)
                self.assertEqual((state.st_uid, state.st_mode & 0o7777), (0, 0))

    def test_12_x11_socket_directory_in_session(self):
        """X servers and Xwayland need /tmp/.X11-unix, which a new /tmp lacks."""
        res = login_sh(USERS[0], 'stat -c "%u %a" /tmp/.X11-unix')
        self.assertEqual(res.stdout.strip(), '0 1777', res.stderr)

    def test_13_var_tmp_instance_is_on_disk(self):
        """/var/tmp has to survive a reboot, unlike /tmp and /dev/shm."""
        fstype = {
            polydir: login_sh(USERS[0], 'stat -f -c %%T %s' % polydir).stdout.strip()
            for polydir in ('/tmp', '/dev/shm', '/var/tmp')}  # nosec B108
        self.assertEqual(fstype['/tmp'], 'tmpfs')  # nosec B108
        self.assertEqual(fstype['/dev/shm'], 'tmpfs')  # nosec B108
        self.assertNotIn(fstype['/var/tmp'], ('', 'tmpfs'))  # nosec B108


if __name__ == '__main__':
    unittest.main()
