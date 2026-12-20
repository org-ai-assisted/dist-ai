#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression guard: every installed systemd '.mount' unit must be installed under
the name systemd derives from its 'Where=' path.

systemd refuses a mount unit whose filename is not the escaped form of its
'Where=' ("Where= setting doesn't match unit name. Refusing."), so the installed
name is correctness-critical. In this package the name is set by a dh-exec rename
rule in debian/*.install (source basename on disk -> installed dest). That dest
is produced by 'genmkfile debinstfile' as source-basename-minus-#tag, which knows
nothing about systemd escaping: for a '-' in the path it emits the literal dash
instead of the required '\\x2d', silently disabling the mount. This asserts, for
every '.mount' install line, that the installed dest basename equals
'systemd-escape -p --suffix=mount "$(Where=)"'.

systemd-escape is the oracle (no reimplementation of the escaping). Where= reading
is a deliberately SMALL match, not a full systemd unit parser: the real units carry
one absolute literal 'Where=' line. Out of scope (the package has none, and a parser
is the trap): '%'-specifiers in Where=, drop-ins under '<unit>.d/', and multi-section
units. Last-wins is honored (systemd's rule) so a second 'Where=' cannot slip past;
anything subtler is NOT modelled.

The subject is a security-misc SOURCE checkout, resolved by SECURITY_MISC_REPO
(wired by dist-ai-tests-all; set in CI). Absent that variable the source tree is not
present and the tests skip (allow-skip). When it IS set, a missing path or a missing
systemd-escape is an environment/subject bug and FAILS, never skips. systemd-escape
ships in the 'systemd' package, declared in security-misc's CI apt list.
"""

import glob
import os
import re
import shutil
import subprocess
import tempfile
import unittest

## Directories systemd reads SYSTEM mount units from; a .mount source elsewhere
## would not be loaded, so the name check need only cover these.
SYSTEMD_UNIT_DIRS = (
    'usr/lib/systemd/system',
    'lib/systemd/system',
    'usr/local/lib/systemd/system',
    'etc/systemd/system',
)
INSTALL_GLOB_REL = ('debian', '*.install')
WHERE_RE = re.compile(r'^\s*Where\s*=\s*(\S.*?)\s*$')


def _security_misc_repo():
    return os.environ.get('SECURITY_MISC_REPO', '').strip()


def _require_systemd_escape():
    """systemd-escape is a REQUIRED dependency of this guard (the oracle for the
    expected unit name). Its absence is an environment bug -> fail loudly, per
    dist-ai convention (never a silent skip that stops gating)."""
    if shutil.which('systemd-escape') is None:
        raise AssertionError(
            'systemd-escape not found: required to compute the expected mount '
            'unit name (install the systemd package in this test environment)')


def _escaped_unit_name(where):
    """Ask systemd itself for the unit filename of a mount point path. '--' ends
    option parsing so a pathological Where= beginning with '-' is a path operand,
    not a flag."""
    result = subprocess.run(
        ['systemd-escape', '-p', '--suffix=mount', '--', where],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        encoding='utf-8')
    return result.stdout.strip()


def _mount_install_rules(install_path):
    """dh-exec rename rules 'src => /dest' in one .install whose dest is a .mount
    unit. Returns list of (src_rel, dest_basename). Shebang, comment, and wildcard
    ('*') lines are skipped. A deliberately small scan of a controlled, generated
    manifest -- not a general dh-exec parser."""
    rules = []
    with open(install_path, encoding='utf-8') as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith('#') or '=>' not in line or '*' in line:
                continue
            src, dest = (part.strip() for part in line.split('=>', 1))
            if not dest.endswith('.mount'):
                continue
            rules.append((src, os.path.basename(dest)))
    return rules


def _read_where(unit_path):
    """The effective 'Where=' value of a mount unit: the LAST assignment (systemd's
    last-wins rule). Returns None when absent (a malformed unit; systemd requires
    Where=). See the module docstring for the scope boundary."""
    where = None
    with open(unit_path, encoding='utf-8') as handle:
        for raw in handle:
            match = WHERE_RE.match(raw)
            if match is not None:
                where = match.group(1)
    return where


class MountUnitNameMatchesWhereTest(unittest.TestCase):
    repo: str

    @classmethod
    def setUpClass(cls):
        repo = _security_misc_repo()
        if not repo:
            ## style-ok: allow-skip: subject is a security-misc SOURCE checkout,
            ## wired via SECURITY_MISC_REPO (CI); absent it there is nothing to check
            raise unittest.SkipTest('SECURITY_MISC_REPO unset')
        _require_systemd_escape()
        cls.repo = repo

    def _mount_rules(self):
        rules = []
        for install_path in sorted(glob.glob(
                os.path.join(glob.escape(self.repo), *INSTALL_GLOB_REL))):
            rules.extend(_mount_install_rules(install_path))
        return rules

    def _on_disk_mount_sources(self):
        sources = []
        for unit_dir_rel in SYSTEMD_UNIT_DIRS:
            unit_dir = os.path.join(self.repo, unit_dir_rel)
            if not os.path.isdir(unit_dir):
                continue
            for entry in os.listdir(unit_dir):
                if not os.path.isfile(os.path.join(unit_dir, entry)):
                    continue
                ## strip the '#<package>' dh-exec install tag to test the unit kind
                if entry.split('#', 1)[0].endswith('.mount'):
                    sources.append(os.path.join(unit_dir_rel, entry))
        return sources

    def test_installed_mount_names_match_where(self):
        ## repo IS resolved: a missing file is drift in the subject, NOT a skip.
        rules = self._mount_rules()
        self.assertTrue(
            rules, 'no ".mount" install rules found in debian/*.install')
        for src_rel, dest_base in rules:
            unit_path = os.path.join(self.repo, src_rel)
            self.assertTrue(
                os.path.isfile(unit_path),
                'mount unit source %s missing in resolved checkout' % src_rel)
            where = _read_where(unit_path)
            self.assertIsNotNone(
                where, 'no Where= in mount unit %s' % src_rel)
            ## systemd requires an absolute Where=; systemd-escape only WARNS on a
            ## relative path (exit 0), so check here or a broken unit passes.
            self.assertTrue(
                where.startswith('/'),
                'Where= is not an absolute path in %s: %s' % (src_rel, where))
            expected = _escaped_unit_name(where)
            self.assertEqual(
                dest_base, expected,
                'installed mount unit name does not match Where=\n'
                '  source:    %s\n'
                '  Where=:    %s\n'
                '  installed: %s\n'
                '  required:  %s  (systemd-escape -p --suffix=mount)\n'
                'systemd would refuse this unit ("Where= setting doesn\'t match '
                'unit name").' % (src_rel, where, dest_base, expected))

    def test_every_mount_source_is_installed_by_rename(self):
        ## Guards the resolution assumption: a mount unit added without a
        ## '=>' rename line (or via a 'dir/*' wildcard), in ANY systemd unit dir,
        ## would silently escape the name check above. Every on-disk .mount source
        ## must be a checked rule.
        installed_srcs = {src for src, _ in self._mount_rules()}
        on_disk = self._on_disk_mount_sources()
        unchecked = sorted(set(on_disk) - installed_srcs)
        self.assertFalse(
            unchecked,
            'mount unit source(s) not installed by a checked "=>" rename rule '
            '(their installed name is unverified against Where=): %s' % unchecked)


class EscapeOracleTest(unittest.TestCase):
    """Pins the oracle's verdict on the shipped path and on the escape-requiring
    alternative, so the guard's pass/fail direction is itself tested. Calls the
    real systemd-escape -- no synthetic escaping."""

    @classmethod
    def setUpClass(cls):
        if not _security_misc_repo():
            ## style-ok: allow-skip: same subject/skip contract as the guard above
            ## -- without a checkout there is nothing to guard, so skip the oracle
            ## pin too (and do not require systemd-escape in a checkout-less run)
            raise unittest.SkipTest('SECURITY_MISC_REPO unset')
        _require_systemd_escape()

    def test_underscore_path_yields_clean_literal_name(self):
        ## the shipped path: '_' is in systemd's unescaped set, so
        ## /run/pam_namespace -> run-pam_namespace.mount with NO '\x2d' --
        ## regen-stable (no backslash for genmkfile/dh_install to drop).
        self.assertEqual(
            _escaped_unit_name('/run/pam_namespace'), 'run-pam_namespace.mount')

    def test_dash_path_requires_x2d_escape(self):
        ## /run/pam-namespace needs the escaped name; the literal-dash name
        ## (what a blind genmkfile regen emits) is REJECTED by this inequality --
        ## the exact regression this guard catches.
        self.assertEqual(
            _escaped_unit_name('/run/pam-namespace'),
            'run-pam\\x2dnamespace.mount')
        self.assertNotEqual(
            _escaped_unit_name('/run/pam-namespace'), 'run-pam-namespace.mount')


class InstallRuleScanTest(unittest.TestCase):
    """Unit tests for the small .install-line scan and Where= read, with synthetic
    inputs (test inputs, not a copy of a package file)."""

    def _scan(self, text):
        handle = tempfile.NamedTemporaryFile(
            'w', suffix='.install', delete=False, encoding='utf-8')
        try:
            handle.write(text)
            handle.close()
            return _mount_install_rules(handle.name)
        finally:
            os.unlink(handle.name)

    def _where(self, text):
        handle = tempfile.NamedTemporaryFile(
            'w', suffix='.mount', delete=False, encoding='utf-8')
        try:
            handle.write(text)
            handle.close()
            return _read_where(handle.name)
        finally:
            os.unlink(handle.name)

    def test_rename_rule_for_mount_is_collected(self):
        self.assertEqual(
            self._scan('a/run-x.mount#pkg => /usr/lib/systemd/system/run-x.mount\n'),
            [('a/run-x.mount#pkg', 'run-x.mount')])

    def test_non_mount_dest_ignored(self):
        self.assertEqual(
            self._scan('a/foo.service#pkg => /usr/lib/systemd/system/foo.service\n'),
            [])

    def test_shebang_comment_and_wildcard_ignored(self):
        self.assertEqual(
            self._scan('#!/usr/bin/dh-exec\n'
                       '## comment\n'
                       'usr/*\n'
                       'a/run-x.mount#pkg => /usr/lib/systemd/system/run-x.mount\n'),
            [('a/run-x.mount#pkg', 'run-x.mount')])

    def test_where_comment_ignored_and_value_stripped(self):
        self.assertEqual(
            self._where('[Mount]\n## Where=/commented\nWhere=/run/pam_namespace  \n'),
            '/run/pam_namespace')

    def test_where_last_assignment_wins(self):
        ## systemd honors the last scalar assignment; the guard must too
        self.assertEqual(
            self._where('Where=/run/first\nWhere=/run/second\n'), '/run/second')


if __name__ == '__main__':
    unittest.main()
