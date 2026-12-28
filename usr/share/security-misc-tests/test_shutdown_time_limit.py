#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression guard for the shutdown time limits. A mistake here shows only when a
shutdown hangs, so check that every target gets its limit and its backstop.
"""

import os
import unittest

UNITS = 'usr/lib/systemd/system/'
SUFFIX = '#security-misc-shared'
DROP_IN = 'poweroff.target.d/30_security-misc.conf'
BACKSTOP = 'ensure-shutdown@.service'
LIMIT_TARGETS = {'poweroff', 'reboot', 'halt', 'kexec', 'soft-reboot', 'exit'}
## Not soft-reboot: the process would outlive it and restart a healthy system.
BACKSTOP_TARGETS = {'poweroff', 'reboot', 'halt', 'kexec'}


class ShutdownTimeLimitTest(unittest.TestCase):

    def setUp(self):
        self.repo = os.environ.get('SECURITY_MISC_REPO', '').strip()
        if not self.repo:
            ## style-ok: allow-skip: subject is a security-misc SOURCE checkout,
            ## wired via SECURITY_MISC_REPO (CI); absent it there is nothing to check
            self.skipTest('SECURITY_MISC_REPO unset')

    def read(self, path):
        with open(os.path.join(self.repo, path), encoding='utf-8') as handle:
            return handle.read()

    def links(self, kind):
        text = self.read('debian/security-misc-shared.links')
        return sorted(line.split() for line in text.splitlines()
                      if line.startswith('/') and kind in line.split()[1])

    def test_every_target_has_the_time_limit(self):
        self.assertEqual(
            self.links('.target.d/'),
            sorted(['/' + UNITS + DROP_IN,
                    '/%s%s.target.d/30_security-misc.conf' % (UNITS, name)]
                   for name in LIMIT_TARGETS - {'poweroff'}))
        self.assertRegex(self.read(UNITS + DROP_IN + SUFFIX),
                         r'(?m)^JobTimeoutSec=2min$')

    def test_backstop_forces_the_action_of_its_target(self):
        self.assertEqual(
            self.links('.target.wants/'),
            sorted(['/' + UNITS + BACKSTOP,
                    '/%s%s.target.wants/ensure-shutdown@%s.service'
                    % (UNITS, name, name)] for name in BACKSTOP_TARGETS))

    def test_backstop_can_start_and_survive_during_shutdown(self):
        lines = self.read(UNITS + BACKSTOP + SUFFIX).splitlines()
        ## Without this, the unit is in a slice that conflicts with shutdown.
        self.assertIn('Slice=system.slice', lines)
        self.assertIn('DefaultDependencies=no', lines)
        ## Without this, a fast shutdown goes on before the unit has started.
        self.assertIn('Before=final.target', lines)
        self.assertIn('SurviveFinalKillSignal=yes', lines)
        self.assertIn('ExecStart=/run/initramfs/ensure-shutdown'
                      ' --ensure-shutdown=%i --timeout=300', lines)

    def test_backstop_is_used_in_qubes(self):
        ## emerg-shutdown is not needed there, but a shutdown can still hang.
        self.assertNotIn('qubes', self.read(UNITS + BACKSTOP + SUFFIX))

    def test_backstop_program_is_copied_into_memory(self):
        text = self.read('usr/lib/tmpfiles.d/'
                         '30_security-misc-ensure-shutdown.conf' + SUFFIX)
        self.assertRegex(text, r'(?m)^C /run/initramfs/ensure-shutdown 0700 '
                               r'root root - /usr/bin/emerg-shutdown$')


if __name__ == '__main__':
    unittest.main()
