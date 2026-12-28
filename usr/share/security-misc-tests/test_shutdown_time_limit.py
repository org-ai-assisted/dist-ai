#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression guard for the shutdown time limits. A mistake here shows only when a
shutdown hangs, so check that every target gets its limit and its backstop.
"""

import os
import re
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

    def links(self):
        text = self.read('debian/security-misc-shared.links')
        return [line.split() for line in text.splitlines()
                if line.startswith('/')]

    def test_every_target_has_the_time_limit(self):
        linked = {re.sub(r'.*/(.*)\.target\.d/.*', r'\1', target)
                  for source, target in self.links()
                  if source == '/' + UNITS + DROP_IN}
        self.assertEqual(linked | {'poweroff'}, LIMIT_TARGETS)
        self.assertRegex(self.read(UNITS + DROP_IN + SUFFIX),
                         r'(?m)^JobTimeoutSec=2min$')

    def test_backstop_forces_the_action_of_its_target(self):
        wants = {}
        for source, target in self.links():
            match = re.fullmatch(
                r'.*/(.*)\.target\.wants/ensure-shutdown@(.*)\.service', target)
            if match:
                self.assertEqual(source, '/' + UNITS + BACKSTOP)
                wants[match.group(1)] = match.group(2)
        self.assertEqual(wants, {name: name for name in BACKSTOP_TARGETS})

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

    def test_backstop_program_is_copied_into_memory(self):
        text = self.read('usr/lib/tmpfiles.d/'
                         '30_security-misc-ensure-shutdown.conf' + SUFFIX)
        self.assertRegex(text, r'(?m)^C /run/initramfs/ensure-shutdown 0700 '
                               r'root root - /usr/bin/emerg-shutdown$')


if __name__ == '__main__':
    unittest.main()
