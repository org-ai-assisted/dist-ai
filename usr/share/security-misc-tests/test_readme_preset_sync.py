#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression guard: the README section "Systemd preset defaults" lists exactly the
units that the shipped systemd preset disables. A stale entry tells users that a
hardening service is off while it runs by default, or the reverse.
"""

import os
import re
import unittest

PRESET_REL = ('usr/lib/systemd/system-preset/'
              '50-security-misc.preset#security-misc-shared')
SECTION_RE = re.compile(
    r'^## Systemd preset defaults\n(.*?)(?=^## |\Z)', re.MULTILINE | re.DOTALL)
README_UNIT_RE = re.compile(r'^- `([^`]+)`', re.MULTILINE)
PRESET_DISABLE_RE = re.compile(r'^disable\s+(\S+)', re.MULTILINE)


class ReadmePresetSyncTest(unittest.TestCase):

    def test_readme_lists_exactly_the_disabled_units(self):
        repo = os.environ.get('SECURITY_MISC_REPO', '').strip()
        if not repo:
            ## style-ok: allow-skip: subject is a security-misc SOURCE checkout,
            ## wired via SECURITY_MISC_REPO (CI); absent it there is nothing to check
            self.skipTest('SECURITY_MISC_REPO unset')
        with open(os.path.join(repo, PRESET_REL), encoding='utf-8') as handle:
            disabled = sorted(PRESET_DISABLE_RE.findall(handle.read()))
        with open(os.path.join(repo, 'README.md'), encoding='utf-8') as handle:
            section = SECTION_RE.search(handle.read())
        self.assertTrue(disabled, 'no "disable" lines found in the preset')
        if section is None:
            self.fail('README section "Systemd preset defaults" not found')
        self.assertEqual(
            sorted(README_UNIT_RE.findall(section.group(1))), disabled)


if __name__ == '__main__':
    unittest.main()
