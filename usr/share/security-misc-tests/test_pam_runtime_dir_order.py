#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
The PAM hook that remounts /run/user/<uid> noexec must run after pam_systemd.

pam_systemd creates the directory on an account's first login, so an earlier hook
finds nothing to remount and that session can execute files there.
pam-auth-update sorts profiles by descending 'Priority'; libpam-systemd ships 0.
The effect itself is covered by the runtime-dir login check of
dm-smbios-reader-image-test on a booted image.
"""

import os
import re
import unittest
from pathlib import Path

HOOK = '/usr/libexec/security-misc/pam-remount-run-user-noexec'
PAM_SYSTEMD_PRIORITY = 0


class RuntimeDirHookOrderTest(unittest.TestCase):
    def test_hook_sorts_after_pam_systemd(self):
        repo = os.environ.get('SECURITY_MISC_REPO', '').strip()
        if not repo:
            ## style-ok: allow-skip: subject is a security-misc SOURCE checkout,
            ## wired via SECURITY_MISC_REPO (CI)
            self.skipTest('SECURITY_MISC_REPO unset')
        profiles = [
            text for text in (
                path.read_text(encoding='utf-8')
                for path in Path(repo, 'usr/share/pam-configs').iterdir())
            if HOOK in text]
        self.assertEqual(len(profiles), 1, 'exactly one profile must run the hook')
        priority = re.search(r'^Priority: (-?\d+)$', profiles[0], re.MULTILINE)
        assert priority is not None
        self.assertLess(int(priority.group(1)), PAM_SYSTEMD_PRIORITY)


if __name__ == '__main__':
    unittest.main()
