#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Drift guard for check_pam_namespace.

check_pam_namespace.bsh hardcodes the per-user polyinstantiated directories
(/tmp, /var/tmp, /dev/shm) that security-misc configures in
etc/security/namespace.d/30_security-misc.conf. A runtime parser of the
namespace.conf grammar is deliberately avoided -- it has "-quoting, \\b\\n\\t
escapes and $HOME/$USER expansion, i.e. reinventing a parser. Instead this test
fails if security-misc's shipped polydir set ever diverges from the check's known
set, so a future addition cannot silently escape the check; and it asserts the
check fragment references each known polydir.
"""

import glob
import os
import unittest

from systemcheck_testlib import systemcheck_dir

## The polydirs check_pam_namespace.bsh verifies -- the drift sentinel.
KNOWN_POLYDIRS = {'/tmp', '/var/tmp', '/dev/shm'}  # nosec B108


def _security_misc_namespace_dir() -> str:
    ## Prefer explicit overrides, then the sibling checkout, then the installed
    ## tree. systemcheck_dir() is <repo>/usr/libexec/systemcheck; security-misc is
    ## its sibling package under packages/kicksecure/.
    repo = (os.environ.get('SECURITY_MISC_REPO', '').strip()
            or os.environ.get('DIST_AI_PKG_SECURITY_MISC', '').strip())
    if not repo:
        sc_repo = os.path.dirname(
            os.path.dirname(os.path.dirname(systemcheck_dir())))
        sibling = os.path.join(os.path.dirname(sc_repo), 'security-misc')
        if os.path.isdir(sibling):
            repo = sibling
    if repo:
        return os.path.join(repo, 'etc', 'security', 'namespace.d')
    return '/etc/security/namespace.d'


def _configured_polydirs(ns_dir: str) -> tuple:
    ## The SHIPPED security-misc file is three plain, unquoted, $-free absolute
    ## paths, so column 1 of each uncommented line is a simple whitespace split.
    ## A future quoted / $HOME / $USER line would still change the resulting set
    ## and trip the assertion below -> a human updates the check. The source tree
    ## carries a '#security-misc-shared' genmkfile suffix; the installed copy does
    ## not.
    matches = (glob.glob(os.path.join(ns_dir, '30_security-misc.conf'))
               + glob.glob(os.path.join(ns_dir, '30_security-misc.conf#*')))
    polydirs = set()
    for path in matches:
        with open(path, encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                polydirs.add(line.split()[0])
    return matches, polydirs


class TestPamNamespaceConfigDrift(unittest.TestCase):
    def test_check_matches_security_misc_config(self) -> None:
        ns_dir = _security_misc_namespace_dir()
        matches, configured = _configured_polydirs(ns_dir)
        self.assertTrue(
            matches,
            f'security-misc 30_security-misc.conf not found under {ns_dir!r}; '
            'cannot verify check_pam_namespace covers the configured polydirs')
        self.assertEqual(
            configured, KNOWN_POLYDIRS,
            'security-misc polyinstantiated dirs changed: '
            f'{sorted(configured)} vs check_pam_namespace known set '
            f'{sorted(KNOWN_POLYDIRS)}. Update check_pam_namespace.bsh (and this '
            'test) so every configured polydir is verified.')

    def test_check_fragment_references_each_polydir(self) -> None:
        frag = os.path.join(systemcheck_dir(), 'check_pam_namespace.bsh')
        with open(frag, encoding='utf-8') as handle:
            body = handle.read()
        for polydir in sorted(KNOWN_POLYDIRS):
            self.assertIn(
                polydir, body,
                f'check_pam_namespace.bsh does not reference {polydir!r}')


if __name__ == '__main__':
    unittest.main()
