#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Every onion-grater suite finds its subject the same way: override, installed
package, checkout.
"""

import contextlib
import io
import os
import tempfile
import unittest.mock

import log_printable_test
import onion_grater_testlib as testlib


class TestResolver(unittest.TestCase):
    """Subject resolution order."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = folder.name
        self.absent = os.path.join(self.root, "absent")
        environ = unittest.mock.patch.dict(os.environ)
        environ.start()
        self.addCleanup(environ.stop)
        os.environ.pop("ONION_GRATER_REPO", None)

    def _tree(self, name: str) -> str:
        """Create a package root whose onion-grater logs only the name."""
        root = os.path.join(self.root, name)
        os.makedirs(os.path.join(root, "usr/lib"))
        with open(os.path.join(root, "usr/lib/onion-grater"), "w",
                  encoding="ascii") as script:
            script.write(f"import sys\ndef log(text): sys.stderr.write({name!r})\n")
        return root

    def _resolve(self, installed: str, checkout: str) -> str:
        with unittest.mock.patch.object(testlib, "INSTALLED_ROOT", installed), \
                unittest.mock.patch.object(testlib, "CHECKOUT_ROOT", checkout):
            return testlib.resolve_onion_grater()[0]

    def test_order(self) -> None:
        """Override beats installed beats checkout."""
        installed = self._tree("installed")
        checkout = self._tree("checkout")
        self.assertEqual(self._resolve(installed, checkout),
                         installed + "/usr/lib/onion-grater")
        self.assertEqual(self._resolve(self.absent, checkout),
                         checkout + "/usr/lib/onion-grater")
        os.environ["ONION_GRATER_REPO"] = "/override"
        self.assertEqual(self._resolve(installed, checkout),
                         "/override/usr/lib/onion-grater")

    def test_log_test_uses_the_checkout(self) -> None:
        """Without the installed package, the log test loads the checkout."""
        checkout = self._tree("checkout")
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown), \
                unittest.mock.patch.object(testlib, "INSTALLED_ROOT", self.absent), \
                unittest.mock.patch.object(testlib, "CHECKOUT_ROOT", checkout):
            log_printable_test.main()
        self.assertIn("'checkout', want", shown.getvalue())

    def test_wrong_override_fails(self) -> None:
        """A wrong ONION_GRATER_REPO is an error, not a skip."""
        os.environ["ONION_GRATER_REPO"] = self.absent
        with self.assertRaises(SystemExit) as caught:
            testlib.load_onion_grater()
        self.assertIn("FATAL", str(caught.exception.code))


if __name__ == "__main__":
    unittest.main()
