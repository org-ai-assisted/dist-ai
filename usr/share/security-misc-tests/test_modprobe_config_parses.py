#!/usr/bin/python3 -Bsu

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression guard: modprobe ignores a malformed "install" line and still exits 0,
so the module of that line is not blocked.
"""

import importlib.machinery
import os
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "../../bin/security-misc-module-names")


def load_tool():
    module = types.ModuleType("module_names")
    importlib.machinery.SourceFileLoader(
        module.__name__, TOOL).exec_module(module)
    return module


class ModprobeConfigTest(unittest.TestCase):

    def setUp(self):
        self.tool = load_tool()

    def test_config_has_no_malformed_line(self):
        config = self.tool.find_config(os.environ.get("SECURITY_MISC_REPO"))
        self.assertGreater(len(self.tool.disabled_names(config)), 100)

    def test_lost_line_is_rejected(self):
        for lost in (
                "install two/bin/false\n",
                "## \\\ninstall two /bin/false\n",
                "## \\\n install\ttwo /bin/false\n",
                "## \\\nsoftdep one pre:\n"):
            with self.subTest(lost), \
                    tempfile.NamedTemporaryFile("w", suffix=".conf") as handle:
                handle.write("install one /bin/false\n" + lost)
                handle.flush()
                with self.assertRaises(ValueError):
                    self.tool.disabled_names(handle.name)


if __name__ == "__main__":
    unittest.main()
