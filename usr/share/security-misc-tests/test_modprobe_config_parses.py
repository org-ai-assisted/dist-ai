#!/usr/bin/python3 -Bsu

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression guard: modprobe ignores a malformed "install" line and still exits 0,
so the module of that line is not blocked.
"""

import importlib.machinery
import importlib.util
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "../../bin/security-misc-module-names")


def load_tool():
    loader = importlib.machinery.SourceFileLoader("module_names", TOOL)
    spec = importlib.util.spec_from_loader("module_names", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class ModprobeConfigTest(unittest.TestCase):

    def setUp(self):
        self.tool = load_tool()

    def test_config_has_no_malformed_line(self):
        config = self.tool.find_config(os.environ.get("SECURITY_MISC_REPO"))
        self.assertGreater(len(self.tool.disabled_names(config)), 100)

    def test_malformed_line_is_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as handle:
            handle.write("install one /bin/false\ninstall two/bin/false\n")
            handle.flush()
            with self.assertRaises(ValueError):
                self.tool.disabled_names(handle.name)


if __name__ == "__main__":
    unittest.main()
