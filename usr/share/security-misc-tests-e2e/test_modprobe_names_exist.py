#!/usr/bin/python3 -Bsu

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression guard: a disabled name that matches no module blocks nothing, and
modprobe does not report it. Each name must match the current Debian kernel or
be listed in NO_MODULE. Also: no Wi-Fi driver may be disabled.

Downloads the Debian kernel packages. A failed download is a failure.
"""

import importlib.machinery
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "../../bin/security-misc-module-names")

GONE = "removed from Linux"
NOT_BUILT = "part of Linux, not built by Debian"

## The reason and its source are in the comments of the config.
NO_MODULE = {
    "af_802154": GONE,
    "afs": NOT_BUILT,
    "asus_acpi": GONE,
    "bcm43xx": GONE,
    "brcm80211": GONE,
    "c_can_pci": NOT_BUILT,
    "cramfs": NOT_BUILT,
    "de4x5": GONE,
    "decnet": GONE,
    "dv1394": GONE,
    "econet": GONE,
    "eepro100": GONE,
    "eth1394": GONE,
    "gx1fb": NOT_BUILT,
    "hamradio": "a source directory, not a module",
    "i810fb": NOT_BUILT,
    "ifi_canfd": NOT_BUILT,
    "intelfb": GONE,
    "ipx": GONE,
    "janz_ican3": NOT_BUILT,
    "lxfb": NOT_BUILT,
    "m_can_pci": NOT_BUILT,
    "nvidiafb": NOT_BUILT,
    "p8023": GONE,
    "phy_can_transceiver": NOT_BUILT,
    "prism54": GONE,
    "raw1394": GONE,
    "rivafb": NOT_BUILT,
    "s1d13xxxfb": NOT_BUILT,
    "udlfb": NOT_BUILT,
    "video1394": GONE,
    "x25": NOT_BUILT,
}


def load_tool():
    loader = importlib.machinery.SourceFileLoader("module_names", TOOL)
    spec = importlib.util.spec_from_loader("module_names", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class ModprobeNamesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool()
        config = cls.tool.find_config(os.environ.get("SECURITY_MISC_REPO"))
        cls.disabled = cls.tool.disabled_names(config)
        cls.kernels = cls.tool.load_kernels()

    def test_each_name_matches_a_module_or_is_listed(self):
        unmatched = {
            name for name in self.disabled
            if all(kernel.state(name) == "none" for kernel in self.kernels)}
        self.assertEqual(
            sorted(unmatched - set(NO_MODULE)), [],
            "blocks nothing: wrong name, or explain it in the config and "
            "add it to NO_MODULE")
        self.assertEqual(
            sorted(set(NO_MODULE) - unmatched), [],
            "remove from NO_MODULE: has a module now, or is not disabled")

    def test_no_wifi_module_is_disabled(self):
        for kernel in self.kernels:
            wifi = kernel.wifi_modules()
            self.assertGreater(len(wifi), 50, kernel.arch)
            blocked = {
                name: kernel.blocked_by(name, self.disabled) for name in wifi
                if kernel.blocked_by(name, self.disabled)}
            self.assertEqual(blocked, {}, kernel.arch)


if __name__ == "__main__":
    unittest.main()
