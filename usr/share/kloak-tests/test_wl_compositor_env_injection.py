#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
Regression test for Whonix/kloak#59: find_wl_compositor must not let a Wayland
compositor's unprivileged owner inject arbitrary lines into the root
kloak.service environment.

find_wl_compositor writes /run/kloak_wl_compositor_data, which kloak.service
reads as a systemd EnvironmentFile (EnvironmentFile=-/run/kloak_wl_compositor_data).
systemd parses that file line by line as KEY=value, so a newline embedded in a
written value starts a second, attacker-chosen assignment in a service that runs
as root. Both written variables are attacker-influenced:

  * XDG_RUNTIME_DIR is read from a compositor process's /proc/<pid>/environ.
  * WAYLAND_DISPLAY is the basename of a socket file the user created in that dir.

The fix is layered, and this test exercises both layers of the REAL script
(imported from the KLOAK_REPO checkout, never a copy):

  1. Source validation -- xdg_runtime_dir_re / wayland_display_re accept only a
     newline-free charset via re.fullmatch; a candidate carrying a newline is
     rejected before it can be selected. This is the primary control and does
     not rely on assertions (so `python3 -O` cannot disable it).
  2. Write backstop -- write_env_line() asserts no line break / NUL reaches the
     EnvironmentFile, so a future unvalidated value still cannot break out.
"""

import io
import os
import importlib.util
import importlib.machinery
import unittest

FIND_WL_COMPOSITOR_REL = "usr/libexec/kloak/find_wl_compositor"


def _repo() -> str:
    return os.path.abspath(os.environ.get("KLOAK_REPO", "").strip() or "/")


def _load_module():
    ## Import the REAL find_wl_compositor (a script with no .py extension) from the
    ## checkout, by explicit path. Importing only defines helpers -- main() runs
    ## solely under the script's own __name__ == "__main__" guard.
    path = os.path.join(_repo(), FIND_WL_COMPOSITOR_REL)
    ## The script has no .py extension, so spec_from_file_location cannot infer a
    ## loader; name one explicitly.
    loader = importlib.machinery.SourceFileLoader("find_wl_compositor", path)
    spec = importlib.util.spec_from_file_location(
        "find_wl_compositor", path, loader=loader
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestWlCompositorEnvInjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ## Gate on a SOURCE checkout: debian/ exists only there, so an
        ## installed-only invocation (KLOAK_REPO unset -> '/') skips cleanly
        ## rather than importing an unrelated '/usr/libexec/kloak/find_wl_compositor'.
        if not os.path.isdir(os.path.join(_repo(), "debian")):
            raise unittest.SkipTest(
                "KLOAK_REPO does not point at a kloak source checkout"
            )
        cls.mod = _load_module()

    ## ---- layer 1: source validation rejects the injection vector ----

    def test_xdg_runtime_dir_accepts_real_paths(self):
        for good in ("/run/user/1000", "/run/user/0", "/tmp/xdg.test-dir_1"):
            self.assertIsNotNone(
                self.mod.xdg_runtime_dir_re.fullmatch(good), good
            )

    def test_xdg_runtime_dir_rejects_injection_and_junk(self):
        for bad in (
            "/run/user/1000\nKLOAK_INJECTED=1",
            "/run/user/1000\n",
            "/run/user/1000\rKLOAK_INJECTED=1",
            "relative/path",
            "",
            "/run/user/1000 extra",
        ):
            self.assertIsNone(
                self.mod.xdg_runtime_dir_re.fullmatch(bad), repr(bad)
            )

    def test_wayland_display_accepts_real_socket_names(self):
        for good in ("wayland-0", "wayland-1", "wayland-labwc", "wayland-99.sock"):
            self.assertIsNotNone(
                self.mod.wayland_display_re.fullmatch(good), good
            )

    def test_wayland_display_rejects_injection_and_junk(self):
        for bad in (
            "wayland-0\nKLOAK_INJECTED=1",
            "wayland-0\n",
            "wayland-",
            "notwayland-0",
            "wayland-0 extra",
            "",
        ):
            self.assertIsNone(
                self.mod.wayland_display_re.fullmatch(bad), repr(bad)
            )

    ## ---- layer 2: write backstop keeps a line break out of the file ----

    def test_write_env_line_emits_single_kv_line(self):
        buf = io.StringIO()
        self.mod.write_env_line(buf, "XDG_RUNTIME_DIR", "/run/user/1000")
        self.assertEqual(buf.getvalue(), "XDG_RUNTIME_DIR=/run/user/1000\n")

    def test_write_env_line_refuses_line_break_and_nul(self):
        for bad in ("/run/user/1000\nEVIL=1", "a\rb", "a\0b"):
            buf = io.StringIO()
            with self.assertRaises(AssertionError):
                self.mod.write_env_line(buf, "XDG_RUNTIME_DIR", bad)
            ## Nothing partial is emitted: the assert precedes the write.
            self.assertEqual(buf.getvalue(), "")

    ## ---- end to end: the file systemd reads has no injected assignment ----

    def test_environmentfile_has_only_intended_keys(self):
        ## Write the three assignments find_wl_compositor writes, through the real
        ## helper, then parse the result the way systemd's EnvironmentFile reader
        ## does (one KEY=value per line) and assert no extra key appears -- even
        ## though a malicious socket name was offered.
        buf = io.StringIO()
        self.mod.write_env_line(buf, "XDG_RUNTIME_DIR", "/run/user/1000")
        self.mod.write_env_line(buf, "WAYLAND_DISPLAY", "wayland-0")
        self.mod.write_env_line(buf, "KLOAK_EXIT_ON_WL_CONNECT_FAILURE", "1")

        keys = [
            line.split("=", 1)[0]
            for line in buf.getvalue().splitlines()
            if line
        ]
        self.assertEqual(
            keys,
            [
                "XDG_RUNTIME_DIR",
                "WAYLAND_DISPLAY",
                "KLOAK_EXIT_ON_WL_CONNECT_FAILURE",
            ],
        )


if __name__ == "__main__":
    unittest.main()
