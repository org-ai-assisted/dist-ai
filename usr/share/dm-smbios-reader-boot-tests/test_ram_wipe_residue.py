#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Unit tests for the search and the verdict of ram-wipe-residue-test. No VM."""

import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.realpath(__file__))


def _load():
    loader = importlib.machinery.SourceFileLoader(
        "ram_wipe_residue", os.path.join(HERE, "ram-wipe-residue-test"))
    spec = importlib.util.spec_from_loader("ram_wipe_residue", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


residue = _load()


def counts(value, **override):
    result = {name: value for name in (*residue.PLACES, "volume_key_0", "volume_key_1",
                                       "passphrase")}
    result.update(override)
    return result


class Search(unittest.TestCase):
    def test_guest_writes_the_marker_the_host_searches_for(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "planted")
            subprocess.run([sys.executable, "-I", "-c", residue.PLANT, "abc", "write",
                            "run=" + path], check=True)
            with open(path, "rb") as handle:
                data = handle.read()
        self.assertEqual(residue.count_matches(data, {"run": residue.marker("abc", "run")}),
                         {"run": 4 << 15})

    def test_marker_differs_per_run_and_place(self):
        self.assertEqual(len({residue.marker(n, p) for n in "ab" for p in ("run", "tmp")}), 4)

    def test_part_of_a_key_is_found(self):
        key = bytes(range(64))
        found = residue.count_matches(b"x" * 5 + key[16:32] + b"x", residue.key_pieces(key))
        self.assertEqual(found, {"volume_key_0": 0, "volume_key_1": 1,
                                 "volume_key_2": 0, "volume_key_3": 0})

    def test_nonzero_pages(self):
        self.assertEqual(residue.nonzero_pages(bytes(4096) + b"\1" + bytes(4095)), 1)


class Verdict(unittest.TestCase):
    def test_clean_run(self):
        self.assertEqual(residue.judge("clean", counts(9), counts(0)), [])

    def test_every_single_leftover_fails(self):
        for name in counts(0):
            with self.subTest(name=name):
                self.assertTrue(residue.judge("clean", counts(9), counts(0, **{name: 1})))

    def test_search_that_misses_a_present_secret_fails(self):
        for name in residue.PLACES:
            with self.subTest(name=name):
                self.assertTrue(residue.judge("clean", counts(9, **{name: 0}), counts(0)))
        self.assertTrue(residue.judge(
            "clean", counts(9, volume_key_0=0, volume_key_1=0), counts(0)))

    def test_control_must_find_freed_memory(self):
        self.assertEqual(residue.judge("control", counts(9), counts(9)), [])
        self.assertTrue(residue.judge(
            "control", counts(9), counts(9, **{name: 0 for name in residue.FREED})))

    def test_recorded_run_does_not_judge_leftovers(self):
        self.assertEqual(residue.judge("record", counts(9), counts(9)), [])


class Setup(unittest.TestCase):
    def test_unreadable_disk_is_a_setup_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = os.path.join(tmp, "passphrase")
            with open(secret, "w", encoding="utf-8") as handle:
                handle.write("x" * 12)
            result = subprocess.run(
                [os.path.join(HERE, "ram-wipe-residue-test"),
                 "--disk", os.path.join(tmp, "missing.qcow2"),
                 "--passphrase-file", secret, "--log-dir", tmp],
                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
