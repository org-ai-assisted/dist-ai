#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Unit tests for the HTTP server of installed-vm-exec. No VM."""

import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.realpath(__file__))


def _load():
    loader = importlib.machinery.SourceFileLoader(
        "installed_vm_exec", os.path.join(HERE, "installed-vm-exec"))
    spec = importlib.util.spec_from_loader("installed_vm_exec", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


subject = _load()


def fetch(url):
    with urllib.request.urlopen(url, timeout=10) as reply:  # nosec B310
        return reply.read()


class Serve(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.mkdir(os.path.join(tmp.name, "sub"))
        for name in ("index.html", "sub/index.html"):
            with open(os.path.join(tmp.name, name), "w", encoding="utf-8") as handle:
                handle.write(name)
        ## The guest reaches the loopback address of the host as 10.0.2.2.
        self.url = subject.serve(tmp.name).replace("10.0.2.2", "127.0.0.1")

    def test_the_url_itself_works(self):
        self.assertEqual(fetch(self.url), b"index.html")

    def test_file(self):
        self.assertEqual(fetch(self.url + "/sub/index.html"), b"sub/index.html")

    def test_redirect_to_a_directory_keeps_the_token(self):
        self.assertEqual(fetch(self.url + "/sub"), b"sub/index.html")

    def test_refused_without_the_exact_token(self):
        base = self.url.rsplit("/", 1)[0]
        for path in ("/", "/index.html", "/wrong/index.html"):
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as caught:
                fetch(base + path)
            self.assertEqual(caught.exception.code, 404)
        with self.assertRaises(urllib.error.HTTPError):
            fetch(self.url + "x/index.html")


if __name__ == "__main__":
    unittest.main()
