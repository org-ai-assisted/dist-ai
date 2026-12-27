#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Unit tests for installed-vm-exec and installed_vm. No VM."""

import importlib.machinery
import importlib.util
import os
import socket
import tempfile
import time
import unittest
import unittest.mock as mock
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


## No proxy: an ambient http_proxy would get the loopback request, and the token in it.
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch(url):
    with DIRECT.open(url, timeout=10) as reply:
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
        with self.assertRaises(urllib.error.HTTPError) as caught:
            fetch(self.url + "x/index.html")
        self.assertEqual(caught.exception.code, 404)


class ShutDown(unittest.TestCase):
    def test_reads_the_console_after_the_session_deadline_without_spinning(self):
        guest, host = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(host.close)

        def wait_for_shutdown(_timeout):
            guest.settimeout(30)
            self.assertEqual(guest.recv(4096), b"systemctl poweroff\r")
            guest.sendall(b"bye")
            guest.close()
            time.sleep(0.5)
            return "guest-shutdown"

        installed_vm = subject.installed_vm
        session = installed_vm.serialdrive.SerialSession
        machine = installed_vm.InstalledVM.__new__(installed_vm.InstalledVM)
        machine._log = mock.Mock()
        machine._qmp = mock.Mock()
        machine._qmp.wait_for_shutdown.side_effect = wait_for_shutdown
        machine.serial = session.from_fd(host.fileno(), timeout=0)
        with mock.patch.object(session, "read_until", autospec=True,
                               side_effect=session.read_until) as read_until:
            self.assertEqual(machine.shut_down("poweroff"), "bye")
        self.assertLess(read_until.call_count, 20)


if __name__ == "__main__":
    unittest.main()
