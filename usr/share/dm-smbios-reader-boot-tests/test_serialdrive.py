#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Image-free regression tests for serialdrive.SerialSession.

Covers the REAL-domain getty login() path kvm-exec-local drives (a libvirt-dist
Kicksecure/Whonix domain boots to a login prompt, not the --test-console login-free
root shell), and confirms establish_root_shell's split-token probe is unchanged by the
shared _probe_shell_ready refactor. A _FakeGetty answers each sendline() with the exact
serial bytes a getty -> login -> shell conversation emits, so the real read/sentinel
loop drives to a verdict with no VM.
"""

import os
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import serialdrive  # noqa: E402

## serialdrive's machinery (and these fakes' TIMEOUT) require pexpect; it is a hard
## dependency of the package, so an absent pexpect is a loud collection error here, not
## a skip -- a required dep that vanished must fail, never quietly stop gating.
import pexpect  # noqa: E402


class _FakeGetty:
    """pexpect.spawn stand-in simulating a getty -> login -> shell conversation.

    States: 'login' (prints the getty prompt; a bare newline re-prompts) -> 'password'
    (after a username) -> 'shell' (correct credentials; a wrong one prints 'Login
    incorrect' and returns to 'login'). In 'shell' it answers the split-token probe and
    the exec sentinel, so login() then exec_line() run end to end.
    """

    def __init__(self, pid, account="user", password="", exec_rc=0):
        self.pid = pid
        self.account = account
        self.password = password
        self.exec_rc = exec_rc
        self.state = "login"
        self.entered_user = None
        ## The getty prompt is already on the wire when the driver attaches.
        self.buf = "\nhostname login: "

    def sendline(self, line):
        if self.state == "shell":
            self._shell_sendline(line)
        elif self.state == "login":
            if line.strip() == "":
                ## getty re-prints its prompt on a bare newline (the login() nudge).
                self.buf += "\nhostname login: "
            else:
                self.entered_user = line.strip()
                self.buf += line + "\nPassword: "
                self.state = "password"
        elif self.state == "password":
            if self.entered_user == self.account and line == self.password:
                ## Success: pam prints a 'Last login:' line (the MOTD trap that must NOT
                ## read as a 'Login incorrect' rejection), then the shell prompt.
                self.buf += "\nLast login: Fri from tty1\nhostname% "
                self.state = "shell"
            else:
                self.buf += "\nLogin incorrect\nhostname login: "
                self.state = "login"

    def _shell_sendline(self, line):
        if "DM<>" in line and "printf" in line:
            match = re.search(r"DMRDY\d+", line)
            assert match is not None
            self.buf += "DM<>%s<>\n" % match.group(0)
        elif "DMRC" in line:
            match = re.search(r"DMRC\d+", line)
            assert match is not None
            sentinel = match.group(0)
            self.buf += "%s:%d:%s\n" % (sentinel, self.exec_rc, sentinel)

    def read_nonblocking(self, size=1, timeout=None):
        if self.buf:
            chunk, self.buf = self.buf[:size], self.buf[size:]
            return chunk
        time.sleep(0.02)
        raise pexpect.TIMEOUT("no data")


def _session(child, timeout=30):
    return serialdrive.SerialSession(child, timeout=timeout)


def test_login_empty_password_reaches_shell_then_exec():
    ## The pam_unix nullok channel: an empty-password login as the boot-role account is
    ## permitted (block-unsafe-logins safe-lists the 'login' service). Reaches a shell,
    ## and the shared exec_line then returns the authoritative rc.
    getty = _FakeGetty(os.getpid(), account="user", password="", exec_rc=0)
    session = _session(getty)
    assert session.login("user", "") is True
    rc, _output = session.exec_line("true")
    assert rc == 0


def test_login_passes_through_nonzero_exec_rc():
    getty = _FakeGetty(os.getpid(), account="user", password="", exec_rc=7)
    session = _session(getty)
    assert session.login("user", "") is True
    rc, _output = session.exec_line("exit 7")
    assert rc == 7


def test_login_success_survives_last_login_motd():
    ## Explicit canary: the success MOTD's 'Last login:' contains 'login:', and the old
    ## instinct to fail on any '[Ll]ogin:' re-match would false-reject it. login() must
    ## key its failure detection on 'Login incorrect', so this returns True.
    getty = _FakeGetty(os.getpid(), account="user", password="")
    session = _session(getty)
    assert session.login("user", "") is True


def test_login_wrong_password_rejected_fast():
    ## Account has a password; an empty one is rejected. login() must return False via
    ## the 'Login incorrect' fail_re, not burn every probe round.
    getty = _FakeGetty(os.getpid(), account="user", password="secret")
    session = _session(getty)
    start = time.monotonic()
    assert session.login("user", "", probe_timeout=2) is False
    ## Fails within a couple of short probes, not the full rounds*probe_timeout.
    assert time.monotonic() - start < 15


def test_login_wrong_account_rejected():
    ## A boot-role mismatch (logging in as sysmaint on a user-session account) is what
    ## block-unsafe-logins rejects; the getty models it as a bad credential.
    getty = _FakeGetty(os.getpid(), account="user", password="")
    session = _session(getty)
    assert session.login("sysmaint", "", probe_timeout=2) is False


def test_login_rejects_dash_account():
    ## A leading '-' would be read as a getty/login option -> fail closed, never sent.
    session = _session(_FakeGetty(os.getpid()))
    with pytest.raises(ValueError):
        session.login("-x", "")


def test_login_no_prompt_returns_false():
    ## A console that never prints 'login:' (e.g. no serial getty) -> login() returns
    ## False within login_timeout rather than hanging.
    class _Silent:
        def sendline(self, line):
            pass

        def read_nonblocking(self, size=1, timeout=None):
            time.sleep(0.01)
            raise pexpect.TIMEOUT("no data")

    session = serialdrive.SerialSession(_Silent(), timeout=1)
    assert session.login("user", "", login_timeout=1) is False


def test_establish_root_shell_probe_unchanged():
    ## The --test-console path: the refactor onto _probe_shell_ready must keep the exact
    ## split-token probe, so a login-free root shell is still detected.
    class _RootShell:
        def __init__(self):
            self.buf = ""

        def sendline(self, line):
            if "DM<>" in line and "printf" in line:
                match = re.search(r"DMRDY\d+", line)
                assert match is not None
                self.buf += "DM<>%s<>\n" % match.group(0)

        def read_nonblocking(self, size=1, timeout=None):
            if self.buf:
                chunk, self.buf = self.buf[:size], self.buf[size:]
                return chunk
            time.sleep(0.01)
            raise pexpect.TIMEOUT("no data")

    session = serialdrive.SerialSession(_RootShell(), timeout=10)
    assert session.establish_root_shell() is True


def test_runuser_role_wrapper_quotes_role_and_command():
    ## kvm-exec-local's role policy: the '--' ends runuser option parsing and shlex
    ## quotes both fields so a crafted role or command cannot inject an option.
    built = serialdrive.runuser_role_wrapper("user", "echo hi; id")
    assert built == "runuser -u user -- bash -lc 'echo hi; id'"


def test_su_role_wrapper_rejects_leading_dash_role():
    with pytest.raises(ValueError):
        serialdrive.su_role_wrapper("-x", "whoami")


def test_close_fdspawn_backed_session_takes_no_force():
    ## from_fd wraps the fd in a pexpect fdspawn, whose close() takes NO force= kwarg.
    ## session.close() must tear it down cleanly -- the bug was callers doing
    ## child.close(force=True), which raises TypeError on an fdspawn (the kvm-exec-local
    ## serial path) and masked the real login/exec result in a finally.
    read_fd, write_fd = os.pipe()
    session = serialdrive.SerialSession.from_fd(read_fd, timeout=1)
    session.close()  # must NOT raise TypeError
    os.close(write_fd)


def test_close_process_backed_session_uses_force():
    ## a process-backed child (from_argv: pexpect.spawn) is torn down with force=True to
    ## SIGKILL+reap it; session.close() must still pass force there.
    class _FakeSpawn:
        def __init__(self):
            self.force = None

        def close(self, force=False):
            self.force = force

    fake = _FakeSpawn()
    serialdrive.SerialSession(fake, timeout=1).close()
    assert fake.force is True
