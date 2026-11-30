#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Image-free regression tests for serialdrive.SerialSession.

Covers the REAL-domain getty login() path kvm-exec-local drives (a libvirt-dist
Kicksecure/Whonix domain boots to a login prompt, not the --test-console login-free
root shell), and confirms establish_root_shell's split-token probe is unchanged by the
shared _probe_shell_ready refactor. A _FakeGetty answers each CR-terminated line with the
exact serial bytes a getty -> login -> shell conversation emits, so the real read/sentinel
loop drives to a verdict with no VM. The fake is CR-gated (a raw-mode zle accepts only CR
as accept-line), so a regression to LF submission fails every login test.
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
        self._pending = ""
        ## The getty prompt is already on the wire when the driver attaches.
        self.buf = "\nhostname login: "

    def send(self, data):
        ## Model a raw-mode interactive shell's line discipline: CR (^M) is the ONLY
        ## accept-line terminator. A bare LF -- pexpect sendline's terminator, which
        ## serialdrive must NOT use -- does not submit, so a regression to LF leaves the
        ## line pending forever and login()/exec_line() never get a response. This is the
        ## exact grml-zsh zle behaviour the CR submission fix addresses.
        self._pending += data
        while "\r" in self._pending:
            line, _, self._pending = self._pending.partition("\r")
            self._accept_line(line)

    def _accept_line(self, line):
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


class _FakeAutologin(_FakeGetty):
    """pexpect.spawn stand-in for a SYSMAINT AUTO-LOGIN console: NO 'login:' prompt ever, a
    ready shell already bound to the serial console. The Kicksecure user-sysmaint-split
    maintenance session auto-logs-in the boot-role account, so a driver attaches straight to
    a shell. Starts in 'shell' state with a logged-in grml-zsh prompt on the wire; it answers
    the split-token probe and the exec sentinel (inherited), so login() -> exec_line run end
    to end once login() detects the ready shell instead of waiting for a prompt that never
    comes.
    """

    def __init__(self, pid, exec_rc=0):
        super().__init__(pid, account="sysmaint", password="", exec_rc=exec_rc)
        self.state = "shell"
        ## A logged-in sysmaint shell prompt is already on the wire; no 'login:' anywhere.
        self.buf = "\n[gateway sysmaint ~]% "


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


def test_line_submission_uses_cr_not_lf():
    ## Regression (live-caught against a real Whonix 'user' serial login): the interactive
    ## grml-zsh login shell runs the tty in raw mode and binds zle accept-line to CR (^M)
    ## only; a bare LF (pexpect sendline's terminator) leaves the line unexecuted and zle
    ## beeps. serialdrive must submit every line with CR. The CR-gated _FakeGetty proves
    ## both directions: login() reaches a shell (so CR is what was sent), and a raw
    ## LF-terminated line does NOT advance the getty state machine.
    getty = _FakeGetty(os.getpid(), account="user", password="", exec_rc=0)
    session = _session(getty)
    assert session.login("user", "") is True
    rc, _output = session.exec_line("true")
    assert rc == 0
    ## The fake is genuinely CR-gated, not merely CR-tolerant: an LF terminator is ignored.
    g2 = _FakeGetty(os.getpid())
    g2.send("user\n")
    assert g2.state == "login"
    g2.send("user\r")
    assert g2.state == "password"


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


def test_login_autologin_console_no_login_prompt():
    ## RED on the old login(): a SYSMAINT-session boot AUTO-LOGS-IN the boot-role account on
    ## the console, so there is NEVER a 'login:' prompt -- just a ready shell. The old login()
    ## hard-required 'login:' and returned False on the timeout (live-caught: dev-root 'force'
    ## could not reach the auto-logged-in sysmaint shell on a KVM Gateway). login() must fall
    ## back to probing for a live shell, succeed, and exec_line then runs end to end.
    con = _FakeAutologin(os.getpid(), exec_rc=0)
    session = _session(con)
    assert session.login("sysmaint", "", login_timeout=1) is True
    rc, _output = session.exec_line("true")
    assert rc == 0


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
        def send(self, data):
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
            self._pending = ""

        def send(self, data):
            self._pending += data
            while "\r" in self._pending:
                line, _, self._pending = self._pending.partition("\r")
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
