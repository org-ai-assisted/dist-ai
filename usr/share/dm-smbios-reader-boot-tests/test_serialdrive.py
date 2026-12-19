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

import errno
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


class _VirtualClock:
    """Deterministic monotonic clock shared by a fake transport and the
    SerialSession under test. now() reads virtual time; sleep(dt) advances it.
    An idle poll (empty wire) advances the clock; a synchronous fake response
    advances it by 0 -- so budget math is independent of real wall time and the
    result is the same regardless of host load."""

    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, dt):
        self.t += dt


class _FakeGetty:
    """pexpect.spawn stand-in simulating a getty -> login -> shell conversation.

    States: 'login' (prints the getty prompt; a bare newline re-prompts) -> 'password'
    (after a username) -> 'shell' (correct credentials; a wrong one prints 'Login
    incorrect' and returns to 'login'). In 'shell' it answers the split-token probe and
    the exec sentinel, so login() then exec_line() run end to end.
    """

    def __init__(self, pid, account="user", password="", exec_rc=0,
                 state="login", buf=None, clock=None):
        self.pid = pid
        self.account = account
        self.password = password
        self.exec_rc = exec_rc
        ## Payload stdout the shell emits BETWEEN the START and rc markers (default: none).
        self._exec_output = ""
        ## Optional shared virtual clock; None keeps the real wall clock, so tests
        ## that do not opt in are unchanged.
        self._clock = clock
        ## state/buf are params (not set-then-overwritten by a subclass): a leftover shell
        ## starts in 'shell', a still-booting getty starts with an empty wire.
        self.state = state
        self.entered_user = None
        ## Count split-token probe rounds the driver sends, so a test can assert the
        ## fast-reject bailed EARLY (deterministic) instead of racing a wall clock.
        self.probe_rounds = 0
        self._pending = ""
        ## The getty prompt is already on the wire when the driver attaches.
        self.buf = "\nhostname login: " if buf is None else buf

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
        ## Every shell-readiness probe round sends the split-token printf, regardless of the
        ## current state -- count them here so a test can bound the number of rounds.
        if "DM<>" in line and "printf" in line:
            self.probe_rounds += 1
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
            match = re.search(r"DMRDY\d+(?:_\d+)?", line)
            assert match is not None
            self.buf += "DM<>%s<>\n" % match.group(0)
        elif "DMRC" in line:
            ## exec_line brackets the payload between a START marker and the rc marker. Emit the
            ## executed OUTPUT of both printfs (the ':<digits>:' form the marker regex matches),
            ## with the payload stdout in between -- the echoed command (literal '%s') is left to
            ## the echoing subclass and is NOT reproduced here. Tolerant of the old single-marker
            ## form (no START) so the pre-fix exec_line still drives the fake for the canary.
            rc = re.search(r"DMRC(\d+(?:_\d+)?)", line)
            assert rc is not None
            start = re.search(r"DMSTART(\d+(?:_\d+)?)", line)
            if start is not None:
                self.buf += "DMSTART%s:%s:\n" % (start.group(1), start.group(1).split("_")[-1])
            self.buf += self._exec_output
            self.buf += "DMRC%s:%d:DMRC%s\n" % (rc.group(1), self.exec_rc, rc.group(1))
        elif line.strip() == "exit":
            ## login()'s logout of a leftover shell: the login shell exits and serial-getty
            ## respawns a fresh prompt, so the next thing on the wire is 'login:' again.
            self.state = "login"
            self.entered_user = None
            self.buf += "\nhostname login: "

    def _now(self):
        return self._clock.now() if self._clock is not None else time.time()

    def _idle(self):
        ## A quiet poll: advance the (virtual or real) clock a tick, then signal
        ## no-data exactly as pexpect does.
        if self._clock is not None:
            self._clock.sleep(0.02)
        else:
            time.sleep(0.02)

    def read_nonblocking(self, size=1, timeout=None):
        if self.buf:
            chunk, self.buf = self.buf[:size], self.buf[size:]
            return chunk
        self._idle()
        raise pexpect.TIMEOUT("no data")


class _FakeLeftoverShell(_FakeGetty):
    """pexpect.spawn stand-in for a leftover LOGGED-IN shell on the PERSISTENT serial
    console -- what a prior kvm-exec-local invocation leaves behind, because closing the
    host-side PTY does not log the guest out. There is NO fresh 'login:' prompt, just a ready
    shell on the wire. login() must detect it, log it OUT ('exit' -> the getty respawns a
    prompt), and re-login through the getty, which re-enforces the boot role. Inherits the
    getty credential state machine for that re-login: <account>/<password> are the role the
    respawned getty will accept, so a login() asking for a different role is rejected.
    """

    def __init__(self, pid, account="sysmaint", password="", exec_rc=0, clock=None):
        ## A logged-in shell prompt is already on the wire; no 'login:' anywhere.
        super().__init__(pid, account=account, password=password, exec_rc=exec_rc,
                         state="shell", buf="\n[gateway %s ~]%% " % account,
                         clock=clock)


class _FakeBootingGetty(_FakeGetty):
    """pexpect.spawn stand-in for a domain STILL BOOTING: no getty yet, so nothing is on the
    wire and input is dropped (no process to receive it) until boot_delay elapses, when the
    serial getty starts and its 'login:' appears. Models the docstring's 'may still be
    booting' case -- login() must keep waiting for the late prompt, NOT collapse the getty
    wait and type its shell-probe into the console that has no shell yet.
    """

    def __init__(self, pid, account="user", password="", boot_delay=5.0, clock=None):
        ## Nothing on the wire until the getty starts (empty initial buf, not overwritten).
        super().__init__(pid, account=account, password=password, buf="", clock=clock)
        self._booted_at = self._now() + boot_delay
        self._boot_emitted = False

    def _accept_line(self, line):
        if self._now() < self._booted_at:
            return  ## still booting: no getty to receive the line
        super()._accept_line(line)

    def read_nonblocking(self, size=1, timeout=None):
        if not self._boot_emitted and self._now() >= self._booted_at:
            self.buf += "\nhostname login: "
            self._boot_emitted = True
        return super().read_nonblocking(size=size, timeout=timeout)


class _EchoingGetty(_FakeGetty):
    """A shell that ECHOES each submitted line back onto the wire -- a cooked-mode serial tty, or
    the grml-zsh zle line editor. Models the real console whose command echo would pollute
    exec_line output; exec_line must exclude it by BRACKETING the payload between its START and rc
    markers, with NO reliance on an echo-off step."""

    def __init__(self, pid, exec_rc=0, **kw):
        super().__init__(pid, exec_rc=exec_rc, state="shell", buf="\nhostname% ", **kw)

    def _accept_line(self, line):
        ## a cooked-mode / zle tty echoes the typed line back onto the wire, verbatim
        self.buf += line + "\n"
        super()._accept_line(line)


def _session(child, timeout=30, clock=None):
    if clock is None:
        return serialdrive.SerialSession(child, timeout=timeout)
    return serialdrive.SerialSession(child, timeout=timeout, clock=clock.now)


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


def test_login_leftover_shell_logs_out_and_relogins():
    ## Live-caught: the serial console is PERSISTENT, so a prior invocation (a sysmaint
    ## readiness probe) leaves a logged-in shell with NO fresh 'login:' -- closing the host
    ## PTY does not log the guest out. The old login() waited the whole login window for a
    ## prompt that never came, exhausted the overall deadline, and its shell-probe fallback
    ## then had zero budget -> dev-root 'force' read a usable sysmaint shell as a login
    ## failure. login() must detect the leftover shell, log it OUT so the getty respawns,
    ## re-login, and reach a ready shell -- so exec_line runs end to end.
    con = _FakeLeftoverShell(os.getpid(), account="sysmaint", exec_rc=0)
    session = _session(con)
    assert session.login("sysmaint", "", login_timeout=1) is True
    rc, _output = session.exec_line("true")
    assert rc == 0


def test_login_leftover_shell_survives_login_timeout_equal_to_deadline():
    ## Regression canary for the REAL failure: kvm-exec-local passes login_timeout == the
    ## session's overall --timeout. On a leftover shell the OLD login() spent the ENTIRE
    ## deadline in read_until('login:'), so its shell-probe fallback hit the already-expired
    ## overall deadline and returned without ever sending the probe (DMRDY=0) -> a usable
    ## sysmaint shell read as a login failure and dev-root 'force' aborted SETUP. login() now
    ## RESERVES budget for the logout+relogin recovery, so it succeeds even when the getty
    ## wait and the session share one deadline. RED on the old login() (fallback starved ->
    ## False); the reserve clamps the getty wait on this short budget.
    ##
    ## Driven by a shared VIRTUAL clock: the getty wait advances it in idle-poll ticks while
    ## the synchronous recovery advances it by zero, so the reserve is spent deterministically
    ## regardless of host load. On real wall-clock math a scheduling stall inside the getty
    ## wait could eat the reserve and flake this False under a busy CI host.
    clock = _VirtualClock()
    con = _FakeLeftoverShell(os.getpid(), account="sysmaint", exec_rc=0, clock=clock)
    session = _session(con, timeout=5, clock=clock)
    assert session.login("sysmaint", "", login_timeout=5) is True


def test_login_booting_getty_within_timeout_not_hijacked_by_recovery():
    ## Regression canary (ai-review): the recovery reserve must NOT collapse the primary
    ## getty wait. A domain still booting shows 'login:' a few seconds after attach; login()
    ## must keep waiting for it (the docstring's 'may still be booting' promise), not time out
    ## in ~1s and dump the still-booting console into the leftover-shell recovery -- which
    ## would type the shell probe into the late-arriving login prompt and fail. With a fixed
    ## 40s reserve on a 30s session the getty wait collapsed to the 1s floor (RED); capping
    ## the reserve at a third of the budget keeps ~20s of real getty wait here.
    con = _FakeBootingGetty(os.getpid(), account="user", boot_delay=5.0)
    session = _session(con, timeout=30)
    assert session.login("user", "", login_timeout=30) is True


def test_login_booting_getty_late_prompt_after_getty_wait():
    ## Regression (YJ-M, live-path): a SLOW boot whose getty 'login:' arrives AFTER the
    ## reserve-clamped getty wait (~20s of a 30s session) still logs in. The old recovery
    ## assumed "no 'login:' in the getty wait" meant a leftover shell or a dead console: it
    ## ran the shell probe (which a still-booting console never answers), exhausted the
    ## deadline, and returned False though the prompt was seconds away -- on kvm-exec-local's
    ## serial path that false-negative reads a usable login as SETUP (a wasted re-take). The
    ## recovery now probes fail-fast WITHOUT typing into the late prompt, then waits out the
    ## remaining budget for 'login:'. boot_delay=22 > the ~20s getty wait, so it exercises the
    ## recovery path, not the primary wait. RED on the old login() (starved probe -> False).
    con = _FakeBootingGetty(os.getpid(), account="user", boot_delay=22.0)
    session = _session(con, timeout=30)
    assert session.login("user", "", login_timeout=30) is True


def test_login_leftover_shell_full_session_budget():
    ## Regression (YJ-H): a leftover shell with login_timeout == the full session deadline.
    ## The getty wait burns its whole clamped window (a leftover shell never prints 'login:'),
    ## so the recovery must still have budget to detect the shell, log it out, and re-login
    ## within the credential-prompt window. The fail-fast detect probe + remaining-budget
    ## 'login:' wait keep that window funded; the old fixed-cost probe could starve it.
    con = _FakeLeftoverShell(os.getpid(), account="sysmaint", exec_rc=0)
    session = _session(con, timeout=30)
    assert session.login("sysmaint", "", login_timeout=30) is True
    rc, _output = session.exec_line("true")
    assert rc == 0


def test_login_leftover_shell_wrong_role_rejected():
    ## A leftover shell must NOT be trusted by its mere presence: login() logs it out and
    ## re-logins through the getty, which re-enforces the boot role. Here the respawned getty
    ## accepts only 'user' (the boot role), so a login() asking for 'sysmaint' is REJECTED
    ## even though a shell was already on the console -- no wrong-identity reuse, exactly the
    ## guarantee a reviewer flagged the earlier no-confirmation fallback for losing.
    con = _FakeLeftoverShell(os.getpid(), account="user")
    session = _session(con)
    assert session.login("sysmaint", "", probe_timeout=2) is False


def test_login_wrong_password_rejected_fast():
    ## Account has a password; an empty one is rejected. login() must return False via
    ## the 'Login incorrect' fail_re, not burn every probe round.
    getty = _FakeGetty(os.getpid(), account="user", password="secret")
    session = _session(getty)
    assert session.login("user", "", probe_timeout=2) is False
    ## Bailed via the 'Login incorrect' fail_re within a round or two -- did NOT burn every
    ## probe round. A round COUNT, not wall-clock: a contended host inflates elapsed time
    ## (the overall deadline already caps it), so the clock flakes while the count does not.
    assert getty.probe_rounds <= 2, getty.probe_rounds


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
                    match = re.search(r"DMRDY\d+(?:_\d+)?", line)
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


def test_exec_line_excludes_echoed_command():
    ## A getty login lands in a shell that ECHOES the typed command (cooked tty, or the grml-zsh
    ## zle editor that `stty -echo` cannot silence). exec_line must return ONLY the payload's
    ## stdout, not the echoed command line -- by bracketing the payload between its START and rc
    ## markers, with NO echo-off step. RED on the pre-fix exec_line (output = everything before
    ## the rc marker, so the echoed `printf ... ( cmd ) ...` line leaks into output).
    getty = _EchoingGetty(os.getpid(), exec_rc=0)
    getty._exec_output = "payload-stdout\n"
    session = _session(getty)
    rc, output = session.exec_line("some-cmd --flag")
    assert rc == 0
    ## the real stdout is returned...
    assert output.strip() == "payload-stdout"
    ## ...and NONE of the echoed command line (its printf/subshell/marker text) leaks in.
    assert "printf" not in output
    assert "some-cmd" not in output
    assert "DMSTART" not in output and "DMRC" not in output


class _FakeDeadConsole(_FakeGetty):
    """A serial console that emits NOTHING, ever -- the signature of a release/production image
    whose SMBIOS reader is DISABLED (no console=ttyS0, so no getty/shell is bound to ttyS0).
    Sent bytes vanish with no echo and read never yields a byte, so the accumulated buffer
    stays empty forever. establish_root_shell must fast-fail in the first-output window."""

    def __init__(self, pid, clock=None):
        super().__init__(pid, buf="", clock=clock)

    def _accept_line(self, line):
        ## Nothing is listening on ttyS0: the probe disappears, nothing is echoed back.
        return


def test_establish_root_shell_silent_console_bails_fast(monkeypatch):
    ## A disabled-reader release image emits ZERO bytes on the serial line. establish_root_shell
    ## must bail in the bounded first-output window, NOT probe to the full --timeout (the
    ## ~7.5-min hang), and must never raise. Env-driven window keeps this a BEHAVIOURAL canary:
    ## old code ignores the window and runs to the 600s overall deadline.
    monkeypatch.setenv("DM_SMBIOS_READER_FIRST_OUTPUT_S", "30")
    clock = _VirtualClock()
    dead = _FakeDeadConsole(os.getpid(), clock=clock)
    session = _session(dead, timeout=600, clock=clock)
    start = clock.now()
    assert session.establish_root_shell() is False
    elapsed = clock.now() - start
    ## Bailed near the 30s window, far below the 600s deadline (old code: ~600s).
    assert elapsed < 120, elapsed
    assert session.transcript == ""


def test_read_until_treats_socket_reset_as_eof():
    ## A dead qemu/VM resets the serial socket -> read_nonblocking raises ConnectionResetError
    ## (an OSError), NOT pexpect.EOF. read_until must treat it as end-of-stream and return None,
    ## never let the traceback escape -- the opaque crash a disabled-reader release image produced
    ## after hanging to the deadline. Old code caught only TIMEOUT/EOF, so this raised.
    class _ResettingConsole:
        def __init__(self):
            self.buf = ""

        def send(self, data):
            pass

        def read_nonblocking(self, size=1, timeout=None):
            raise ConnectionResetError("peer reset")

    session = serialdrive.SerialSession(_ResettingConsole(), timeout=5)
    assert session.read_until("anything", timeout=5) is None


@pytest.mark.parametrize("bad", ["", "   ", "abc", "nan", "inf"])
def test_establish_root_shell_malformed_override_falls_back(monkeypatch, bad):
    ## A bad DM_SMBIOS_READER_FIRST_OUTPUT_S must NOT defeat the fast-fail:
    ##  - non-numeric / exported-empty ("", "abc") would crash float() with a ValueError;
    ##  - "nan" parses but fails every comparison, so the empty-output deadline would NEVER trip
    ##    and a silent console would probe to the full --timeout;
    ##  - "inf" never trips either.
    ## All must fall back to the DERIVED default window (rounds*probe_timeout = 60*10 = 600s): no
    ## raise, still False on a silent console, and bailing at ~600s -- far below the 5000s overall
    ## deadline, so the bail is the first-output budget, not the deadline.
    monkeypatch.setenv("DM_SMBIOS_READER_FIRST_OUTPUT_S", bad)
    clock = _VirtualClock()
    dead = _FakeDeadConsole(os.getpid(), clock=clock)
    session = _session(dead, timeout=5000, clock=clock)
    start = clock.now()
    assert session.establish_root_shell() is False
    assert session.transcript == ""
    assert clock.now() - start < 1200, clock.now() - start


def test_probe_stops_after_connection_gone_no_send_crash():
    ## After the transport dies, read_until / send_line mark the session dead and the probe loop
    ## must STOP -- never send to the dead socket again. The old read-only catch returned None,
    ## so the next round sent to the reset socket and raised BrokenPipeError, escaping as a
    ## traceback before the caller's diagnostic could run.
    class _DeadPeer:
        def __init__(self):
            self.buf = ""
            self.sends = 0

        def send(self, data):
            self.sends += 1
            raise BrokenPipeError("peer gone")

        def read_nonblocking(self, size=1, timeout=None):
            raise ConnectionResetError("peer reset")

    peer = _DeadPeer()
    session = serialdrive.SerialSession(peer, timeout=600)
    assert session.establish_root_shell() is False
    ## At most one send (the first probe) before death is detected; never looped sending.
    assert peer.sends <= 1, peer.sends


def test_read_until_propagates_non_connection_oserror():
    ## A host I/O error during read_nonblocking (e.g. ENOSPC on the serial-log write pexpect does)
    ## is NOT the console dying -- it must PROPAGATE, not be swallowed as end-of-stream (which
    ## would misreport a silent console and hide the real failure).
    class _LogDiskFull:
        def __init__(self):
            self.buf = ""

        def send(self, data):
            pass

        def read_nonblocking(self, size=1, timeout=None):
            raise OSError(errno.ENOSPC, "No space left on device")

    session = serialdrive.SerialSession(_LogDiskFull(), timeout=5)
    with pytest.raises(OSError):
        session.read_until("anything", timeout=5)


@pytest.mark.parametrize("exc", [
    OSError(errno.EIO, "Input/output error"),
    BrokenPipeError(errno.EPIPE, "Broken pipe"),
])
def test_read_until_propagates_logfile_eio_epipe_as_host_error(exc):
    ## Cluster 1 canary. On the READ path pexpect's read_nonblocking ALREADY turns a transport
    ## EIO (closed pty master) and a clean FIN into pexpect.EOF upstream, and read(2) never
    ## returns EPIPE -- so an EIO/EPIPE reaching read_until's `except OSError` comes from the
    ## logfile_read write pexpect runs AFTER the read: a HOST I/O error (failing serial-log
    ## disk, or a --serial-log FIFO whose reader closed), not the console dying. It must
    ## PROPAGATE, exactly like ENOSPC -- never be swallowed (dead=True, None), which would
    ## misreport a live guest as a silent/disabled-reader console and log a false FAIL.
    ## RED on the pre-fix code: the broad _connection_gone matched EIO (errno set) and EPIPE
    ## (ConnectionError), so read_until returned None and set _dead instead of raising.
    class _LogIOError:
        def send(self, data):
            pass

        def read_nonblocking(self, size=1, timeout=None):
            raise exc

    session = serialdrive.SerialSession(_LogIOError(), timeout=5)
    with pytest.raises(OSError):
        session.read_until("anything", timeout=5)
    assert session._dead is False, "a host logfile error must not mark the console dead"


def test_read_until_marks_dead_on_eof_and_stops_probing():
    ## Cluster 2 canary. A cleanly-closed transport (os.read FIN, or a closed pty master whose
    ## EIO pexpect converts to EOF) surfaces as pexpect.EOF, NOT an OSError. read_until must mark
    ## the session dead on EOF so _probe_shell_ready stops -- otherwise it keeps sending the probe
    ## to a dead transport every round. RED on the pre-fix code: `except pexpect.EOF: return None`
    ## left _dead False, so establish_root_shell sent all 60 rounds.
    class _EofConsole:
        def __init__(self):
            self.sends = 0

        def send(self, data):
            self.sends += 1

        def read_nonblocking(self, size=1, timeout=None):
            raise pexpect.EOF("end of file")

    con = _EofConsole()
    session = serialdrive.SerialSession(con, timeout=600)
    assert session.read_until("anything", timeout=5) is None
    assert session._dead is True
    ## And via the probe loop: at most the first round's send before EOF is detected.
    con2 = _EofConsole()
    session2 = serialdrive.SerialSession(con2, timeout=600)
    assert session2.establish_root_shell() is False
    assert con2.sends <= 1, con2.sends


def test_read_until_short_circuits_after_send_side_death():
    ## Cluster 3 canary. send_line swallows a connection-gone OSError, sets _dead, and returns
    ## WITHOUT transmitting. A caller must then NOT block the full timeout in read_until waiting
    ## for output from a line that was never sent. read_until short-circuits on _dead. RED on the
    ## pre-fix code: read_until ignored _dead and polled the whole timeout (agy/codex verified
    ## blocked == timeout with _dead True). Virtual clock so the elapsed assertion is deterministic.
    class _SendDeadConsole:
        def __init__(self, clock):
            self._clock = clock

        def send(self, data):
            raise BrokenPipeError(errno.EPIPE, "peer gone")

        def read_nonblocking(self, size=1, timeout=None):
            self._clock.sleep(0.02)
            raise pexpect.TIMEOUT("no data")

    clock = _VirtualClock()
    session = serialdrive.SerialSession(_SendDeadConsole(clock), timeout=600, clock=clock.now)
    start = clock.now()
    rc, output = session.exec_line("true", timeout=600)
    assert (rc, output) == (None, "")
    assert session._dead is True
    ## Returned at once, not after the full 600s read (old code: ~600s).
    assert clock.now() - start < 60, clock.now() - start
    ## wait_system_running (also send-then-read) must likewise not block.
    start = clock.now()
    session.wait_system_running(600)
    assert clock.now() - start < 60, clock.now() - start


def test_exec_line_returns_buffered_result_despite_trailing_reset():
    ## Cluster 4 canary. The child delivers a COMPLETE sentinel block in one read, then the
    ## transport resets on the NEXT read. exec_line must return the buffered (rc, output), not
    ## throw it away. RED on the pre-fix code: read_until read BEFORE searching, so the second
    ## read_until (for the rc marker, already in the buffer) hit the reset and returned None ->
    ## exec_line returned (None, "") despite a complete success already buffered.
    class _ResetAfterBlock:
        def __init__(self):
            self._chunks = []

        def send(self, data):
            ## exec_line mints a RANDOM per-command tag; echo the block with THAT tag (parsed from
            ## the sent printf) so the START/rc markers match, then reset on the next read.
            match = re.search(r"DMSTART(\S+?):", data)
            if match is not None:
                tag = match.group(1)
                self._chunks.append(
                    "DMSTART%s:1:\n" % tag + "payload-out\n"
                    + "DMRC%s:0:DMRC%s\n" % (tag, tag))

        def read_nonblocking(self, size=1, timeout=None):
            if self._chunks:
                return self._chunks.pop(0)
            raise ConnectionResetError(errno.ECONNRESET, "peer reset")

    session = serialdrive.SerialSession(_ResetAfterBlock(), timeout=600)
    rc, output = session.exec_line("true", timeout=600)
    assert rc == 0, (rc, output)
    assert output == "payload-out\n", repr(output)


def test_first_output_window_honored_promptly_not_after_a_full_probe(monkeypatch):
    ## Cluster 5a canary. The first-output window must be honoured on a fine cadence, not only
    ## AFTER a full probe_timeout read: DM_SMBIOS_READER_FIRST_OUTPUT_S=1 with a large probe_timeout
    ## must bail at ~1s, not ~probe_timeout. RED on the pre-fix code: the empty-output check sat at
    ## the BOTTOM of the round, after read_until(needle, probe_timeout), so the bail was delayed a
    ## whole probe_timeout (here 600s).
    monkeypatch.setenv("DM_SMBIOS_READER_FIRST_OUTPUT_S", "1")
    clock = _VirtualClock()
    dead = _FakeDeadConsole(os.getpid(), clock=clock)
    session = _session(dead, timeout=5000, clock=clock)
    start = clock.now()
    assert session.establish_root_shell(probe_timeout=600) is False
    assert session.transcript == ""
    assert clock.now() - start < 60, clock.now() - start


class _FakeWhitespaceConsole(_FakeGetty):
    """A console that emits ONLY CR/LF framing noise -- never a real byte, never the probe
    answer. The accumulated buffer is non-empty (contains "\\r\\n") but strips to empty, so it
    carries NO meaningful output. establish_root_shell must fast-fail it at the first-output
    window exactly like a truly-silent console -- consistent with no_root_shell_diagnostic, which
    routes a whitespace-only transcript into the same zero-bytes branch."""

    def __init__(self, pid, clock=None):
        super().__init__(pid, buf="", clock=clock)
        self._emitted = False

    def _accept_line(self, line):
        return  ## nothing listening: the probe disappears, no token is ever answered

    def read_nonblocking(self, size=1, timeout=None):
        if not self._emitted:
            self._emitted = True
            return "\r\n"
        self._idle()
        raise pexpect.TIMEOUT("no data")


def test_whitespace_only_console_fast_fails_at_window(monkeypatch):
    ## Cluster 6 canary. A console emitting only "\r\n" must fast-fail at the first-output window,
    ## not burn the full budget -- because no_root_shell_diagnostic already treats a whitespace-only
    ## transcript as "zero bytes". RED on the pre-fix code: the fast-fail used `not self._accum[0]`
    ## (raw truthiness), and "\r\n" is truthy, so the window NEVER tripped and the run probed to the
    ## overall deadline before the diagnostic (wrongly) claimed the guest produced no bytes.
    monkeypatch.setenv("DM_SMBIOS_READER_FIRST_OUTPUT_S", "30")
    clock = _VirtualClock()
    con = _FakeWhitespaceConsole(os.getpid(), clock=clock)
    session = _session(con, timeout=600, clock=clock)
    start = clock.now()
    assert session.establish_root_shell() is False
    ## Bailed near the 30s window, far below the 600s deadline (old code: ~600s).
    assert clock.now() - start < 120, clock.now() - start
    assert not session.transcript.strip(), repr(session.transcript)


class _FakeSlowRootShell(_FakeGetty):
    """A HEALTHY --test-console root shell that stays serial-SILENT until speak_at, then answers
    the split-token probe. Models a slow TCG boot whose first serial byte is minutes out (no
    earlycon on the cmdline). establish_root_shell's DEFAULT first-output window must be generous
    enough (the probe budget, rounds*probe_timeout) not to false-FAIL it before it speaks."""

    def __init__(self, pid, speak_at, clock):
        super().__init__(pid, buf="", clock=clock)
        self._speak_at = speak_at

    def _accept_line(self, line):
        if self._now() < self._speak_at:
            return  ## still booting: no shell to receive the probe
        if "DM<>" in line and "printf" in line:
            match = re.search(r"DMRDY\d+(?:_\d+)?", line)
            assert match is not None
            self.buf += "DM<>%s<>\n" % match.group(0)


def test_default_first_output_window_does_not_false_fail_slow_boot(monkeypatch):
    ## Cluster 5b canary. With the DEFAULT window derived from the probe budget (rounds*probe_timeout
    ## = 60*10 = 600s), a healthy boot that stays silent until t~250s and then answers still reaches
    ## a shell. RED on the pre-fix code: the fixed 180s default bailed False at ~180s, false-FAILing a
    ## slow-but-healthy TCG boot. ISOLATE the env (delenv) so an ambient DM_SMBIOS_READER_FIRST_OUTPUT_S
    ## in the operator/CI shell cannot perturb the derived-default path under test. Virtual clock.
    monkeypatch.delenv("DM_SMBIOS_READER_FIRST_OUTPUT_S", raising=False)
    clock = _VirtualClock()
    con = _FakeSlowRootShell(os.getpid(), speak_at=250.0, clock=clock)
    session = _session(con, timeout=1800, clock=clock)
    assert session.establish_root_shell() is True
    ## It answered only after the old 180s window would have bailed.
    assert clock.now() >= 250.0, clock.now()


def test_read_until_nan_timeout_returns_none_not_infinite_loop():
    ## Canary (ai-review: codex/agy/grok). A NaN phase timeout must NOT spin forever: every
    ## comparison with NaN is False, so the `while True` loop's `clock >= deadline` would never
    ## fire and even the finite overall deadline is bypassed (min(clock+nan, overall) == nan).
    ## read_until treats a NaN deadline as already expired and returns None. RED on the pre-fix
    ## `while True` code: this call never returns (the test hangs).
    class _Silent:
        def send(self, data):
            pass

        def read_nonblocking(self, size=1, timeout=None):
            raise pexpect.TIMEOUT("no data")

    session = serialdrive.SerialSession(_Silent(), timeout=10)
    assert session.read_until("never", float("nan")) is None


def test_establish_root_shell_zero_first_output_timeout_falls_back():
    ## Canary (ai-review: grok). A caller-supplied first_output_timeout must be validated like the
    ## env override: 0 (or nan/inf) must NOT bail before any probe is sent. It falls back to the
    ## derived default, so a LIVE shell still answers. RED on the pre-fix code: the <=0 reject ran
    ## only on the env path (first_output_timeout is None), so an explicit 0 set the window to
    ## "now" and establish_root_shell returned False before probing.
    con = _FakeSlowRootShell(os.getpid(), speak_at=0.0, clock=None)
    session = serialdrive.SerialSession(con, timeout=30)
    assert session.establish_root_shell(first_output_timeout=0) is True


class _FakeNoiseThenAnswer:
    """Emits non-whitespace boot noise immediately, then answers the readiness probe only at
    answer_at. Models a healthy-but-slow boot: the first-output window must be LIFTED by the boot
    noise so the single probe round keeps its full probe_timeout for the late answer."""

    def __init__(self, clock, answer_at):
        self._clock = clock
        self._answer_at = answer_at
        self._noise_done = False
        self._token = None
        self._pending = ""

    def send(self, data):
        self._pending += data
        while "\r" in self._pending:
            line, _, self._pending = self._pending.partition("\r")
            if "DM<>" in line and "printf" in line:
                match = re.search(r"DMRDY\d+(?:_\d+)?", line)
                assert match is not None
                self._token = match.group(0)

    def read_nonblocking(self, size=1, timeout=None):
        if not self._noise_done:
            self._noise_done = True
            return "[    0.000000] Linux version\n"
        if self._token is not None and self._clock.now() >= self._answer_at:
            tok, self._token = self._token, None
            return "DM<>%s<>\n" % tok
        self._clock.sleep(0.02)
        raise pexpect.TIMEOUT("no data")


def test_first_output_window_not_truncated_by_early_boot_noise(monkeypatch):
    ## Canary (ai-review: agy/grok). Once a round receives real (non-whitespace) output, the
    ## first-output window must be LIFTED so the probe gets its full probe_timeout to answer --
    ## the window bounds SILENCE, not a round that received output. With a 5s window, boot noise
    ## at t~0 and the probe answer at t=6 (inside probe_timeout=60), a SINGLE round must still
    ## succeed. RED on the pre-fix code: read_timeout was clamped to the window for the whole
    ## round even after the noise arrived, so the only probe was cut off at t=5 before the answer.
    monkeypatch.setenv("DM_SMBIOS_READER_FIRST_OUTPUT_S", "5")
    clock = _VirtualClock()
    con = _FakeNoiseThenAnswer(clock, answer_at=6.0)
    session = _session(con, timeout=600, clock=clock)
    assert session.establish_root_shell(rounds=1, probe_timeout=60) is True


class _FakeAnswersThenDead:
    """Answers the readiness probe (a live shell), then its NEXT send raises BrokenPipeError
    (transport died). Proves a second establish_root_shell does not re-match the first call's
    stale PID-only token on the now-dead transport."""

    def __init__(self):
        self.die = False
        self.buf = ""
        self._pending = ""

    def send(self, data):
        if self.die:
            raise BrokenPipeError(errno.EPIPE, "peer gone")
        self._pending += data
        while "\r" in self._pending:
            line, _, self._pending = self._pending.partition("\r")
            if "DM<>" in line and "printf" in line:
                match = re.search(r"DMRDY\d+(?:_\d+)?", line)
                assert match is not None
                self.buf += "DM<>%s<>\n" % match.group(0)

    def read_nonblocking(self, size=1, timeout=None):
        if self.buf:
            chunk, self.buf = self.buf[:size], self.buf[size:]
            return chunk
        time.sleep(0.01)
        raise pexpect.TIMEOUT("no data")


def test_establish_root_shell_stale_token_not_matched_on_dead_transport():
    ## Canary (ai-review: codex). read_until searches the buffer BEFORE reading and the readiness
    ## token is PID-only, so a stale token left by a PRIOR establish_root_shell could be re-matched
    ## even after the transport died. establish_root_shell clears the buffer at entry, so a second
    ## call on a now-dead transport returns False, not a false True from the stale token. RED on
    ## the pre-fix code: the second call matches the stale buffered token and returns True.
    con = _FakeAnswersThenDead()
    session = serialdrive.SerialSession(con, timeout=600)
    assert session.establish_root_shell(rounds=1) is True
    con.die = True
    assert session.establish_root_shell(rounds=1) is False


def test_read_until_nonfinite_deadline_returns_none_not_infinite_loop():
    ## Canary (ai-review: agy). A NON-FINITE computed deadline must fail closed, not spin. A NaN
    ## session timeout makes _overall_deadline NaN; min(clock+inf, nan) keeps +inf, and `now >= inf`
    ## is never True -> infinite loop. read_until treats any non-finite deadline as expired. RED on
    ## the pre-fix code: the NaN-only guard (deadline != deadline) missed the +inf deadline (hang).
    class _Silent:
        def send(self, data):
            pass

        def read_nonblocking(self, size=1, timeout=None):
            raise pexpect.TIMEOUT("no data")

    session = serialdrive.SerialSession(_Silent(), timeout=float("nan"))
    assert session.read_until("never", float("inf")) is None


class _FakeAnswerDuringSendSleep:
    """Models a real pexpect.spawn: send_line's DELAYBEFORESEND sleep advances wall-clock past a
    small first-output window WHILE the console emits its reply, so the reply is ALREADY on the
    wire (unread) when read_until starts and the clock is already past the window. The window must
    be checked AFTER a read (which drains the reply), not before."""

    def __init__(self, clock, send_sleep):
        self._clock = clock
        self._send_sleep = send_sleep
        self._wire = []
        self._pending = ""

    def send(self, data):
        ## The send pacing sleep advances the clock, and the shell's reply lands on the wire during
        ## it -- so by the time read_until polls, the clock is past a small window but bytes wait.
        self._clock.sleep(self._send_sleep)
        self._pending += data
        while "\r" in self._pending:
            line, _, self._pending = self._pending.partition("\r")
            if "DM<>" in line and "printf" in line:
                match = re.search(r"DMRDY\d+(?:_\d+)?", line)
                assert match is not None
                self._wire.append("DM<>%s<>\n" % match.group(0))

    def read_nonblocking(self, size=1, timeout=None):
        if self._wire:
            return self._wire.pop(0)
        self._clock.sleep(0.02)
        raise pexpect.TIMEOUT("quiet")


def test_silent_window_checked_after_read_not_before():
    ## Canary (ai-review: agy). The first-output window must be evaluated AFTER a read: on a real
    ## spawn, send_line's DELAYBEFORESEND (0.4s) sleep advances the clock past a small window while
    ## the console emits its reply, so the reply is already on the wire when read_until polls. A
    ## read drains it; declaring silence first would false-fail a live, already-speaking console.
    ## RED on the pre-fix code: the window was checked BEFORE the read, so it bailed without
    ## draining the queued reply.
    clock = _VirtualClock()
    con = _FakeAnswerDuringSendSleep(clock, send_sleep=0.4)
    session = _session(con, timeout=600, clock=clock)
    assert session.establish_root_shell(rounds=1, probe_timeout=60,
                                        first_output_timeout=0.3) is True


def test_establish_root_shell_preserves_prior_transcript():
    ## Canary (ai-review: grok/codex/agy). establish_root_shell must NOT wipe the accumulator at
    ## entry -- a prior phase's output (a login prompt, boot noise, a kernel panic) is the failure
    ## diagnostic's evidence. RED on the pre-fix code: the entry `self._accum[0] = ""` erased it, so
    ## no_root_shell_diagnostic saw an empty transcript and misreported a silent console.
    class _LoginThenEof:
        def __init__(self):
            self._first = True

        def send(self, data):
            pass

        def read_nonblocking(self, size=1, timeout=None):
            if self._first:
                self._first = False
                return "hostname login: "
            raise pexpect.EOF("eof")

    session = serialdrive.SerialSession(_LoginThenEof(), timeout=5)
    assert session.read_until("login:", timeout=5) is True
    assert session.establish_root_shell(rounds=1, probe_timeout=1) is False
    assert "login:" in session.transcript, repr(session.transcript)


class _FakeWireQueuedTokens:
    """Queues each probe reply as a separate wire chunk (one per read). Call 1 reads its reply and
    returns True, leaving a DUPLICATE reply UNREAD on the wire; afterwards the shell stops running
    probes (sends accepted, no new reply). Clearing _accum would NOT drop the wire-queued reply --
    only a unique per-call token keeps the second probe from re-matching it."""

    def __init__(self, clock):
        self._clock = clock
        self._wire = []
        self._pending = ""
        self._live = True

    def send(self, data):
        self._pending += data
        while "\r" in self._pending:
            line, _, self._pending = self._pending.partition("\r")
            if "DM<>" in line and "printf" in line and self._live:
                match = re.search(r"DMRDY\d+(?:_\d+)?", line)
                assert match is not None
                reply = "DM<>%s<>\n" % match.group(0)
                self._wire.append(reply)
                self._wire.append(reply)  # a duplicate reply left queued on the wire
                self._live = False        # the shell runs the probe only once, ever

    def read_nonblocking(self, size=1, timeout=None):
        if self._wire:
            return self._wire.pop(0)
        self._clock.sleep(0.02)
        raise pexpect.TIMEOUT("quiet")


def test_establish_root_shell_unique_token_ignores_stale_wire_reply():
    ## Canary (ai-review: codex/grok/agy). A prior probe's reply can linger UNREAD on the wire
    ## (read_nonblocking reads a bounded chunk), which clearing _accum would NOT remove. A unique
    ## per-call token must not re-match it: the first establish_root_shell succeeds (leaving a
    ## duplicate reply on the wire), and a second must return False, not a stale True. RED on the
    ## pre-fix code: both calls used the same PID-only token, so the second matched the stale reply.
    clock = _VirtualClock()
    con = _FakeWireQueuedTokens(clock)
    session = _session(con, timeout=600, clock=clock)
    assert session.establish_root_shell(rounds=1, probe_timeout=2) is True
    assert session.establish_root_shell(rounds=1, probe_timeout=2) is False


class _WriteWedged(Exception):
    """Deterministic stand-in for a serial write that BLOCKS forever: the fake raises this
    the moment a single send would overflow the bounded echo queue, instead of actually
    hanging the test (which a real pty os.write would)."""


class _FakeEchoBackpressure:
    """Models the pty echo-deadlock send_line must avoid. The guest ECHOES every typed byte into
    the console's output queue (what read_nonblocking drains); that queue is BOUNDED (a real pty
    buffer), and once the UNREAD echo would exceed it a blocking os.write wedges forever. So a
    single whole-line write of a large payload -- the pre-fix send_line -- overflows and wedges;
    send_line must write small chunks and DRAIN the echo between them so the queue never fills.
    Emits the exec sentinel once the full CR-terminated line arrives, so exec_line runs end to end.
    """

    ECHO_CAP = 1024

    def __init__(self, exec_rc=0):
        self.exec_rc = exec_rc
        self.buf = ""        # the console output/echo queue read_nonblocking drains
        self._pending = ""   # typed bytes not yet CR-submitted
        self.max_unread = 0   # peak unread echo -- proves chunked writes kept it small

    def send(self, data):
        ## Echo the typed bytes into the output queue; a real pty write BLOCKS once the unread
        ## echo would exceed the buffer, so model that overflow as a wedge (never returns).
        if len(self.buf) + len(data) > self.ECHO_CAP:
            raise _WriteWedged(len(self.buf) + len(data))
        self.buf += data
        self.max_unread = max(self.max_unread, len(self.buf))
        self._pending += data
        while "\r" in self._pending:
            line, _, self._pending = self._pending.partition("\r")
            self._run(line)

    def _run(self, line):
        ## exec_line brackets the payload between a START marker and the rc marker; emit the
        ## EXECUTED output of both (the ':<digits>:' form the regex matches), mirroring _FakeGetty.
        rc = re.search(r"DMRC(\d+(?:_\d+)?)", line)
        if rc is None:
            return
        start = re.search(r"DMSTART(\d+(?:_\d+)?)", line)
        if start is not None:
            self.buf += "DMSTART%s:%s:\n" % (start.group(1), start.group(1).split("_")[-1])
        self.buf += "DMRC%s:%d:DMRC%s\n" % (rc.group(1), self.exec_rc, rc.group(1))

    def read_nonblocking(self, size=1, timeout=None):
        if self.buf:
            chunk, self.buf = self.buf[:size], self.buf[size:]
            return chunk
        time.sleep(0.001)
        raise pexpect.TIMEOUT("no data")


def test_send_line_chunks_and_drains_so_a_large_line_does_not_deadlock():
    ## Regression (codex reconcile 627bd436..14c3bdb8): the base64 guest-exec redesign inflates a
    ## payload ~33%, pushing a real line past the pty buffer. The pre-fix send_line wrote the WHOLE
    ## line in one blocking os.write with NO concurrent echo drain, so exec_line hung forever (codex
    ## repro over the real serialdrive: a 12127-byte line HANGs). send_line must chunk the write and
    ## drain the echo between chunks so neither direction wedges. RED on the pre-fix single write:
    ## the ~4 KiB line overflows the fake's bounded echo queue -> _WriteWedged (the deterministic
    ## stand-in for the real forever-block). GREEN: chunk+drain keeps the unread echo small.
    con = _FakeEchoBackpressure(exec_rc=0)
    session = serialdrive.SerialSession(con, timeout=600)
    payload = "x" * 4000  # inflated-line-sized; one whole-line write would overflow ECHO_CAP
    rc, _output = session.exec_line(payload, timeout=600)
    assert rc == 0, rc
    ## Positive proof the write was chunked AND the echo drained between chunks: the peak unread
    ## echo stayed small (one chunk), far below the ECHO_CAP a whole-line write would have blown.
    assert con.max_unread < 512, con.max_unread


class _FakeShortWriter(_FakeGetty):
    ## Model a pty master os.write that accepts only PART of a chunk (a SHORT write: the input
    ## buffer had room for some bytes, not all). pexpect's send returns that count. send_line must
    ## advance by the accepted count and RETRANSMIT the unaccepted tail next iteration -- never skip
    ## it. Accept at most `cap` chars per send, record everything accepted, return the count.
    def __init__(self, pid, cap=100, **kw):
        super().__init__(pid, **kw)
        self._cap = cap
        self.received = ""

    def send(self, data):
        take = data[:self._cap]
        self.received += take
        super().send(take)  # drive the \r line-accept with the accepted prefix only
        return len(take)


def test_send_line_retransmits_on_short_write():
    ## Regression (ai-review codex + claude, bdae88d6..de549bf5): a pty master os.write can return a
    ## SHORT count when the input buffer has room for only part of the chunk. send_line must advance
    ## by the bytes ACTUALLY accepted (`sent += written`) and retransmit the tail. RED on the
    ## intermediate `sent += len(chunk)`, which skips the unaccepted 156 chars of every 256-char
    ## chunk -> the typed command is silently truncated/corrupted. GREEN: every char is delivered.
    con = _FakeShortWriter(os.getpid(), cap=100, state="shell")
    session = serialdrive.SerialSession(con, timeout=30)
    line = "A" * 1000  # > _SEND_CHUNK, so the chunked path runs; cap=100 forces short writes
    session.send_line(line)
    assert con.received == line + "\r", (len(con.received), len(line) + 1)


def test_send_line_chunked_non_ascii_raises_not_silently_dropped():
    ## Regression (ai-review codex, 3aae84a8..f8d70d3e): the chunked path advances `sent` (a char
    ## index) by pexpect's BYTE count, correct only for single-byte chars. A multi-byte line would
    ## make sent overshoot and drop its tail silently. send_line must REJECT a non-ASCII chunked
    ## line loudly instead. RED before the isascii() guard (the line was sent corrupted); GREEN now.
    con = _FakeShortWriter(os.getpid(), state="shell")
    session = serialdrive.SerialSession(con, timeout=30)
    line = chr(0x00e9) * 300  # 300 chars (e-acute), 600 UTF-8 bytes > _SEND_CHUNK; chunked path
    with pytest.raises(ValueError, match="ASCII"):
        session.send_line(line)


class _FakeDrainHostIOError:
    """send succeeds; the first echo-drain read hits a HOST I/O error (a failing logfile_read
    write surfaces as EIO/EPIPE on the READ path). Proves send_line's chunked-write drain does
    not swallow it as a dead console."""

    def __init__(self, exc):
        self._exc = exc

    def send(self, data):
        return None

    def read_nonblocking(self, size=1, timeout=None):
        raise self._exc


@pytest.mark.parametrize("exc", [
    OSError(errno.EIO, "Input/output error"),
    BrokenPipeError(errno.EPIPE, "Broken pipe"),
])
def test_send_line_drain_host_ioerror_propagates_not_marked_dead(exc):
    ## Regression (ai-review codex/claude reconcile): _drain_echo runs on the READ path, where a
    ## host logfile EIO/EPIPE must PROPAGATE (read_until already guarantees this -- see
    ## test_read_until_propagates_logfile_eio_epipe_as_host_error). Because send_line drains the
    ## echo during a large CHUNKED write, that read-side host error must NOT be re-caught and
    ## swallowed by send_line's SEND-side _connection_gone handler (which DOES treat EIO/EPIPE as a
    ## dead transport). It must propagate and leave the session NOT dead -- else a host I/O error is
    ## misreported as a dead console. RED on draining inside the send-side try/except.
    con = _FakeDrainHostIOError(exc)
    session = serialdrive.SerialSession(con, timeout=600)
    payload = "x" * 4000  # > _SEND_CHUNK, so send_line chunks and drains between chunks
    with pytest.raises(OSError):
        session.exec_line(payload, timeout=600)
    assert session._dead is False, "a host logfile I/O error must not mark the console dead"


def test_probe_token_unique_across_sessions_on_one_transport():
    ## Canary (ai-review: codex/agy/grok). The readiness token must be unique across SESSIONS on a
    ## shared transport, not just within one session: two SerialSessions over the same wire (same
    ## pid) must not re-match each other's stale reply. Session 1 succeeds leaving a duplicate reply
    ## on the wire; session 2 (shell no longer answering) must return False. RED on a token reused
    ## across sessions (a constant, or a per-session counter reset to the same start) -- both would
    ## mint the same first token and session 2 would match session 1's stale reply.
    clock = _VirtualClock()
    con = _FakeWireQueuedTokens(clock)
    first = _session(con, timeout=600, clock=clock)
    assert first.establish_root_shell(rounds=1, probe_timeout=2) is True
    second = _session(con, timeout=600, clock=clock)
    assert second.establish_root_shell(rounds=1, probe_timeout=2) is False
