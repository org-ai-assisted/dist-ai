#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Backend-neutral serial-console drive for a login-free ROOT shell guest.

Shared by dm-smbios-reader-image-test (qemu/vbox boot-and-check) and kvm-exec-local
(virsh ttyconsole), so the proven pexpect machinery lives in ONE place:
- match on our OWN accumulated buffer (read_nonblocking, not pexpect.expect, which is
  unreliable on a noisy console),
- read each command's AUTHORITATIVE exit code from a unique per-process sentinel,
- pace input past the guest line editor, decode leniently (the console emits non-UTF-8
  framing noise and read_nonblocking chops multi-byte chars at the byte boundary).

No qemu/vbox/virsh specifics leak in: the CALLER builds the pexpect child (spawn for a
process, fdspawn for a socket/PTY) and owns the logfile decision. Role switching is a
pluggable wrapper so each caller keeps its own policy (su - here, runuser for kvm).
"""

import os
import re
import shlex
import time

## The shared pexpect option tuple (identical across every backend).
SPAWN_ENCODING = "utf-8"
## read_nonblocking chops the stream at a byte count, so a multi-byte char straddling the
## boundary (or outright non-UTF-8 framing noise) is routine; strict decoding would raise
## inside read_until() and escape as a traceback.
SPAWN_CODEC_ERRORS = "replace"
## Pace input: the guest line editor mangles rapidly-sent lines; a small pre-send delay
## lets each line run before the next.
DELAYBEFORESEND = 0.4


def su_role_wrapper(role, command):
    """Non-interactive 'su -' role switch (the dm-smbios-reader-image-test policy).

    shlex.quote leaves a bare '-x' unquoted, so 'su - -x -c CMD' would parse -x as an su
    OPTION and silently run the command as ROOT. Reject a role beginning with '-':
    fail-closed on a malformed name rather than hand it to su.
    """
    if role.startswith("-"):
        raise ValueError(
            "refusing role %r: a leading '-' would be parsed as an su option" % role)
    return "su - %s -c %s" % (shlex.quote(role), shlex.quote(command))


def runuser_role_wrapper(role, command):
    """runuser role switch (the kvm-exec-local policy): run the command under a login
    shell as <role> from the root serial shell. shlex.quote guards the role and the
    command; '--' ends runuser's option parsing so a crafted role cannot inject one."""
    return "runuser -u %s -- bash -lc %s" % (shlex.quote(role), shlex.quote(command))


## login()'s leftover-shell recovery (a prior invocation's shell still on the persistent
## console) needs budget AFTER the getty wait fails. Reserve for the detect-logout-relogin
## path is CAPPED at this many seconds AND at a third of the remaining deadline (see login),
## so a small finite login_timeout still spends most of its budget waiting for a possibly-slow
## getty instead of collapsing that wait and dumping a still-booting console into recovery.
_SHELL_RECOVERY_RESERVE_S = 40
## A SINGLE leftover-shell detection round: a healthy shell answers the first probe at once.
## More rounds would RACE -- a later round could type its printf into a getty 'login:' that
## appeared since the previous round (a still-booting domain whose prompt is merely late),
## corrupting the prompt into a bogus username and starving the login that follows.
_SHELL_DETECT_ROUNDS = 1
## Per-round wait for the leftover-shell detection probe. SHORT: a live shell answers at once,
## so a long per-round wait would only starve the remaining 'login:' wait that follows (a slow
## boot's late prompt must still have budget to arrive). Distinct from a caller's probe_timeout.
_SHELL_DETECT_PROBE_S = 2


class SerialSession:
    """Drive a login-free ROOT serial shell already bound to the console.

    The caller passes an ALREADY-CONSTRUCTED pexpect child (so no backend knowledge
    enters here) or uses from_argv/from_fd, which centralize the shared option tuple.
    One overall deadline bounds the WHOLE conversation (set at construction), so a short
    timeout cannot still run minutes through the probe plus a full per-command wait each.
    """

    def __init__(self, child, timeout, role_wrapper=su_role_wrapper, log=None,
                 clock=time.time):
        self._child = child
        self._timeout = timeout
        self._role_wrapper = role_wrapper
        self._log = log if log is not None else (lambda _message: None)
        self._accum = [""]
        ## All deadline/interval math reads self._clock (default: the real wall
        ## clock). A test injects a virtual clock so the timing is deterministic
        ## regardless of host load -- the budget math must not depend on real
        ## elapsed wall time, or a scheduling stall starves the recovery reserve.
        self._clock = clock
        self._overall_deadline = self._clock() + timeout
        ## Tokens are per-PROCESS: the host side and (for a fake child) the test share one
        ## PID, so the sentinel the guest echoes is the one this side greps for.
        self._pid = os.getpid()

    @classmethod
    def from_argv(cls, argv, timeout, role_wrapper=su_role_wrapper, log=None):
        """Spawn a process (qemu, etc.) and drive its stdio. The caller owns any logfile
        on the spawned process (a chardef logfile= for a lossless copy); do NOT also set
        a pexpect logfile_read here -- two writers would race."""
        import pexpect
        child = pexpect.spawn(
            argv[0], argv[1:], timeout=timeout,
            encoding=SPAWN_ENCODING, codec_errors=SPAWN_CODEC_ERRORS)
        child.delaybeforesend = DELAYBEFORESEND
        return cls(child, timeout, role_wrapper, log)

    @classmethod
    def from_fd(cls, fd, timeout, logfile=None, role_wrapper=su_role_wrapper, log=None):
        """Drive an already-open fd/socket/PTY (a UART UNIX socket, a virsh ttyconsole
        PTY). A socket backpressures the UART rather than dropping bytes, so the lossy-pty
        concern does not apply and the Python side MAY own a logfile_read copy."""
        import pexpect.fdpexpect
        child = pexpect.fdpexpect.fdspawn(
            fd, timeout=timeout,
            encoding=SPAWN_ENCODING, codec_errors=SPAWN_CODEC_ERRORS)
        child.delaybeforesend = DELAYBEFORESEND
        if logfile is not None:
            child.logfile_read = logfile
        return cls(child, timeout, role_wrapper, log)

    @property
    def child(self):
        """The underlying pexpect child. Tear the session down with self.close(), NOT
        child.close(force=True): force= is valid only on a process-backed pexpect.spawn,
        not on the fd-backed fdspawn a from_fd() session wraps."""
        return self._child

    def close(self):
        """Tear down the console child, whichever backend it is. A process-backed spawn
        (from_argv: qemu) takes close(force=True) to SIGKILL+reap the child; an fd-backed
        fdspawn (from_fd: a UART socket / virsh ttyconsole PTY) has NO child process and its
        close() takes no force kwarg -- passing one raises TypeError. Dispatch on the type so
        both teardown paths are clean."""
        import pexpect.fdpexpect
        if isinstance(self._child, pexpect.fdpexpect.fdspawn):
            self._child.close()
        else:
            self._child.close(force=True)

    @property
    def transcript(self):
        """Everything read so far and not yet consumed by a sentinel match -- for a
        caller's no-root-shell / failure diagnostic."""
        return self._accum[0]

    def read_until(self, needle, timeout, regex=False):
        """Read until 'needle' appears in the accumulated output, or the phase timeout or
        the overall deadline, whichever is first. Returns the re.Match (regex) / True
        (substring) / None on timeout|EOF."""
        import pexpect
        deadline = min(self._clock() + timeout, self._overall_deadline)
        pattern = re.compile(needle) if regex else None
        while self._clock() < deadline:
            try:
                self._accum[0] += self._child.read_nonblocking(size=4096, timeout=1)
            except pexpect.TIMEOUT:
                ## Expected on every quiet second: this is a poll loop, and the 1s read
                ## timeout is how it yields. The real deadline is the while condition.
                pass
            except pexpect.EOF:
                return None
            if regex:
                assert pattern is not None
                match = pattern.search(self._accum[0])
                if match:
                    return match
            elif needle in self._accum[0]:
                return True
        return None

    def send_line(self, line):
        ## Submit with CR, never LF. An interactive grml-zsh login shell's zle runs the tty
        ## in raw mode and binds accept-line to CR (^M) only -- a bare LF (^J, pexpect
        ## sendline's terminator) leaves the typed line unexecuted and zle just beeps. CR is
        ## accepted by EVERY shell this drives (bash readline, zsh zle) and by the
        ## getty/login cooked-mode line discipline, so it is the one safe default. Route all
        ## line submission through here; do not call pexpect sendline (LF) directly.
        self._child.send(line + "\r")

    def _probe_shell_ready(self, rounds, probe_timeout, fail_re=None):
        """Send the split-token printf until the shell echoes the JOINED token -- only
        a live shell's real OUTPUT matches, never the command echo. If fail_re is given
        and appears in the accumulated output, bail early: a rejected login re-prompts
        and never produces the token, so without this a bad login would burn every
        round. Returns bool."""
        token = "DMRDY%d" % self._pid
        needle = "DM<>%s<>" % token
        compiled_fail = re.compile(fail_re) if fail_re is not None else None
        for _ in range(rounds):
            if self._clock() >= self._overall_deadline:
                break
            self.send_line("printf 'DM<>%%s<>\\n' %s" % token)
            if self.read_until(needle, probe_timeout):
                return True
            if compiled_fail is not None and compiled_fail.search(self._accum[0]):
                return False
        return False

    def establish_root_shell(self, rounds=60, probe_timeout=10):
        """Wait for the login-free root shell (the --test-console path). systemd's
        debug-shell binds it to the console mid-boot; probe with a split-token printf
        (only the shell's real OUTPUT of the joined token matches, not the command echo)
        until it answers. Returns bool; on False the caller logs its diagnostic against
        .transcript."""
        return self._probe_shell_ready(rounds, probe_timeout)

    def login(self, account, password="", login_timeout=None, rounds=60,
              probe_timeout=10):
        """Log in at a getty LOGIN prompt as <account> -- the REAL-domain path. A
        libvirt-dist Kicksecure/Whonix domain boots to a getty login prompt, unlike the
        --test-console login-free root shell establish_root_shell drives.

        The serial console is a PERSISTENT channel: closing the host-side PTY does NOT log
        the guest out, so a PRIOR invocation (e.g. a readiness probe) leaves a logged-in
        shell with no fresh 'login:' prompt -- unlike a stateless guest-agent exec. login()
        drives the console to the SAME known state either way: a fresh getty credential
        login. If no 'login:' appears it logs any leftover shell out ('exit' -> serial-getty
        respawns a prompt), then logs in. Every success is thus a credential-authenticated
        shell whose identity the GETTY enforces (block-unsafe-logins rejects an account not
        matching the boot role) -- never a reused shell of unverified role or inherited env.

        Waits for 'login:' (the domain may still be booting), sends <account>, answers an
        optional 'Password:' with <password>, then confirms an interactive shell. An
        empty password is the pam_unix nullok channel: security-misc block-unsafe-logins
        safe-lists the 'login' PAM service, so an empty-password login as the BOOT-ROLE
        account is permitted. <account> MUST match the domain's boot role (user session
        rejects sysmaint and vice versa), exactly as vbox-exec-local's --role must.

        Returns True on a ready shell, False on a rejected login, a dead console, or a getty
        that never respawns; on False the caller logs .transcript.
        """
        if login_timeout is None:
            login_timeout = self._timeout
        ## A leading '-' would be read as a getty/login option -> fail closed.
        if account.startswith("-"):
            raise ValueError(
                "refusing account %r: a leading '-' is unsafe at a login prompt"
                % account)
        ## Nudge a getty that printed its prompt before we attached, then wait for 'login:'.
        ## RESERVE budget for the leftover-shell recovery below, so the getty wait cannot
        ## consume the whole overall deadline: a caller's --timeout maps login_timeout == the
        ## session timeout, and without a reserve the recovery probe gets zero budget and a
        ## perfectly usable shell reads as a login failure. CAP the reserve at a third of the
        ## remaining budget so a SMALL finite timeout still spends most of it on the getty wait
        ## -- a fixed reserve larger than the budget would collapse that wait to the floor and
        ## send a still-booting getty (no leftover shell) into recovery, where the probe would
        ## type into the late-arriving login prompt.
        self.send_line("")
        remaining = self._overall_deadline - self._clock()
        reserve = min(_SHELL_RECOVERY_RESERVE_S, remaining / 3.0)
        getty_wait = min(login_timeout, max(1.0, remaining - reserve))
        if self.read_until(r"[Ll]ogin:", getty_wait, regex=True) is None:
            ## No fresh 'login:' within the getty wait. The console is NOT at a prompt (just
            ## verified -- no 'login:' in the buffer), so it is either a leftover logged-in shell
            ## from a prior invocation or a domain still BOOTING whose getty 'login:' is merely
            ## late. ONE fail-fast token probe tells them apart: a live shell answers at once; a
            ## still-booting console drops the probe (no process yet) and a dead one never answers.
            ## A single round is deliberate -- a second round could type its printf into a 'login:'
            ## that appeared between rounds and corrupt it (see _SHELL_DETECT_ROUNDS). If it IS a
            ## leftover shell, LOG IT OUT so serial-getty respawns 'login:' (the getty re-enforces
            ## the boot role, so the recovered session is never a reused shell of unverified
            ## identity). THEN wait out the REMAINING budget for 'login:': a late-booting prompt is
            ## caught here instead of being mistaken for a dead console -- the false-negative that
            ## read a usable login as SETUP. Fail closed only if no prompt ever arrives.
            if self._probe_shell_ready(_SHELL_DETECT_ROUNDS, _SHELL_DETECT_PROBE_S):
                self.send_line("exit")
                self._accum[0] = ""
            remaining = self._overall_deadline - self._clock()
            if self.read_until(r"[Ll]ogin:", remaining, regex=True) is None:
                return False
        ## Prompt reached: drop the boot noise so the credential phase starts clean.
        self._accum[0] = ""
        self.send_line(account)
        ## Next is a Password: prompt, an immediate rejection, or (nullok with no prompt)
        ## straight to the shell. 'Login incorrect' is login(1)'s rejection wording; the
        ## '[Ll]ogin:' re-prompt alone is NOT matched here because a successful login's
        ## 'Last login:' MOTD line contains it.
        match = self.read_until(
            r"([Pp]assword:)|(Login incorrect)", probe_timeout, regex=True)
        if match is not None and match.group(2):
            return False
        if match is not None and match.group(1):
            self._accum[0] = self._accum[0][match.end():]
            self.send_line(password)
        ## Confirm a live shell (also consumes the MOTD/prompt noise). A wrong credential
        ## re-prints 'Login incorrect' -> bail without burning all the rounds.
        return self._probe_shell_ready(
            rounds, probe_timeout, fail_re=r"Login incorrect")

    def wait_system_running(self, timeout=None):
        """Boot barrier: block until the system finishes coming up so checks see a
        complete environment. is-system-running --wait blocks until running/degraded; its
        status is not a verdict, just the barrier."""
        if timeout is None:
            timeout = self._timeout
        token = "DMBOOT%d" % self._pid
        self.send_line(
            "systemctl is-system-running --wait >/dev/null 2>&1; printf '%s\\n'" % token)
        self.read_until(token, timeout)

    def disable_echo(self):
        """Turn OFF the guest tty echo so exec_line output is not polluted by the echoed
        command (a getty login lands in a cooked-mode shell that echoes its input). Resync via
        the split-token probe, then drop the accumulated echo/probe noise so the next exec_line
        reads real output only. Best-effort: an in-guest stty failure is swallowed; a dead shell
        surfaces as the probe returning False. Callers that need clean stdout (kvm-exec-local)
        invoke this once after login; the boot-test lane does not."""
        self.send_line("stty -echo 2>/dev/null")
        ok = self._probe_shell_ready(_SHELL_DETECT_ROUNDS, _SHELL_DETECT_PROBE_S)
        self._accum[0] = ""
        return ok

    def exec_line(self, payload, timeout=None):
        """Run a pre-built shell line and return (rc, output). rc is the authoritative
        exit code; output is the text emitted before the sentinel. Returns (None, "") on
        timeout / guest death.

        The payload runs in a SUBSHELL so a command ending in 'exit N' exits the subshell,
        not this debug-shell -- otherwise the shell dies before the sentinel printf runs
        and the read stalls to the timeout. The '$?' the printf reports is the subshell's
        exit code. The echoed command carries a literal '%s'/'$?', so only the real
        OUTPUT (digits) matches the sentinel regex, never the command echo.
        """
        if timeout is None:
            timeout = self._timeout
        sentinel = "DMRC%d" % self._pid
        rc_re = r"%s:(-?\d+):%s" % (sentinel, sentinel)
        self.send_line(
            "( %s ); printf '%s:%%s:%s\\n' \"$?\"" % (payload, sentinel, sentinel))
        match = self.read_until(rc_re, timeout, regex=True)
        if match is None:
            return None, ""
        rc = int(match.group(1))
        ## Output is everything before the sentinel; then drop consumed output THROUGH the
        ## sentinel so the next command's sentinel is unambiguous (two different offsets:
        ## output ends at match.start(), consumption advances past match.end()).
        output = self._accum[0][:match.start()]
        self._accum[0] = self._accum[0][match.end():]
        return rc, output

    def run(self, command, timeout=None, role=None):
        """Run a command as root (role=None) or as <role> via the injected role wrapper,
        returning (rc, output). Convenience for callers that want role switching without
        building the su-/runuser payload themselves (kvm-exec-local)."""
        payload = self._role_wrapper(role, command) if role else command
        return self.exec_line(payload, timeout)
