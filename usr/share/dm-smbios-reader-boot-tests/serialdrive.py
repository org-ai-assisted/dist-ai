#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Backend-neutral serial-console drive for a login-free ROOT shell guest.

Shared by dm-smbios-reader-image-test (qemu/vbox boot-and-check) and kvm-exec-local
(virsh ttyconsole), so the proven pexpect machinery lives in ONE place:
- match on our OWN accumulated buffer (read_nonblocking, not pexpect.expect, which is
  unreliable on a noisy console),
- read each command's AUTHORITATIVE exit code from a unique per-command sentinel, bracketing
  its stdout so the shell's command echo (incl. zsh zle, which `stty -echo` cannot silence) is
  excluded,
- pace input past the guest line editor, decode leniently (the console emits non-UTF-8
  framing noise and read_nonblocking chops multi-byte chars at the byte boundary).

No qemu/vbox/virsh specifics leak in: the CALLER builds the pexpect child (spawn for a
process, fdspawn for a socket/PTY) and owns the logfile decision. A caller needing a
non-root role logs in AS that account at the getty; this module only drives the shell.
"""

import errno
import os
import re
import secrets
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
## send_line's chunk size AND its single-write threshold (see send_line): a line this size or
## smaller is written in one send (cannot fill the pty buffer, so cannot deadlock); a larger one
## is written in chunks of this size with the echo drained between them. Small (< a typical pty
## buffer / PIPE_BUF) so one chunk never wedges once the echo is drained, yet large enough that
## every small control line is a single write. The exact value is not load-bearing.
_SEND_CHUNK = 256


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

## establish_root_shell: if the console has produced ZERO bytes by the first-output window,
## bail. A release/production image ships the SMBIOS reader DISABLED (01_smbios-reader exits
## unless GRUB_ENABLE_DM_SMBIOS_READER=true), so no console=ttyS0 is injected and the serial
## line stays silent forever -- probing to the full --timeout only hangs then resets.
## The DEFAULT window is DERIVED from the probe budget (rounds * probe_timeout), so it can
## never be MORE aggressive than the pre-fast-fail behaviour: a slow-but-healthy TCG boot that
## only speaks after a few minutes (no earlycon on the --test-console cmdline) is never
## false-FAILed, while a genuinely-silent disabled-reader image still fails at that budget.
## A VALID DM_SMBIOS_READER_FIRST_OUTPUT_S override (0 < x < inf) wins and MAY be smaller, so
## CI can opt into an aggressive fast-fail where the first-byte timing is known.

## Read-side vs send-side transport-gone are DIFFERENT, because pexpect's read path has already
## transformed the genuine console-death signals before our handler sees them:
##  - READ: SpawnBase.read_nonblocking converts an os.read EIO (closed pty master) AND a clean
##    FIN (os.read == b"") into pexpect.EOF, and runs the logfile_read write only AFTER the
##    read. So an OSError reaching read_until's `except OSError` is EITHER a raw socket reset
##    (ECONNRESET/ECONNABORTED) or a closed fd (EBADF/ENXIO) from os.read, OR -- for EIO/EPIPE
##    -- the logfile_read write failing, i.e. a HOST I/O error that must propagate (like ENOSPC).
##    read(2) never returns EPIPE, so EPIPE here is ALWAYS the logfile. Hence the read set
##    EXCLUDES EIO/EPIPE and the broad ConnectionError isinstance is NOT used on read (a logfile
##    BrokenPipeError is a ConnectionError and must propagate; ConnectionResetError still carries
##    errno ECONNRESET and is still caught).
##  - SEND: writing to a dead pty master raises EIO and to a reset socket raises EPIPE/ECONNRESET,
##    so the send set is the broad one (incl. EIO/EPIPE) -- those ARE the transport dying there.
_CONNECTION_GONE_ERRNOS = frozenset(
    (errno.ECONNRESET, errno.EPIPE, errno.EIO, errno.ENXIO, errno.EBADF, errno.ECONNABORTED))
_READ_CONNECTION_GONE_ERRNOS = frozenset(
    (errno.ECONNRESET, errno.ECONNABORTED, errno.ENXIO, errno.EBADF))


def _connection_gone(exc):
    """SEND-side transport-gone. ConnectionError covers socket reset/broken pipe/abort; the
    errno set covers a closed pty master (EIO) and a reset socket (EPIPE). A plain host I/O
    error returns False so it propagates rather than being misreported as a dead console."""
    return isinstance(exc, ConnectionError) or (
        isinstance(exc, OSError) and exc.errno in _CONNECTION_GONE_ERRNOS)


def _read_connection_gone(exc):
    """READ-side transport-gone. Only a raw os.read socket reset/abort or a closed fd reaches
    read_until's OSError handler as a genuine console death -- a closed pty master (EIO) and a
    clean FIN both became pexpect.EOF upstream. A reset/abort is matched by TYPE (not just errno)
    because the OSError-errno form and the ConnectionError form both occur. EIO/EPIPE here come
    from the logfile_read write (a HOST error) and must propagate: EPIPE arrives as BrokenPipeError
    -- a ConnectionError SIBLING of reset/abort, NOT a subclass -- so matching reset/abort by type
    does not accidentally swallow it, and EIO (a plain OSError) is absent from the errno set."""
    return isinstance(exc, (ConnectionResetError, ConnectionAbortedError)) or (
        isinstance(exc, OSError) and exc.errno in _READ_CONNECTION_GONE_ERRNOS)


class SerialSession:
    """Drive a login-free ROOT serial shell already bound to the console.

    The caller passes an ALREADY-CONSTRUCTED pexpect child (so no backend knowledge
    enters here) or uses from_argv/from_fd, which centralize the shared option tuple.
    One overall deadline bounds the WHOLE conversation (set at construction), so a short
    timeout cannot still run minutes through the probe plus a full per-command wait each.
    """

    ## Every sentinel (readiness / boot barrier / exec markers) is tagged with a per-use RANDOM
    ## nonce, so a stale reply or marker lingering on the PERSISTENT console can never be
    ## re-matched -- across probes, commands, SESSIONS, separate processes (even a reused PID),
    ## forks and threads alike. secrets (os.urandom) is used, not the random module, precisely
    ## because it is fork-safe: random's state is inherited across os.fork() and would mint
    ## identical nonces in parent and child.
    @staticmethod
    def _nonce():
        """A fresh 64-bit random tag (decimal digits) for a sentinel token. Collision is
        negligible and the all-digit form matches the test fakes' DMRDY/DMBOOT/DMSTART greps."""
        return secrets.randbits(64)

    def __init__(self, child, timeout, log=None, clock=time.time):
        self._child = child
        self._timeout = timeout
        self._log = log if log is not None else (lambda _message: None)
        self._accum = [""]
        ## All deadline/interval math reads self._clock (default: the real wall
        ## clock). A test injects a virtual clock so the timing is deterministic
        ## regardless of host load -- the budget math must not depend on real
        ## elapsed wall time, or a scheduling stall starves the recovery reserve.
        self._clock = clock
        self._overall_deadline = self._clock() + timeout
        ## Set once the transport is gone (a connection-gone read/send error). The probe loop
        ## and send_line consult it so no further bytes are sent to a dead socket -- which would
        ## raise BrokenPipeError and escape before the caller's diagnostic could run.
        self._dead = False
        ## exec_line's printf fills a ':%s:' field with this incrementing digit while the ECHOED
        ## command line shows the literal '%s' -- so the marker regex (which wants digits there)
        ## matches ONLY the executed output, never the echo. Uniqueness across commands is the
        ## random tag's job (see _nonce); this is purely the echo-defeat digit.
        self._exec_seq = 0

    @classmethod
    def from_argv(cls, argv, timeout, log=None):
        """Spawn a process (qemu, etc.) and drive its stdio. The caller owns any logfile
        on the spawned process (a chardef logfile= for a lossless copy); do NOT also set
        a pexpect logfile_read here -- two writers would race."""
        import pexpect
        child = pexpect.spawn(
            argv[0], argv[1:], timeout=timeout,
            encoding=SPAWN_ENCODING, codec_errors=SPAWN_CODEC_ERRORS)
        child.delaybeforesend = DELAYBEFORESEND
        return cls(child, timeout, log=log)

    @classmethod
    def from_fd(cls, fd, timeout, logfile=None, log=None):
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
        return cls(child, timeout, log=log)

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

    def read_until(self, needle, timeout, regex=False, silent_deadline=None):
        """Read until 'needle' appears in the accumulated output, or the phase timeout or
        the overall deadline, whichever is first. Returns the re.Match (regex) / True
        (substring) / None on timeout|EOF.

        The accumulated buffer is searched at the TOP of each iteration, BEFORE reading, so:
         - a result already buffered by an earlier read (the sentinel block arrived in one
           chunk, then the transport reset) is still matched, not thrown away on the next
           read's EOF/reset;
         - a transport already known dead (a prior send/read set self._dead) returns at once
           instead of blocking the whole timeout on a line nothing will ever be sent to.
        End-of-stream (pexpect.EOF, or a read-side connection-gone OSError) sets self._dead
        and falls through to one final buffer search, so a dead console both yields any
        buffered match and stops every caller from probing/sending to it again.

        silent_deadline (optional): give up early while the buffer holds NO meaningful
        (non-whitespace) output past this wall-clock time -- the first-output window, honoured
        on the poll cadence rather than only after the full phase timeout. It is LIFTED the
        instant any non-whitespace byte lands, so a boot that speaks late still gets its full
        phase budget to answer (the window bounds SILENCE, not a round that received output)."""
        import pexpect
        deadline = min(self._clock() + timeout, self._overall_deadline)
        ## A NON-FINITE deadline must NOT disable the loop and spin forever: every comparison with
        ## NaN is False, and `now >= +inf` is never True, so neither would ever let the loop exit.
        ## This covers a NaN/inf phase timeout AND a NaN/inf overall deadline that min() keeps (min
        ## discards a NaN second arg and keeps +inf only when both are +inf). Treat non-finite as
        ## already expired -- fail closed, a non-finite timeout is a caller error. `x < inf` is
        ## False for NaN and +inf, True for every finite x (no math import needed).
        if not deadline < float("inf"):
            deadline = self._clock()
        pattern = re.compile(needle) if regex else None
        while True:
            if regex:
                assert pattern is not None
                match = pattern.search(self._accum[0])
                if match:
                    return match
            elif needle in self._accum[0]:
                return True
            if self._dead or self._clock() >= deadline:
                return None
            try:
                self._accum[0] += self._child.read_nonblocking(size=4096, timeout=1)
            except pexpect.TIMEOUT:
                ## Expected on every quiet second: this is a poll loop, and the 1s read
                ## timeout is how it yields. The real deadline is the while condition.
                pass
            except pexpect.EOF:
                ## A cleanly-closed transport (os.read FIN, or a closed pty master whose EIO
                ## pexpect turned into EOF) -- mark dead so no caller sends to it again, then
                ## loop once more to search what was already buffered before the close.
                self._dead = True
            except OSError as exc:
                ## A raw socket reset / closed fd from os.read is a dead console: mark dead and
                ## search the buffer. An UNRELATED host I/O error (ENOSPC, or an EIO/EPIPE from
                ## the serial-log write that read_nonblocking performs) is NOT the console dying
                ## -- let it propagate rather than misreport a live console as silent.
                if _read_connection_gone(exc):
                    self._dead = True
                else:
                    raise
            ## First-output window checked AFTER the read: a read drains any bytes that arrived
            ## while send_line's DELAYBEFORESEND sleep held the fd (or before this call), so a
            ## console that just spoke is not declared silent without first draining it. Still no
            ## meaningful (non-whitespace) output past the window -> give up now, don't wait the
            ## full phase timeout. Lifted the instant any non-whitespace byte lands.
            if (silent_deadline is not None and self._clock() >= silent_deadline
                    and not self._accum[0].strip()):
                return None

    def send_line(self, line):
        ## Submit with CR, never LF. An interactive grml-zsh login shell's zle runs the tty
        ## in raw mode and binds accept-line to CR (^M) only -- a bare LF (^J, pexpect
        ## sendline's terminator) leaves the typed line unexecuted and zle just beeps. CR is
        ## accepted by EVERY shell this drives (bash readline, zsh zle) and by the
        ## getty/login cooked-mode line discipline, so it is the one safe default. Route all
        ## line submission through here; do not call pexpect sendline (LF) directly.
        ##
        ## A LARGE line is written in CHUNKS with the echo DRAINED between them -- otherwise it
        ## DEADLOCKS: the guest echoes every typed byte into the pty's output queue (our unread
        ## READ side); once that queue fills (a few KiB) the guest's echo-write BLOCKS, it stops
        ## reading our input, the input queue fills, and our own write BLOCKS too -- both
        ## directions wedged, and NO read timeout covers a blocking write, so it hangs forever. A
        ## base64 exec payload inflates ~33%, routinely pushing a real line past that buffer.
        ## Draining between small chunks keeps the output queue from filling so neither side
        ## blocks; the overall deadline bounds it, failing closed instead of hanging.
        ##
        ## A line that fits in ONE chunk cannot fill the pty buffer, so it is written in a single
        ## send with NO drain -- identical to the pre-fix behaviour. This is deliberate, not just
        ## an optimisation: the only caller that sends a large line is exec_line (which reads its
        ## result back from the accumulator, so draining into it is harmless), whereas the small
        ## control lines (login/probe/exit/credential) are followed by caller read-sequencing
        ## (login's `send_line("exit"); self._accum[0] = ""` then wait for a fresh 'login:') that
        ## an early drain would disturb. Small = unchanged; large = flow-controlled.
        if self._dead:
            ## Transport already gone -- do not write to a reset socket (BrokenPipeError).
            return
        data = line + "\r"
        if len(data) <= _SEND_CHUNK:
            self._send(data)
            return
        ## The chunked path advances `sent` (a character index into `data`) by the count pexpect's
        ## send returns, which is a BYTE count -- correct only while one char is one byte. The sole
        ## caller that sends a line this large is exec_line, whose payload is base64 + ASCII shell,
        ## so the invariant holds; enforce it loudly rather than rely on it, so a future multi-byte
        ## caller RAISES here instead of silently dropping its tail when byte count > char advance.
        if not data.isascii():
            raise ValueError(
                "send_line: a chunked (> %d char) line must be ASCII; got non-ASCII input"
                % _SEND_CHUNK)
        sent = 0
        while sent < len(data):
            if self._clock() >= self._overall_deadline:
                ## A guest that never drains our input is effectively dead: fail closed
                ## (read_until then short-circuits on _dead) rather than block the write.
                self._dead = True
                return
            chunk = data[sent:sent + _SEND_CHUNK]
            written = self._send(chunk)
            if self._dead:
                return
            ## Advance by what the child ACCEPTED. pexpect's send is a single os.write that can
            ## return a SHORT count when the pty input buffer has room for only part of the chunk;
            ## the unaccepted tail is RETRANSMITTED next iteration, never skipped (a dropped byte
            ## corrupts the typed command). A fake returns None = whole chunk accepted. This
            ## transport carries only ASCII (base64 + shell), so the byte count pexpect returns is
            ## also the character advance into `data`; a multi-byte line never reaches send_line.
            sent += len(chunk) if written is None else written
            ## Drain OUTSIDE _send's send-side handler: _drain_echo is a READ and owns the
            ## read-side transport classification, under which a host logfile EIO/EPIPE must
            ## PROPAGATE -- it must not be re-caught and reclassified as a dead console by the
            ## send-side _connection_gone (which treats EIO/EPIPE AS death).
            self._drain_echo()
            if self._dead:
                ## _drain_echo saw EOF / a read-side reset -- stop writing to a dead transport.
                return

    def _send(self, text):
        ## One raw send with SEND-side transport-gone handling: a write to a just-reset socket
        ## raises BrokenPipeError/ConnectionResetError (or EIO/EPIPE on a dead pty master) -- mark
        ## dead and swallow so the probe loop stops and the caller's diagnostic runs; an unrelated
        ## OSError propagates. (Read-side errors are classified separately in _drain_echo.)
        ## Returns the count the child accepted (None from a stub that does not report one, 0 when
        ## the transport is now dead) so send_line can retransmit a short write's tail.
        try:
            return self._child.send(text)
        except OSError as exc:
            if _connection_gone(exc):
                self._dead = True
                return 0
            raise

    def _drain_echo(self):
        ## Drain whatever the guest has echoed so far into the accumulator, non-blocking, so the
        ## console's output queue never fills and backpressures our write into a deadlock (see
        ## send_line). Draining into _accum is safe: exec_line/login tolerate the command echo in
        ## the buffer (their digit-field sentinel regexes never match the literal-'%s' echo), and
        ## read_until searches _accum before reading. EOF or a read-side connection-gone error
        ## marks the session dead (as read_until does); an unrelated host I/O error propagates.
        import pexpect
        while True:
            try:
                chunk = self._child.read_nonblocking(size=4096, timeout=0)
            except pexpect.TIMEOUT:
                return
            except pexpect.EOF:
                self._dead = True
                return
            except OSError as exc:
                if _read_connection_gone(exc):
                    self._dead = True
                    return
                raise
            if not chunk:
                return
            self._accum[0] += chunk

    def _probe_shell_ready(self, rounds, probe_timeout, fail_re=None,
                           empty_output_deadline=None):
        """Send the split-token printf until the shell echoes the JOINED token -- only
        a live shell's real OUTPUT matches, never the command echo. If fail_re is given
        and appears in the accumulated output, bail early: a rejected login re-prompts
        and never produces the token, so without this a bad login would burn every
        round. If empty_output_deadline is set and the console has produced NO MEANINGFUL
        (non-whitespace) output by then, bail: a guest emitting nothing (or only CR/LF framing
        noise) on ttyS0 (SMBIOS reader disabled, no console=ttyS0) will never answer, so probing
        to the full deadline only hangs. Returns bool."""
        ## Random per-probe token: the persistent console can hold a prior probe's reply (in the
        ## accumulator or still unread on the wire), so a reused token would let read_until's buffer
        ## search re-match a STALE reply and report a dead/absent shell as ready. A fresh random
        ## nonce means no probe -- this call's, another session's, or another process's on the same
        ## transport -- ever matches an earlier reply.
        token = "DMRDY%d" % self._nonce()
        needle = "DM<>%s<>" % token
        compiled_fail = re.compile(fail_re) if fail_re is not None else None
        for _ in range(rounds):
            if self._dead or self._clock() >= self._overall_deadline:
                ## Transport gone (detected by a prior send/read) -- stop; do not send again.
                break
            ## Zero MEANINGFUL bytes on the console past the first-output window: a disabled-reader
            ## image (no console=ttyS0) or one emitting only CR/LF framing noise. Bail FAST and let
            ## the caller's diagnostic explain, rather than probing to the full deadline (then
            ## resetting). `.strip()` matches no_root_shell_diagnostic's `not transcript.strip()` so
            ## the fast-fail and the diagnostic share one definition of "no meaningful output".
            if (empty_output_deadline is not None and not self._accum[0].strip()
                    and self._clock() >= empty_output_deadline):
                return False
            self.send_line("printf 'DM<>%%s<>\\n' %s" % token)
            ## Pass the window to read_until so it bails as soon as the console is STILL silent
            ## past it (a small DM_SMBIOS_READER_FIRST_OUTPUT_S is honoured promptly, not after a
            ## whole probe_timeout) -- WITHOUT truncating a round that already received output: any
            ## non-whitespace byte lifts the window and the probe gets its full probe_timeout.
            if self.read_until(needle, probe_timeout, silent_deadline=empty_output_deadline):
                return True
            if compiled_fail is not None and compiled_fail.search(self._accum[0]):
                return False
        return False

    def establish_root_shell(self, rounds=60, probe_timeout=10,
                             first_output_timeout=None):
        """Wait for the login-free root shell (the --test-console path). systemd's
        debug-shell binds it to the console mid-boot; probe with a split-token printf
        (only the shell's real OUTPUT of the joined token matches, not the command echo)
        until it answers. Returns bool; on False the caller logs its diagnostic against
        .transcript.

        FAST-FAIL a SILENT console first: a release/production image ships the SMBIOS reader
        DISABLED, so no console=ttyS0 is injected and ZERO bytes ever reach the serial socket.
        Bail in the bounded first-output window (any accumulated MEANINGFUL (non-whitespace) byte
        -- boot noise or the probe echo -- cancels it) instead of probing to the full deadline
        then resetting.

        The DEFAULT window is the probe budget (rounds * probe_timeout) -- the same budget the
        probe loop would otherwise spend -- so the fast-fail is NEVER more aggressive than the
        pre-fast-fail behaviour: a slow-but-healthy TCG boot whose first serial byte is minutes
        out (the --test-console cmdline carries no earlycon/earlyprintk) is not false-FAILed.
        A VALID DM_SMBIOS_READER_FIRST_OUTPUT_S override (0 < x < inf) wins and may be smaller,
        for CI where the first-byte timing is known. The accumulator is NOT cleared here (that
        would destroy a prior phase's transcript the failure diagnostic needs); a stale readiness
        reply cannot be re-matched because each probe uses a fresh random token."""
        default_window = rounds * probe_timeout
        if first_output_timeout is None:
            ## Default to the probe budget; a valid env override wins. Degrade gracefully on a
            ## malformed/empty override (e.g. an exported-but-empty DM_SMBIOS_READER_FIRST_OUTPUT_S)
            ## rather than crash with a ValueError -- the opaque-traceback class this fast-fail
            ## removes.
            raw = os.environ.get("DM_SMBIOS_READER_FIRST_OUTPUT_S", "")
            try:
                first_output_timeout = float(raw) if raw else default_window
            except ValueError:
                first_output_timeout = default_window
        ## Validate the window from EITHER source (arg or env) uniformly -> reject nan/inf/<=0 to
        ## the derived default: a caller's 0 would otherwise bail before any probe is sent; nan
        ## fails EVERY comparison, so the window would never trip and a silent console would probe
        ## to the full --timeout; inf never trips. `0 < x < inf` is False for nan (no math import).
        if not 0 < first_output_timeout < float("inf"):
            first_output_timeout = default_window
        return self._probe_shell_ready(
            rounds, probe_timeout,
            empty_output_deadline=self._clock() + first_output_timeout)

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
        token = "DMBOOT%d" % self._nonce()
        self.send_line(
            "systemctl is-system-running --wait >/dev/null 2>&1; printf '%s\\n'" % token)
        self.read_until(token, timeout)

    def exec_line(self, payload, timeout=None):
        """Run a pre-built shell line and return (rc, output). rc is the authoritative exit
        code; output is ONLY the payload's stdout. Returns (None, "") on timeout / guest death.

        The output is BRACKETED between a START marker and the rc marker, both emitted by printf
        AROUND the payload, so whatever the shell echoed of the typed command (a cooked-mode tty,
        or the grml-zsh zle line editor that `stty -echo` does NOT silence) falls BEFORE the START
        marker and is excluded -- no reliance on turning echo off.

        The payload runs in a SUBSHELL so a command ending in 'exit N' exits the subshell, not
        this debug-shell -- otherwise the shell dies before the rc printf runs and the read stalls
        to the timeout. The '$?' the printf reports is the subshell's exit code.

        Every marker carries a ':%s:' field the printf fills with digits, while the ECHOED command
        shows the literal '%s' -- so a marker regex (digits) matches ONLY the executed output,
        never the echo. A random per-command tag makes both markers unique, so a marker left in
        the buffer by an earlier command (or another session/process on the console) cannot be
        re-matched.
        """
        if timeout is None:
            timeout = self._timeout
        self._exec_seq += 1
        tag = "%d" % self._nonce()
        start_re = r"DMSTART%s:\d+:\r?\n" % tag
        rc_re = r"DMRC%s:(-?\d+):DMRC%s" % (tag, tag)
        self.send_line(
            "printf 'DMSTART%s:%%s:\\n' %d; ( %s ); printf 'DMRC%s:%%s:DMRC%s\\n' \"$?\""
            % (tag, self._exec_seq, payload, tag, tag))
        start = self.read_until(start_re, timeout, regex=True)
        if start is None:
            return None, ""
        ## Drop the echo + START marker; the payload's stdout begins right after it.
        self._accum[0] = self._accum[0][start.end():]
        match = self.read_until(rc_re, timeout, regex=True)
        if match is None:
            return None, ""
        rc = int(match.group(1))
        ## Output is the payload stdout between the two markers; advance past the rc marker so the
        ## next command's markers are unambiguous.
        output = self._accum[0][:match.start()]
        self._accum[0] = self._accum[0][match.end():]
        return rc, output
