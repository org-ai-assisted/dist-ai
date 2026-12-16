#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
In-process tests for the privleap client tools, leapctl and leaprun.

Both tools are pure protocol clients: they parse a command line, open one
socket, exchange messages, print something and pick an exit code. That makes
them testable in process against a scripted stand-in for privleapd, with no
root, no live daemon and no subprocess.

What is being checked is the part a user or a script actually depends on: that
every server reply the protocol allows is understood and mapped to the right
exit code and output, and that a hostile or broken server cannot make a client
hang, crash, or exit zero on failure. An unrecognised reply must be a clean
error, never a traceback.
"""

import argparse
import io
import os
import pwd
import signal
import socket
import sys
import tempfile
import threading
import time
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from types import ModuleType
from typing import Any, Callable, Iterator

HERE: str = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# pylint: disable=wrong-import-position
from pl_testlib import (  # noqa: E402
    Results,
    current_username,
    import_privleap,
    import_privleap_module,
)


def _reply_once(value: Any) -> Callable[[Any], list[Any]]:
    """Bind one per-iteration reply value into a fresh callable (avoids
    the closure late-binding trap of reusing a loop variable directly)."""

    def _reply_for(_msg: Any) -> list[Any]:
        return [value]

    return _reply_for


def _reply_fixed(values: list[Any]) -> Callable[[Any], list[Any]]:
    """Bind one per-iteration reply list into a fresh callable (avoids
    the closure late-binding trap of reusing a loop variable directly)."""

    def _reply_for(_msg: Any) -> list[Any]:
        return values

    return _reply_for


# pylint: disable=too-many-instance-attributes
# Rationale:
#   too-many-instance-attributes: a stand-in server needs its socket, its
#     thread, its stop flag, its scripted behaviour and its record of what it
#     saw; none of them collapse into another.
class ScriptedServer:
    """
    A stand-in privleapd: listens on the sandboxed socket path, accepts one
    connection at a time, reads whatever the client sends, and replies with a
    scripted list of messages.

    Replies are built by a callable rather than fixed, so a test can react to
    what the client actually sent. Everything the server sees is recorded, so
    a test can assert on the request as well as the response.
    """

    def __init__(
        self, pl: ModuleType, socket_path: str, is_control: bool
    ) -> None:
        self.pl: ModuleType = pl
        self.socket_path: str = socket_path
        self.is_control: bool = is_control
        self.received: list[Any] = []
        self.reply_for: Callable[[Any], list[Any]] = lambda _msg: []
        self.read_request: bool = True
        self.read_trailing: bool = False
        ## Drain (and discard) whatever the client sends after the reply, then
        ## close. leaprun always announces stdin end with a trailing STDIN_END
        ## once it sees TRIGGER; the real daemon stays connected and ignores it
        ## for a non-stream action. A server that closed first would make
        ## leaprun's STDIN_END send fail and mask the real outcome.
        self.absorb_trailing: bool = False
        self.listener: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop: threading.Event = threading.Event()

    def __enter__(self) -> 'ScriptedServer':
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(self.socket_path)
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop.set()
        if self.thread is not None:
            self.thread.join(5)
        if self.listener is not None:
            self.listener.close()

    def _serve(self) -> None:
        assert self.listener is not None  # nosec B101 -- test harness invariant
        while not self.stop.is_set():
            try:
                conn, _addr = self.listener.accept()
            except (TimeoutError, OSError):
                continue
            try:
                self._handle(conn)
            except Exception:  # nosec B110 # pylint: disable=broad-exception-caught
                ## A client that hangs up mid-exchange is a case under test,
                ## not a failure of the stand-in server, so it is discarded
                ## deliberately rather than reported.
                pass
            finally:
                conn.close()

    def wait_for(self, name: str, timeout_s: float = 5.0) -> bool:
        """
        Wait until a message of the given type has been seen. The client exits
        as soon as it has sent, so a test that looked straight after the run
        would be racing the server thread's read rather than checking it.
        """

        deadline: float = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if any(msg.name == name for msg in list(self.received)):
                return True
            time.sleep(0.05)
        return False

    def _handle(self, conn: socket.socket) -> None:
        session: Any = self.pl.PrivleapSession(
            conn, is_control_session=self.is_control
        )
        request: Any = None
        if self.read_request:
            request = session.get_msg()
            self.received.append(request)
        try:
            for reply in self.reply_for(request):
                session.send_msg(reply)
        except Exception:  # nosec B110 # pylint: disable=broad-exception-caught
            ## The client may already have hung up. That does not change what
            ## it sent us, which is what the trailing drain below records.
            pass
        if self.read_trailing:
            ## Keep reading whatever the client sends after the reply, so a
            ## test can assert on a follow-up message such as TERMINATE. The
            ## server-side read gives up quickly on silence, so this ends as
            ## soon as the client stops talking.
            while True:
                try:
                    self.received.append(session.get_msg())
                except Exception:  # nosec B112 # pylint: disable=broad-exception-caught
                    break
        elif self.absorb_trailing:
            ## Read and discard the trailing STDIN_END (and any STDIN) the
            ## client sends, matching the daemon ignoring it, then fall through
            ## to close. Not recorded, so received stays the request alone.
            while True:
                try:
                    session.get_msg()
                except Exception:  # nosec B112 # pylint: disable=broad-exception-caught
                    break


class ClientSandbox:
    """
    Redirects privleap's socket paths into a temporary directory so a client
    under test talks to the scripted server instead of the real daemon.
    """

    def __init__(self, pl: ModuleType) -> None:
        self.pl: ModuleType = pl
        self.tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.saved: dict[str, Any] = {}

    def __enter__(self) -> 'ClientSandbox':
        self.tmpdir = tempfile.TemporaryDirectory(prefix='privleap-client-')
        common: Any = self.pl.PrivleapCommon
        self.saved = {
            'state_dir': common.state_dir,
            'control_path': common.control_path,
            'comm_dir': common.comm_dir,
        }
        common.state_dir = self.pl.Path(self.tmpdir.name, 'privleapd')
        common.control_path = self.pl.Path(common.state_dir, 'control')
        common.comm_dir = self.pl.Path(common.state_dir, 'comm')
        common.comm_dir.mkdir(parents=True)
        return self

    def __exit__(self, *_exc: Any) -> None:
        common: Any = self.pl.PrivleapCommon
        for key, value in self.saved.items():
            setattr(common, key, value)
        if self.tmpdir is not None:
            self.tmpdir.cleanup()
            self.tmpdir = None


# pylint: disable=too-few-public-methods
class ClientRun:
    """The observable result of running a client tool: what it printed and
    what exit code it chose."""

    def __init__(self, exit_code: int, stdout: str, stderr: str) -> None:
        self.exit_code: int = exit_code
        self.stdout: str = stdout
        self.stderr: str = stderr

    def __repr__(self) -> str:
        return (
            f"ClientRun(exit_code={self.exit_code}, "
            f"stdout={self.stdout!r}, stderr={self.stderr!r})"
        )


def _capture_stream() -> tuple[Any, io.BytesIO]:
    """
    A stand-in for sys.stdout or sys.stderr that captures both text writes and
    the binary writes leaprun uses to forward an action's output byte for
    byte. A plain StringIO has no .buffer, so it would not see that output at
    all -- which is exactly the output these tests exist to check.
    """

    raw: io.BytesIO = io.BytesIO()
    return (
        io.TextIOWrapper(raw, encoding='utf-8', write_through=True),
        raw,
    )


def run_client(
    module: ModuleType, argv: list[str], reset: Callable[[], None]
) -> ClientRun:
    """
    Run a client tool's main() in process with a given command line, capturing
    its output and exit code. Every client path ends in sys.exit(), so a
    return without SystemExit is itself a finding and is reported as an
    impossible exit code rather than being silently accepted.
    """

    reset()
    saved_argv: list[str] = sys.argv
    ## Distinct from any real exit code: a client that returns instead of
    ## exiting would otherwise be indistinguishable from one that failed
    ## properly, and every 'this must fail' check below would accept it.
    out_text, out_raw = _capture_stream()
    err_text, err_raw = _capture_stream()
    exit_code: int = -1
    try:
        sys.argv = argv
        with redirect_stdout(out_text), redirect_stderr(err_text):
            try:
                module.main()
            except SystemExit as exc:
                ## sys.exit('message') is a failure exit whose code is the
                ## string; int() would raise and lose the whole case.
                if exc.code is None:
                    exit_code = 0
                elif isinstance(exc.code, int):
                    exit_code = exc.code
                else:
                    exit_code = 1
        out_text.flush()
        err_text.flush()
        stdout: str = out_raw.getvalue().decode('utf-8', errors='replace')
        stderr: str = err_raw.getvalue().decode('utf-8', errors='replace')
    finally:
        sys.argv = saved_argv
        ## Detached so that dropping the wrapper cannot close the buffer that
        ## was just read out of.
        out_text.detach()
        err_text.detach()
    return ClientRun(exit_code, stdout, stderr)


# ---------------------------------------------------------------------------
# leapctl
# ---------------------------------------------------------------------------


def leapctl_cases(pl: ModuleType) -> list[tuple[Any, ...]]:
    """
    Every server reply leapctl's protocol allows, with the exit code and the
    output fragment the caller is entitled to rely on.
    """

    return [
        ('--create', pl.PrivleapControlServerOkMsg(), 0, 'created'),
        (
            '--create',
            pl.PrivleapControlServerExistsMsg(),
            0,
            'already exists',
        ),
        (
            '--create',
            pl.PrivleapControlServerExpectedDisallowedUserMsg(),
            0,
            'as expected',
        ),
        (
            '--create',
            pl.PrivleapControlServerControlErrorMsg(),
            1,
            'encountered an error',
        ),
        (
            '--create',
            pl.PrivleapControlServerDisallowedUserMsg(),
            3,
            'not permitted',
        ),
        ('--destroy', pl.PrivleapControlServerOkMsg(), 0, 'destroyed'),
        (
            '--destroy',
            pl.PrivleapControlServerNouserMsg(),
            0,
            'does not exist',
        ),
        (
            '--destroy',
            pl.PrivleapControlServerPersistentUserMsg(),
            0,
            'persistent',
        ),
        (
            '--destroy',
            pl.PrivleapControlServerControlErrorMsg(),
            1,
            'encountered an error',
        ),
        ('--reload', pl.PrivleapControlServerOkMsg(), 0, 'reload successful'),
        (
            '--reload',
            pl.PrivleapControlServerControlErrorMsg(),
            1,
            'failed to reload',
        ),
        ## A reply that is legal on the wire but wrong for the request must be
        ## a clean error, not a crash and not a success.
        ('--create', pl.PrivleapControlServerNouserMsg(), 1, 'unexpected'),
        ('--destroy', pl.PrivleapControlServerExistsMsg(), 1, 'unexpected'),
        (
            '--reload',
            pl.PrivleapControlServerExistsMsg(),
            1,
            'unexpected',
        ),
    ]


def test_leapctl_replies(
    results: Results, pl: ModuleType, leapctl: ModuleType
) -> None:
    """Each server reply maps to the documented exit code and message."""

    print('== leapctl maps every server reply to an exit code ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl, str(pl.PrivleapCommon.control_path), is_control=True
        ) as server:
            for action, reply, want_code, want_text in leapctl_cases(pl):
                server.reply_for = _reply_once(reply)
                argv: list[str] = ['leapctl', action]
                if action != '--reload':
                    argv.append(user)
                run: ClientRun = run_client(
                    leapctl, argv, _reset_leapctl(leapctl)
                )
                label: str = f"leapctl {action} + {reply.name}"
                results.expect_eq(
                    f"{label}: exit code", run.exit_code, want_code
                )
                results.check(
                    f"{label}: mentions {want_text!r}",
                    want_text in (run.stdout + run.stderr).lower()
                    or want_text in run.stdout + run.stderr,
                )


def test_leapctl_argument_handling(
    results: Results, pl: ModuleType, leapctl: ModuleType
) -> None:
    """
    A malformed command line must print usage and fail with the usage-error
    code (2 per exit-codes.md), never reach the daemon, and never exit zero.
    """

    print('== leapctl rejects malformed command lines ==')
    bad_argvs: list[list[str]] = [
        ['leapctl'],
        ['leapctl', '--create'],
        ['leapctl', '--destroy'],
        ['leapctl', '--create', 'someuser', 'extra'],
        ['leapctl', '--bogus', 'someuser'],
        ['leapctl', '--reload', 'someuser'],
    ]
    with ClientSandbox(pl):
        for argv in bad_argvs:
            run: ClientRun = run_client(
                leapctl, argv, _reset_leapctl(leapctl)
            )
            label: str = f"leapctl {' '.join(argv[1:]) or '(no arguments)'}"
            results.expect_eq(f"{label}: exit code", run.exit_code, 2)
            results.check(
                f"{label}: prints usage", 'leapctl <--create' in run.stdout
            )


def test_leapctl_unknown_account(
    results: Results, pl: ModuleType, leapctl: ModuleType
) -> None:
    """
    Creating a socket for an account that does not exist is an error, but
    destroying one is not: a deleted account's socket still has to be
    cleanable.
    """

    print('== leapctl handles an account that does not exist ==')
    missing: str = 'privleap-no-such-account'
    with ClientSandbox(pl):
        run: ClientRun = run_client(
            leapctl, ['leapctl', '--create', missing], _reset_leapctl(leapctl)
        )
        ## Exit 2 is leapctl@.service's RestartPreventExitStatus: a
        ## permanently-missing account must stop the unit's restart loop.
        results.expect_eq(
            'create for a missing account exits 2 to stop the restart loop',
            run.exit_code,
            2,
        )
        results.check(
            'create for a missing account says so',
            'does not exist' in run.stderr,
        )

        server: ScriptedServer
        with ScriptedServer(
            pl, str(pl.PrivleapCommon.control_path), is_control=True
        ) as server:
            server.reply_for = lambda _msg: [pl.PrivleapControlServerOkMsg()]
            run = run_client(
                leapctl,
                ['leapctl', '--destroy', missing],
                _reset_leapctl(leapctl),
            )
            results.expect_eq(
                'destroy for a missing account succeeds', run.exit_code, 0
            )
            results.check(
                'destroy for a missing account reached the daemon',
                len(server.received) == 1,
            )


def test_leapctl_server_failures(
    results: Results, pl: ModuleType, leapctl: ModuleType
) -> None:
    """
    A daemon that is absent, or that hangs up without answering, must produce
    a clean non-zero exit rather than a traceback or a hang.
    """

    print('== leapctl survives a missing or silent daemon ==')
    user: str = current_username()
    with ClientSandbox(pl):
        ## No control socket at all. wait_for_control_socket polls for five
        ## seconds before giving up, which is the documented behaviour.
        run: ClientRun = run_client(
            leapctl, ['leapctl', '--reload'], _reset_leapctl(leapctl)
        )
        results.expect_eq('a missing daemon fails cleanly', run.exit_code, 1)
        results.check(
            'a missing daemon is reported',
            'Could not connect' in run.stderr,
        )

        server: ScriptedServer
        with ScriptedServer(
            pl, str(pl.PrivleapCommon.control_path), is_control=True
        ) as server:
            ## Accept, read the request, then hang up without replying.
            server.reply_for = lambda _msg: []
            for action, argv_tail in (
                ('--create', [user]),
                ('--destroy', [user]),
                ('--reload', []),
            ):
                run = run_client(
                    leapctl,
                    ['leapctl', action] + argv_tail,
                    _reset_leapctl(leapctl),
                )
                results.expect_eq(
                    f"leapctl {action}: a silent daemon fails cleanly",
                    run.exit_code,
                    1,
                )
                results.check(
                    f"leapctl {action}: a silent daemon is reported",
                    "didn't return a valid response" in run.stderr,
                )


def _reset_leapctl(leapctl: ModuleType) -> Callable[[], None]:
    """Clear leapctl's module state between runs."""

    def reset() -> None:
        leapctl.LeapctlGlobal.control_session = None

    return reset


# ---------------------------------------------------------------------------
# leaprun
# ---------------------------------------------------------------------------


def _comm_socket_path(pl: ModuleType, user: str) -> str:
    """
    The comm socket path leaprun connects to. Each account's socket is named by
    its UID, so the scripted server must listen on the UID path leaprun opens.
    """

    return str(
        pl.Path(pl.PrivleapCommon.comm_dir, str(pwd.getpwnam(user).pw_uid))
    )


def _reset_leaprun(leaprun: ModuleType, user: str) -> Callable[[], None]:
    """Clear leaprun's module state between runs."""

    user_uid: int = pwd.getpwnam(user).pw_uid

    def reset() -> None:
        leaprun.LeaprunGlobal.signal_name_list = []
        leaprun.LeaprunGlobal.check_mode = False
        leaprun.LeaprunGlobal.test_mode = False
        leaprun.LeaprunGlobal.output_msg = None
        leaprun.LeaprunGlobal.in_response_handler = False
        leaprun.LeaprunGlobal.terminate_session = False
        leaprun.LeaprunGlobal.terminate_signal = signal.SIGINT
        leaprun.LeaprunGlobal.comm_session = None
        leaprun.LeaprunGlobal.user_uid = user_uid

    return reset


def test_leaprun_argument_handling(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """A malformed command line prints usage and fails."""

    print('== leaprun rejects malformed command lines ==')
    user: str = current_username()
    ## (argv, expected exit code, stderr needle): every usage error exits 2 per
    ## exit-codes.md -- an unknown/illegal option, a malformed action name, or a
    ## nonexistent --user-override account alike. None of these is leaprun's 255
    ## "could not invoke" sentinel (that is a connect/auth/protocol failure on a
    ## VALID command line). The needle, where given, proves the case was
    ## rejected for its OWN reason, not a coincidental fallback -- an
    ## unrecognised --user-override-fakeroot-only would become two positional
    ## actions and ALSO exit 2 via print_usage, passing a generic check
    ## vacuously.
    bad_cases: list[tuple[list[str], int, str]] = [
        (['leaprun'], 2, ''),
        (['leaprun', '--check'], 2, ''),
        (['leaprun', 'bad name'], 2, 'is invalid'),
        (['leaprun', 'action-one', 'action-two'], 2, ''),
        ## An unrecognised option before "--" is a usage error, not an action
        ## name silently forwarded to the daemon (Kicksecure/privleap#9 review).
        (['leaprun', '--bogus', 'test-act-free'], 2, 'Unknown option'),
        (['leaprun', '--help'], 2, 'Unknown option'),
        (['leaprun', '--user-override-fakeroot-only', 'test-act-free'], 2,
         'is not legal'),
        (['leaprun', '--user-override=privleap_no_such_user', 'test-act-free'],
         2, 'does not exist'),
    ]
    with ClientSandbox(pl):
        for argv, want, needle in bad_cases:
            run: ClientRun = run_client(
                leaprun, argv, _reset_leaprun(leaprun, user)
            )
            label: str = f"leaprun {' '.join(argv[1:]) or '(no arguments)'}"
            results.expect_eq(f"{label}: exit code", run.exit_code, want)
            ## Without this the check proves nothing: no daemon is listening
            ## in the sandbox, so ANY command line fails. What is under test
            ## is that leaprun rejects the arguments itself, before it ever
            ## reaches for a socket.
            rejected_locally: bool = (
                'leaprun [-c|--check]' in run.stdout
                or 'is invalid' in run.stderr
                or 'is not legal' in run.stderr
                or 'does not exist' in run.stderr
                or 'Unknown option' in run.stderr
            )
            results.check(
                f"{label}: is rejected by leaprun, not by the missing daemon",
                rejected_locally,
            )
            if needle:
                results.check(
                    f"{label}: rejected for its own reason ('{needle}')",
                    needle in run.stderr,
                )


def test_leaprun_action_run(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    A successful action run forwards the action's output verbatim to the right
    stream and adopts the action's exit code, which is what any script calling
    leaprun depends on.
    """

    print("== leaprun forwards an action's output and exit code ==")
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            server.absorb_trailing = True
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerTriggerMsg(),
                pl.PrivleapCommServerResultStdoutMsg(b'out-payload\n'),
                pl.PrivleapCommServerResultStderrMsg(b'err-payload\n'),
                pl.PrivleapCommServerResultExitcodeMsg(7),
            ]
            run: ClientRun = run_client(
                leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
            )
            results.expect_eq(
                "the action's exit code is adopted", run.exit_code, 7
            )
            results.check(
                "the action's stdout is forwarded",
                'out-payload' in run.stdout,
            )
            results.check(
                "the action's stderr is forwarded",
                'err-payload' in run.stderr,
            )
            results.check(
                'the request was a SIGNAL',
                len(server.received) == 1
                and server.received[0].name == 'SIGNAL',
            )


def test_leaprun_refusals(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    A refusal and a failed trigger must both be non-zero, and must not be
    reported as the action having run.
    """

    print('== leaprun reports refusals and trigger failures ==')
    user: str = current_username()
    cases: list[tuple[str, list[Any], str]] = [
        (
            'unauthorized',
            [pl.PrivleapCommServerUnauthorizedMsg(['act'])],
            'unauthorized',
        ),
        (
            'trigger error',
            [pl.PrivleapCommServerTriggerErrorMsg()],
            'error was encountered launching action',
        ),
    ]
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            for label, replies, want_text in cases:
                server.reply_for = _reply_fixed(replies)
                run: ClientRun = run_client(
                    leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
                )
                results.expect_eq(
                    f"{label}: exits the 255 could-not-invoke sentinel",
                    run.exit_code, 255
                )
                results.check(
                    f"{label}: is reported to stderr",
                    want_text in run.stderr.lower(),
                )


def test_leaprun_access_check(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    An access check reports authorized and unauthorized actions separately,
    and fails overall if anything was refused.
    """

    print('== leaprun reports an access check ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerAuthorizedMsg(['act-yes']),
                pl.PrivleapCommServerUnauthorizedMsg(['act-no']),
                pl.PrivleapCommServerAccessCheckResultsEndMsg(),
            ]
            run: ClientRun = run_client(
                leaprun,
                ['leaprun', '--check', 'act-yes', 'act-no'],
                _reset_leaprun(leaprun, user),
            )
            results.check(
                'an authorized action is listed as authorized',
                'act-yes' in run.stdout and 'is authorized' in run.stdout,
            )
            results.check(
                'an unauthorized action is listed as unauthorized',
                'act-no' in run.stderr and 'unauthorized' in run.stderr,
            )
            results.expect_eq(
                'a partly refused check exits 1 (the query result, NOT the 255 '
                'could-not-invoke sentinel)', run.exit_code, 1
            )
            results.check(
                'the request was an ACCESS_CHECK',
                len(server.received) == 1
                and server.received[0].name == 'ACCESS_CHECK',
            )

            server.received.clear()
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerAuthorizedMsg(['act-yes']),
                pl.PrivleapCommServerAccessCheckResultsEndMsg(),
            ]
            run = run_client(
                leaprun,
                ['leaprun', '--check', 'act-yes'],
                _reset_leaprun(leaprun, user),
            )
            results.expect_eq(
                'a fully authorized check succeeds', run.exit_code, 0
            )


def test_leaprun_server_failures(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    An absent daemon, a silent one, and one that answers with a message that
    is legal on the wire but wrong for the request must all end in leaprun's
    255 "could not invoke the action" exit -- distinct from any code the action
    itself could return (issue #9).
    """

    print('== leaprun survives a missing, silent or confused daemon ==')
    user: str = current_username()
    with ClientSandbox(pl):
        run: ClientRun = run_client(
            leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
        )
        results.expect_eq(
            'a missing daemon exits the 255 could-not-invoke sentinel',
            run.exit_code, 255
        )

        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            server.reply_for = lambda _msg: []
            run = run_client(
                leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
            )
            results.expect_eq(
                'a silent daemon exits 255', run.exit_code, 255
            )

            ## An ACCESS_CHECK answer to a SIGNAL request: wrong, but legal on
            ## the wire, so the client must reject it rather than crash.
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerAccessCheckResultsEndMsg()
            ]
            run = run_client(
                leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
            )
            results.expect_eq(
                'a mismatched reply exits 255', run.exit_code, 255
            )
            results.check(
                'a mismatched reply produced no traceback',
                'Traceback' not in run.stderr,
            )


def protocol_violation_cases(pl: ModuleType) -> list[tuple[str, list[str], list[Any]]]:
    """
    Message sequences that are individually well-formed but illegal in
    sequence. A client that acts on them would report an action as having run
    when it did not, or the reverse.
    """

    return [
        (
            'output before any TRIGGER',
            ['leaprun', 'act'],
            [pl.PrivleapCommServerResultStdoutMsg(b'early\n')],
        ),
        (
            'an error stream before any TRIGGER',
            ['leaprun', 'act'],
            [pl.PrivleapCommServerResultStderrMsg(b'early\n')],
        ),
        (
            'an exit code before any TRIGGER',
            ['leaprun', 'act'],
            [pl.PrivleapCommServerResultExitcodeMsg(0)],
        ),
        (
            'two TRIGGER messages',
            ['leaprun', 'act'],
            [
                pl.PrivleapCommServerTriggerMsg(),
                pl.PrivleapCommServerTriggerMsg(),
            ],
        ),
        (
            'UNAUTHORIZED after a TRIGGER',
            ['leaprun', 'act'],
            [
                pl.PrivleapCommServerTriggerMsg(),
                pl.PrivleapCommServerUnauthorizedMsg(['act']),
            ],
        ),
        (
            'AUTHORIZED outside check mode',
            ['leaprun', 'act'],
            [pl.PrivleapCommServerAuthorizedMsg(['act'])],
        ),
        (
            'a TRIGGER in check mode',
            ['leaprun', '--check', 'act'],
            [pl.PrivleapCommServerTriggerMsg()],
        ),
        (
            'a TRIGGER_ERROR in check mode',
            ['leaprun', '--check', 'act'],
            [pl.PrivleapCommServerTriggerErrorMsg()],
        ),
        (
            'two UNAUTHORIZED messages in check mode',
            ['leaprun', '--check', 'act'],
            [
                pl.PrivleapCommServerUnauthorizedMsg(['act']),
                pl.PrivleapCommServerUnauthorizedMsg(['act']),
            ],
        ),
        (
            'two AUTHORIZED messages in check mode',
            ['leaprun', '--check', 'act'],
            [
                pl.PrivleapCommServerAuthorizedMsg(['act']),
                pl.PrivleapCommServerAuthorizedMsg(['act']),
            ],
        ),
        (
            'results ending before any verdict',
            ['leaprun', '--check', 'act'],
            [pl.PrivleapCommServerAccessCheckResultsEndMsg()],
        ),
    ]


def test_leaprun_rejects_protocol_violations(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    Every illegal message sequence must end in leaprun's 255 could-not-invoke
    exit with a stated reason, never a traceback and never a success.
    """

    print('== leaprun rejects illegal message sequences ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            for label, argv, replies in protocol_violation_cases(pl):
                server.reply_for = _reply_fixed(replies)
                run: ClientRun = run_client(
                    leaprun, argv, _reset_leaprun(leaprun, user)
                )
                results.expect_eq(
                    f"{label}: exits the 255 could-not-invoke sentinel",
                    run.exit_code, 255
                )
                results.check(
                    f"{label}: produced no traceback",
                    'Traceback' not in run.stderr,
                )
                results.check(
                    f"{label}: stated a reason", run.stderr.strip() != ''
                )


def test_leaprun_terminates_on_interrupt(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    An interrupted run must tell the daemon to stop the action rather than
    just walking away and leaving it running as root.
    """

    print('== an interrupted run asks the daemon to stop the action ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:

            def reply_then_wait(_msg: Any) -> list[Any]:
                ## A TRIGGER and nothing more: the action is "running", so the
                ## client sits in its response loop where the interrupt lands.
                return [pl.PrivleapCommServerTriggerMsg()]

            server.reply_for = reply_then_wait
            server.read_trailing = True
            reset: Callable[[], None] = _reset_leaprun(leaprun, user)

            ## SIGINT -> 130, SIGTERM -> 143: the terminate path exits with the
            ## 128+signal of the signal that aborted the run, not a flat 130.
            for sig, want in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
                ## received accumulates across connections; clear it so the
                ## TERMINATE check below reflects this iteration's run.
                server.received.clear()

                def reset_and_arm(sig: int = sig) -> None:
                    reset()
                    ## Stand in for the user pressing Ctrl+C / the service
                    ## being stopped while the action runs.
                    leaprun.LeaprunGlobal.terminate_session = True
                    leaprun.LeaprunGlobal.terminate_signal = sig

                run: ClientRun = run_client(
                    leaprun, ['leaprun', 'act'], reset_and_arm
                )
                results.expect_eq(
                    f'an interrupted run (signal {sig}) exits 128+signal',
                    run.exit_code,
                    want,
                )
                results.check(
                    f'the daemon was told to terminate the action (signal '
                    f'{sig})',
                    server.wait_for('TERMINATE'),
                )


def test_leaprun_signal_handler(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    The interrupt handler must arm a terminate while an action is running, and
    exit outright when there is no action to stop. Either way the exit status
    follows the shell convention 128+signal -- SIGINT (2) -> 130, SIGTERM (15)
    -> 143 -- not a flat 128 nor a hardcoded 130 for every signal.
    """

    print('== the interrupt handler picks the right response ==')
    _ = pl
    for sig, want in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
        reset: Callable[[], None] = _reset_leaprun(
            leaprun, current_username()
        )

        reset()
        leaprun.LeaprunGlobal.in_response_handler = True
        leaprun.signal_handler(sig, None)
        results.check(
            f'signal {sig} during an action arms a terminate',
            leaprun.LeaprunGlobal.terminate_session,
        )
        results.expect_eq(
            f'signal {sig} is recorded for the exit status',
            leaprun.LeaprunGlobal.terminate_signal,
            sig,
        )

        reset()
        leaprun.LeaprunGlobal.in_response_handler = False
        exit_code: int | None = None
        try:
            leaprun.signal_handler(sig, None)
        except SystemExit as exc:
            exit_code = int(exc.code or 0)
        results.expect_eq(
            f'signal {sig} with no action running exits 128+signal',
            exit_code,
            want,
        )


def test_leapctl_send_failure(
    results: Results, pl: ModuleType, leapctl: ModuleType
) -> None:
    """
    A daemon that accepts the connection and hangs up before the request is
    even sent must produce a clean error, not a traceback.
    """

    print('== leapctl survives a daemon that hangs up before the request ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl, str(pl.PrivleapCommon.control_path), is_control=True
        ) as server:
            ## Accept and close immediately, without reading anything.
            server.read_request = False
            for action, argv_tail in (
                ('--create', [user]),
                ('--destroy', [user]),
                ('--reload', []),
            ):
                run: ClientRun = run_client(
                    leapctl,
                    ['leapctl', action] + argv_tail,
                    _reset_leapctl(leapctl),
                )
                results.check(
                    f"leapctl {action}: exit code is non-zero",
                    run.exit_code > 0,
                )
                results.check(
                    f"leapctl {action}: produced no traceback",
                    'Traceback' not in run.stderr,
                )


def test_leaprun_truncated_action_output(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    An action whose output stops arriving must not be reported as having
    finished. leaprun has no exit code at that point, so treating the
    truncation as success would hand the caller a silent partial result.
    """

    print('== leaprun reports an action whose output was cut off ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            ## TRIGGER and some output, then hang up with no exit code.
            server.absorb_trailing = True
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerTriggerMsg(),
                pl.PrivleapCommServerResultStdoutMsg(b'partial\n'),
            ]
            run: ClientRun = run_client(
                leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
            )
            results.expect_eq(
                'a truncated action run exits 255', run.exit_code, 255
            )
            results.check(
                'the truncation is named, not reported as success',
                'before sending all output' in run.stderr,
            )
            results.check(
                'the output received so far is still shown',
                'partial' in run.stdout,
            )


def test_leaprun_option_parsing(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    An action name that looks like an option must still reach the daemon as a
    name. Without an end-of-options marker, an action called '--check' would
    silently become a mode switch.
    """

    print('== leaprun separates options from action names ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            server.absorb_trailing = True
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerTriggerMsg(),
                pl.PrivleapCommServerResultExitcodeMsg(0),
            ]
            ## The name must be one leaprun ALSO defines as an option, or the
            ## test cannot tell a working '--' from one that is dropped: a
            ## plain name like 'act' arrives as a SIGNAL either way. '--check'
            ## and '--test' are leaprun's two real flags, so each doubles as a
            ## discriminating action name.
            for option_name in ('--check', '--test'):
                server.received.clear()
                run: ClientRun = run_client(
                    leaprun,
                    ['leaprun', '--', option_name],
                    _reset_leaprun(leaprun, user),
                )
                results.expect_eq(
                    f"an action named {option_name} after -- runs",
                    run.exit_code,
                    0,
                )
                results.check(
                    f"{option_name} was sent as a SIGNAL, not read as an "
                    'option',
                    len(server.received) == 1
                    and server.received[0].name == 'SIGNAL',
                )
                results.expect_eq(
                    f"{option_name} reached the daemon as the action name",
                    server.received[0].signal_name
                    if server.received
                    else None,
                    option_name,
                )

            server.received.clear()
            run = run_client(
                leaprun,
                ['leaprun', '--test', 'act'],
                _reset_leaprun(leaprun, user),
            )
            results.expect_eq(
                'the --test flag is accepted', run.exit_code, 0
            )
            results.check(
                'the --test flag is not sent as an action name',
                len(server.received) == 1
                and server.received[0].signal_name == 'act',
            )


def test_leaprun_terminate_send_failure(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    If the daemon is gone when the user interrupts, leaprun cannot ask it to
    stop the action. That must be reported: exiting as though the terminate
    was delivered would claim a root action had been stopped when nothing was
    told to stop it.

    The failure is injected at the TERMINATE write specifically, and the write
    is asserted to have happened. Arming the interrupt before the run instead
    proved nothing: the send then SUCCEEDED into the socket buffer and leaprun
    exited 130, the delivered-terminate path, while an assertion of merely
    'exit code > 0' still passed.
    """

    print('== a terminate that cannot be delivered is reported ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl,
            _comm_socket_path(pl, user),
            is_control=False,
        ) as server:
            ## Start the action for real, so the interrupt happens with a
            ## session that is live rather than one that never opened.
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerTriggerMsg()
            ]
            attempted: list[bool] = [False]
            real_send: Callable[..., Any] = pl.PrivleapSession.send_msg

            def send_msg(self: Any, msg: Any) -> Any:
                """Fail only the TERMINATE write; let everything else through."""

                if isinstance(msg, pl.PrivleapCommClientTerminateMsg):
                    attempted[0] = True
                    raise OSError('injected: peer is gone')
                result: Any = real_send(self, msg)
                if isinstance(msg, pl.PrivleapCommClientSignalMsg):
                    ## The action is running now -- interrupt it. Arming here
                    ## rather than on the server thread keeps the ordering
                    ## deterministic.
                    leaprun.LeaprunGlobal.terminate_session = True
                return result

            pl.PrivleapSession.send_msg = send_msg
            try:
                run: ClientRun = run_client(
                    leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
                )
            finally:
                pl.PrivleapSession.send_msg = real_send

            results.check(
                'leaprun actually attempted the TERMINATE write',
                attempted[0],
            )
            results.expect_eq(
                'an undeliverable terminate exits 255 (could not invoke/'
                'complete), not the 130 of a delivered terminate',
                run.exit_code,
                255,
            )
            results.check(
                'the failure names the terminate send',
                'Could not send terminate message' in run.stderr,
            )
            results.check(
                'an undeliverable terminate produced no traceback',
                'Traceback' not in run.stderr,
            )


class _FakeStdinBuffer:
    """
    The binary buffer leaprun reads with sys.stdin.buffer.read(n). Backed by
    the same descriptor fileno() exposes, returning each block as os.read gives
    it, matching leaprun's deliberate unbuffered per-block forwarding.
    """

    def __init__(self, fd: int) -> None:
        self._fd: int = fd

    def read(self, size: int) -> bytes:
        """Return up to size bytes from the descriptor (b'' at EOF)."""

        return os.read(self._fd, size)


class _FakeStdin:
    """
    A stand-in for sys.stdin. leaprun drives stdin by descriptor
    (os.set_blocking / epoll on sys.stdin.fileno()) and reads blocks through
    sys.stdin.buffer.read(), so the fake exposes fileno() and a matching binary
    buffer over one pipe the test controls.
    """

    def __init__(self, fd: int) -> None:
        self._fd: int = fd
        self.buffer: _FakeStdinBuffer = _FakeStdinBuffer(fd)

    def fileno(self) -> int:
        """Return the descriptor leaprun should treat as stdin."""

        return self._fd


@contextmanager
def _stdin_pipe(data: bytes, send_eof: bool) -> Iterator[int]:
    """
    Replace sys.stdin with a pipe whose read end leaprun will read. Writes
    `data`, optionally closes the write end to present EOF, and starts the read
    end in BLOCKING mode so a test can prove leaprun put it back. Restores
    sys.stdin and closes the descriptors on exit.
    """

    read_fd: int
    write_fd: int
    read_fd, write_fd = os.pipe()
    os.set_blocking(read_fd, True)
    saved_stdin: Any = sys.stdin
    try:
        if data:
            os.write(write_fd, data)
        if send_eof:
            os.close(write_fd)
            write_fd = -1
        sys.stdin = _FakeStdin(read_fd)  # type: ignore[assignment]
        yield read_fd
    finally:
        sys.stdin = saved_stdin
        os.close(read_fd)
        if write_fd != -1:
            os.close(write_fd)


def test_leaprun_restores_stdin_blocking(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    leaprun reads stdin non-blocking, but O_NONBLOCK lives on the open file
    description shared with the calling shell. Leaving it set breaks the
    shell's next read (EAGAIN), so leaprun must restore the mode it found on
    every exit path.
    """

    print('== leaprun restores stdin blocking mode on exit ==')
    user: str = current_username()
    with ClientSandbox(pl):
        server: ScriptedServer
        with ScriptedServer(
            pl, _comm_socket_path(pl, user), is_control=False
        ) as server:
            server.reply_for = lambda _msg: [
                pl.PrivleapCommServerTriggerMsg(),
                pl.PrivleapCommServerResultExitcodeMsg(0),
            ]
            with _stdin_pipe(b'', send_eof=False) as read_fd:
                run: ClientRun = run_client(
                    leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
                )
                blocking_after: bool = os.get_blocking(read_fd)
            results.expect_eq(
                "the action's exit code is adopted", run.exit_code, 0
            )
            results.check(
                'stdin is left blocking as it was found (O_NONBLOCK not leaked '
                'to the shared open file description)',
                blocking_after,
            )


def test_leaprun_signals_stdin_eof(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    When the client's stdin reaches EOF, leaprun must forward the buffered
    input and then announce it with STDIN_END, so the daemon can close the
    action's stdin. Without the announcement the action blocks on a read
    forever and leaprun spins on the permanently-ready EOF descriptor.

    This drives a patient, daemon-faithful server that holds the connection
    open and sends the exit code only after it has seen STDIN_END. The generic
    ScriptedServer stops reading on the first 0.1s gap, which would close the
    connection before STDIN_END (sent one iteration after STDIN) ever arrived.
    """

    print('== leaprun announces stdin EOF to the daemon ==')
    user: str = current_username()
    uid: int = pwd.getpwnam(user).pw_uid
    seen: list[str] = []
    ## STDIN payloads as received, so the test can assert the bytes actually
    ## forwarded -- not merely that some STDIN frame arrived. Kept as a list
    ## because the client may split the input across several STDIN messages.
    payloads: list[bytes] = []

    with ClientSandbox(pl):
        listener: socket.socket = socket.socket(socket.AF_UNIX)
        listener.bind(_comm_socket_path(pl, user))
        listener.listen(1)
        listener.settimeout(10.0)

        def serve() -> None:
            conn, _addr = listener.accept()
            session: Any = pl.PrivleapSession(
                conn, user_id=uid, is_control_session=False
            )
            session.get_msg()  # the initial SIGNAL
            session.send_msg(pl.PrivleapCommServerTriggerMsg())
            deadline: float = time.monotonic() + 8.0
            while time.monotonic() < deadline and 'STDIN_END' not in seen:
                try:
                    msg: Any = session.get_msg()
                except ConnectionAbortedError:
                    ## A read gap (the client has nothing to send yet) raises
                    ## the same error as a close; keep waiting until the
                    ## deadline. The client stays connected until it is sent an
                    ## exit code, so a real close cannot happen here first.
                    continue
                except Exception:  # pylint: disable=broad-exception-caught
                    break
                seen.append(msg.name)
                if msg.name == 'STDIN':
                    payloads.append(msg.stdin_bytes)
            ## Only now that EOF has been announced, release the client.
            session.send_msg(pl.PrivleapCommServerResultExitcodeMsg(0))
            conn.close()

        thread: threading.Thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with _stdin_pipe(b'piped-input\n', send_eof=True):
                run: ClientRun = run_client(
                    leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
                )
        finally:
            thread.join(10.0)
            listener.close()

        results.expect_eq(
            'the piped stdin was forwarded to the daemon verbatim',
            b''.join(payloads),
            b'piped-input\n',
        )
        results.check(
            'end-of-file on stdin was announced with STDIN_END',
            'STDIN_END' in seen,
        )
        results.expect_eq(
            'leaprun adopted the exit code sent after EOF', run.exit_code, 0
        )
        results.check(
            'leaprun did not crash on stdin EOF',
            'Traceback' not in run.stderr,
        )


@contextmanager
def _detached_stdin() -> Iterator[None]:
    """
    Present leaprun with sys.stdin is None (stdin fully detached, as for a
    double-forked daemon), so it takes its no-stdin TRIGGER branch. Restores
    sys.stdin on exit.
    """

    saved_stdin: Any = sys.stdin
    try:
        sys.stdin = None  # type: ignore[assignment]
        yield
    finally:
        sys.stdin = saved_stdin


def test_leaprun_no_stdin_survives_stdin_full(
    results: Results, pl: ModuleType, leaprun: ModuleType
) -> None:
    """
    With no stdin, leaprun announces STDIN_END immediately and must record
    that it did, so a later STDIN_FULL/STDIN_FREE from a non-conforming server
    is ignored instead of tripping `assert stdin_fileno is not None`. Without
    the record leaprun dies with an AssertionError traceback.
    """

    print('== leaprun with no stdin ignores a stray STDIN_FULL ==')
    user: str = current_username()
    uid: int = pwd.getpwnam(user).pw_uid
    seen: list[str] = []

    with ClientSandbox(pl):
        listener: socket.socket = socket.socket(socket.AF_UNIX)
        listener.bind(_comm_socket_path(pl, user))
        listener.listen(1)
        listener.settimeout(10.0)

        ## A patient, daemon-faithful server: the generic ScriptedServer stops
        ## reading on the first 0.1s gap, which races the STDIN_END the no-stdin
        ## client sends immediately and makes the run flaky. Send TRIGGER, wait
        ## for that STDIN_END, then send the stray STDIN_FULL and the exit code.
        def serve() -> None:
            conn, _addr = listener.accept()
            session: Any = pl.PrivleapSession(
                conn, user_id=uid, is_control_session=False
            )
            session.get_msg()  # the initial SIGNAL
            session.send_msg(pl.PrivleapCommServerTriggerMsg())
            deadline: float = time.monotonic() + 8.0
            while time.monotonic() < deadline and 'STDIN_END' not in seen:
                try:
                    msg: Any = session.get_msg()
                except ConnectionAbortedError:
                    continue
                except Exception:  # pylint: disable=broad-exception-caught
                    break
                seen.append(msg.name)
            session.send_msg(pl.PrivleapCommServerStdinFullMsg())
            session.send_msg(pl.PrivleapCommServerResultExitcodeMsg(0))
            conn.close()

        thread: threading.Thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with _detached_stdin():
                run: ClientRun = run_client(
                    leaprun, ['leaprun', 'act'], _reset_leaprun(leaprun, user)
                )
        finally:
            thread.join(10.0)
            listener.close()

    results.check(
        'the no-stdin client announced STDIN_END', 'STDIN_END' in seen
    )
    results.expect_eq(
        "the action's exit code is adopted on the no-stdin path",
        run.exit_code,
        0,
    )
    results.check(
        'a stray STDIN_FULL on the no-stdin path did not crash leaprun',
        'Traceback' not in run.stderr,
    )


def run_test(
    results: Results, test: Callable[..., None], *args: Any
) -> None:
    """Run one test, turning an unexpected exception into a failure."""

    try:
        test(results, *args)
    except (Exception, SystemExit) as exc:  # pylint: disable=broad-exception-caught
        results.check(
            f"{test.__name__} raised {type(exc).__name__}: {exc}", False
        )


def main() -> int:
    """Entry point."""

    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        description='privleap client tool tests'
    )
    parser.add_argument(
        '--seed', type=int, default=1, help='accepted for interface parity'
    )
    parser.parse_args()

    pl: ModuleType = import_privleap()
    leapctl: ModuleType = import_privleap_module('leapctl')
    leaprun: ModuleType = import_privleap_module('leaprun')
    results: Results = Results()

    run_test(results, test_leapctl_argument_handling, pl, leapctl)
    run_test(results, test_leapctl_replies, pl, leapctl)
    run_test(results, test_leapctl_unknown_account, pl, leapctl)
    run_test(results, test_leapctl_server_failures, pl, leapctl)
    run_test(results, test_leaprun_argument_handling, pl, leaprun)
    run_test(results, test_leaprun_action_run, pl, leaprun)
    run_test(results, test_leaprun_refusals, pl, leaprun)
    run_test(results, test_leaprun_access_check, pl, leaprun)
    run_test(results, test_leaprun_server_failures, pl, leaprun)
    run_test(results, test_leaprun_rejects_protocol_violations, pl, leaprun)
    run_test(results, test_leaprun_terminates_on_interrupt, pl, leaprun)
    run_test(results, test_leaprun_signal_handler, pl, leaprun)
    run_test(results, test_leaprun_truncated_action_output, pl, leaprun)
    run_test(results, test_leaprun_option_parsing, pl, leaprun)
    run_test(results, test_leaprun_terminate_send_failure, pl, leaprun)
    run_test(results, test_leaprun_restores_stdin_blocking, pl, leaprun)
    run_test(results, test_leaprun_signals_stdin_eof, pl, leaprun)
    run_test(results, test_leaprun_no_stdin_survives_stdin_full, pl, leaprun)
    run_test(results, test_leapctl_send_failure, pl, leapctl)

    print('')
    return results.report('client tool test')


if __name__ == '__main__':
    sys.exit(main())
