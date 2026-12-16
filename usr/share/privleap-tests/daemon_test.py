#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

"""
Tests for privleapd's control-message handling and startup lifecycle.

These are the paths that decide who gets a comm socket and whether the daemon
comes up at all. They are not reachable from a comm socket, so the fuzzers do
not cover them, but they carry the same consequences: a create that answers OK
for an account that should have been refused is an authorization failure, and
a startup check that passes when it should not leaves two daemons fighting
over one socket directory.

The liveness regressions live in unit_test.py, the parser in config_test.py,
and the client tools in client_test.py.

Runs without root: the state directory is redirected into a temporary
directory and the ownership calls only root may make are stubbed.
"""

import argparse
import contextlib
import grp
import inspect
import io
import os
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
from threading import Thread
from types import ModuleType
from typing import Any, Callable

## The daemon identifies accounts and groups by numeric id; a name with no
## account/group resolves to an id that belongs to nobody, so the "missing id"
## paths are exercised the same way a missing name once was.
GHOST_UID: int = 2_000_000_000
GHOST_GID: int = 2_000_000_000

HERE: str = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# pylint: disable=wrong-import-position
from pl_testlib import (  # noqa: E402
    Results,
    current_username,
    import_privleap,
    import_privleapd,
)


class DaemonSandbox:
    """
    Redirects privleap's state directory and isolates the daemon's module
    level lists, so each test starts from a known state and leaves nothing
    behind.
    """

    GLOBALS: tuple[str, ...] = (
        'socket_list',
        'action_list',
        'persistent_uid_list',
        'allowed_uid_list',
        'allowed_gid_list',
        'expected_disallowed_uid_list',
    )

    def __init__(
        self, pl: ModuleType, pld: ModuleType, make_dirs: bool = True
    ) -> None:
        self.pl: ModuleType = pl
        self.pld: ModuleType = pld
        self.make_dirs: bool = make_dirs
        self.tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.saved: dict[str, Any] = {}

    def __enter__(self) -> 'DaemonSandbox':
        self.tmpdir = tempfile.TemporaryDirectory(prefix='privleap-daemon-')
        common: Any = self.pl.PrivleapCommon
        self.saved = {
            'state_dir': common.state_dir,
            'control_path': common.control_path,
            'comm_dir': common.comm_dir,
            'pid_file_path': self.pld.PrivleapdGlobal.pid_file_path,
            'chown': self.pl.os.chown,
        }
        for name in self.GLOBALS:
            self.saved[name] = getattr(self.pld.PrivleapdGlobal, name)
            setattr(self.pld.PrivleapdGlobal, name, [])
        common.state_dir = self.pl.Path(self.tmpdir.name, 'privleapd')
        common.control_path = self.pl.Path(common.state_dir, 'control')
        common.comm_dir = self.pl.Path(common.state_dir, 'comm')
        self.pld.PrivleapdGlobal.pid_file_path = self.pl.Path(
            common.state_dir, 'pid'
        )
        if self.make_dirs:
            common.comm_dir.mkdir(parents=True)
        self.pl.os.chown = lambda *_args, **_kwargs: None
        return self

    def __exit__(self, *_exc: Any) -> None:
        common: Any = self.pl.PrivleapCommon
        for sock_info in list(self.pld.PrivleapdGlobal.socket_list):
            try:
                sock_info.listen_socket.close()
            except OSError:
                ## already closed or never opened during teardown; nothing to do
                pass
        common.state_dir = self.saved['state_dir']
        common.control_path = self.saved['control_path']
        common.comm_dir = self.saved['comm_dir']
        self.pld.PrivleapdGlobal.pid_file_path = self.saved['pid_file_path']
        self.pl.os.chown = self.saved['chown']
        for name in self.GLOBALS:
            setattr(self.pld.PrivleapdGlobal, name, self.saved[name])
        if self.tmpdir is not None:
            self.tmpdir.cleanup()
            self.tmpdir = None


class _FakeBackendSocket:
    """A backend socket stand-in that only has to answer fileno()."""

    def __init__(self, fd: int) -> None:
        self._fd: int = fd

    def fileno(self) -> int:
        """Return the descriptor number this fake stands in for."""

        return self._fd


class RecordingSession:
    """A session that records the replies the daemon chose to send."""

    def __init__(
        self, user_uid: int | None = None, backend_fd: int | None = None
    ) -> None:
        self.user_uid: int | None = user_uid
        ## check_client_ipc_msg gates its read on backend_socket.fileno() being
        ## in the ready set; give it a stand-in fd when a test drives that path.
        self.backend_socket: Any = (
            None if backend_fd is None else _FakeBackendSocket(backend_fd)
        )
        self.sent: list[Any] = []
        self.closed: bool = False
        self.incoming: list[Any] = []
        self.fail_on_send: bool = False

    def send_msg(self, msg: Any) -> None:
        """Record a reply, or fail the way a hung-up client makes it fail."""

        if self.fail_on_send:
            raise ConnectionAbortedError('unit-injected send failure')
        self.sent.append(msg)

    def get_msg(self) -> Any:
        """Hand over the next scripted client message."""

        if not self.incoming:
            raise ConnectionAbortedError('unit-injected end of messages')
        return self.incoming.pop(0)

    def close_session(self) -> None:
        """Record that the daemon closed the session."""

        self.closed = True

    def reply_names(self) -> list[str]:
        """The type names of everything the daemon sent, in order."""

        return [msg.name for msg in self.sent]


def prep_sock_notify_pipe_once(pld: ModuleType) -> None:
    """
    Make sure the control-to-main wakeup pipe exists. The socket list helpers
    write to it, and outside of a running daemon nothing else has set it up.
    """

    if pld.PrivleapdGlobal.ctm_write_pipe is None:
        pld.prep_sock_notify_pipe()


# ---------------------------------------------------------------------------
# Comm socket creation and destruction
# ---------------------------------------------------------------------------


def test_create_refuses_the_accounts_it_should(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    A create must answer OK only for an account the configuration actually
    allows. Every other outcome has its own reply, because leapctl turns them
    into different exit codes.
    """

    print('== a comm socket is created only for an allowed account ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        prep_sock_notify_pipe_once(pld)

        ## The allow-list and disallow-list are keyed by UID; the CREATE target
        ## is still passed as a name, which the daemon resolves to a UID.
        cases: list[tuple[str, str, list[int], list[int], str]] = [
            (
                'an account that does not exist',
                'privleap-no-such-account',
                [],
                [],
                'CONTROL_ERROR',
            ),
            (
                'an account that is not allowed',
                user,
                [],
                [],
                'DISALLOWED_USER',
            ),
            (
                'an account that is expected to be disallowed',
                user,
                [],
                [user_uid],
                'EXPECTED_DISALLOWED_USER',
            ),
            ('an allowed account', user, [user_uid], [], 'OK'),
        ]
        for label, target, allowed, expected_disallowed, want in cases:
            pld.PrivleapdGlobal.allowed_uid_list = list(allowed)
            pld.PrivleapdGlobal.expected_disallowed_uid_list = list(
                expected_disallowed
            )
            session: RecordingSession = RecordingSession()
            pld.handle_control_create_msg(
                session, pl.PrivleapControlClientCreateMsg(target)
            )
            results.expect_eq(
                f"create for {label}", session.reply_names(), [want]
            )

        ## The account now has a socket, so a second create must say so
        ## rather than building a second one.
        session = RecordingSession()
        pld.handle_control_create_msg(
            session, pl.PrivleapControlClientCreateMsg(user)
        )
        results.expect_eq(
            'create for an account that already has one',
            session.reply_names(),
            ['EXISTS'],
        )
        results.expect_eq(
            'no duplicate socket was added',
            len(pld.PrivleapdGlobal.socket_list),
            1,
        )


def test_destroy_outcomes(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    A destroy answers differently for a socket that existed, one that never
    did, and one belonging to a persistent account, which privleapd refuses to
    remove.
    """

    print('== a comm socket destroy reports what actually happened ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        prep_sock_notify_pipe_once(pld)
        pld.PrivleapdGlobal.allowed_uid_list = [user_uid]

        session: RecordingSession = RecordingSession()
        pld.handle_control_destroy_msg(
            session, pl.PrivleapControlClientDestroyMsg(user)
        )
        results.expect_eq(
            'destroy for an account with no socket',
            session.reply_names(),
            ['NOUSER'],
        )

        pld.handle_control_create_msg(
            RecordingSession(), pl.PrivleapControlClientCreateMsg(user)
        )
        session = RecordingSession()
        pld.handle_control_destroy_msg(
            session, pl.PrivleapControlClientDestroyMsg(user)
        )
        results.expect_eq(
            'destroy for an account with a socket',
            session.reply_names(),
            ['OK'],
        )
        results.expect_eq(
            'the socket is gone from the list',
            len(pld.PrivleapdGlobal.socket_list),
            0,
        )
        results.check(
            'the socket file is gone from the filesystem',
            not os.path.exists(
                str(pl.Path(pl.PrivleapCommon.comm_dir, str(user_uid)))
            ),
        )

        pld.handle_control_create_msg(
            RecordingSession(), pl.PrivleapControlClientCreateMsg(user)
        )
        pld.PrivleapdGlobal.persistent_uid_list = [user_uid]
        session = RecordingSession()
        pld.handle_control_destroy_msg(
            session, pl.PrivleapControlClientDestroyMsg(user)
        )
        results.expect_eq(
            'destroy for a persistent account',
            session.reply_names(),
            ['PERSISTENT_USER'],
        )
        results.expect_eq(
            'a persistent account keeps its socket',
            len(pld.PrivleapdGlobal.socket_list),
            1,
        )


def test_destroy_survives_a_missing_socket_file(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    If the socket file has already gone, the daemon must still drop its own
    record of it. Leaving a stale entry behind would make the account look
    like it still has a working socket forever.
    """

    print('== a destroy with the socket file already gone still succeeds ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        prep_sock_notify_pipe_once(pld)
        pld.PrivleapdGlobal.allowed_uid_list = [user_uid]
        pld.handle_control_create_msg(
            RecordingSession(), pl.PrivleapControlClientCreateMsg(user)
        )
        os.unlink(str(pl.Path(pl.PrivleapCommon.comm_dir, str(user_uid))))

        real_user, result = pld.destroy_comm_socket(user)
        results.expect_eq('the account name is reported back', real_user, user)
        results.expect_eq(
            'the destroy is reported as successful',
            result,
            pld.PrivleapdCommDestroyResult.SUCCESS,
        )
        results.expect_eq(
            'the daemon dropped its record of the socket',
            len(pld.PrivleapdGlobal.socket_list),
            0,
        )


def test_pruning_removes_no_longer_allowed_accounts(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    After a config reload takes an account's permission away, its existing
    comm socket must be taken away too. A socket that outlives its grant is a
    standing grant nobody can see in the config.
    """

    print('== a reload removes sockets for no-longer-allowed accounts ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        prep_sock_notify_pipe_once(pld)
        pld.PrivleapdGlobal.allowed_uid_list = [user_uid]
        pld.handle_control_create_msg(
            RecordingSession(), pl.PrivleapControlClientCreateMsg(user)
        )
        results.expect_eq(
            'the account has a socket to begin with',
            len(pld.PrivleapdGlobal.socket_list),
            1,
        )

        pld.PrivleapdGlobal.allowed_uid_list = []
        pld.prune_disallowed_comm_sockets()
        results.expect_eq(
            'the socket is pruned once the grant is gone',
            len(pld.PrivleapdGlobal.socket_list),
            0,
        )

        ## A still-allowed account must not be pruned along with it.
        pld.PrivleapdGlobal.allowed_uid_list = [user_uid]
        pld.handle_control_create_msg(
            RecordingSession(), pl.PrivleapControlClientCreateMsg(user)
        )
        pld.prune_disallowed_comm_sockets()
        results.expect_eq(
            'a still-allowed account keeps its socket',
            len(pld.PrivleapdGlobal.socket_list),
            1,
        )


def test_group_membership_is_re_read_every_time(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    Group membership is looked up fresh on every check, so that adding or
    removing an account from an allowed group takes effect without a restart.
    A cached answer would leave a removed account authorized.
    """

    print('== group membership decides access and is re-read each time ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        pld.PrivleapdGlobal.allowed_gid_list = []
        results.expect_eq(
            'no groups allowed means no access',
            pld.is_user_allowed(user_uid),
            False,
        )

        user_gid: int = pld.pwd.getpwnam(user).pw_gid
        pld.PrivleapdGlobal.allowed_gid_list = [user_gid]
        results.expect_eq(
            "the account's own primary group grants access",
            pld.is_user_allowed(user_uid),
            True,
        )

        pld.PrivleapdGlobal.allowed_gid_list = [GHOST_GID]
        results.expect_eq(
            'a group that does not exist grants nothing',
            pld.is_user_allowed(user_uid),
            False,
        )
        results.expect_eq(
            'an account that does not exist is never allowed',
            pld.is_user_allowed(GHOST_UID),
            False,
        )

        pld.PrivleapdGlobal.allowed_gid_list = []
        pld.PrivleapdGlobal.allowed_uid_list = [user_uid]
        results.expect_eq(
            'an explicit user grant works without any group',
            pld.is_user_allowed(user_uid),
            True,
        )

        ## The property the docstring names: membership is read fresh every
        ## time. Changing the allowed-group LIST does not test that -- an
        ## implementation that cached the group database at import would pass
        ## every check above while leaving a removed account authorized until
        ## the daemon restarted. So vary what the database itself reports:
        ## is_user_allowed resolves membership through os.getgrouplist on every
        ## call, so mocking it is what proves the lookup is not cached.
        unit_gid: int = 987654
        pld.PrivleapdGlobal.allowed_uid_list = []
        pld.PrivleapdGlobal.allowed_gid_list = [unit_gid]
        saved_getgrouplist: Any = pld.os.getgrouplist
        try:
            membership: list[int] = [unit_gid]

            def changing_getgrouplist(_name: str, _gid: int) -> list[int]:
                return list(membership)

            pld.os.getgrouplist = changing_getgrouplist
            results.expect_eq(
                'membership in an allowed group grants access',
                pld.is_user_allowed(user_uid),
                True,
            )
            membership = []
            results.expect_eq(
                'access is withdrawn as soon as membership is, with no '
                'restart',
                pld.is_user_allowed(user_uid),
                False,
            )
        finally:
            pld.os.getgrouplist = saved_getgrouplist


# ---------------------------------------------------------------------------
# Control session dispatch
# ---------------------------------------------------------------------------


def test_dangling_primary_group_does_not_lock_out(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    An account whose primary group has no group entry must still be able to
    run the actions it is authorized for.

    getgrouplist() returns the primary GID whether or not a group exists for
    it, so resolving every GID eagerly raised KeyError and locked that account
    out of every group-authorized action -- a stale group entry, or an LDAP
    primary group that fails to resolve, is enough. It fails closed, so it
    grants nothing, but it denies service to a legitimate account.
    """

    print('== a dangling primary group does not lock an account out ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        saved_getgrouplist: Any = pld.os.getgrouplist
        saved_getpwuid: Any = pld.pwd.getpwuid
        try:
            ## One resolvable group, one GID with no group entry at all.
            real_gid: int = pwd.getpwnam(user).pw_gid
            real_group: str = grp.getgrgid(real_gid).gr_name

            ## The caller must look non-root. authorize_user() grants root
            ## everything before it ever reaches the group logic, so a caller
            ## resolving to UID 0 -- as root, which is how CI runs this suite --
            ## would pass on the root shortcut and test nothing. authorize_user
            ## resolves the caller with getpwuid, so a fixed non-root struct is
            ## injected there.
            real_entry: Any = pwd.getpwnam(user)
            fake_uid: int = 12345
            pld.pwd.getpwuid = lambda uid: pld.pwd.struct_passwd(
                (
                    real_entry.pw_name,
                    real_entry.pw_passwd,
                    fake_uid,
                    real_gid,
                    real_entry.pw_gecos,
                    real_entry.pw_dir,
                    real_entry.pw_shell,
                )
            )
            ## Membership lists the resolvable group plus a GID that resolves to
            ## no group at all. authorize_user compares GIDs directly and never
            ## resolves a GID to a name, so the dangling GID must not lock the
            ## account out of the group it really does belong to.
            pld.os.getgrouplist = lambda _n, _g: [real_gid, 987654]

            action: Any = pl.PrivleapAction(
                'unit-group-action', 'true', [], [real_group], None, None
            )
            results.expect_eq(
                'the caller does not look like root (precondition)',
                pld.pwd.getpwuid(fake_uid).pw_uid,
                fake_uid,
            )
            results.expect_eq(
                'the account is still authorized through its resolvable group',
                pld.authorize_user(action, fake_uid),
                pld.PrivleapdAuthStatus.AUTHORIZED,
            )

            ## And an account with ONLY the unresolvable group is refused
            ## rather than crashing.
            pld.os.getgrouplist = lambda _n, _g: [987654]
            results.expect_eq(
                'an account with only an unresolvable group is refused',
                pld.authorize_user(action, fake_uid),
                pld.PrivleapdAuthStatus.UNAUTHORIZED,
            )
        finally:
            pld.os.getgrouplist = saved_getgrouplist
            pld.pwd.getpwuid = saved_getpwuid


def test_control_session_dispatch(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    Each control message reaches its handler, the session is always closed,
    and a client that sends nothing usable is handled without taking the
    control thread down.
    """

    print('== control messages are dispatched and the session closed ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        prep_sock_notify_pipe_once(pld)
        pld.PrivleapdGlobal.allowed_uid_list = [user_uid]

        session: RecordingSession = RecordingSession()
        session.incoming = [pl.PrivleapControlClientCreateMsg(user)]
        pld.handle_control_session(session)
        results.expect_eq(
            'a CREATE reaches the create handler',
            session.reply_names(),
            ['OK'],
        )
        results.check('the session was closed', session.closed)

        session = RecordingSession()
        session.incoming = [pl.PrivleapControlClientDestroyMsg(user)]
        pld.handle_control_session(session)
        results.expect_eq(
            'a DESTROY reaches the destroy handler',
            session.reply_names(),
            ['OK'],
        )

        ## A client that hangs up before sending anything must not produce a
        ## reply, and must not leave the session open.
        session = RecordingSession()
        pld.handle_control_session(session)
        results.expect_eq(
            'a client that sends nothing gets no reply',
            session.reply_names(),
            [],
        )
        results.check(
            'the session is still closed after a failed read', session.closed
        )


def test_reload_reports_success_and_failure(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    A reload must answer OK only when the new configuration actually loaded.
    Answering OK for a config that failed to parse would tell an
    administrator their change is live when the daemon is still running the
    old rules.
    """

    print('== a reload reports whether the config actually loaded ==')
    with DaemonSandbox(pl, pld):
        saved_parse: Any = pld.parse_config_files
        try:
            pld.parse_config_files = lambda: True  # type: ignore[attr-defined]
            session: RecordingSession = RecordingSession()
            pld.handle_control_reload_msg(session)
            results.expect_eq(
                'a config that loads is reported OK',
                session.reply_names(),
                ['OK'],
            )

            pld.parse_config_files = lambda: False  # type: ignore[attr-defined]
            session = RecordingSession()
            pld.handle_control_reload_msg(session)
            results.expect_eq(
                'a config that fails to load is reported as an error',
                session.reply_names(),
                ['CONTROL_ERROR'],
            )
        finally:
            pld.parse_config_files = saved_parse  # type: ignore[attr-defined]


def test_parse_config_files_fails_when_none_are_found(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    A config-dir list that points only at a missing directory yields no config
    files. parse_config_files must report that as a FAILURE rather than
    silently proceeding with an empty ruleset (which would leave every action
    unauthorized and, worse, read as a successful load).
    """

    print('== parse_config_files fails when no config files are found ==')
    with DaemonSandbox(pl, pld):
        saved_dirs: Any = pld.PrivleapdGlobal.config_dir_list
        try:
            pld.PrivleapdGlobal.config_dir_list = [
                pl.Path('/nonexistent/privleap-coverage-xyz/conf.d')
            ]
            results.expect_eq(
                'a missing config dir yields no configs and returns False',
                pld.parse_config_files(),
                False,
            )
        finally:
            pld.PrivleapdGlobal.config_dir_list = saved_dirs


def test_parse_config_files_survives_a_broken_file(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    A config file that raises while being parsed must be caught and reported as
    a load failure, never propagated into the control thread. Otherwise one bad
    file crashes the daemon on startup or reload.
    """

    print('== parse_config_files catches a file that fails to parse ==')
    with DaemonSandbox(pl, pld):
        saved_dirs: Any = pld.PrivleapdGlobal.config_dir_list
        saved_perms: Any = pl.PrivleapCommon.check_secure_file_permissions
        saved_parse: Any = pld.parse_config_file
        with tempfile.TemporaryDirectory(prefix='privleap-cfg-') as tmpdir:
            conf: str = os.path.join(tmpdir, 'coverage.conf')
            with open(conf, 'w', encoding='utf-8') as handle:
                handle.write(
                    '[action:x]\nCommand=echo hi\nAuthorizedUsers=root\n'
                )
            try:
                pld.PrivleapdGlobal.config_dir_list = [pl.Path(tmpdir)]
                ## Isolate the parse-exception branch: let the dir/file clear the
                ## permission gate (covered separately in config_test.py) so the
                ## fuzzer-independent failure path is what is exercised.
                pl.PrivleapCommon.check_secure_file_permissions = staticmethod(
                    lambda *_a, **_k: True
                )

                def _boom(*_a: Any, **_k: Any) -> bool:
                    raise RuntimeError('coverage-induced parse failure')

                pld.parse_config_file = _boom  # type: ignore[attr-defined]
                results.expect_eq(
                    'an exception while parsing a file fails the load',
                    pld.parse_config_files(),
                    False,
                )
            finally:
                pld.PrivleapdGlobal.config_dir_list = saved_dirs
                pl.PrivleapCommon.check_secure_file_permissions = saved_perms
                pld.parse_config_file = saved_parse  # type: ignore[attr-defined]


def test_send_failures_are_survivable(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    A client that hangs up before reading its reply is ordinary, not
    exceptional. Sending must report the failure rather than raise it into
    the control thread.
    """

    print('== a client that hangs up mid-reply is handled ==')
    with DaemonSandbox(pl, pld):
        session: RecordingSession = RecordingSession()
        results.expect_eq(
            'a successful send is reported as such',
            pld.send_msg_safe(session, pl.PrivleapControlServerOkMsg()),
            True,
        )
        session.fail_on_send = True
        results.expect_eq(
            'a failed send is reported as such',
            pld.send_msg_safe(session, pl.PrivleapControlServerOkMsg()),
            False,
        )


def test_comm_session_rejects_a_revoked_account(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    An account whose permission was revoked while it held an open socket must
    be refused at the start of the next session, and its socket queued for
    destruction. Otherwise a revoked account keeps working until the daemon
    restarts.
    """

    print('== a revoked account is refused and its socket queued to go ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        while not pld.PrivleapdGlobal.control_request_queue.empty():
            pld.PrivleapdGlobal.control_request_queue.get()
        pld.PrivleapdGlobal.allowed_uid_list = []
        session: RecordingSession = RecordingSession(user_uid)
        sock_info: Any = pld.PrivleapdSocketInfo(None, 0, 0, None, None)
        pld.handle_comm_session(session, sock_info)
        results.expect_eq(
            'a revoked account gets no reply', session.reply_names(), []
        )
        results.check('the session was closed', session.closed)
        results.check(
            'the socket was queued for destruction',
            not pld.PrivleapdGlobal.control_request_queue.empty(),
        )
        request: Any = pld.PrivleapdGlobal.control_request_queue.get()
        results.expect_eq(
            'the queued request is a destroy for that account',
            (request.get('type'), request.get('user_uid')),
            ('destroy_comm_sock', user_uid),
        )


def test_first_message_must_be_a_request(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    Only a SIGNAL or an ACCESS_CHECK may open a comm session. Anything else,
    including a control message smuggled onto a comm socket, must be refused
    without being acted on.
    """

    print('== a comm session must open with a SIGNAL or an ACCESS_CHECK ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        session: RecordingSession = RecordingSession(user_uid)
        session.incoming = [pl.PrivleapCommClientSignalMsg('act')]
        results.check(
            'a SIGNAL is accepted as the first message',
            pld.get_client_initial_msg(session) is not None,
        )

        session = RecordingSession(user_uid)
        session.incoming = [pl.PrivleapCommClientAccessCheckMsg(['act'])]
        results.check(
            'an ACCESS_CHECK is accepted as the first message',
            pld.get_client_initial_msg(session) is not None,
        )

        session = RecordingSession(user_uid)
        session.incoming = [pl.PrivleapCommClientTerminateMsg()]
        results.expect_eq(
            'a TERMINATE is refused as the first message',
            pld.get_client_initial_msg(session),
            None,
        )

        session = RecordingSession(user_uid)
        results.expect_eq(
            'a client that sends nothing is refused',
            pld.get_client_initial_msg(session),
            None,
        )


def test_midaction_client_msg_handling(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    While an action runs, check_client_ipc_msg decides what the client's next
    message means: TERMINATE and any unrecognized type both say "tear the action
    down" (return True), STDIN/STDIN_END are handed back to be streamed, and
    nothing-ready means nothing happened (return False). Every path consumes
    exactly what it read and sends no reply.
    """

    print('== mid-action client messages are classified, not replied to ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    ready: list[int] = [7]
    with DaemonSandbox(pl, pld):
        session: RecordingSession = RecordingSession(user_uid, backend_fd=7)
        session.incoming = [pl.PrivleapCommClientTerminateMsg()]
        results.expect_eq(
            'a TERMINATE says terminate',
            pld.check_client_ipc_msg(session, ready, 'act'),
            True,
        )
        ## Consumption is what separates reading the message from ignoring it:
        ## a body of 'return True' would satisfy the verdict check alone.
        results.expect_eq(
            'the TERMINATE was actually read', session.incoming, []
        )
        results.expect_eq(
            'a TERMINATE produces no reply', session.reply_names(), []
        )

        session = RecordingSession(user_uid, backend_fd=7)
        session.incoming = [pl.PrivleapCommClientSignalMsg('act')]
        results.expect_eq(
            'an unrecognized mid-action message says terminate',
            pld.check_client_ipc_msg(session, ready, 'act'),
            True,
        )
        results.expect_eq(
            'the unrecognized message was actually read', session.incoming, []
        )
        results.expect_eq(
            'an unrecognized message produces no reply',
            session.reply_names(),
            [],
        )

        stdin_msg: Any = pl.PrivleapCommClientStdinMsg(b'payload')
        session = RecordingSession(user_uid, backend_fd=7)
        session.incoming = [stdin_msg]
        results.check(
            'an STDIN message is handed back verbatim',
            pld.check_client_ipc_msg(session, ready, 'act') is stdin_msg,
        )
        results.expect_eq(
            'the STDIN message was actually read', session.incoming, []
        )

        end_msg: Any = pl.PrivleapCommClientStdinEndMsg()
        session = RecordingSession(user_uid, backend_fd=7)
        session.incoming = [end_msg]
        results.check(
            'an STDIN_END message is handed back verbatim',
            pld.check_client_ipc_msg(session, ready, 'act') is end_msg,
        )

        session = RecordingSession(user_uid, backend_fd=7)
        session.incoming = [pl.PrivleapCommClientTerminateMsg()]
        results.expect_eq(
            'nothing ready reads nothing and says nothing happened',
            pld.check_client_ipc_msg(session, [], 'act'),
            False,
        )
        results.expect_eq(
            'a not-ready socket leaves its message unread',
            len(session.incoming),
            1,
        )

        session = RecordingSession(user_uid, backend_fd=7)
        results.expect_eq(
            'a hung-up client (read raises) says terminate',
            pld.check_client_ipc_msg(session, ready, 'act'),
            True,
        )
        results.expect_eq(
            'a hung-up client produces no reply', session.reply_names(), []
        )


## Resources (two sockets, a subprocess, a notify pipe) are owned across a
## worker thread and torn down in finally, so a with-block does not fit and the
## local count is inherent to the fixture.
# pylint: disable=too-many-locals, consider-using-with
def test_stdin_backpressure_bounds_the_daemon_buffer(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    An authorized client may stream stdin to an action whose command never
    reads it. The action's stdin pipe fills and parks on EPOLLOUT; the monitor
    loop must then STOP consuming the client socket rather than appending every
    further STDIN message to an uncapped buffer in the root daemon. Without the
    cap the daemon drains the socket forever and its staging buffer -- so its
    RSS -- grows with whatever the client sends (a local OOM DoS). With it, the
    client's writes block once the kernel socket buffer fills.

    This drives the REAL monitor_action_ipc over a socketpair against a real
    deaf-stdin subprocess. Canary: the client offers many times the cap; the
    assertion is that backpressure stops it well below that. On the unbounded
    pre-fix loop the daemon keeps reading and the client sends everything,
    which fails the bound.
    """

    print('== a deaf-stdin action is backpressured, not buffered unbounded ==')
    user: str = current_username()

    ## Small, symmetric socket buffers make the bound deterministic: once the
    ## daemon stops reading, only about a buffer's worth more is accepted
    ## before the client's write blocks.
    server_sock: socket.socket
    client_sock: socket.socket
    server_sock, client_sock = socket.socketpair()
    for one_sock in (server_sock, client_sock):
        one_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        one_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)

    comm_session: Any = pl.PrivleapSession(server_sock, user_id=user)
    running_action: Any = pl.PrivleapAction(
        action_name='act',
        action_command='true',
        auth_user_ids=[user],
        stream_stdin=True,
    )
    ## sleep never reads stdin, so its stdin pipe fills and stays full.
    action_process: Any = subprocess.Popen(
        ['sleep', '30'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    ## The same non-blocking pipe setup run_action gives a streaming action, so
    ## the monitor loop's own reads/writes never block (fixture plumbing, not a
    ## second copy of run_action, which drops privileges and needs root).
    os.set_blocking(action_process.stdout.fileno(), False)
    os.set_blocking(action_process.stderr.fileno(), False)
    os.set_blocking(action_process.stdin.fileno(), False)

    term_read_fd: int
    term_write_fd: int
    term_read_fd, term_write_fd = os.pipe()
    sock_info: Any = pld.PrivleapdSocketInfo(
        None, term_read_fd, term_write_fd, None, None
    )

    ## Record an uncaught monitor exception rather than let it die silently in
    ## the thread: a crashed or early-returning monitor stops reading and parks
    ## the sender on the kernel socket buffer alone, the SAME symptom as the
    ## 1 MiB app-level cap. Two independent guards below stop that reading as a
    ## clean bound: the `not monitor_error` check catches a monitor that RAISED,
    ## and the `floor_bytes` floor on `accepted` catches one that returned early
    ## (it never buffered the full cap, so `accepted` sits far below the floor).
    ## The final `not monitor_thread.is_alive()` assert is NOT a backpressure
    ## guard -- it only proves the monitor obeyed should_terminate.
    monitor_error: list[Exception] = []

    def run_monitor() -> None:
        try:
            pld.monitor_action_ipc(
                comm_session, running_action, action_process, sock_info
            )
        except Exception as exc:  # pylint: disable=broad-exception-caught
            monitor_error.append(exc)

    monitor_thread: Thread = Thread(target=run_monitor, daemon=True)
    monitor_thread.start()

    client: Any = pl.PrivleapSession(client_sock, user_id=user)
    ## Wrapping an existing socket yields a server-side session; this fixture
    ## plays the client, which is the only side allowed to send STDIN. The wire
    ## framing is identical, so only the send-direction gate has to be flipped.
    client.is_server_side = False
    ## Long enough that only a permanent stall (post-cap, daemon stopped
    ## reading) trips it; transient lag while the daemon drains does not.
    client.backend_socket.settimeout(2)
    ## Independent of the daemon's own cap constant, so this is a behavioral
    ## canary: the pre-fix loop buffers everything and sends the whole offer,
    ## failing the bound -- it does not merely trip over a missing symbol. The
    ## offer is many times any sane cap; the bound sits well above the real cap
    ## (1 MiB) plus the small socket buffers, and far below the offer.
    offer_bytes: int = 16 * 1024 * 1024
    bound_bytes: int = 4 * 1024 * 1024
    ## Floor: the daemon's real backpressure parks the sender only AFTER it has
    ## buffered its full ~1 MiB app-level cap (observed accepted ~1.09 MiB). A
    ## monitor that instead returned early or crashed stops reading too, but
    ## parks the sender on the ~64 KiB kernel socket buffer alone -- a far
    ## smaller accepted. The floor sits well above that kernel-buffer-only park
    ## and well below the cap, so only a daemon that actually applied the cap
    ## clears it. Without it, `0 < accepted` passes on a dead/early monitor.
    floor_bytes: int = 512 * 1024
    ## Server-side messages are capped at 4096 bytes including framing; real
    ## stdin forwarding chunks the same way. Stay under it.
    chunk: bytes = b'x' * 3900
    sent: int = 0
    send_errors: list[Exception] = []
    ## Flipped true the moment teardown begins, so the sender can tell a socket
    ## closed BY teardown under its parked send (expected) from a premature
    ## daemon disconnect mid-stream (a real failure).
    teardown_started: bool = False

    def offer_stdin() -> None:
        ## A client-side session IGNORES send timeouts and retries (see
        ## __send_msg), so once the daemon stops reading, this parks in a full
        ## socket until teardown -- that block IS the backpressure. It cannot
        ## surface as an exception, so the offer runs in a thread the main
        ## thread bounds, not a loop waiting on a raise that never comes.
        nonlocal sent
        try:
            while sent < offer_bytes:
                client.send_msg(pl.PrivleapCommClientStdinMsg(chunk))
                sent += len(chunk)
        except (OSError, ConnectionAbortedError) as exc:
            if not teardown_started:
                ## A disconnect BEFORE teardown is a premature daemon hangup
                ## mid-stream, not the expected backpressure-by-parking: record
                ## it so it fails the test instead of reading as a clean bound.
                send_errors.append(exc)
            ## else: expected -- teardown closed the socket under a parked send.
        except Exception as exc:  # pylint: disable=broad-exception-caught
            ## Any OTHER failure (a broken fixture: a send_msg validation
            ## ValueError, a renamed attribute) must FAIL the test, not die
            ## silently in the thread and read as backpressure at sent == 0.
            ## BaseException is deliberately NOT caught: SystemExit /
            ## KeyboardInterrupt / GeneratorExit have no legitimate source in
            ## this sender thread and must propagate, not be recorded as errors.
            send_errors.append(exc)

    sender_thread: Thread = Thread(target=offer_stdin, daemon=True)
    accepted: int = 0
    parked: bool = False
    try:
        sender_thread.start()
        ## Backpressure parks the sender well below the offer; an unbounded
        ## daemon drains the socket, so the sender streams the whole 16 MiB and
        ## finishes. 10s dwarfs the time to either park or stream that locally.
        sender_thread.join(timeout=10)
        ## A genuinely backpressured sender is STILL PARKED (alive) here, blocked
        ## in a full socket. A sender that instead EXITED -- whether it streamed
        ## the whole offer (unbounded daemon) or died on a BaseException the
        ## except ladder does not catch -- is not alive, and a small `sent` from
        ## such a death must NOT read as a clean backpressure bound.
        parked = sender_thread.is_alive()
        accepted = sent
    finally:
        ## Any OSError the sender sees from here on is teardown closing the
        ## socket under its parked send, not a premature daemon disconnect.
        teardown_started = True
        sock_info.should_terminate = True
        ## Wake the monitor if it is parked in epoll so it sees the flag; the
        ## pipe may already be gone on a teardown race, which is harmless.
        with contextlib.suppress(OSError):
            os.write(term_write_fd, b'\0')
        monitor_thread.join(timeout=15)
        ## Best-effort teardown; a double close or an already-reaped process is
        ## harmless. Closing the sockets also unblocks the parked sender.
        with contextlib.suppress(Exception):
            action_process.kill()
        with contextlib.suppress(Exception):
            action_process.wait()
        for one_sock in (client_sock, server_sock):
            with contextlib.suppress(OSError):
                one_sock.close()
        for one_fd in (term_read_fd, term_write_fd):
            with contextlib.suppress(OSError):
                os.close(one_fd)
        sender_thread.join(timeout=5)

    results.check(
        'the stdin sender hit no unexpected error '
        f'({send_errors[0] if send_errors else "none"})',
        not send_errors,
    )
    results.check(
        'the monitor thread stopped once told to terminate',
        not monitor_thread.is_alive(),
    )
    ## accepted must clear the floor AND stay under the bound: the floor proves
    ## the daemon buffered its full app-level cap before parking the sender (not
    ## merely the kernel socket buffer, which a dead/early-returning monitor
    ## also fills), and the bound proves it did not buffer the whole offer.
    results.check(
        'stdin backpressure bounds what the daemon will buffer '
        f'(accepted {accepted} of {offer_bytes} offered bytes, '
        f'floor {floor_bytes}, bound {bound_bytes})',
        floor_bytes < accepted < bound_bytes,
    )
    ## Guards the bound against a sender that died or finished rather than
    ## parking: the accepted count alone cannot tell a parked sender from one
    ## that exited, so require it is still alive (blocked) at the bound.
    results.check(
        'the stdin sender is parked by backpressure, not dead or finished',
        parked,
    )
    ## A crashed monitor stops reading and parks the sender the same way real
    ## backpressure does; catch that here so it cannot read as a clean bound.
    results.check(
        'the monitor raised no uncaught error '
        f'({monitor_error[0] if monitor_error else "none"})',
        not monitor_error,
    )


# ---------------------------------------------------------------------------
# Startup lifecycle
# ---------------------------------------------------------------------------


def test_startup_refuses_a_second_daemon(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    Two privleapd processes would fight over one socket directory. The PID
    file check must refuse to start when a live one is recorded, and must not
    refuse over a stale or unreadable record.
    """

    print('== startup refuses to run a second daemon ==')
    with DaemonSandbox(pl, pld) as sandbox:
        pid_path: Any = pld.PrivleapdGlobal.pid_file_path
        pid_path.parent.mkdir(parents=True, exist_ok=True)

        results.check(
            'no PID file means nothing is running',
            _returns_normally(pld.verify_not_running_twice),
        )

        pid_path.write_text('not-a-pid\n', encoding='utf-8')
        results.check(
            'an unreadable PID file is not treated as a running daemon',
            _returns_normally(pld.verify_not_running_twice),
        )

        ## A PID that cannot exist: the check must conclude nothing is
        ## running rather than refusing forever over a stale file.
        pid_path.write_text('2147483646\n', encoding='utf-8')
        results.check(
            'a stale PID file is not treated as a running daemon',
            _returns_normally(pld.verify_not_running_twice),
        )

        pid_path.write_text(f"{os.getpid()}\n", encoding='utf-8')
        results.check(
            'a live PID file stops the daemon starting',
            _exits_with(pld.verify_not_running_twice, 1),
        )
        _ = sandbox


def test_state_dir_lifecycle(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    The state directory is created fresh at startup and cleaned up from a
    previous run. Reusing a directory left by an older daemon would reuse its
    sockets too.
    """

    print('== the state directory is cleaned and recreated at startup ==')
    with DaemonSandbox(pl, pld, make_dirs=False) as sandbox:
        state_dir: Any = pl.PrivleapCommon.state_dir
        state_dir.mkdir(parents=True)
        (state_dir / 'leftover').write_text('old', encoding='utf-8')
        pld.cleanup_old_state_dir()
        results.check(
            'an old state directory is removed', not state_dir.exists()
        )
        results.check(
            'cleanup with nothing to clean is fine',
            _returns_normally(pld.cleanup_old_state_dir),
        )

        pld.populate_state_dir()
        results.check('the state directory is created', state_dir.exists())
        results.check(
            'the comm directory is created',
            pl.PrivleapCommon.comm_dir.is_dir(),
        )
        results.check(
            'the PID file records this process',
            pld.PrivleapdGlobal.pid_file_path.read_text(
                encoding='utf-8'
            ).strip()
            == str(os.getpid()),
        )
        results.check(
            'populating over an existing state directory is refused',
            _exits_with(pld.populate_state_dir, 1),
        )
        _ = sandbox


def test_persistent_sockets_are_opened(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    Persistent accounts get their sockets without anyone asking, and an
    account in the list that no longer exists must be skipped rather than
    stopping the rest from being opened.
    """

    print('== persistent accounts get sockets at startup ==')
    user: str = current_username()
    user_uid: int = pwd.getpwnam(user).pw_uid
    with DaemonSandbox(pl, pld):
        prep_sock_notify_pipe_once(pld)
        pld.PrivleapdGlobal.persistent_uid_list = [
            GHOST_UID,
            user_uid,
        ]
        pld.open_persistent_comm_sockets(in_control_thread=False)
        results.expect_eq(
            'only the account that exists got a socket',
            [
                info.listen_socket.user_uid
                for info in pld.PrivleapdGlobal.socket_list
            ],
            [user_uid],
        )

        ## Called again from the control thread, as a reload does: it must
        ## notice the socket already exists rather than making a second one.
        pld.open_persistent_comm_sockets(in_control_thread=True)
        results.expect_eq(
            'a second pass adds no duplicate',
            len(pld.PrivleapdGlobal.socket_list),
            1,
        )


def test_root_requirement(results: Results, pld: ModuleType) -> None:
    """
    privleapd runs actions as other accounts, so it cannot work unprivileged.
    It must refuse rather than start and fail later.
    """

    print('== privleapd refuses to run unprivileged ==')
    if os.geteuid() == 0:
        results.check(
            'running as root is accepted',
            _returns_normally(pld.ensure_running_as_root),
        )
        return
    results.check(
        'running unprivileged is refused',
        _exits_with(pld.ensure_running_as_root, 1),
    )


def test_config_list_helpers(results: Results, pld: ModuleType) -> None:
    """The small helpers the config merge is built out of."""

    print('== config merge helpers ==')
    items: list[str] = []
    pld.append_if_not_in('a', items)
    pld.append_if_not_in('a', items)
    pld.append_if_not_in('b', items)
    results.expect_eq('appending skips duplicates', items, ['a', 'b'])

    results.expect_eq(
        'an empty list quotes to nothing',
        pld.str_list_quote_and_comma_delimit([]),
        '',
    )
    results.expect_eq(
        'one item needs no separator',
        pld.str_list_quote_and_comma_delimit(['a']),
        "'a'",
    )
    results.expect_eq(
        'several items are comma separated',
        pld.str_list_quote_and_comma_delimit(['a', 'b']),
        "'a', 'b'",
    )


def test_command_line_handling(
    results: Results, pl: ModuleType, pld: ModuleType
) -> None:
    """
    privleapd's own command line. --check-config is what a package's
    postinst and systemcheck rely on to tell a good config from a bad one, so
    its exit code has to be right; an unrecognised argument must be refused
    rather than ignored.
    """

    print('== the privleapd command line behaves ==')
    saved_argv: list[str] = sys.argv
    saved_umask: Any = pld.PrivleapdGlobal.check_config_mode
    with ConfigDirForCheck(pl) as conf_path:
        try:
            cases: list[tuple[str, list[str], int, str]] = [
                ('--help', ['privleapd', '--help'], 0, 'privleapd ['),
                ('-h', ['privleapd', '-h'], 0, 'privleapd ['),
                ('-?', ['privleapd', '-?'], 0, 'privleapd ['),
                (
                    'an unrecognised argument',
                    ['privleapd', '--nonsense'],
                    2,
                    'Unrecognized argument',
                ),
            ]
            for label, argv, want, want_text in cases:
                pld.PrivleapdGlobal.check_config_mode = False
                sys.argv = argv
                exit_code, output = _main_output(pld)
                results.expect_eq(f"{label} exits {want}", exit_code, want)
                results.check(
                    f"{label} says why (not just the wrong exit code)",
                    want_text in output,
                )

            saved_dirs: Any = pld.PrivleapdGlobal.config_dir_list
            try:
                pld.PrivleapdGlobal.config_dir_list = [pl.Path(conf_path)]
                pld.PrivleapdGlobal.check_config_mode = False
                sys.argv = ['privleapd', '--check-config']
                results.expect_eq(
                    '--check-config accepts a good config',
                    _main_exit_code(pld),
                    0,
                )

                with open(
                    os.path.join(conf_path, 'bad.conf'), 'w', encoding='utf-8'
                ) as handle:
                    handle.write('User=root\n')
                pld.PrivleapdGlobal.check_config_mode = False
                sys.argv = ['privleapd', '-C']
                results.expect_eq(
                    '--check-config refuses a bad config',
                    _main_exit_code(pld),
                    1,
                )
            finally:
                pld.PrivleapdGlobal.config_dir_list = saved_dirs
        finally:
            sys.argv = saved_argv
            pld.PrivleapdGlobal.check_config_mode = saved_umask


class ConfigDirForCheck:
    """A config directory holding one valid config file."""

    def __init__(self, pl: ModuleType) -> None:
        self.pl: ModuleType = pl
        self.tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.saved_check: Any = None

    def __enter__(self) -> str:
        self.tmpdir = tempfile.TemporaryDirectory(prefix='privleap-cli-')
        path: str = os.path.join(self.tmpdir.name, 'conf.d')
        os.mkdir(path, 0o755)
        ## getattr_static so the staticmethod descriptor itself is saved.
        ## A plain class attribute read hands back the underlying
        ## function, and restoring that would leave PrivleapCommon with an
        ## ordinary method that binds an instance as its first argument.
        self.saved_check = inspect.getattr_static(
            self.pl.PrivleapCommon, 'check_secure_file_permissions'
        )
        self.pl.PrivleapCommon.check_secure_file_permissions = staticmethod(
            lambda _file_id: True
        )
        with open(
            os.path.join(path, 'good.conf'), 'w', encoding='utf-8'
        ) as handle:
            handle.write(
                f"[action:act]\nCommand=true\n"
                f"AuthorizedUsers={current_username()}\n"
            )
        return path

    def __exit__(self, *_exc: Any) -> None:
        self.pl.PrivleapCommon.check_secure_file_permissions = (
            self.saved_check
        )
        if self.tmpdir is not None:
            self.tmpdir.cleanup()
            self.tmpdir = None


def _main_output(pld: ModuleType) -> tuple[int, str]:
    """
    Run privleapd's main() with sys.argv already set, returning its exit code
    and everything it printed.

    The output matters as much as the code here: this suite runs
    unprivileged, so main() exits 1 from ensure_running_as_root() too. An
    argument check that had been deleted entirely would still produce exit 1
    and look correct.
    """

    saved_stdout: Any = sys.stdout
    saved_stderr: Any = sys.stderr
    captured: io.StringIO = io.StringIO()
    try:
        sys.stdout = captured
        sys.stderr = captured
        try:
            pld.main()
        except SystemExit as exc:
            return int(exc.code or 0), captured.getvalue()
        return -1, captured.getvalue()
    finally:
        sys.stdout = saved_stdout
        sys.stderr = saved_stderr


def _main_exit_code(pld: ModuleType) -> int:
    """
    Run privleapd's main() with sys.argv already set, returning the exit code
    it chose. Every path main() takes for these arguments ends in sys.exit
    before any socket is opened.
    """

    saved_stdout: Any = sys.stdout
    saved_stderr: Any = sys.stderr
    # pylint: disable=consider-using-with
    # Rationale:
    #   consider-using-with: the sink has to outlive the redirect it backs,
    #     and is closed alongside it in the same finally.
    sink: Any = open(os.devnull, 'w', encoding='utf-8')
    try:
        sys.stdout = sink
        sys.stderr = sink
        try:
            pld.main()
        except SystemExit as exc:
            return int(exc.code or 0)
        return -1
    finally:
        sys.stdout = saved_stdout
        sys.stderr = saved_stderr
        sink.close()


def _returns_normally(func: Callable[[], Any]) -> bool:
    """True if func returns without raising."""

    try:
        func()
    except (Exception, SystemExit):  # pylint: disable=broad-exception-caught
        return False
    return True


def _exits_with(func: Callable[[], Any], code: int) -> bool:
    """True if func exits with the given code."""

    try:
        func()
    except SystemExit as exc:
        return int(exc.code or 0) == code
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    return False


def test_action_exit_status_normalizes_signal_deaths(
    results: Results, pl: ModuleType
) -> None:
    """
    The exit status the daemon reports for a finished action must stay within
    0-255. A normal exit passes through; a signal death (negative Popen
    returncode) maps to 128+signal as a shell does, so a SIGKILL'd action
    surfaces to the client as 137, not a byte-wrapped 247.
    """

    print('== an action exit status maps a signal death to 128+signal ==')
    common: Any = pl.PrivleapCommon
    cases: list[tuple[int, int]] = [
        (0, 0),
        (1, 1),
        (255, 255),
        (-signal.SIGINT, 128 + int(signal.SIGINT)),
        (-signal.SIGTERM, 128 + int(signal.SIGTERM)),
        (-signal.SIGKILL, 128 + int(signal.SIGKILL)),
    ]
    for returncode, want in cases:
        got: int = common.exit_status_from_returncode(returncode)
        results.expect_eq(
            f'returncode {returncode} -> exit status', got, want
        )
        results.check(
            f'returncode {returncode} stays within 0-255',
            0 <= got <= 255,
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
        description='privleapd control and lifecycle tests'
    )
    parser.add_argument(
        '--seed', type=int, default=1, help='accepted for interface parity'
    )
    parser.parse_args()

    pl: ModuleType = import_privleap()
    pld: ModuleType = import_privleapd()
    results: Results = Results()

    run_test(results, test_create_refuses_the_accounts_it_should, pl, pld)
    run_test(results, test_destroy_outcomes, pl, pld)
    run_test(results, test_destroy_survives_a_missing_socket_file, pl, pld)
    run_test(results, test_pruning_removes_no_longer_allowed_accounts, pl, pld)
    run_test(results, test_group_membership_is_re_read_every_time, pl, pld)
    run_test(results, test_dangling_primary_group_does_not_lock_out, pl, pld)
    run_test(results, test_control_session_dispatch, pl, pld)
    run_test(results, test_reload_reports_success_and_failure, pl, pld)
    run_test(results, test_parse_config_files_fails_when_none_are_found, pl, pld)
    run_test(results, test_parse_config_files_survives_a_broken_file, pl, pld)
    run_test(results, test_send_failures_are_survivable, pl, pld)
    run_test(results, test_comm_session_rejects_a_revoked_account, pl, pld)
    run_test(results, test_first_message_must_be_a_request, pl, pld)
    run_test(results, test_midaction_client_msg_handling, pl, pld)
    run_test(results, test_stdin_backpressure_bounds_the_daemon_buffer, pl, pld)
    run_test(results, test_startup_refuses_a_second_daemon, pl, pld)
    run_test(results, test_state_dir_lifecycle, pl, pld)
    run_test(results, test_persistent_sockets_are_opened, pl, pld)
    run_test(results, test_root_requirement, pld)
    run_test(results, test_config_list_helpers, pld)
    run_test(results, test_command_line_handling, pl, pld)
    run_test(results, test_action_exit_status_normalizes_signal_deaths, pl)

    print('')
    return results.report('daemon control test')


if __name__ == '__main__':
    sys.exit(main())
