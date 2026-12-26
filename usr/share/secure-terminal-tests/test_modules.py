#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Tests for secure-terminal's pure, Qt-free support modules: the single-instance
## IPC framing (ipc), session persistence (session) and drop-in settings
## (settings). These exercise the happy paths AND the defensive error branches
## (unreachable/unreadable paths, short or malformed frames) that the GUI relies on
## to never crash. No Qt is imported, so this runs headless with only python3.

import os
import fcntl
import sys
import json
import glob
import shutil
import socket
import struct
import tempfile
import threading
import time

try:
    from secure_terminal import ipc, session, settings, resource_isolation
except Exception as exc:  # fail closed: a required dependency must not silently skip
    sys.stderr.write('secure-terminal-tests: FAIL missing dependency: '
                     '%s\n' % exc)
    sys.exit(1)

_failures = 0


def ok(cond, msg):
    global _failures
    if cond:
        print('ok   %s' % msg)
    else:
        _failures += 1
        print('FAIL: %s' % msg)


def eq(got, want, msg):
    ok(got == want, '%s (got %r, want %r)' % (msg, got, want))


# ============================ ipc =============================================

# --- Framer: a partial frame yields None until the payload is complete ---------
_fr = ipc.Framer()
ok(_fr.feed(b'\x00') is None, 'Framer: fewer than 4 header bytes -> None')
_fr_p = ipc.Framer()
ok(_fr_p.feed(struct.pack('<I', 100) + b'partial') is None,
   'Framer: header present but payload incomplete -> None')

_fr2 = ipc.Framer()
_payload = b'{"x":1}'
ok(_fr2.feed(ipc.frame(_payload)) == _payload,
   'Framer: a complete frame returns the exact payload')

_fr3 = ipc.Framer()
_raised = False
try:
    _fr3.feed(struct.pack('<I', ipc._MAX_REQUEST + 1) + b'..')
except ValueError:
    _raised = True
ok(_raised, 'Framer: an over-long frame raises ValueError')


# --- ensure_socket_dir chmods the dir owner-only; a chmod failure is swallowed -
_run_dir = tempfile.mkdtemp()
os.environ['XDG_RUNTIME_DIR'] = _run_dir
_made = ipc.ensure_socket_dir()
ok(os.path.isdir(_made) and (os.stat(_made).st_mode & 0o777) == 0o700,
   'ensure_socket_dir: creates an owner-only (0700) directory')

_orig_chmod = os.chmod
def _boom_chmod(*_a, **_k):
    raise OSError('chmod denied')
os.chmod = _boom_chmod
try:
    ipc.ensure_socket_dir()             # pre-existing dir + failing chmod
    ok(True, 'ensure_socket_dir: a failed chmod is swallowed, not raised')
finally:
    os.chmod = _orig_chmod

# REGRESSION (finding #6): ensure_socket_dir must make EVERY missing component 0700, not
# just the leaf. os.makedirs(mode=) applies the mode only to the leaf and lets umask widen
# any intermediate dir it creates -- a world-traversable parent under the same-UID-only
# 0700 contract. Point XDG_RUNTIME_DIR at a MISSING nested path so intermediate dirs must
# be created. CANARY: with umask 0 the old makedirs left every intermediate at 0777.
_chain_base = tempfile.mkdtemp()
_saved_umask = os.umask(0)
try:
    os.environ['XDG_RUNTIME_DIR'] = os.path.join(_chain_base, 'xx', 'yy', 'zz')
    _leaf = ipc.ensure_socket_dir()
    _components = [os.path.join(_chain_base, 'xx'),
                   os.path.join(_chain_base, 'xx', 'yy'),
                   os.path.join(_chain_base, 'xx', 'yy', 'zz'),
                   _leaf]
    _widened = [d for d in _components
                if not os.path.isdir(d) or (os.stat(d).st_mode & 0o777) != 0o700]
    ok(not _widened,
       'ensure_socket_dir: every created component is 0700, not just the leaf '
       '(no world-traversable intermediate dir)')
finally:
    os.umask(_saved_umask)
    os.environ['XDG_RUNTIME_DIR'] = _run_dir   # restore for the send_request tests below

# COVERAGE (finding #6 inner chmod branch): _makedirs_private mkdir's each MISSING component
# then chmod's it 0700 to defeat umask; that chmod can fail on a restrictive fs and must be
# swallowed, exactly like the leaf chmod above. The pre-existing-dir chmod test does not reach
# it (FileExistsError returns first), so create a FRESH nested dir WHILE chmod fails.
_boom_base = tempfile.mkdtemp()
os.chmod = _boom_chmod
try:
    os.environ['XDG_RUNTIME_DIR'] = os.path.join(_boom_base, 'aa', 'bb')
    ipc.ensure_socket_dir()             # creates aa/bb/secure-terminal; each inner chmod raises
    ok(True, 'ensure_socket_dir: a failing chmod while CREATING a component is swallowed')
finally:
    os.chmod = _orig_chmod
    os.environ['XDG_RUNTIME_DIR'] = _run_dir


# --- send_request talks to a real same-UID server over the framed protocol -----
def _serve_once(path, responder):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def run():
        try:
            conn, _ = srv.accept()
            try:
                responder(conn)
            finally:
                conn.close()
        except OSError:
            pass                # the client may have hung up; the thread just ends
        finally:
            srv.close()

    thread = threading.Thread(target=run)
    thread.daemon = True
    thread.start()
    return thread


def _read_frame(conn):
    head = b''
    while len(head) < 4:
        chunk = conn.recv(4 - len(head))
        if not chunk:
            return b''
        head += chunk
    (length,) = struct.unpack('<I', head)
    body = b''
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            break
        body += chunk
    return body


_sock_path = ipc.socket_path('default')

# happy path: the server echoes a valid framed verdict
def _valid(conn):
    _read_frame(conn)
    conn.sendall(ipc.frame(json.dumps({'verdict': 'allow'}).encode('utf-8')))
_t = _serve_once(_sock_path, _valid)
_reply = ipc.send_request('default', {'op': 'ping'})
_t.join(timeout=2)
os.unlink(_sock_path)
eq(_reply, {'verdict': 'allow'}, 'send_request: returns the parsed reply dict')

# no server reachable -> None
eq(ipc.send_request('default', {'op': 'ping'}), None,
   'send_request: no server listening -> None')

# server accepts then closes with nothing -> empty read is a FAILED exchange -> None
# (a bound primary whose Qt loop is not yet serving does exactly this)
def _empty(conn):
    _read_frame(conn)
_t = _serve_once(_sock_path, _empty)
_reply = ipc.send_request('default', {'op': 'ping'})
_t.join(timeout=2)
os.unlink(_sock_path)
eq(_reply, None, 'send_request: a server that sends nothing -> None (empty reply)')

# server replies with a zero-length frame -> treated as empty -> None
def _zerolen(conn):
    _read_frame(conn)
    conn.sendall(struct.pack('<I', 0))
_t = _serve_once(_sock_path, _zerolen)
_reply = ipc.send_request('default', {'op': 'ping'})
_t.join(timeout=2)
os.unlink(_sock_path)
eq(_reply, None, 'send_request: a zero-length reply frame -> None')

# server promises a long payload but sends fewer bytes then closes -> None
def _short(conn):
    _read_frame(conn)
    conn.sendall(struct.pack('<I', 100) + b'only-ten!!')
_t = _serve_once(_sock_path, _short)
_reply = ipc.send_request('default', {'op': 'ping'})
_t.join(timeout=2)
os.unlink(_sock_path)
eq(_reply, None,
   'send_request: a truncated payload -> None (incomplete frame dropped)')

# server replies with a valid frame carrying non-JSON -> ValueError -> None
def _badjson(conn):
    _read_frame(conn)
    conn.sendall(ipc.frame(b'not json at all'))
_t = _serve_once(_sock_path, _badjson)
_reply = ipc.send_request('default', {'op': 'ping'})
_t.join(timeout=2)
os.unlink(_sock_path)
eq(_reply, None, 'send_request: a non-JSON reply -> None (exchange failed)')

# REGRESSION (finding #5): the receive is bounded by ONE cumulative wall-clock deadline,
# not a per-recv timeout that a trickling same-UID peer could reset indefinitely to hold
# the ctl/launch client open past its budget. _recv_exactly takes the deadline directly
# (its signature changed -- the old (sock, count) form TypeErrors here, a clean canary).
# a) a deadline already in the past returns None at once, without blocking:
_p1, _p2 = socket.socketpair()
try:
    _t0 = time.monotonic()
    eq(ipc._recv_exactly(_p1, 4, time.monotonic() - 1.0), None,
       '_recv_exactly: a passed deadline returns None immediately')
    ok(time.monotonic() - _t0 < 0.5,
       '_recv_exactly: a passed deadline returns AT ONCE (no blocking wait)')
finally:
    _p1.close(); _p2.close()
# b) no data before the deadline: the recv times out and returns None PROMPTLY (the
# deadline is honoured, not reset per-recv):
_p1, _p2 = socket.socketpair()
try:
    _t0 = time.monotonic()
    eq(ipc._recv_exactly(_p1, 4, time.monotonic() + 0.1), None,
       '_recv_exactly: no data before the deadline returns None')
    ok(time.monotonic() - _t0 < 1.0,
       '_recv_exactly: honours the deadline promptly (no unbounded wait)')
finally:
    _p1.close(); _p2.close()
# c) a PARTIAL read then silence: the deadline still bounds the wait for the rest, so a
# peer that trickles 2 of 4 bytes then stalls cannot hold the caller open forever:
_p1, _p2 = socket.socketpair()
try:
    _p2.sendall(b'ab')                     # 2 of 4 bytes, then nothing more
    eq(ipc._recv_exactly(_p1, 4, time.monotonic() + 0.1), None,
       '_recv_exactly: a partial read then silence still returns None at the deadline')
finally:
    _p1.close(); _p2.close()


# ============================ session ========================================

_state_root = tempfile.mkdtemp()
os.environ['XDG_STATE_HOME'] = _state_root

# a round-trip: save then load restores the tabs and their scrollback, each log
# keyed by the tab's durable id (not its position)
session.save([{'uid': 0, 'name': 'one', 'text': 'hello\nworld'},
              {'uid': 1, 'name': 'two', 'text': 'second'}])
_loaded = session.load()
eq([t.get('name') for t in _loaded], ['one', 'two'],
   'session: save/load restores the tab order and names')
eq(_loaded[0].get('text'), 'hello\nworld',
   'session: a tab scrollback is restored from its own log file')
eq(_loaded[0].get('uid'), 0,
   'session: a tab durable id round-trips through the index')

# the log file is named by the durable id, not the list position
session.save([{'uid': 7, 'name': 'gap', 'text': 'z'}])
ok(os.path.exists(session._log_path(7))
   and not os.path.exists(session._log_path(0)),
   'session: the scrollback log is keyed by the tab id (tab-7.log, not tab-0.log)')
eq(session.load()[0].get('text'), 'z',
   'session: a gap-id tab loads its own tab-<id>.log')

# a tab's working directory round-trips through the index (so restore can cd back)
session.save([{'uid': 0, 'name': 'w', 'cwd': '/known/work/dir', 'text': ''}])
eq(session.load()[0].get('cwd'), '/known/work/dir',
   'session: a tab cwd is saved and restored in the index')
session.save([{'uid': 0, 'name': 'one', 'text': 'hello\nworld'},
              {'uid': 1, 'name': 'two', 'text': 'second'}])   # two-tab fixture

# closing a tab drops the stale log of the removed id
session.save([{'uid': 0, 'name': 'only', 'text': 'x'}])
ok(not os.path.exists(session._log_path(1)),
   'session: a session that no longer holds an id removes its now-stale tab log')

# save() must not ALIAS a uid-less tab's fallback key onto a real uid's log (offload #3).
# A tab lacking a valid uid falls back to a free key; that key must skip every real uid, else
# its scrollback would clobber a real tab's tab-<uid>.log (load() already anti-aliases reads).
session.save([{'uid': 1, 'name': 'real', 'text': 'REAL-ONE'},
              {'name': 'nouid', 'text': 'NO-UID'}])   # 2nd tab: no uid, list position 1 == uid 1
with open(session._log_path(1), encoding='utf-8') as _h:
    eq(_h.read(), 'REAL-ONE',
       'session: a uid-less tab does not clobber a real tab whose uid == its list position')
# a uid-less tab whose first free key (0) is TAKEN by a real uid must skip to the next free key
# (the free-key search), never clobbering the real tab's tab-0.log.
session.save([{'uid': 0, 'name': 'zero', 'text': 'ZERO'},
              {'name': 'free', 'text': 'FREE'}])
with open(session._log_path(0), encoding='utf-8') as _h:
    eq(_h.read(), 'ZERO', 'session: a uid-less tab skips a real uid 0 (free-key search), no clobber')
with open(session._log_path(1), encoding='utf-8') as _h:
    eq(_h.read(), 'FREE', 'session: the uid-less tab took the next free key (tab-1.log)')
# a DUPLICATE valid uid keeps the FIRST occurrence's log (mirrors load() restoring the dup empty)
session.save([{'uid': 3, 'name': 'first', 'text': 'FIRST'},
              {'uid': 3, 'name': 'dup', 'text': 'SECOND'}])
with open(session._log_path(3), encoding='utf-8') as _h:
    eq(_h.read(), 'FIRST',
       'session: a duplicate uid does not clobber the first tab holding that log')

# cap_text keeps only the most recent lines
eq(session.cap_text('a\nb\nc\nd', 2), 'c\nd', 'session: cap_text keeps the tail')

# a non-dict index entry is skipped; a dict entry with no uid (a pre-durable-id
# session.json) loads empty, no crash
session._write_atomic(session.session_path(),
                      json.dumps({'tabs': [123, {'name': 'nolog'}]}))
_loaded = session.load()
eq([t.get('name') for t in _loaded], ['nolog'],
   'session: a non-dict index entry is skipped')
eq(_loaded[0].get('text'), '',
   'session: a dict entry with no uid restores an empty scrollback')

# a dict entry WITH a valid uid but no log file on disk restores empty (the
# missing-log branch, distinct from the no-uid branch above)
session._write_atomic(session.session_path(),
                      json.dumps({'tabs': [{'uid': 4242, 'name': 'gone'}]}))
eq(session.load()[0].get('text'), '',
   'session: a valid uid whose log file is missing restores an empty scrollback')

# a corrupt session.json -> empty session, never raises
session._write_atomic(session.session_path(), 'this is not json')
eq(session.load(), [], 'session: a corrupt index loads as an empty session')

# a well-formed object whose 'tabs' is not a list -> empty session
session._write_atomic(session.session_path(), json.dumps({'tabs': 'nope'}))
eq(session.load(), [], "session: a non-list 'tabs' value loads as empty")

# window geometry blob round-trips; anything not a non-empty string -> None (#77)
session.save([{'uid': 0, 'name': 'a', 'text': ''}], 'QkxPQg==')
eq(session.load_window(), 'QkxPQg==', 'session: the window geometry blob round-trips')
session.save([{'uid': 0, 'name': 'a', 'text': ''}])                 # no window arg
eq(session.load_window(), None, 'session: no saved window -> None')
session.save([{'uid': 0, 'name': 'a', 'text': ''}], '')             # empty string ignored
eq(session.load_window(), None, 'session: an empty window blob is not saved')
session.save([{'uid': 0, 'name': 'a', 'text': ''}], 123)            # non-str ignored
eq(session.load_window(), None, 'session: a non-string window value is not saved')
session._write_atomic(session.session_path(), 'not json')
eq(session.load_window(), None, 'session: load_window on corrupt json -> None')
session._write_atomic(session.session_path(), json.dumps(['a', 'list']))
eq(session.load_window(), None, 'session: load_window on a non-dict payload -> None')
session._write_atomic(session.session_path(), json.dumps({'tabs': [], 'window': 9}))
eq(session.load_window(), None, 'session: a non-string saved window loads as None')

# active-tab index round-trips; out-of-range / non-int / corrupt -> None (#88)
session.save([{'uid': 0, 'name': 'a', 'text': ''},
              {'uid': 1, 'name': 'b', 'text': ''}], active=1)
eq(session.load_active(), 1, 'session: the active-tab index round-trips')
session.save([{'uid': 0, 'name': 'a', 'text': ''}], active=5)         # out of range -> dropped
eq(session.load_active(), None, 'session: an out-of-range active index is not saved')
session.save([{'uid': 0, 'name': 'a', 'text': ''}])                   # no active arg
eq(session.load_active(), None, 'session: no saved active -> None')
session._write_atomic(session.session_path(), 'not json')
eq(session.load_active(), None, 'session: load_active on corrupt json -> None')
session._write_atomic(session.session_path(), json.dumps(['x']))
eq(session.load_active(), None, 'session: load_active on a non-dict payload -> None')
session._write_atomic(session.session_path(), json.dumps({'tabs': [], 'active': -1}))
eq(session.load_active(), None, 'session: a negative saved active loads as None')
# a non-dict tab entry (a corrupt/hand-edited file) is dropped by load(), so the active
# index must be REMAPPED to the dict-only list load() returns -- else the wrong tab is
# focused. raw active 1 with a leading non-dict entry -> dict index 0 (the real first tab)
session._write_atomic(session.session_path(), json.dumps(
    {'tabs': ['bogus', {'uid': 0, 'name': 'A'}, {'uid': 1, 'name': 'B'}], 'active': 1}))
eq([t.get('name') for t in session.load()], ['A', 'B'],
   'session: load() drops the non-dict entry, keeping the two real tabs')
eq(session.load_active(), 0,
   'session: active is remapped past a dropped non-dict entry (focuses tab A, not B)')
session._write_atomic(session.session_path(), json.dumps(
    {'tabs': ['bogus', {'name': 'A'}], 'active': 0}))
eq(session.load_active(), None,
   'session: an active index pointing AT a non-dict entry loads as None')

# clear removes the index and logs; a second clear on nothing is a no-op
session.clear()
ok(not os.path.exists(session.session_path()),
   'session: clear removes the saved index')
session.clear()
ok(True, 'session: clear on an already-empty state does not raise')

# _log_indices on a missing state dir -> [] (listdir OSError swallowed)
os.environ['XDG_STATE_HOME'] = os.path.join(_state_root, 'does', 'not', 'exist')
eq(session._log_indices(), [],
   'session: an unreadable state dir yields no log indices')

# save when the state dir cannot be created (its parent is a file) -> swallowed
_blocker = os.path.join(_state_root, 'blocker')
with open(_blocker, 'w', encoding='utf-8') as _h:
    _h.write('x')
os.environ['XDG_STATE_HOME'] = os.path.join(_blocker, 'sub')
session.save([{'uid': 0, 'name': 'a', 'text': 'a'}])
ok(True, 'session: save is best-effort when its directory cannot be created')
os.environ['XDG_STATE_HOME'] = _state_root

# durable-id file helpers: per-id scratch export names + closed-tab / orphan cleanup
_purge_root = tempfile.mkdtemp()
os.environ['XDG_STATE_HOME'] = _purge_root
session.ensure_state_dir()
eq(os.path.basename(session.tab_file('transcript', 3)), 'transcript-3.txt',
   'session: tab_file names a per-id scratch export')
# lay down a live tab (id 4) and an orphan (id 9): a log + the scratch trio for each
for _uid in (4, 9):
    session._write_atomic(session._log_path(_uid), 'log%d' % _uid)
    for _stem in ('transcript', 'screen', 'state-dump'):
        session._write_atomic(session.tab_file(_stem, _uid), 'x')
session.purge_orphans({4})               # id 9 has no live owner
ok(os.path.exists(session._log_path(4))
   and os.path.exists(session.tab_file('transcript', 4)),
   'session: purge_orphans keeps a live tab id file set')
ok(not os.path.exists(session._log_path(9))
   and not os.path.exists(session.tab_file('transcript', 9))
   and not os.path.exists(session.tab_file('state-dump', 9)),
   'session: purge_orphans removes every file of an id with no live owner')
session.purge_tab_files(4)               # a single-tab close discards its files
ok(not os.path.exists(session._log_path(4))
   and not os.path.exists(session.tab_file('screen', 4)),
   'session: purge_tab_files removes a closed tab log + scratch trio')
session.purge_tab_files(4)               # already gone -> best-effort no-op
ok(True, 'session: purge_tab_files on a missing id does not raise')
os.environ['XDG_STATE_HOME'] = os.path.join(_purge_root, 'nope', 'x')
session.purge_orphans(set())             # unreadable state dir -> swallowed
ok(True, 'session: purge_orphans on a missing state dir does not raise')
os.environ['XDG_STATE_HOME'] = _state_root

# load() is defensive against a crafted/corrupt index: a JSON bool id (True==1) must
# not read tab-1.log (scrollback aliasing), and a DUPLICATE id must not clone one tab's
# history onto two tabs
_load_root = tempfile.mkdtemp()
os.environ['XDG_STATE_HOME'] = _load_root
session.ensure_state_dir()
session._write_atomic(session._log_path(1), 'REAL_TAB_1')
session._write_atomic(session.session_path(),
                      json.dumps({'tabs': [{'uid': True, 'name': 'boolid'},
                                           {'uid': 1, 'name': 'real'}]}))
_bl = session.load()
eq(_bl[0].get('text'), '',
   'session: a JSON-bool id is rejected (no scrollback aliasing from True==1)')
eq(_bl[1].get('text'), 'REAL_TAB_1', 'session: the real id-1 tab still loads its own log')
session._write_atomic(session._log_path(7), 'ONLY_ONCE')
session._write_atomic(session.session_path(),
                      json.dumps({'tabs': [{'uid': 7, 'name': 'first'},
                                           {'uid': 7, 'name': 'second'}]}))
_dl = session.load()
eq((_dl[0].get('text'), _dl[1].get('text')), ('ONLY_ONCE', ''),
   'session: a duplicate id loads once; the clone restores empty (no history aliasing)')
# save() keeps its "Never raises" contract for a tab dict with no uid (positional log)
session.save([{'text': 'nouid'}])
ok(os.path.exists(session._log_path(0)),
   'session: save() tolerates a missing uid (never raises; falls back to the position)')
os.environ['XDG_STATE_HOME'] = _state_root

# per-instance state namespacing: each group owns an isolated subtree, a crafted group
# is sanitized to one safe component, a throwaway self-removes, and gc prunes stale ones
_ns_root = tempfile.mkdtemp()
os.environ['XDG_STATE_HOME'] = _ns_root
eq(session.instance_group(), 'default', 'session: the default instance group is "default"')
ok(os.path.basename(session._state_dir()) == 'default',
   'session: the default group state dir is the default/ subtree')
session.set_instance_group('work')
session.save([{'uid': 0, 'name': 'w', 'text': 'WORK'}])
session.set_instance_group('default')
session.save([{'uid': 0, 'name': 'd', 'text': 'DEF'}])
session.set_instance_group('work')
eq(session.load()[0].get('text'), 'WORK',
   'session: instance groups are isolated -- one group never reads another\'s log')
# the state subtree keys off the SAME sanitizer as the socket (ipc.safe_group), so a
# name that maps to the same string is the same instance; a traversal / empty name is
# reduced to one in-tree component
import secure_terminal.ipc as _ipc_ns                              # noqa: E402
eq(session._dir_safe('foo/bar'), _ipc_ns.safe_group('foo/bar'),
   'session: the state subtree name matches the socket identity (same sanitizer)')
session.set_instance_group('../../etc')          # traversal must not escape the state dir
_esc = session._state_dir()
ok(os.path.dirname(_esc) == os.path.join(_ns_root, 'secure-terminal')
   and '/' not in os.path.basename(_esc),
   'session: a crafted instance group is sanitized to one in-tree component')
# a throwaway gets a random isolated subtree with a marker; removing it touches only itself
session.set_instance_throwaway()
_tdir = session._state_dir()
ok(os.path.isfile(os.path.join(_tdir, session._THROWAWAY_MARKER)),
   'session: a throwaway subtree is created with a throwaway marker')
session.save([{'uid': 0, 'text': 'THROW'}])
session.remove_instance()
ok(not os.path.exists(_tdir), 'session: remove_instance removes only its own subtree')
session.set_instance_group('default')
eq(session.load()[0].get('text'), 'DEF',
   'session: remove_instance left the other groups intact')
# gc prunes a stale MARKED throwaway; a NAMED group is never swept even if its name
# looks like a throwaway id and it is old (identified by the marker, not the name)
session.set_instance_throwaway()
session.save([{'uid': 0, 'text': 'x'}])
_old_dir = session._state_dir()
session.set_instance_group('deadbeef1234')       # a NAMED group with a uuid-like name
session.save([{'uid': 0, 'text': 'named'}])
_named_dir = session._state_dir()
os.utime(_old_dir, (0, 0))                        # age both to 1970
os.utime(_named_dir, (0, 0))
session.gc_instances(max_age_days=30)
ok(not os.path.exists(_old_dir), 'session: gc_instances prunes a stale MARKED throwaway')
ok(os.path.isdir(_named_dir),
   'session: gc_instances never sweeps a named group (no marker), even a uuid-like name')
# set_instance_throwaway is best-effort: an unwritable state dir (its parent is a file)
# must not raise -- the marker just goes unwritten
_blk = os.path.join(_ns_root, 'blockfile')
with open(_blk, 'w', encoding='utf-8') as _h:
    _h.write('x')
os.environ['XDG_STATE_HOME'] = os.path.join(_blk, 'sub')
session.set_instance_throwaway()
ok(True, 'session: set_instance_throwaway is best-effort when its dir cannot be created')
session.gc_instances()                            # unreadable root (parent is a file)
ok(True, 'session: gc_instances on an unreadable state root does not raise')
os.environ['XDG_STATE_HOME'] = _ns_root
session.set_instance_group('default')
os.environ['XDG_STATE_HOME'] = _state_root


# ============================ settings =======================================

_cfg_root = tempfile.mkdtemp()
os.environ['XDG_CONFIG_HOME'] = _cfg_root

# the user drop-in directory is the highest-precedence search path
ok(settings.config_dirs()[-1].endswith('secure-terminal.d'),
   'settings: config_dirs ends with the user drop-in directory')

# Isolate from HOST system drop-ins: _system_dirs is hardcoded (not XDG-driven), so
# without this settings.load() merges the real /etc/secure-terminal.d + /usr/local/etc
# admin configs -- a live remote_control=true there would make the locked-key assertion
# below fail spuriously. The suite-wide convention (cf. test_secure_terminal/test_widget).
_o_sysd0 = settings._system_dirs
settings._system_dirs = lambda: [tempfile.mkdtemp(prefix='st-emptysys-')]
try:
    # save then load round-trips a user value; a locked key is NOT written out
    settings.save({'font_size': '12', 'theme': 'dark', 'remote_control': 'on'},
                  locked=('remote_control',))
    _cfg = settings.load()
    eq(_cfg.get('font_size'), '12', 'settings: a saved user value is loaded back')
    ok('remote_control' not in _cfg,
       'settings: a locked key is not persisted to the user file')
    ok(not _cfg.is_locked('font_size'),
       'settings: an unlocked key reports is_locked False')

    # save() excludes PRIVILEGED_ONLY (remote_control) INDEPENDENT of the caller's
    # locked=: a direct save with no locked= must still never persist it (defence in
    # depth -- a future caller that forgets locked= must not write the admin-only key).
    settings.save({'remote_control': 'true', 'zoom': '4'})   # NB: no locked= passed
    _rcd: dict[str, str] = {}
    settings._parse_into(settings.user_config_file(), _rcd)
    ok('remote_control' not in _rcd,
       'settings: save() never persists a PRIVILEGED_ONLY key even without locked=')
    eq(_rcd.get('zoom'), '4', 'settings: save() still writes the unlocked keys')
finally:
    settings._system_dirs = _o_sysd0

# ---- set_user_key / update_user honor an admin lock -------------------------
# The lock path is exercised by monkeypatching _system_dirs in-process (the
# suite-wide convention, cf. test_widget.py); production keeps these dirs fixed to
# the root-writable privileged folders, so a lock can be neither set nor bypassed
# without root. set_user_key/update_user are the Finding-1/2 writers; test_widget
# already covers load()/save-locked/violations/UI.
_lk_sys = tempfile.mkdtemp(prefix='st-sys-')
_lk_usr = tempfile.mkdtemp(prefix='st-usr-')
_orig_sysd, _orig_usrd = settings._system_dirs, settings._user_config_dir
settings._system_dirs = lambda: [_lk_sys]
settings._user_config_dir = lambda: _lk_usr
try:
    with open(os.path.join(_lk_sys, '10_admin.conf'), 'w', encoding='utf-8') as _h:
        _h.write('lock=clip_warn_any\nclip_warn_any=true\n')

    def _user_file_keys():
        _d: dict[str, str] = {}
        settings._parse_into(settings.user_config_file(), _d)
        return _d

    # set_user_key never writes the admin-locked key to the (dead) user file
    settings.set_user_key('clip_warn_any', 'false')
    ok('clip_warn_any' not in _user_file_keys(),
       'settings: set_user_key drops an admin-locked key')
    settings.set_user_key('theme', 'mono')
    eq(_user_file_keys().get('theme'), 'mono',
       'settings: set_user_key persists a non-locked key')
    eq(settings.load().get('clip_warn_any'), 'true',
       'settings: the admin lock value still wins after set_user_key')

    # update_user drops the locked key but PRESERVES a key an earlier writer set
    # here that is `theme`, from the set_user_key above; the tray-set clip_warn_any
    # is locked so it drops, so the clip_warn_any-specific no-clobber contract is
    # the integration test in test_mainwin. This covers the generic merge property.
    settings.update_user({'clip_warn_any': 'false', 'font_size': '20'})
    _uf = _user_file_keys()
    ok('clip_warn_any' not in _uf, 'settings: update_user drops an admin-locked key')
    eq(_uf.get('font_size'), '20', 'settings: update_user persists a non-locked key')
    eq(_uf.get('theme'), 'mono',
       'settings: update_user preserves a key another writer set (no clobber)')
finally:
    settings._system_dirs, settings._user_config_dir = _orig_sysd, _orig_usrd

# ---- a non-UTF-8 user file is defensive: never raises AND never clobbered ---
_bad_usr = tempfile.mkdtemp(prefix='st-badutf-')
_orig_bud = settings._user_config_dir
settings._user_config_dir = lambda: _bad_usr
try:
    _bad_bytes = b'theme=dark\nzoom=150\nclip_warn_any=\xff\n'
    with open(settings.user_config_file(), 'wb') as _bh:
        _bh.write(_bad_bytes)
    settings.load()                       # a non-UTF-8 drop-in must not raise
    settings.set_user_key('theme', 'light')   # unreadable base -> SKIP, not clobber
    settings.update_user({'zoom': '2'})       # unreadable base -> SKIP, not clobber
    with open(settings.user_config_file(), 'rb') as _rb:
        ok(_rb.read() == _bad_bytes,
           'settings: a non-UTF-8 user file is left untouched, not clobbered (no data loss)')
finally:
    settings._user_config_dir = _orig_bud

# ---- read paths refuse a symlink / FIFO (O_NOFOLLOW + regular-file guard) ----
# A drop-in that is a symlink must not redirect the read to the target's content
# (the write side already guards with O_NOFOLLOW), and a FIFO planted in a scanned
# dir must not hang the read (a plain open() blocks forever waiting for a writer).
# Both are refused and skipped, upholding "never raises, never hangs". (canary:
# pre-fix _parse_into/_read_user_base used a plain open() -> symlink followed, FIFO hung.)
_defrd = tempfile.mkdtemp(prefix='st-defread-')
_orig_dfd = settings._user_config_dir
settings._user_config_dir = lambda: _defrd
try:
    _cfgdir = os.path.dirname(settings.user_config_file())
    os.makedirs(_cfgdir, exist_ok=True)
    _sym_secret = os.path.join(_defrd, 'outside_secret.conf')
    with open(_sym_secret, 'w', encoding='utf-8') as _sh:
        _sh.write('SECRET_DATA=leaked-from-outside\n')
    _sym_dropin = os.path.join(_cfgdir, '30_symlink.conf')
    os.symlink(_sym_secret, _sym_dropin)
    _sd: dict[str, str] = {}
    settings._parse_into(_sym_dropin, _sd)
    ok(_sd == {},
       'settings: _parse_into refuses a symlinked drop-in (O_NOFOLLOW), folds no content')
    os.symlink(_sym_secret, settings.user_config_file())
    ok(settings._read_user_base() is None,
       'settings: _read_user_base refuses a symlinked user file (no attacker content folded in)')
    os.remove(settings.user_config_file())
    # FIFO drop-in: run the read in a daemon thread and bound it -- a regression HANGS
    # the thread (stays alive) and FAILS here, without wedging the whole suite.
    _fifo = os.path.join(_cfgdir, '40_fifo.conf')
    os.mkfifo(_fifo)
    _fifo_out: dict[str, str] = {}
    _fifo_t = threading.Thread(target=settings._parse_into, args=(_fifo, _fifo_out), daemon=True)
    _fifo_t.start()
    _fifo_t.join(5)
    ok(not _fifo_t.is_alive() and _fifo_out == {},
       'settings: a FIFO drop-in is skipped without hanging (O_NONBLOCK + S_ISREG)')
finally:
    settings._user_config_dir = _orig_dfd

# ---- the user-file write lock serializes the two writers (flock) ------------
_lockd = tempfile.mkdtemp(prefix='st-lock-')
_orig_lud = settings._user_config_dir
settings._user_config_dir = lambda: _lockd
try:
    _held = settings._user_write_lock()
    ok(_held is not None, 'settings: _user_write_lock acquires an exclusive lock')
    _probe = os.open(settings.user_config_file() + '.lock', os.O_CREAT | os.O_RDWR, 0o600)
    _blocked = False
    try:
        fcntl.flock(_probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        _blocked = True
    ok(_blocked, 'settings: a held write lock blocks a second writer')
    os.close(_held)                                       # release
    fcntl.flock(_probe, fcntl.LOCK_EX | fcntl.LOCK_NB)    # succeeds now, no raise
    os.close(_probe)
    ok(True, 'settings: the write lock is re-acquirable once released')
finally:
    settings._user_config_dir = _orig_lud

# ---- a planted symlink at the .lock path is refused (O_NOFOLLOW), not followed ------
_symld = tempfile.mkdtemp(prefix='st-locksym-')
_orig_syd = settings._user_config_dir
settings._user_config_dir = lambda: _symld
try:
    os.makedirs(os.path.dirname(settings.user_config_file()), exist_ok=True)
    _victim = os.path.join(_symld, 'victim')             # does NOT exist yet
    os.symlink(_victim, settings.user_config_file() + '.lock')
    ok(settings._user_write_lock() is None,
       'settings: _user_write_lock refuses a symlinked .lock (O_NOFOLLOW)')
    ok(not os.path.exists(_victim),
       'settings: the refused .lock open does not create the symlink target')
finally:
    settings._user_config_dir = _orig_syd

# ---- the write lock is best-effort: None when its dir cannot be created -----
_nolockp = os.path.join(tempfile.mkdtemp(prefix='st-nolock-'), 'afile')
with open(_nolockp, 'w', encoding='utf-8') as _nf:
    _nf.write('x')
_orig_nud = settings._user_config_dir
settings._user_config_dir = lambda: os.path.join(_nolockp, 'sub')   # parent is a file
try:
    ok(settings._user_write_lock() is None,
       'settings: _user_write_lock yields None when the lock dir is unavailable')
    settings.set_user_key('theme', 'x')   # tolerates a missing lock (handle-None path)
    settings.update_user({'zoom': '3'})
    ok(True, 'settings: set_user_key/update_user tolerate a missing write lock')
finally:
    settings._user_config_dir = _orig_nud

# ---- a failed flock closes the fd and yields None (no descriptor leak) ------
_flockd = tempfile.mkdtemp(prefix='st-flockfail-')
_orig_flud = settings._user_config_dir
_orig_flock = settings.fcntl.flock
settings._user_config_dir = lambda: _flockd
def _boom_flock(*_a):
    raise OSError('flock unsupported')
settings.fcntl.flock = _boom_flock
try:
    ok(settings._user_write_lock() is None,
       'settings: _user_write_lock returns None when flock fails')
    _fd0 = len(os.listdir('/proc/self/fd'))
    for _ in range(20):
        settings._user_write_lock()       # each opens the sidecar then flock fails
    _fd1 = len(os.listdir('/proc/self/fd'))
    ok(_fd1 <= _fd0 + 2, 'settings: a failed flock leaks no fd (%d -> %d)' % (_fd0, _fd1))
    settings.set_user_key('theme', 'x')   # still writes, best-effort (unserialized)
    eq(settings.load().get('theme'), 'x',
       'settings: a write still proceeds when the lock is unavailable')
finally:
    settings.fcntl.flock = _orig_flock
    settings._user_config_dir = _orig_flud

# ---- set_user_key AND update_user actually ACQUIRE the write lock -----------
_acqd = tempfile.mkdtemp(prefix='st-acq-')
_orig_aud = settings._user_config_dir
_orig_uwl = settings._user_write_lock
_lock_calls = []
def _spy_lock():
    _lock_calls.append(1)
    return _orig_uwl()
settings._user_config_dir = lambda: _acqd
settings._user_write_lock = _spy_lock
try:
    settings.set_user_key('theme', 'a')
    settings.update_user({'zoom': '5'})
    ok(len(_lock_calls) >= 2,
       'settings: set_user_key and update_user each acquire the write lock')
finally:
    settings._user_write_lock = _orig_uwl
    settings._user_config_dir = _orig_aud

# ---- update_user honors an EXPLICIT locked= (the window's startup snapshot) --
# so a key locked at launch is dropped even when load() no longer locks it: an
# admin who removes a lock while the GUI is open cannot have the stale value pinned.
_es = tempfile.mkdtemp(prefix='st-esys-')
_eu = tempfile.mkdtemp(prefix='st-euser-')
_o_es, _o_eu = settings._system_dirs, settings._user_config_dir
settings._system_dirs = lambda: [_es]           # no active admin lock here
settings._user_config_dir = lambda: _eu
try:
    settings.update_user({'theme': 'dark', 'osc_clipboard_read_always': 'true'},
                         locked=frozenset({'osc_clipboard_read_always'}))
    _w: dict[str, str] = {}
    settings._parse_into(settings.user_config_file(), _w)
    ok('osc_clipboard_read_always' not in _w and _w.get('theme') == 'dark',
       'settings: update_user drops a key named in explicit locked=, keeps the rest')
    settings.update_user({'shade': 'x'}, locked=None)   # None must not raise
    _wn: dict[str, str] = {}
    settings._parse_into(settings.user_config_file(), _wn)
    ok(_wn.get('shade') == 'x',
       'settings: update_user(locked=None) does not raise and writes (never raises)')
    # UNION, not "choose one": a key locked by the CURRENT system config is dropped
    # even when a NON-EMPTY, DIFFERENT locked= is passed. A broken impl that uses one
    # set OR the other (never both) writes the system-locked key -- caught only here.
    with open(os.path.join(_es, '10_admin.conf'), 'w', encoding='utf-8') as _ah:
        _ah.write('lock=osc_clipboard_read_always\n')
    settings.update_user({'osc_clipboard_read_always': 'true'},
                         locked=frozenset({'theme'}))     # different key in the passed set
    _wu: dict[str, str] = {}
    settings._parse_into(settings.user_config_file(), _wu)
    ok('osc_clipboard_read_always' not in _wu,
       'settings: update_user unions current+startup locks (system lock honored with a non-empty locked=)')
finally:
    settings._system_dirs, settings._user_config_dir = _o_es, _o_eu

# _parse_into on an unreadable path is swallowed (returns without touching out)
_out: dict[str, str] = {}
settings._parse_into(os.path.join(_cfg_root, 'no', 'such.conf'), _out)
eq(_out, {}, 'settings: parsing a missing drop-in is a no-op')

# a drop-in that decodes PART-WAY then fails does not partially apply (atomic)
_atomicf = os.path.join(_cfg_root, 'atomic.conf')
with open(_atomicf, 'wb') as _af:
    _af.write(b'a=1\n' * 4000)         # >8 KiB of valid lines (spans read buffers)
    _af.write(b'b=\xff\n')             # a bad byte only AFTER the first buffer
_aout = {'keep': 'yes'}
settings._parse_into(_atomicf, _aout)
eq(_aout, {'keep': 'yes'},
   'settings: a drop-in failing to decode partway does not partially apply')

# _load_dir swallows a glob error (defensive; glob almost never raises)
_orig_glob = glob.glob
def _boom_glob(*_a, **_k):
    raise OSError('glob failed')
glob.glob = _boom_glob
try:
    eq(settings._load_dir(_cfg_root), {},
       'settings: a glob failure yields an empty layer, not a crash')
finally:
    glob.glob = _orig_glob

# save when the config dir cannot be created (parent is a file) -> swallowed
_cfg_blocker = os.path.join(_cfg_root, 'file-not-dir')
with open(_cfg_blocker, 'w', encoding='utf-8') as _h:
    _h.write('x')
os.environ['XDG_CONFIG_HOME'] = os.path.join(_cfg_blocker, 'sub')
settings.save({'k': 'v'})
ok(True, 'settings: save is best-effort when its directory cannot be created')
os.environ['XDG_CONFIG_HOME'] = _cfg_root


# ============================ ipc.Framer ======================================

# a reused Framer advances to the next frame (buf trimmed, not re-returning frame 1)
_p37fr = ipc.Framer()
ok(_p37fr.feed(struct.pack('<I', 3) + b'abc') == b'abc', 'Framer: the first frame is returned')
ok(_p37fr.feed(struct.pack('<I', 2) + b'xy') == b'xy',
   'Framer: a reused Framer advances to the next frame (buf trimmed, not re-returning frame 1)')


# ============================ CANARY: Framer length guard =====================
# The over-long-frame guard check has teeth: with the cap lifted, an over-long
# frame must NOT raise -- proof the real assertion depends on _MAX_REQUEST rather
# than being a tautology (0 failures != 0 coverage), mirroring the per-class
# self-test in test_invariants.py. Framer.feed reads the module global at feed
# time, so raising it here disarms exactly the guard the check above exercises;
# restore it after.
_saved_max = ipc._MAX_REQUEST
ipc._MAX_REQUEST = 1 << 40
try:
    _fr_can = ipc.Framer()
    _can_raised = False
    try:
        _fr_can.feed(struct.pack('<I', _saved_max + 1) + b'..')
    except ValueError:
        _can_raised = True
    ok(not _can_raised,
       'CANARY: the over-long-frame guard depends on the real _MAX_REQUEST cap (teeth)')
finally:
    ipc._MAX_REQUEST = _saved_max


# ==================== resource_isolation (cgroup v2) =========================
# Per-tab isolation is fail-open: every function degrades to "no limit" on any
# error and never raises into the spawn path. These exercise the happy path and
# EVERY fail-open branch against a fake cgroupfs tree, so the gate proves the
# degrade paths are real, not asserted.

_ri = resource_isolation
_ri_tmp = []


def _mk_fakecg(controllers='cpu memory pids', subtree='', memmax='max'):
    """Build a throwaway cgroup-v2-shaped tree: <root>/app.scope with the given
    controller/limit files, and a proc-cgroup file naming it. Returns
    (root, scope, proc_cgroup)."""
    root = tempfile.mkdtemp(prefix='st-ri-')
    _ri_tmp.append(root)
    scope = os.path.join(root, 'app.scope')
    os.mkdir(scope)
    with open(os.path.join(scope, 'cgroup.controllers'), 'w',
              encoding='ascii') as handle:
        handle.write(controllers + '\n')
    with open(os.path.join(scope, 'cgroup.subtree_control'), 'w',
              encoding='ascii') as handle:
        handle.write(subtree + '\n')
    if memmax is not None:
        with open(os.path.join(scope, 'memory.max'), 'w',
                  encoding='ascii') as handle:
            handle.write(memmax + '\n')
    proc = os.path.join(root, 'proc_cgroup')
    with open(proc, 'w', encoding='ascii') as handle:
        handle.write('0::/app.scope\n')
    return root, scope, proc


def _slurp(path):
    with open(path, encoding='ascii') as handle:
        return handle.read()


# --- own_cgroup: the 0:: unified line, a non-unified file, an unreadable file --
_root, _scope, _proc = _mk_fakecg()
eq(_ri.own_cgroup(_root, _proc), _scope, 'own_cgroup: resolves the 0:: unified line')
_proc_v1 = os.path.join(_root, 'proc_v1')
with open(_proc_v1, 'w', encoding='ascii') as _h:
    _h.write('1:name=systemd:/foo\n')          # no 0:: line -> not unified
ok(_ri.own_cgroup(_root, _proc_v1) is None, 'own_cgroup: no 0:: line -> None')
ok(_ri.own_cgroup(_root, '/nonexistent/proc/cgroup') is None,
   'own_cgroup: unreadable proc file -> None')

# --- base_setup: happy path relocates self + enables the controllers -----------
_root, _scope, _proc = _mk_fakecg(subtree='')
eq(_ri.base_setup(_root, _proc), _scope, 'base_setup: returns the base on success')
ok(os.path.isdir(os.path.join(_scope, 'main')),
   'base_setup: creates the `main` leaf')
eq(_slurp(os.path.join(_scope, 'main', 'cgroup.procs')), str(os.getpid()),
   'base_setup: moves our own pid into `main`')
_st = _slurp(os.path.join(_scope, 'cgroup.subtree_control'))
ok('memory' in _st and 'pids' in _st,
   'base_setup: enables memory+pids in subtree_control')

# --- base_setup: controllers already enabled -> no re-write --------------------
_root, _scope, _proc = _mk_fakecg(subtree='memory pids')
eq(_ri.base_setup(_root, _proc), _scope, 'base_setup: idempotent when already enabled')
eq(_slurp(os.path.join(_scope, 'cgroup.subtree_control')), 'memory pids\n',
   'base_setup: leaves an already-enabled subtree_control untouched')

# --- base_setup: `main` pre-existing (FileExistsError swallowed) ---------------
_root, _scope, _proc = _mk_fakecg()
os.mkdir(os.path.join(_scope, 'main'))
eq(_ri.base_setup(_root, _proc), _scope,
   'base_setup: a pre-existing `main` leaf is fine')

# --- base_setup: unavailable branches all fail open to None -------------------
_root, _scope, _proc = _mk_fakecg(controllers='cpu')
ok(_ri.base_setup(_root, _proc) is None,
   'base_setup: missing memory/pids controller -> None')
_root, _scope, _proc = _mk_fakecg()
os.remove(os.path.join(_scope, 'cgroup.controllers'))
ok(_ri.base_setup(_root, _proc) is None,
   'base_setup: unreadable cgroup.controllers -> None')
_root, _scope, _proc = _mk_fakecg()
with open(os.path.join(_root, 'proc_none'), 'w', encoding='ascii') as _h:
    _h.write('1::/foo\n')
ok(_ri.base_setup(_root, os.path.join(_root, 'proc_none')) is None,
   'base_setup: non-unified host -> None')

# --- base_setup: a write failure mid-setup fails open --------------------------
_root, _scope, _proc = _mk_fakecg()
_saved_write = _ri._write


def _boom_write(*_a, **_k):
    raise OSError('simulated cgroup write failure')


_ri._write = _boom_write
try:
    ok(_ri.base_setup(_root, _proc) is None,
       'base_setup: a cgroup write error -> None (fail open)')
finally:
    _ri._write = _saved_write

# --- isolation_notice: SILENT by default, opt-in via the debug env -------------
# The startup-noise fix: a non-delegated host (cg_base None) is the normal Qubes
# AppVM case and must NOT print on every launch -- only under the debug env. Pure
# gating, tested directly (the real-launch integration lives in test_startup_stderr).
ok(_ri.isolation_notice('x') is None,
   'isolation_notice: available (default environ) -> None')          # os.environ branch
ok(_ri.isolation_notice('x', {}) is None,
   'isolation_notice: available -> None regardless of env')
ok(_ri.isolation_notice('x', {_ri.ISOLATION_DEBUG_ENV: '1'}) is None,
   'isolation_notice: available stays silent even under the debug env')
ok(_ri.isolation_notice(None, {}) is None,
   'isolation_notice: unavailable is SILENT by default (the fix)')
ok(_ri.isolation_notice(None, {_ri.ISOLATION_DEBUG_ENV: '0'}) is None,
   'isolation_notice: debug env != "1" stays silent')
eq(_ri.isolation_notice(None, {_ri.ISOLATION_DEBUG_ENV: '1'}), _ri.ISOLATION_NOTICE,
   'isolation_notice: unavailable + debug env -> the notice text')

# --- effective_mem: MemAvailable, else the base cgroup cap, else None ----------
_root, _scope, _proc = _mk_fakecg(memmax='2000000000')
_meminfo = os.path.join(_root, 'meminfo')
with open(_meminfo, 'w', encoding='ascii') as _h:
    _h.write('MemTotal: 4096 kB\nMemAvailable:  1024 kB\n')
eq(_ri.effective_mem(_scope, _meminfo), 1024 * 1024,
   'effective_mem: sizes from MemAvailable, not total')
_meminfo_na = os.path.join(_root, 'meminfo_na')       # no MemAvailable line
with open(_meminfo_na, 'w', encoding='ascii') as _h:
    _h.write('MemTotal: 4096 kB\n')
eq(_ri.effective_mem(_scope, _meminfo_na), 2000000000,
   'effective_mem: no MemAvailable -> the base cgroup memory.max')
_meminfo_bad = os.path.join(_root, 'meminfo_bad')     # malformed MemAvailable value
with open(_meminfo_bad, 'w', encoding='ascii') as _h:
    _h.write('MemAvailable: notanumber kB\n')
eq(_ri.effective_mem(_scope, _meminfo_bad), 2000000000,
   'effective_mem: a malformed MemAvailable -> the base cgroup memory.max')
eq(_ri.effective_mem(_scope, '/nonexistent/meminfo'), 2000000000,
   'effective_mem: unreadable meminfo -> the base cgroup memory.max')
_rootm, _scopem, _procm = _mk_fakecg(memmax='max')
eq(_ri.effective_mem(_scopem, _meminfo_na), None,
   "effective_mem: base 'max' and no MemAvailable -> None")
_rootn, _scopen, _procn = _mk_fakecg(memmax='not-a-number')
ok(_ri.effective_mem(_scopen, _meminfo_na) is None,
   'effective_mem: a non-numeric base cap and no MemAvailable -> None')
_rootx, _scopex, _procx = _mk_fakecg()
os.remove(os.path.join(_scopex, 'memory.max'))
ok(_ri.effective_mem(_scopex, _meminfo_na) is None,
   'effective_mem: no MemAvailable and no base memory.max -> None')

# --- create_tab: happy path writes the limits (memory via a stubbed budget) ----
_root, _scope, _proc = _mk_fakecg()
_saved_mem = _ri.effective_mem
_ri.effective_mem = lambda base: 2000000000
try:
    _tab = _ri.create_tab(_scope, 'tab-0')
finally:
    _ri.effective_mem = _saved_mem
eq(_tab, os.path.join(_scope, 'tab-0'), 'create_tab: returns the tab cgroup path')
eq(_slurp(os.path.join(_tab, 'pids.max')), str(_ri.PIDS_MAX),
   'create_tab: writes pids.max')
eq(_slurp(os.path.join(_tab, 'memory.max')),
   str(int(2000000000 * _ri.MEM_FRACTION)), 'create_tab: writes the memory cap')
eq(_slurp(os.path.join(_tab, 'memory.oom.group')), '1',
   'create_tab: sets memory.oom.group so the tab dies as a unit')
eq(_slurp(os.path.join(_tab, 'memory.swap.max')), '0',
   'create_tab: denies swap so memory.max is a hard RAM wall')
ok(_ri.create_tab(None, 'tab-x') is None, 'create_tab: no base -> None')

# --- create_tab: a pre-existing (stale/foreign) cgroup is NOT adopted ----------
os.mkdir(os.path.join(_scope, 'tab-stale'))
ok(_ri.create_tab(_scope, 'tab-stale') is None,
   'create_tab: an existing cgroup name is refused (never adopted), not reused')

# --- create_tab: no memory budget -> pids-only, no memory files ---------------
_ri.effective_mem = lambda base: None
try:
    _tab_nm = _ri.create_tab(_scope, 'tab-nomem')
finally:
    _ri.effective_mem = _saved_mem
ok(_tab_nm is not None and not os.path.exists(
   os.path.join(_tab_nm, 'memory.max')),
   'create_tab: unknown memory budget -> pids.max only, no memory.max')

# --- create_tab: a write failure removes the half-made cgroup, returns None ----
_ri._write = _boom_write
try:
    _ct = _ri.create_tab(_scope, 'tab-boom')
finally:
    _ri._write = _saved_write
ok(_ct is None and not os.path.exists(os.path.join(_scope, 'tab-boom')),
   'create_tab: a write error removes the cgroup and returns None')

# --- open_procs / place_pid / remove_tab --------------------------------------
ok(_ri.open_procs(None) is None, 'open_procs: no path -> None')
_root, _scope, _proc = _mk_fakecg()
_tabp = _ri.create_tab(_scope, 'tab-fd')
with open(os.path.join(_tabp, 'cgroup.procs'), 'w', encoding='ascii'):
    pass                                       # create the procs file to open
_fd = _ri.open_procs(_tabp)
ok(isinstance(_fd, int) and _fd >= 0, 'open_procs: opens cgroup.procs')
_ri.place_pid(_fd, 4242)
os.close(_fd)
eq(_slurp(os.path.join(_tabp, 'cgroup.procs')), '4242',
   'place_pid: writes the pid into cgroup.procs')
ok(_ri.open_procs('/nonexistent/cgroup') is None,
   'open_procs: an unopenable path -> None')
_ro_fd = os.open(os.devnull, os.O_RDONLY)      # a VALID but read-only fd: os.write
_ri.place_pid(_ro_fd, 1)                        # raises EBADF, swallowed -- no reliance
os.close(_ro_fd)                                # on a closed fd number (fd-reuse safe)
ok(True, 'place_pid: a write error is swallowed, never raised')

_ri.remove_tab(None)                           # None -> no-op, no raise
ok(True, 'remove_tab: None is a no-op')
_rmdir = os.path.join(_scope, 'tab-rm')
os.mkdir(_rmdir)
_ri.remove_tab(_rmdir)
ok(not os.path.exists(_rmdir), 'remove_tab: removes an empty tab cgroup')
_ri.remove_tab('/nonexistent/cgroup')          # missing -> OSError swallowed
ok(True, 'remove_tab: a vanished cgroup is swallowed, never raised')

for _d in _ri_tmp:
    shutil.rmtree(_d, ignore_errors=True)


# ============================ crashdiag ======================================
# A GUI-launched secure-terminal has no visible stderr, so a crash must still
# leave a readable trace. Test the pure teeing/formatting in-process with FAKE
# streams (so the test's own sys.excepthook / faulthandler stay untouched), and
# the two REAL crash paths -- an unhandled Python exception and a native fatal
# signal -- end-to-end in a subprocess.
import io                                                             # noqa: E402
import faulthandler                                                   # noqa: E402
import signal                                                        # noqa: E402
import subprocess                                                    # noqa: E402
from secure_terminal import crashdiag                                # noqa: E402

_cd_root = tempfile.mkdtemp()
eq(crashdiag.crash_log_path(_cd_root), os.path.join(_cd_root, 'crash.log'),
   'crashdiag: the crash log is crash.log under the state root')

# session.ensure_instances_root: the crash log's home, one fixed owner-only dir at
# the state root, independent of instance group (parent of every group subtree).
_cd_xdg = os.environ.get('XDG_STATE_HOME')
os.environ['XDG_STATE_HOME'] = tempfile.mkdtemp()
_cd_ir = session.ensure_instances_root()
ok(os.path.isdir(_cd_ir) and _cd_ir == os.path.dirname(session._state_dir()),
   'session: ensure_instances_root creates the state root (parent of the group dir)')
eq(os.stat(_cd_ir).st_mode & 0o777, 0o700,
   'session: the instances root is owner-only (0700)')
session.ensure_instances_root()      # idempotent on a pre-existing dir
ok(os.path.isdir(_cd_ir), 'session: ensure_instances_root is idempotent')
# best-effort: a chmod failure is swallowed, the path still returned (it only backs
# a diagnostic, so it must never abort a launch).
_cd_real_chmod = os.chmod


def _cd_boom_chmod(*_a, **_k):
    raise OSError('chmod denied')


os.chmod = _cd_boom_chmod
try:
    ok(session.ensure_instances_root() == _cd_ir,
       'session: ensure_instances_root swallows a chmod failure, still returns the path')
finally:
    os.chmod = _cd_real_chmod
if _cd_xdg is None:
    del os.environ['XDG_STATE_HOME']
else:
    os.environ['XDG_STATE_HOME'] = _cd_xdg

# make_excepthook tees a traceback to BOTH the durable log and stderr.
_log_io, _err_io = io.StringIO(), io.StringIO()
_cd_hook = crashdiag.make_excepthook(_log_io, _err_io)
try:
    raise ValueError('boom-marker-xyz')
except ValueError:
    _cd_hook(*sys.exc_info())
ok('boom-marker-xyz' in _log_io.getvalue() and 'ValueError' in _log_io.getvalue(),
   'crashdiag: excepthook writes the traceback to the durable log')
ok('boom-marker-xyz' in _err_io.getvalue(),
   'crashdiag: excepthook also tees the traceback to stderr (terminal launch)')


class _CdDeadStream:
    def write(self, _text):
        raise OSError('sink is gone')

    def flush(self):
        raise OSError('sink is gone')


_cd_hook_dead = crashdiag.make_excepthook(_CdDeadStream(), _CdDeadStream())
try:
    raise RuntimeError('unused')
except RuntimeError:
    _cd_hook_dead(*sys.exc_info())
ok(True, 'crashdiag: a handler never raises even when every sink is dead')

# A None sink is skipped (an install with no stderr still logs to the file).
_cd_log_only = io.StringIO()
_cd_hook_nostderr = crashdiag.make_excepthook(_cd_log_only, None)
try:
    raise ValueError('log-only-marker')
except ValueError:
    _cd_hook_nostderr(*sys.exc_info())
ok('log-only-marker' in _cd_log_only.getvalue(),
   'crashdiag: a None sink is skipped; the durable log still gets the trace')

# qt_message_is_fatal: only Critical(2)/Fatal(3) persist, by enum value or bare int.


class _CdMode:
    def __init__(self, value):
        self.value = value


eq([crashdiag.qt_message_is_fatal(_CdMode(v)) for v in (0, 1, 2, 3, 4)],
   [False, False, True, True, False],
   'crashdiag: only Qt Critical/Fatal messages are persisted')
eq(crashdiag.qt_message_is_fatal(3), True,
   'crashdiag: qt_message_is_fatal accepts a bare int too')

# _open_append is 0600 (owner-only: a traceback can carry paths/argv); write_note
# appends a captured Qt fatal message.
_cd_log = crashdiag._open_append(crashdiag.crash_log_path(_cd_root))
eq(os.stat(crashdiag.crash_log_path(_cd_root)).st_mode & 0o777, 0o600,
   'crashdiag: the crash log is created owner-only (0600)')
crashdiag.write_note(_cd_log, 'qt message', 'Fatal: gone\n')
_cd_log.close()
_cd_text = _slurp(crashdiag.crash_log_path(_cd_root))
ok('qt message' in _cd_text and 'Fatal: gone' in _cd_text,
   'crashdiag: write_note persists a captured Qt fatal message')

# note_qt_message: the handler calls it UNCONDITIONALLY; it persists only a fatal
# message and only when a log exists (a no-op otherwise, so it never raises).
_cd_note_io = io.StringIO()
crashdiag.note_qt_message(_cd_note_io, _CdMode(3), 'boom-qfatal')
crashdiag.note_qt_message(_cd_note_io, _CdMode(1), 'just-a-warning')
crashdiag.note_qt_message(None, _CdMode(3), 'no-log-yet')
_cd_note = _cd_note_io.getvalue()
ok('boom-qfatal' in _cd_note and 'just-a-warning' not in _cd_note,
   'crashdiag: note_qt_message persists a Fatal message but not a Warning')

# O_NOFOLLOW: a planted symlink at the log path is refused (no write redirect).
_cd_sym = tempfile.mkdtemp()
os.symlink('/etc/passwd', crashdiag.crash_log_path(_cd_sym))
try:
    crashdiag._open_append(crashdiag.crash_log_path(_cd_sym))
    ok(False, 'crashdiag: a symlinked crash log path must be refused')
except OSError:
    ok(True, 'crashdiag: a symlinked crash log path is refused (O_NOFOLLOW)')

# install_best_effort (main()'s entry point) wires the PROCESS-GLOBAL excepthook +
# faulthandler + the SIGUSR1 hang dumper; exercise it in process (subprocess coverage is
# not measured), then restore all three so the rest of the suite is untouched.
_cd_prev_hook = sys.excepthook
_cd_fh_was = faulthandler.is_enabled()
_cd_i_root = tempfile.mkdtemp()
_cd_i_log = crashdiag.install_best_effort(_cd_i_root)
ok(_cd_i_log is not None and sys.excepthook is not _cd_prev_hook,
   'crashdiag: install_best_effort opens the log and replaces sys.excepthook')
# install also registers an on-demand SIGUSR1 dumper for a live HANG: delivering it appends
# an all-thread Python stack to the durable log and the process SURVIVES (chain=False), so a
# frozen GUI is introspectable with `kill -USR1 <pid>` on a ptrace-restricted VM.
os.kill(os.getpid(), signal.SIGUSR1)
ok('most recent call first' in _slurp(crashdiag.crash_log_path(_cd_i_root)),
   'crashdiag: install registers a SIGUSR1 all-thread dumper (live-hang introspection)')
sys.excepthook = _cd_prev_hook
faulthandler.disable()
faulthandler.unregister(signal.SIGUSR1)
if _cd_fh_was:
    faulthandler.enable()
_cd_i_log.close()
shutil.rmtree(_cd_i_root, ignore_errors=True)

# REGRESSION (coderabbit): an UNUSABLE stderr (no fileno -- a GUI launch may have a closed
# one) makes the first register_hang_dumper raise, which must NOT abort the whole install and
# lose the durable log. install tolerates it and still opens the log + registers SIGUSR1 on
# it. Canary: drop the try/except around the stderr registration -> install_best_effort
# returns None here (StringIO.fileno() raises).
_cd_bse_root = tempfile.mkdtemp()
_cd_bse_log = crashdiag.install_best_effort(_cd_bse_root, stderr=io.StringIO())
ok(_cd_bse_log is not None and os.path.exists(crashdiag.crash_log_path(_cd_bse_root)),
   'crashdiag: an unusable stderr (no fileno) does not abort install (durable log still opens)')
os.kill(os.getpid(), signal.SIGUSR1)
ok('most recent call first' in _slurp(crashdiag.crash_log_path(_cd_bse_root)),
   'crashdiag: SIGUSR1 still dumps to the log when stderr is unusable')
sys.excepthook = _cd_prev_hook
faulthandler.disable()
faulthandler.unregister(signal.SIGUSR1)
if _cd_fh_was:
    faulthandler.enable()
_cd_bse_log.close()
shutil.rmtree(_cd_bse_root, ignore_errors=True)

# install_best_effort never raises: a root whose parent is a FILE cannot hold the
# log -> returns None, diagnostics stay at their defaults (launch proceeds).
_cd_blk = os.path.join(tempfile.mkdtemp(), 'blockfile')
with open(_cd_blk, 'w', encoding='ascii') as _cd_bh:
    _cd_bh.write('x')
ok(crashdiag.install_best_effort(os.path.join(_cd_blk, 'sub')) is None,
   'crashdiag: install_best_effort returns None (never raises) when the log is unopenable')

# A FIFO planted at the crash-log path must NOT hang the launch: O_WRONLY on a FIFO blocks
# until a reader opens it (O_NOFOLLOW rejects only a symlink), so _open_append uses
# O_NONBLOCK + a regular-file check and install_best_effort returns None instead of hanging.
_cd_fifo_root = tempfile.mkdtemp()
os.mkfifo(crashdiag.crash_log_path(_cd_fifo_root))
ok(crashdiag.install_best_effort(_cd_fifo_root) is None,
   'crashdiag: a FIFO at the crash-log path is refused (never blocks the launch)')

# a FIFO WITH a reader: the O_NONBLOCK write open SUCCEEDS (no ENXIO), so the
# regular-file check is what rejects it (exercises the fstat/close-and-raise path).
_cd_fifo2 = tempfile.mkdtemp()
os.mkfifo(crashdiag.crash_log_path(_cd_fifo2))
_cd_rfd = os.open(crashdiag.crash_log_path(_cd_fifo2), os.O_RDONLY | os.O_NONBLOCK)
try:
    ok(crashdiag.install_best_effort(_cd_fifo2) is None,
       'crashdiag: a FIFO with a reader is refused by the regular-file check')
finally:
    os.close(_cd_rfd)
# The failure-path install_best_effort calls above each registered the SIGUSR1 dumper against
# this process's stderr (install() registers it BEFORE the log open that then failed); reset
# it so the rest of the suite runs with the default SIGUSR1 disposition.
faulthandler.unregister(signal.SIGUSR1)

# echo_stderr swallows a broken/closed stderr (the GUI case): the durable copy is written
# first, so a stderr failure in the Qt message handler loses nothing and never raises out.
_cd_es = io.StringIO()
crashdiag.echo_stderr('hello-stderr', _cd_es)
ok('hello-stderr' in _cd_es.getvalue(), 'crashdiag: echo_stderr writes to a live stream')
crashdiag.echo_stderr('x', _CdDeadStream())
ok(True, 'crashdiag: echo_stderr swallows a dead/broken stderr, never raises')


def _cd_child(body, root):
    code = ('import faulthandler\n'
            'from secure_terminal import crashdiag\n'
            'crashdiag.install(%r)\n' % root) + body
    return subprocess.run([sys.executable, '-c', code],
                          capture_output=True, text=True, check=False)


# End-to-end: an unhandled exception (the class that aborts a Qt slot) is teed to
# the durable log AND stderr, and the process exits nonzero.
_cd_e_root = tempfile.mkdtemp()
_cd_e = _cd_child("raise ValueError('slot-boom')\n", _cd_e_root)
_cd_e_log = _slurp(crashdiag.crash_log_path(_cd_e_root))
ok(_cd_e.returncode != 0, 'crashdiag(e2e): an unhandled exception exits nonzero')
ok('slot-boom' in _cd_e_log and 'ValueError' in _cd_e_log,
   'crashdiag(e2e): the traceback is persisted to the durable crash log')
ok('slot-boom' in _cd_e.stderr, 'crashdiag(e2e): the traceback also reaches stderr')

# End-to-end: a native fatal signal (the zoom-crash class) dumps the stack via
# faulthandler to the durable log, and the process dies by signal.
_cd_s_root = tempfile.mkdtemp()
_cd_s = _cd_child("faulthandler._sigsegv()\n", _cd_s_root)
ok(_cd_s.returncode < 0, 'crashdiag(e2e): a native fault terminates the process by signal')
ok('Fatal Python error' in _slurp(crashdiag.crash_log_path(_cd_s_root)),
   'crashdiag(e2e): faulthandler dumps the native-fault stack to the crash log')

# CANARY: with NO install(), the same crash leaves no durable log -- proving the
# capture is what crashdiag adds, not something ambient.
_cd_c_root = tempfile.mkdtemp()
subprocess.run([sys.executable, '-c', "raise ValueError('no-capture')\n"],
               capture_output=True, text=True, check=False)
ok(not os.path.exists(crashdiag.crash_log_path(_cd_c_root)),
   'crashdiag(canary): with no install, no crash log is written (capture is the fix)')

# CANARY: SIGUSR1's DEFAULT action terminates the process -- so install()'s register() is
# what makes a live-hang probe both safe to send and introspectable. Without it, kill -USR1
# would KILL the frozen GUI instead of dumping its stacks.
_cd_u = subprocess.run(
    [sys.executable, '-c', 'import os, signal\nos.kill(os.getpid(), signal.SIGUSR1)\n'],
    capture_output=True, text=True, check=False)
ok(_cd_u.returncode == -signal.SIGUSR1,
   'crashdiag(canary): unhandled SIGUSR1 terminates by default (register() is the fix)')

# REGRESSION (codex + claude): SIGUSR1 must stay NON-FATAL even when the durable crash log
# cannot be opened. install() registers the dumper against stderr BEFORE opening the log, so a
# planted FIFO (unopenable log -> install_best_effort returns None) still leaves kill -USR1
# dumping to stderr rather than KILLING the app. Old code registered only AFTER the log opened,
# so this subprocess died by SIGUSR1 instead of surviving.
_cd_nolog_root = tempfile.mkdtemp()
os.mkfifo(crashdiag.crash_log_path(_cd_nolog_root))
_cd_nolog = subprocess.run(
    [sys.executable, '-c',
     'import os, signal, sys, time\n'
     'from secure_terminal import crashdiag\n'
     'if crashdiag.install_best_effort(%r) is not None:\n'
     '    sys.exit("the crash log was opened")\n'
     'os.kill(os.getpid(), signal.SIGUSR1)\n'
     'time.sleep(0.3)\n'
     'print("survived-no-log")\n' % _cd_nolog_root],
    capture_output=True, text=True, check=False)
ok(_cd_nolog.returncode == 0 and 'survived-no-log' in _cd_nolog.stdout
   and _cd_nolog.stderr.strip() != '',
   'crashdiag: SIGUSR1 stays non-fatal when the crash log cannot be opened (dumps to stderr)')

# ALWAYS-ON hang watchdog: unlike the SIGUSR1 dumper above (needs a human to send the
# signal), a daemon thread auto-dumps every thread's stack when the main-thread heartbeat
# stalls -- so an UNATTENDED freeze on a ptrace-restricted VM is still captured. In-process
# (subprocess coverage is not measured): drive _HangWatchdog directly.
def _wd_read(path):
    with open(path, encoding='utf-8', errors='replace') as _h:
        return _h.read()


def _wd_wait(path, want, timeout=5.0):
    """Poll the log until it holds `want` hang dumps (or timeout). Polling, not a
    fixed sleep, so a CPU-starved CI thread cannot flake it."""
    _end = time.monotonic() + timeout
    while time.monotonic() < _end:
        _txt = _wd_read(path)
        ## Require the faulthandler stack too, not just the banner: _dump writes the
        ## banner+'stalled' line (write #1) and the all-thread stack (write #2) as SEPARATE
        ## flushes, so under coverage load the reader can observe the banner before the stack
        ## lands -- waiting only on the banner then asserting on the stack is a race.
        if _txt.count('hang detected') >= want and ('Thread' in _txt or 'File "' in _txt):
            return _txt
        time.sleep(0.05)
    return _wd_read(path)


class _WdBadLog:
    """A log whose writes raise: proves _dump swallows a broken log (diagnostic first,
    never raises out of the watchdog thread)."""

    def write(self, *_a):
        raise OSError('wd-write-boom')

    def flush(self):
        raise OSError('wd-flush-boom')


_wd_dir = tempfile.mkdtemp()
_wd_path = os.path.join(_wd_dir, 'wd.log')
# A separate 'a' handle for the watchdog (as crashdiag.install opens it); the test reads via
# its own open(), so writer and reader never share a file position.
_wd_log = open(_wd_path, 'a', encoding='utf-8')
_wd = crashdiag._HangWatchdog(_wd_log, threshold=0.3)
_wd.start()
_wd_txt = _wd_wait(_wd_path, 1)
ok('hang detected' in _wd_txt and 'event loop stalled' in _wd_txt
   and ('Thread' in _wd_txt or 'File "' in _wd_txt),
   'crashdiag: the hang watchdog auto-dumps all-thread stacks on a stall (no human needed)')
# One dump per wedge: it does not keep re-dumping while still stalled.
time.sleep(0.6)
ok(_wd_read(_wd_path).count('hang detected') == 1,
   'crashdiag: the watchdog dumps once per wedge, not on every poll')
# Re-arm after recovery: beat (recover) then stall again -> a SECOND dump.
_wd.beat()
_wd_txt2 = _wd_wait(_wd_path, 2)
ok(_wd_txt2.count('hang detected') == 2,
   'crashdiag: the watchdog re-arms after a recovery (a recover-then-hang is captured too)')
_wd.stop()
_wd_log.close()

# A live heartbeat suppresses the dump (a busy app is never mis-flagged).
_wd2_dir = tempfile.mkdtemp()
_wd2_path = os.path.join(_wd2_dir, 'wd.log')
_wd2_log = open(_wd2_path, 'a', encoding='utf-8')
_wd2 = crashdiag._HangWatchdog(_wd2_log, threshold=0.4)
_wd2.start()
_wd2_end = time.monotonic() + 1.2
while time.monotonic() < _wd2_end:
    _wd2.beat()
    time.sleep(0.05)
_wd2.stop()
_wd2_log.close()
ok('hang detected' not in _wd_read(_wd2_path),
   'crashdiag: a beating heartbeat suppresses the dump (no false positive)')

# CANARY: an un-STARTED watchdog never dumps, even left un-beaten -- proving the running
# thread is the detector, not something ambient (drop _wd.start() above and CHECK 1 fails).
_wd_c_dir = tempfile.mkdtemp()
_wd_c_path = os.path.join(_wd_c_dir, 'wd.log')
_wd_c_log = open(_wd_c_path, 'a', encoding='utf-8')
crashdiag._HangWatchdog(_wd_c_log, threshold=0.3)    # constructed, NOT started
time.sleep(0.8)
_wd_c_log.close()
ok(not os.path.exists(_wd_c_path) or 'hang detected' not in _wd_read(_wd_c_path),
   'crashdiag(canary): an un-started watchdog never dumps (the thread is the detector)')

# _dump swallows a broken log (both the banner write and the faulthandler dump), so the
# watchdog thread never dies on a diagnostic failure.
_wd_dump_raised = False
try:
    crashdiag._HangWatchdog(_WdBadLog(), threshold=0.3)._dump(1.0)
except Exception:
    _wd_dump_raised = True
ok(not _wd_dump_raised, 'crashdiag: the watchdog swallows a broken log in _dump (never raises)')

# hang_threshold_from_env: default / explicit / floored / capped / malformed / non-finite.
_wd_env_prev = os.environ.pop(crashdiag.HANG_WATCHDOG_ENV, None)
ok(crashdiag.hang_threshold_from_env() == crashdiag.HANG_WATCHDOG_DEFAULT_SECS,
   'crashdiag: hang threshold defaults when the env var is unset')
os.environ[crashdiag.HANG_WATCHDOG_ENV] = '7.5'
ok(crashdiag.hang_threshold_from_env() == 7.5,
   'crashdiag: hang threshold honours an explicit env override')
os.environ[crashdiag.HANG_WATCHDOG_ENV] = '0.01'
ok(crashdiag.hang_threshold_from_env() == crashdiag.HANG_WATCHDOG_MIN_SECS,
   'crashdiag: hang threshold is floored at the minimum')
os.environ[crashdiag.HANG_WATCHDOG_ENV] = 'not-a-number'
ok(crashdiag.hang_threshold_from_env() == crashdiag.HANG_WATCHDOG_DEFAULT_SECS,
   'crashdiag: a malformed hang threshold falls back to the default (never disables it)')
# inf/nan parse as floats but would disable the watchdog (inf -> OverflowError in
# Event.wait, nan -> comparisons never fire); both must fall back to the default.
os.environ[crashdiag.HANG_WATCHDOG_ENV] = 'inf'
ok(crashdiag.hang_threshold_from_env() == crashdiag.HANG_WATCHDOG_DEFAULT_SECS,
   'crashdiag: an infinite hang threshold falls back to the default (never disables it)')
os.environ[crashdiag.HANG_WATCHDOG_ENV] = 'nan'
ok(crashdiag.hang_threshold_from_env() == crashdiag.HANG_WATCHDOG_DEFAULT_SECS,
   'crashdiag: a NaN hang threshold falls back to the default (never disables it)')
# A huge finite value passes isfinite but threshold/4.0 would still overflow Event.wait;
# it must be capped at the maximum, not disable the watchdog.
os.environ[crashdiag.HANG_WATCHDOG_ENV] = '1e300'
ok(crashdiag.hang_threshold_from_env() == crashdiag.HANG_WATCHDOG_MAX_SECS,
   'crashdiag: an enormous hang threshold is capped at the maximum (never disables it)')
if _wd_env_prev is None:
    os.environ.pop(crashdiag.HANG_WATCHDOG_ENV, None)
else:
    os.environ[crashdiag.HANG_WATCHDOG_ENV] = _wd_env_prev

# start_hang_watchdog / heartbeat wiring: heartbeat() is a no-op before one is started, then
# drives the live one. (The module-global _watchdog starts None at import.)
ok(crashdiag._watchdog is None, 'crashdiag: no hang watchdog is running until started')
crashdiag.heartbeat()                                    # no-op, _watchdog is None
ok(crashdiag.start_hang_watchdog(None) is None,
   'crashdiag: start_hang_watchdog with no log returns None (nothing to dump to)')
_wd_s_dir = tempfile.mkdtemp()
_wd_s_log = open(os.path.join(_wd_s_dir, 'wd.log'), 'a', encoding='utf-8')
_wd_s = crashdiag.start_hang_watchdog(_wd_s_log)         # default (12s) threshold
ok(_wd_s is not None and crashdiag._watchdog is _wd_s,
   'crashdiag: start_hang_watchdog starts the watchdog and heartbeat() can find it')
crashdiag.heartbeat()                                    # drives the live one
crashdiag.stop_hang_watchdog()                           # stops + clears the live one
ok(crashdiag._watchdog is None,
   'crashdiag: stop_hang_watchdog stops and clears the live watchdog')
crashdiag.stop_hang_watchdog()                           # idempotent: no watchdog -> no-op
ok(crashdiag._watchdog is None,
   'crashdiag: stop_hang_watchdog is idempotent when none is running')
_wd_s_log.close()

# append_line writes one banner-less line (the dense IPC-trace path) and no-ops with no log.
_wd_al = io.StringIO()
crashdiag.append_line(_wd_al, 'ipc-trace-line')
ok(_wd_al.getvalue() == 'ipc-trace-line\n',
   'crashdiag: append_line writes exactly one banner-less line')
_al_noop_raised = False
try:
    crashdiag.append_line(None, 'dropped')
except Exception:
    _al_noop_raised = True
ok(not _al_noop_raised, 'crashdiag: append_line is a no-op when there is no log')

for _cd_d in (_cd_root, _cd_sym, _cd_e_root, _cd_s_root, _cd_c_root, _cd_fifo_root, _cd_fifo2,
              _cd_nolog_root, _wd_dir, _wd2_dir, _wd_c_dir, _wd_s_dir):
    shutil.rmtree(_cd_d, ignore_errors=True)


print('secure-terminal-tests(modules): all passed' if not _failures else
      'secure-terminal-tests(modules): %d failed' % _failures)
sys.exit(1 if _failures else 0)
