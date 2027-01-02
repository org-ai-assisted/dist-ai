#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Regression tests for dm-smbios-reader-image-test that need no VM image.

dm-smbios-reader-boot-tests proper needs a built image and qemu, so it cannot guard
the decode path that killed runs before this file existed: pexpect's default
strict UTF-8 decoding raised UnicodeDecodeError inside wait_for(), which
catches only TIMEOUT/EOF, so a boot run died with a traceback instead of one
of the documented FAIL/SETUP exit codes. read_nonblocking() cuts the serial
stream at a byte count, so a multi-byte character straddling the boundary is
routine rather than exotic.
"""

import importlib.machinery
import importlib.util
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pexpect
import pytest

HARNESS = Path(__file__).resolve().parent / 'dm-smbios-reader-image-test'
QEMU = Path(__file__).resolve().parent / 'dm-smbios-reader-qemu'
DMSERIAL = Path(__file__).resolve().parent / 'debug' / 'dmserial.py'

## dm-smbios-reader-image-test's documented exit codes (PASS = 0, FAIL = 5, SETUP = 2). The
## contract is EXACTLY these three: an uncaught exception (exit 1) breaks it.
FAIL_RC = 5
SETUP_RC = 2


def test_harness_present():
    assert HARNESS.is_file(), f"harness not found: {HARNESS}"


def test_spawn_asks_for_lenient_decoding():
    """The fix itself: EVERY serial fdspawn (qemu + vbox, both over a socket) must decode
    leniently -- pexpect defaults to strict, which raises UnicodeDecodeError on a split or
    invalid byte sequence and escapes as a traceback instead of a documented exit code."""
    source = HARNESS.read_text(encoding='utf-8')
    calls = re.findall(r'pexpect\.fdpexpect\.fdspawn\((.*?)\)', source, re.DOTALL)
    assert calls, 'could not find a pexpect.fdpexpect.fdspawn call in dm-smbios-reader-image-test'
    for call in calls:
        assert 'encoding="utf-8"' in call, 'fdspawn should decode to str: %r' % call
        assert 'codec_errors="replace"' in call, (
            "fdspawn must pass codec_errors='replace' (pexpect defaults to strict): %r" % call)


def test_lenient_decoding_survives_invalid_utf8():
    """Behavioural half: the same kwargs really do survive bad bytes."""
    ## Octal escapes, not \x: /bin/sh is dash, whose printf implements the
    ## POSIX \ddd form but passes \xNN through literally -- which would emit
    ## only valid ASCII and let this test pass without ever exercising the
    ## decoder. 0377 is never valid UTF-8; 0303 alone is a truncated two-byte
    ## sequence, the exact shape a read-size cut produces.
    argv = ['/bin/sh', ['-c', r"printf 'start\377\303 end\n'"]]

    def read_all(child):
        chunks = []
        while True:
            try:
                chunks.append(child.read_nonblocking(size=4096, timeout=5))
            except pexpect.EOF:
                return ''.join(chunks)

    strict = pexpect.spawn(*argv, timeout=5, encoding='utf-8')
    with pytest.raises(UnicodeDecodeError):
        ## Guards the premise: without the fix this really does raise, so a
        ## future pexpect that decodes leniently by default cannot let the
        ## test pass vacuously.
        read_all(strict)
    strict.close(force=True)

    lenient = pexpect.spawn(
        *argv, timeout=5, encoding='utf-8', codec_errors='replace'
    )
    text = read_all(lenient)
    lenient.close(force=True)
    assert 'start' in text
    assert 'end' in text
    ## Escape, not the literal glyph: this tree is ASCII-only (R-001).
    assert '\ufffd' in text, 'invalid bytes should decode to the replacement char'


def test_dm_image_test_survives_split_multibyte(tmp_path):
    """End-to-end on the REAL harness: dm-smbios-reader-image-test's own read loop must survive
    non-UTF-8 / split multibyte serial bytes and exit with a DOCUMENTED code, not
    a decode traceback.

    Where the two tests above check pexpect's kwargs (the source text, and the
    kwargs on a generic /bin/sh), this drives dm-smbios-reader-image-test itself: a stub dm-smbios-reader-qemu
    whose emitted 'serial' process prints a truncated two-byte sequence (0303) and
    an invalid byte (0377) then hangs, so the login prompt never appears. With the
    fix the run reads those bytes leniently and ends in FAIL on the deadline; drop
    codec_errors='replace' and read_nonblocking raises UnicodeDecodeError inside
    wait_for() (which catches only TIMEOUT/EOF), turning the run into a traceback."""
    ## pexpect + the harness are REQUIRED (python3-pexpect is a declared dep; the harness
    ## is the subject under test), so a missing prerequisite is a FATAL environment bug,
    ## never a skip -- a skipped check reads as a pass and hides the gap.
    assert HARNESS.is_file(), f'dm-smbios-reader-image-test harness absent: {HARNESS}'

    ## Stub dm-smbios-reader-qemu: on the --emit-argv call the harness makes, print (one
    ## token per line) the argv of a fake serial SOURCE that mimics the real qemu socket
    ## contract -- it BINDS the --serial-socket path as a server, accepts the harness's
    ## connection, writes the bytes, then idles so no login prompt ever appears. 0377 is
    ## never valid UTF-8; 0303 alone is a truncated two-byte sequence -- the exact shape a
    ## read-size boundary cut produces -- so read_nonblocking must survive them via
    ## codec_errors='replace' instead of raising UnicodeDecodeError inside wait_for().
    ## ONE line: the emit-argv contract is one token per line, so the -c program must
    ## contain no newline (only simple semicolon-joinable statements). b'...\xff\xc3...'
    ## are python SOURCE escapes, decoded to raw bytes when the fake runs.
    server_py = (
        "import socket,sys,time; p=sys.argv[1];"
        " s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(p); s.listen(1);"
        " c,_=s.accept(); c.sendall(b'start\\xff\\xc3 end\\n'); time.sleep(30)"
    )
    stub = tmp_path / 'dm-smbios-reader-qemu'
    stub.write_text(
        "#!/bin/bash\n"
        "sock=''\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in --serial-socket) sock=\"$2\"; shift 2;; *) shift;; esac\n"
        "done\n"
        "printf '%s\\n' python3 -c " + shlex.quote(server_py) + " \"$sock\"\n"
    )
    stub.chmod(0o755)
    disk = tmp_path / 'dummy.qcow2'
    disk.write_bytes(b'')

    ## --target kvm pins the qemu backend: this exercises the qemu socket read loop, so
    ## auto-resolution (vbox when VBoxManage is installed and /dev/kvm is unusable)
    ## must not divert it on a host that happens to have VirtualBox. --timeout 10 leaves
    ## headroom for the socket connect + the fake's python startup before the boot deadline.
    proc = subprocess.run(
        [str(HARNESS), '--disk', str(disk), '--dm-smbios-reader-qemu', str(stub),
         '--target', 'kvm', '--timeout', '10'],
        capture_output=True, text=True, timeout=90, check=False,
    )
    tail = proc.stderr[-2000:]
    assert 'UnicodeDecodeError' not in proc.stderr, (
        'dm-smbios-reader-image-test died decoding serial bytes (strict decode):\n' + tail)
    assert 'Traceback' not in proc.stderr, (
        'dm-smbios-reader-image-test crashed instead of a documented exit:\n' + tail)
    assert proc.returncode == FAIL_RC, (
        'expected documented FAIL=%d (login prompt never appeared), got rc=%d\n'
        'stderr tail:\n%s' % (FAIL_RC, proc.returncode, tail))


def test_qemu_serial_wired_over_backpressured_socket(tmp_path):
    """REGRESSION (task #13): dm-smbios-reader-qemu must wire the serial console over a
    BACKPRESSURED unix socket (qemu server), NOT a lossy stdio-to-pty chardev.

    qemu DROPS serial bytes a full pty cannot take during a verbose boot burst, eating the
    DMSTART/DMRC sentinels exec_line waits on -- so a check that passed (rc 0, present in
    qemu's complete logfile) was stranded as a full-timeout FAIL across all legs. A socket
    blocks the UART until the reader drains, losing nothing. FAILS on the old wiring, which
    had no --serial-socket and emitted an 'stdio,id=dmserial' chardev the pty drops from."""
    assert QEMU.is_file(), 'dm-smbios-reader-qemu absent: %s' % QEMU
    disk = tmp_path / 'dummy.qcow2'
    disk.write_bytes(b'')
    sock = tmp_path / 'serial.sock'
    proc = subprocess.run(
        [str(QEMU), '--emit-argv', '--disk', str(disk),
         '--serial-socket', str(sock), '--test-console'],
        capture_output=True, text=True, check=False)
    assert proc.returncode == 0, 'emit-argv failed:\n%s' % proc.stderr[-2000:]
    argv = proc.stdout
    ## backpressured socket serial, qemu as server (one token per line, so substring match)
    assert ('socket,id=dmserial,path=%s,server=on' % sock) in argv, argv
    ## never the droppable stdio chardev
    assert 'stdio,id=dmserial' not in argv, (
        'serial must not ride a droppable stdio pty:\n%s' % argv)


def test_unwritable_serial_log_maps_to_setup_not_traceback(tmp_path):
    """REGRESSION: an --serial-log that cannot be opened must map to SETUP(2) with a clean
    message, NOT an uncaught OSError(EBADF). child.close() (fdspawn) already closes the
    serial-socket fd, so a following BARE sk.close() in the open-failure teardown raises
    EBADF on modern CPython and escapes before die_setup() -- breaking the 0/5/2 exit
    contract and leaking qemu + the temp dir. FAILS on the bare-close code (exit 1)."""
    ## Stub qemu: BIND the --serial-socket path and accept, so connect succeeds and control
    ## reaches the log open (where the failure under test lives); then idle.
    server_py = (
        "import socket,sys,time; p=sys.argv[1];"
        " s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(p); s.listen(1);"
        " s.accept(); time.sleep(30)"
    )
    stub = tmp_path / 'dm-smbios-reader-qemu'
    stub.write_text(
        "#!/bin/bash\n"
        "sock=''\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in --serial-socket) sock=\"$2\"; shift 2;; *) shift;; esac\n"
        "done\n"
        "printf '%s\\n' python3 -c " + shlex.quote(server_py) + " \"$sock\"\n"
    )
    stub.chmod(0o755)
    disk = tmp_path / 'dummy.qcow2'
    disk.write_bytes(b'')
    ## Parent dir does not exist -> open() raises ENOENT regardless of uid (robust under a
    ## root CI container, where a read-only-dir trick would not block the open).
    serial_log = tmp_path / 'no-such-dir' / 'boot.log'
    proc = subprocess.run(
        [str(HARNESS), '--disk', str(disk), '--dm-smbios-reader-qemu', str(stub),
         '--target', 'kvm', '--serial-log', str(serial_log), '--timeout', '10'],
        capture_output=True, text=True, timeout=90, check=False)
    tail = proc.stderr[-2000:]
    assert 'Traceback' not in proc.stderr, 'uncaught exception in teardown:\n' + tail
    assert 'Bad file descriptor' not in proc.stderr, 'double-close EBADF escaped:\n' + tail
    assert proc.returncode == SETUP_RC, (
        'unwritable --serial-log must map to SETUP=%d, got rc=%d\n%s'
        % (SETUP_RC, proc.returncode, tail))
    assert 'cannot open --serial-log' in proc.stderr, tail


def _load_dmserial():
    """Import debug/dmserial.py fresh, so it re-reads $DMSERIAL_WORK."""
    spec = importlib.util.spec_from_file_location('dmserial_under_test',
                                                  DMSERIAL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_dmserial_boot_log_survives_the_parent_closing_its_handle(tmp_path,
                                                                 monkeypatch):
    """do_boot hands the boot log to Popen as the child's stdout and closes the
    PARENT's copy at once; the child keeps writing through its own descriptor.

    Guards the whole boot transcript: a restructuring that lets the log handle
    die with the parent (or closes it before Popen dups it) loses every line
    qemu emits after do_boot returns, and dmserial.py has no other capture.
    """
    work = tmp_path / 'work'
    ## A stub dm-smbios-reader-qemu: dmserial only asks it to --emit-argv, then runs the
    ## printed argv itself. Sleep first, so EVERY byte of the log is written
    ## after do_boot has returned and the parent's handle is long closed.
    stub = tmp_path / 'dm-smbios-reader-qemu-stub'
    stub.write_text(
        '#!/bin/sh\n'
        "printf '%s\\n' /bin/sh -c 'sleep 1; printf AFTER-RETURN'\n",
        encoding='ascii')
    stub.chmod(0o755)
    monkeypatch.setenv('DM_QEMU', str(stub))
    monkeypatch.setenv('DMSERIAL_WORK', str(work))

    dmserial = _load_dmserial()
    image = str(tmp_path / 'disk.qcow2')
    dmserial.do_boot(image, '')

    ## do_boot has returned: nothing in this process holds the log open.
    bootlog = work / 'boot.log'
    pid = int((work / 'dmserial.pid').read_text(encoding='ascii'))
    assert (work / 'image').read_text(encoding='ascii') == image
    try:
        deadline = time.monotonic() + 30
        text = ''
        while time.monotonic() < deadline:
            text = bootlog.read_text(encoding='ascii')
            if 'AFTER-RETURN' in text:
                break
            time.sleep(0.1)
        assert 'AFTER-RETURN' in text, (
            'the child wrote to a boot log the parent had already closed; '
            f'log holds {text!r}')
    finally:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            ## The stub child exits on its own; a missing pid here just means
            ## it beat the cleanup, which is not a test failure.
            pass


## --- Qmp reply-id correlation (dm-smbios-reader-qemu-screendump-watch) --------------------
## A screendump whose recv times out leaves its reply pending; without id
## correlation the NEXT command reads that late reply and every subsequent
## command is off-by-one -> a silently WRONG boot verdict. The client now tags
## each command with a monotonic id and correlates the reply.

SCREENDUMP_WATCH = Path(__file__).resolve().parent / 'dm-smbios-reader-qemu-screendump-watch'


def _load_qmp():
    ## The script has no .py extension, so an explicit SourceFileLoader is needed
    ## (spec_from_file_location cannot infer a loader and returns None).
    loader = importlib.machinery.SourceFileLoader(
        'screendump_watch_under_test', str(SCREENDUMP_WATCH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module.Qmp


class _MockQmpServer:
    ## Minimal AF_UNIX QMP server: greeting on connect, auto-answers
    ## qmp_capabilities, then defers to responder(cmd) -> list of reply dicts.
    def __init__(self, path, responder):
        self.responder = responder
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(str(path))
        self.srv.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.srv.accept()
        except OSError:
            return
        try:
            conn.sendall(b'{"QMP": {"version": {}}}\n')
            buf = b""
            while True:
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                line, buf = buf.split(b"\n", 1)
                cmd = json.loads(line.decode("utf-8"))
                if cmd.get("execute") == "qmp_capabilities":
                    replies = [{"return": {}, "id": cmd.get("id")}]
                else:
                    replies = self.responder(cmd)
                for reply in replies:
                    conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))
        except (OSError, ValueError):
            ## Client disconnect (OSError) or a malformed QMP line (ValueError) just ends this mock server thread; conn is closed in finally.
            pass
        finally:
            conn.close()

    def close(self):
        try:
            self.srv.close()
        except OSError:
            ## Best-effort close of the mock server socket -- already-closed is fine.
            pass


def _qmp_client(tmp_path, responder):
    server = _MockQmpServer(tmp_path / "q.sock", responder)
    return _load_qmp()(str(tmp_path / "q.sock"), time.time() + 5), server


def test_qmp_correlates_reply_by_id(tmp_path):
    ## Each command's reply echoes its id; command() returns the matching reply.
    client, server = _qmp_client(
        tmp_path, lambda cmd: [{"return": {"seen": cmd["execute"]}, "id": cmd["id"]}])
    try:
        reply = client.command("screendump", {"filename": "x"})
        assert reply["return"] == {"seen": "screendump"}
    finally:
        client.close()
        server.close()


def test_qmp_drains_stale_reply_after_timeout(tmp_path):
    ## Model a desync: a prior command's LATE reply (an earlier id) precedes this
    ## command's reply on the wire. command() must DRAIN the stale one and return
    ## THIS command's reply, never misattribute the stale frame.
    def responder(cmd):
        cur = cmd["id"]
        return [{"return": {"stale": True}, "id": cur - 1},
                {"return": {"fresh": True}, "id": cur}]
    client, server = _qmp_client(tmp_path, responder)
    try:
        reply = client.command("screendump", {"filename": "x"})
        assert reply["return"] == {"fresh": True}, reply
    finally:
        client.close()
        server.close()


@pytest.mark.parametrize("bad", [{"return": {}, "id": 999}, {"return": {}}])
def test_qmp_rejects_mismatched_id(tmp_path, bad):
    ## A reply carrying an id we never sent (999) or none is an unrecoverable
    ## desync: fail LOUD, never silently accept it as this command's reply.
    client, server = _qmp_client(tmp_path, lambda cmd: [dict(bad)])
    try:
        with pytest.raises(ConnectionError):
            client.command("screendump", {"filename": "x"})
    finally:
        client.close()
        server.close()


## --- dm-smbios-reader-qemu-screendump-watch --interval lower bound ------------------------

def test_interval_must_be_positive(tmp_path):
    ## --interval feeds time.sleep(); < 1 would ValueError-crash (exit 1) and break the
    ## 0/5/2 exit-code contract. The guard turns it into an argparse usage error (exit 2).
    proc = subprocess.run(
        [str(SCREENDUMP_WATCH), '--qmp', str(tmp_path / 'x.sock'),
         '--outdir', str(tmp_path), '--interval', '-1'],
        capture_output=True, text=True)
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert '--interval' in proc.stderr


def test_bad_outdir_maps_to_setup(tmp_path):
    ## --outdir under a regular FILE makes os.makedirs raise NotADirectoryError.
    ## That call was outside the try, so the OSError escaped as an uncaught exit 1;
    ## it must now map to SETUP(2). Requires ImageMagick (preflighted first): the
    ## 'cannot create --outdir' assertion fails loudly if it is absent, so the test
    ## can never pass for the wrong reason (an ImageMagick-missing early return 2).
    blocker = tmp_path / 'afile'
    blocker.write_text('x', encoding='ascii')
    bad_outdir = blocker / 'sub'  # parent is a file -> NotADirectoryError
    proc = subprocess.run(
        [str(SCREENDUMP_WATCH), '--qmp', str(tmp_path / 'x.sock'),
         '--outdir', str(bad_outdir)],
        capture_output=True, text=True)
    assert 'Traceback' not in proc.stderr, proc.stderr
    assert proc.returncode == 2, (proc.returncode, proc.stderr)
    assert 'cannot create --outdir' in proc.stderr, proc.stderr


## --- dm-smbios-reader-image-test safe_rmtree_workdir (unvalidated-path teardown) ----------

def _load_dm_image_test():
    loader = importlib.machinery.SourceFileLoader(
        'dm_image_test_under_test', str(HARNESS))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_safe_rmtree_workdir(tmp_path, monkeypatch):
    ## qemu_workdir is parsed from dm-smbios-reader-qemu stderr; the teardown must only rmtree a real,
    ## non-symlink dir strictly UNDER the temp root -- never a symlink, the temp root, or
    ## an out-of-tree path, so a bad marker cannot aim the recursive delete elsewhere.
    m = _load_dm_image_test()
    logs: list[str] = []
    log = logs.append
    # (a) a real dir strictly under the temp root -> removed
    monkeypatch.setattr(m.tempfile, 'gettempdir', lambda: str(tmp_path))
    wd = tmp_path / "qemu-workdir"
    (wd / "sub").mkdir(parents=True)
    (wd / "sub" / "f").write_text("x", encoding="utf-8")
    assert m.safe_rmtree_workdir(str(wd), log) is True
    assert not wd.exists()
    # (b) a path OUTSIDE the temp root -> refused, not removed
    fake_tmp = tmp_path / "tmproot"
    fake_tmp.mkdir()
    monkeypatch.setattr(m.tempfile, 'gettempdir', lambda: str(fake_tmp))
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x", encoding="utf-8")
    assert m.safe_rmtree_workdir(str(outside), log) is False
    assert outside.exists()
    # (c) the temp root itself -> refused
    assert m.safe_rmtree_workdir(str(fake_tmp), log) is False
    assert fake_tmp.exists()
    # (d) a symlink -> refused (even pointing inside the temp root)
    target = fake_tmp / "real"
    target.mkdir()
    link = fake_tmp / "link"
    link.symlink_to(target)
    assert m.safe_rmtree_workdir(str(link), log) is False
    assert link.exists() and target.exists()
    # (e) a non-existent path -> refused
    assert m.safe_rmtree_workdir(str(fake_tmp / "nope"), log) is False


## --- exit-code contract: setup errors must map to SETUP(2), never exit 1 ------
## Every uncaught-exception path out of main() breaks the 0/5/2 promise by
## surfacing as exit 1. These lock the environment/IO paths to SETUP(2).

def test_missing_qemu_binary_maps_to_setup(tmp_path):
    ## A stub dm-smbios-reader-qemu emits an argv whose qemu binary (argv[0]) does not exist, so
    ## subprocess.Popen raises FileNotFoundError (an OSError). That is a setup error -- the
    ## harness must exit SETUP(2), not let the exception escape as exit 1.
    stub = tmp_path / 'dm-smbios-reader-qemu'
    stub.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' /nonexistent/qemu-system-x86_64 -m 512\n",
        encoding='ascii')
    stub.chmod(0o755)
    disk = tmp_path / 'dummy.qcow2'
    disk.write_bytes(b'')
    ## --target kvm pins the qemu backend so this qemu-spawn test is not diverted
    ## to vbox by auto-resolution on a host with VBoxManage and no usable /dev/kvm.
    proc = subprocess.run(
        [str(HARNESS), '--disk', str(disk), '--dm-smbios-reader-qemu', str(stub),
         '--target', 'kvm', '--timeout', '8'],
        capture_output=True, text=True, timeout=90, check=False)
    assert 'Traceback' not in proc.stderr, proc.stderr[-2000:]
    assert proc.returncode == SETUP_RC, (
        'a missing qemu binary must map to SETUP=%d, got rc=%d\n%s'
        % (SETUP_RC, proc.returncode, proc.stderr[-2000:]))
    assert 'cannot spawn qemu' in proc.stderr, proc.stderr[-2000:]


def test_nonexecutable_dm_qemu_maps_to_setup(tmp_path):
    ## --dm-smbios-reader-qemu points at a file that exists but is not executable, so
    ## subprocess.run raises PermissionError (an OSError, NOT FileNotFoundError).
    ## That must map to SETUP(2), not escape as an uncaught exit 1.
    dmqemu = tmp_path / 'dm-smbios-reader-qemu'
    dmqemu.write_text("#!/bin/sh\ntrue\n", encoding='ascii')
    dmqemu.chmod(0o644)  # readable but not +x
    disk = tmp_path / 'dummy.qcow2'
    disk.write_bytes(b'')
    ## --target kvm pins the qemu backend so this qemu-exec test is not diverted
    ## to vbox by auto-resolution on a host with VBoxManage and no usable /dev/kvm.
    proc = subprocess.run(
        [str(HARNESS), '--disk', str(disk), '--dm-smbios-reader-qemu', str(dmqemu),
         '--target', 'kvm', '--timeout', '8'],
        capture_output=True, text=True, timeout=90, check=False)
    assert 'Traceback' not in proc.stderr, proc.stderr[-2000:]
    assert proc.returncode == SETUP_RC, (
        'a non-executable --dm-smbios-reader-qemu must map to SETUP=%d, got rc=%d\n%s'
        % (SETUP_RC, proc.returncode, proc.stderr[-2000:]))
    assert 'cannot execute dm-smbios-reader-qemu' in proc.stderr, proc.stderr[-2000:]


def test_qemu_serial_sock_dir_not_leaked_on_build_qemu_argv_setup_failure(tmp_path):
    ## start_qemu_backend creates the serial sock_dir BEFORE it calls build_qemu_argv, and
    ## drop_dirs is wired up only afterwards. A die_setup() inside build_qemu_argv (here: a
    ## nonexistent --dm-smbios-reader-qemu) must therefore NOT leak that dir. TMPDIR points at
    ## tmp_path so the sock_dir ('dm-smbios-reader-qemu-serial.' prefix) lands here if leaked.
    ## Canary: FAILS on the unwrapped build_qemu_argv call (a leaked sock_dir remains).
    disk = tmp_path / 'dummy.qcow2'
    disk.write_bytes(b'')
    env = dict(os.environ, TMPDIR=str(tmp_path))
    ## --target kvm pins the qemu backend so auto-resolution does not divert to vbox.
    proc = subprocess.run(
        [str(HARNESS), '--disk', str(disk),
         '--dm-smbios-reader-qemu', str(tmp_path / 'nonexistent-qemu'),
         '--target', 'kvm', '--timeout', '8'],
        capture_output=True, text=True, timeout=90, check=False, env=env)
    assert 'Traceback' not in proc.stderr, proc.stderr[-2000:]
    assert proc.returncode == SETUP_RC, (
        'a build_qemu_argv setup failure must map to SETUP=%d, got rc=%d\n%s'
        % (SETUP_RC, proc.returncode, proc.stderr[-2000:]))
    leaked = list(tmp_path.glob('dm-smbios-reader-qemu-serial.*'))
    assert not leaked, 'start_qemu_backend leaked serial sock_dir(s): %r' % (leaked,)


def test_emit_argv_preserves_empty_token(tmp_path):
    ## dm-smbios-reader-qemu emits one argv token per line; an EMPTY token is legitimate (e.g. an
    ## empty '-append' value). The old parse filtered every empty line, shifting all
    ## later tokens. build_qemu_argv must keep interior empties and drop only the
    ## trailing terminator.
    m = _load_dm_image_test()
    stub = tmp_path / 'dm-smbios-reader-qemu'
    stub.write_text(
        "#!/bin/sh\nprintf '%s\\n' qemu-system-x86_64 '' -m 512\n",
        encoding='ascii')
    stub.chmod(0o755)
    disk = tmp_path / 'dummy.qcow2'
    disk.write_bytes(b'')
    args = types.SimpleNamespace(
        dm_smbios_reader_qemu=str(stub), disk=str(disk), iso=None, arch="", firmware="",
        serial_log="", session="user", smbios_append="", dm_smbios_reader_qemu_args=[])
    argv, _workdir = m.build_qemu_argv(args, '/run/dm-smbios-reader-serial.sock')
    assert argv == ['qemu-system-x86_64', '', '-m', '512'], argv


class _FakeChild:
    ## Minimal pexpect.spawn stand-in for run_checks: answers each sendline() with
    ## the exact serial output the real root shell would produce, so run_checks'
    ## real read/sentinel loop drives to a verdict with no VM. read_nonblocking
    ## hands back the buffered reply, then raises pexpect.TIMEOUT (its idle poll).
    def __init__(self, pid, systemcheck_rc, diag_rc, hardening_rc=0,
                 boot_match_rc=0, cli_login_rc=0, runtime_dir_rc=0,
                 ram_wipe_rc=0, shutdown_output=None):
        self.pid = pid
        ## 0 = ram-wipe is installed.
        self.ram_wipe_rc = ram_wipe_rc
        self.shutdown_output = (
            "wipe-ram.sh: RAM wipe pass completed, OK.\n"
            "wipe-ram.sh: Success, there are no more mounted encrypted disks, OK.\n"
            if shutdown_output is None else shutdown_output)
        self.systemcheck_rc = systemcheck_rc
        self.diag_rc = diag_rc
        self.hardening_rc = hardening_rc
        ## The firmware/role boot-match sentinels; 0 = a correctly-booted guest.
        self.boot_match_rc = boot_match_rc
        ## check 5 CLI-login ('id -un' identity assertion); 0 = login yields the user.
        self.cli_login_rc = cli_login_rc
        ## The /run/user/<uid> noexec check on real logins.
        self.runtime_dir_rc = runtime_dir_rc
        self.buf = ""
        self._pending = ""

    def send(self, data):
        ## serialdrive drives this child directly by send()ing whole lines terminated with
        ## CR (an interactive zsh zle accepts only CR as accept-line). Frame on CR or LF (or
        ## CRLF) -- a real tty line discipline accepts either -- then dispatch each framed
        ## line to the per-line responder. A send-less / \n-only fake would miss the
        ## CR-terminated command and the shell would "never come up".
        self._pending += data
        while True:
            sep = re.search(r"\r\n|\r|\n", self._pending)
            if sep is None:
                break
            line = self._pending[:sep.start()]
            self._pending = self._pending[sep.end():]
            self.sendline(line)

    def sendline(self, line):
        if "DM<>" in line and "printf" in line:
            ## The readiness token is per-probe unique: DMRDY<pid>_<seq>. Echo the FULL token
            ## (optional _<seq> suffix) -- capturing only DMRDY<pid> would answer a stale needle
            ## and the session would wait out the probe for the real DMRDY<pid>_<seq>.
            m = re.search(r"DMRDY\d+(?:_\d+)?", line)
            assert m is not None
            token = m.group(0)
            self.buf += "DM<>%s<>\n" % token
        elif "is-system-running" in line:
            m = re.search(r"DMBOOT\d+", line)
            assert m is not None
            token = m.group(0)
            self.buf += "%s\n" % token
        elif line.strip() == "systemctl poweroff":
            self.buf += self.shutdown_output
        elif "DMRC" in line:
            ## exec_line brackets the payload between a START marker
            ## (DMSTART<tag>:<seq>:) and an rc marker (DMRC<tag>:<rc>:DMRC<tag>),
            ## tag "<pid>_<seq>". Echo BOTH with the real tag; emitting only the rc
            ## marker leaves exec_line waiting for the start marker until timeout,
            ## which run_checks reports as "command timed out or guest died".
            mt = re.search(r"DMSTART(\S+?):", line)
            assert mt is not None
            tag = mt.group(1)
            if "MISSING-HARDENING" in line:
                rc = self.hardening_rc
            elif ("WRONG-ROLE" in line or "WRONG-FIRMWARE" in line
                  or "WRONG-SECUREBOOT" in line):
                rc = self.boot_match_rc
            elif "RUNTIME-DIR-SESSION-FAIL" in line:
                rc = self.runtime_dir_rc
            elif "id -un" in line:
                ## check 5 (CLI login): 'test "$(id -un)" = <user>'.
                rc = self.cli_login_rc
            elif "ram-wipe-lib.sh" in line:
                rc = self.ram_wipe_rc
            elif "FAILED-UNITS-BEGIN" in line:
                rc = self.diag_rc
            else:
                rc = self.systemcheck_rc
            self.buf += "DMSTART%s:0:\n" % tag
            self.buf += "DMRC%s:%d:DMRC%s\n" % (tag, rc, tag)

    def read_nonblocking(self, size=1, timeout=None):
        import pexpect
        if self.buf:
            chunk, self.buf = self.buf[:size], self.buf[size:]
            return chunk
        time.sleep(0.02)
        raise pexpect.TIMEOUT("no data")


class _RecordingChild(_FakeChild):
    ## _FakeChild that also captures every byte run_checks sends, so a test can
    ## assert the exact PAYLOAD (shell wrapping / quoting) reaching the serial shell.
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.sent = ""

    def send(self, data):
        self.sent += data
        return super().send(data)


def test_diag_cmd_exempt_from_expect_rc():
    ## The default command list is [systemcheck, diag]; the diag always exits 0.
    ## With --expect-rc 1, systemcheck returning 1 is the PASS, and the diag's rc=0
    ## must NOT flip the verdict to FAIL. run_checks must return PASS.
    m = _load_dm_image_test()
    child = _FakeChild(os.getpid(), systemcheck_rc=1, diag_rc=0)
    args = types.SimpleNamespace(
        timeout=30, run=None, login_user="user", expect_rc=1, firmware="",
        iso=None, session="user")
    logs: list[str] = []
    rc = m.run_checks(child, args, logs.append)
    assert rc == m.PASS, (rc, logs)


@pytest.mark.parametrize("ram_wipe_rc,output,want", [
    (0, None, "PASS"),
    (0, "reboot: Power down\n", "FAIL"),
    (0, "RAM wipe pass completed, OK.\nThere are still mounted encrypted disks!\n", "FAIL"),
    (1, "", "PASS"),
])
def test_disk_leg_requires_ram_wipe_at_shutdown(ram_wipe_rc, output, want):
    ## remount-secure can stop ram-wipe from running without any error message.
    m = _load_dm_image_test()
    child = _FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0,
                       ram_wipe_rc=ram_wipe_rc, shutdown_output=output)
    args = types.SimpleNamespace(
        timeout=8, run=None, login_user="user", expect_rc=0, firmware="",
        iso=None, session="user")
    logs: list[str] = []
    assert m.run_checks(child, args, logs.append) == getattr(m, want), logs


## --- ISO kernel-hardening cmdline check ---------------------------------------
## build-steps.d/4310_convert-raw-to-iso scrapes the rootfs kernel hardening into
## the live boot append; dropping that scrape boots an unhardened live ISO. These
## lock the check that catches that regression on the ISO boot legs.

def test_hardening_cmdline_check_passes_when_all_tokens_present(tmp_path):
    m = _load_dm_image_test()
    cmdline = tmp_path / "cmdline"
    cmdline.write_text(
        "BOOT_IMAGE=/live/vmlinuz boot=live components splash "
        "slab_nomerge rd.shell=0 rd.emergency=halt mitigations=auto,nosmt\n",
        encoding="utf-8")
    cmd = m.hardening_cmdline_check(str(cmdline))
    rc = subprocess.call(["bash", "-c", cmd])
    assert rc == 0


@pytest.mark.parametrize("missing", ["slab_nomerge", "rd.shell=0", "rd.emergency=halt"])
def test_hardening_cmdline_check_fails_when_a_token_missing(tmp_path, missing):
    ## Canary: an unhardened live cmdline (any one hardening token dropped) must fail
    ## the check, so the 4310 scrape regression cannot pass the ISO legs green.
    m = _load_dm_image_test()
    kept = [token for token in m.ISO_HARDENING_TOKENS if token != missing]
    cmdline = tmp_path / "cmdline"
    cmdline.write_text("BOOT_IMAGE=/live/vmlinuz " + " ".join(kept) + "\n",
                       encoding="utf-8")
    cmd = m.hardening_cmdline_check(str(cmdline))
    rc = subprocess.call(["bash", "-c", cmd])
    assert rc != 0


def test_iso_leg_inserts_hardening_check_and_a_failure_fails_the_verdict():
    ## Wiring: on the ISO path (args.iso set) run_checks prepends the hardening
    ## check; when it fails (hardening_rc != expect_rc) the whole leg is FAIL even
    ## though systemcheck passed.
    m = _load_dm_image_test()
    base = dict(timeout=30, run=None, login_user="root", expect_rc=0, firmware="",
                session="user")
    ## Hardened ISO: hardening check passes, systemcheck passes -> PASS.
    child = _FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0, hardening_rc=0)
    ok = m.run_checks(child, types.SimpleNamespace(iso="x.iso", **base), (lambda _: None))
    assert ok == m.PASS
    ## Unhardened ISO: hardening check fails -> FAIL, regardless of systemcheck.
    child = _FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0, hardening_rc=1)
    logs: list[str] = []
    bad = m.run_checks(child, types.SimpleNamespace(iso="x.iso", **base), logs.append)
    assert bad == m.FAIL, logs


def test_disk_leg_does_not_insert_hardening_check():
    ## The disk legs inherit hardening from their installed grub; run_checks must not
    ## add the ISO-only cmdline assertion there (args.iso is None).
    m = _load_dm_image_test()
    ## hardening_rc=1 would fail the verdict IF the check were (wrongly) inserted.
    child = _FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0, hardening_rc=1)
    args = types.SimpleNamespace(
        timeout=30, run=None, login_user="root", expect_rc=0, firmware="", iso=None,
        session="user")
    rc = m.run_checks(child, args, (lambda _: None))
    assert rc == m.PASS


def _run_as_harness(sentinel_cmd):
    """Run a sentinel exactly as run_checks does -- in a SUBSHELL, with the
    exit-code printf appended -- and return the reported rc, or None if the printf
    never ran (the shell died: the exit-1-escapes-the-debug-shell regression)."""
    out = subprocess.run(
        ['bash', '-c',
         "( %s ); printf 'RCSENT:%%s:RCSENT\\n' \"$?\"" % sentinel_cmd],
        capture_output=True, text=True)
    m = re.search(r'RCSENT:(-?\d+):RCSENT', out.stdout)
    return int(m.group(1)) if m else None


def test_boot_role_sentinel_verifies_the_actual_session(tmp_path):
    """The sysmaint sentinel passes only when /proc/cmdline carries the injected
    boot-role=sysmaint WHOLE token; the user sentinel passes only when it does NOT.
    Runs the REAL generated command the way run_checks does (subshell + printf
    sentinel), so a returned rc also proves the shell survived the exit."""
    m = _load_dm_image_test()
    sm = tmp_path / 'cmdline_sysmaint'
    sm.write_text('BOOT_IMAGE=/vmlinuz ro boot-role=sysmaint '
                  'systemd.unit=sysmaint-boot.target quiet\n')
    usr = tmp_path / 'cmdline_user'
    usr.write_text('BOOT_IMAGE=/vmlinuz ro quiet splash boot-role=user\n')
    ## A longer token that merely STARTS with boot-role=sysmaint (grep -w would
    ## wrongly accept it; the anchored match must not).
    canary = tmp_path / 'cmdline_canary'
    canary.write_text('BOOT_IMAGE=/vmlinuz ro quiet boot-role=sysmaint-canary splash\n')

    def cmd(session, cmdline):
        return m.boot_role_sentinel(session).replace('/proc/cmdline', str(cmdline))

    assert _run_as_harness(cmd('sysmaint', sm)) == 0
    assert _run_as_harness(cmd('sysmaint', usr)) == 1
    assert _run_as_harness(cmd('user', usr)) == 0
    assert _run_as_harness(cmd('user', sm)) == 1
    ## Whole-token: boot-role=sysmaint-canary is NOT boot-role=sysmaint.
    assert _run_as_harness(cmd('user', canary)) == 0      # user leg not false-failed
    assert _run_as_harness(cmd('sysmaint', canary)) == 1  # canary != the real token


def test_firmware_bios_sentinel_survives_and_flags_efi(tmp_path):
    """The bios firmware sentinel passes with no EFI dir, fails (rc 1, shell alive)
    when one is present -- run via the harness wrapper so exit-1 must not kill the
    shell (rc None would be that regression)."""
    m = _load_dm_image_test()
    (bios_cmd,) = m.firmware_sentinels('bios')
    no_efi = bios_cmd.replace('/sys/firmware/efi', str(tmp_path / 'no_such'))
    assert _run_as_harness(no_efi) == 0
    efi_dir = tmp_path / 'efi'
    efi_dir.mkdir()
    has_efi = bios_cmd.replace('/sys/firmware/efi', str(efi_dir))
    assert _run_as_harness(has_efi) == 1


def test_firmware_sentinels_match_the_claimed_firmware():
    """Each firmware yields the right assertions: bios refuses EFI presence; efi
    and efi-secureboot require EFI and read the SecureBoot var, wanting 0 vs 1;
    an unknown/empty firmware yields nothing."""
    m = _load_dm_image_test()
    bios = m.firmware_sentinels('bios')
    assert len(bios) == 1
    assert '/sys/firmware/efi' in bios[0]
    assert 'WRONG-FIRMWARE' in bios[0]
    efi = m.firmware_sentinels('efi')
    efisb = m.firmware_sentinels('efi-secureboot')
    for cmds in (efi, efisb):
        assert any('WRONG-FIRMWARE:expected-efi-but-none' in c for c in cmds)
        assert any(m.SECUREBOOT_EFIVAR in c for c in cmds)
    assert any('"$sb" = "0"' in c for c in efi)
    assert any('"$sb" = "1"' in c for c in efisb)
    assert m.firmware_sentinels('') == []
    assert m.firmware_sentinels('arm64-efi') == []


def test_secureboot_value_read_parses_the_efivar(tmp_path):
    """The od|awk read the firmware sentinel uses extracts 1 for an enabled
    SecureBoot var, 0 for disabled, empty for an absent var (which the sentinel
    then defaults to 0)."""
    on = tmp_path / 'sb_on'
    on.write_bytes(b'\x06\x00\x00\x00\x01')
    off = tmp_path / 'sb_off'
    off.write_bytes(b'\x06\x00\x00\x00\x00')

    def read(path):
        out = subprocess.run(
            ['bash', '-c',
             "od -An -t u1 %s 2>/dev/null | awk 'END{print $NF}'" % path],
            capture_output=True, text=True)
        return out.stdout.strip()

    assert read(str(on)) == '1'
    assert read(str(off)) == '0'
    assert read(str(tmp_path / 'absent')) == ''


def test_run_checks_inserts_boot_match_sentinels_and_a_mismatch_fails():
    """run_checks prepends the boot-match sentinels regardless of --expect-rc, and
    a mismatch (boot_match_rc != 0) fails the leg even when systemcheck passes --
    while a healthy boot_match_rc=0 passes. This is what stops a leg from going
    green on the wrong firmware/session."""
    m = _load_dm_image_test()
    base = dict(timeout=30, run=None, login_user="root", expect_rc=0,
                firmware="efi-secureboot", iso=None, session="sysmaint")
    ## Correct boot: every sentinel returns 0 -> PASS.
    child = _FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0, boot_match_rc=0)
    ok = m.run_checks(child, types.SimpleNamespace(**base), (lambda _: None))
    assert ok == m.PASS
    ## Wrong firmware/session: a boot-match sentinel fails even though systemcheck
    ## passed -> FAIL.
    child = _FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0, boot_match_rc=1)
    logs: list[str] = []
    bad = m.run_checks(child, types.SimpleNamespace(**base), logs.append)
    assert bad == m.FAIL, logs


def test_boot_match_sentinels_require_zero_regardless_of_expect_rc():
    """A --expect-rc 1 run (systemcheck expected to 'fail') must STILL require the
    boot matched: a healthy boot_match_rc=0 passes despite expect_rc=1, and a
    mismatch fails. Guards the want_rc split from the global --expect-rc."""
    m = _load_dm_image_test()
    base = dict(timeout=30, run=None, login_user="root", expect_rc=1,
                firmware="bios", iso=None, session="sysmaint")
    ## systemcheck returns 1 (== expect_rc -> its own pass); boot-match returns 0.
    child = _FakeChild(os.getpid(), systemcheck_rc=1, diag_rc=0, boot_match_rc=0)
    ok = m.run_checks(child, types.SimpleNamespace(**base), (lambda _: None))
    assert ok == m.PASS
    ## boot-match mismatch (returns 1) must FAIL even though 1 == expect_rc: the
    ## sentinel's want_rc is 0, not expect_rc.
    child = _FakeChild(os.getpid(), systemcheck_rc=1, diag_rc=0, boot_match_rc=1)
    logs: list[str] = []
    bad = m.run_checks(child, types.SimpleNamespace(**base), logs.append)
    assert bad == m.FAIL, logs


## --- numbered release-critical checks (1/2/5/8) --------------------------------
## The serial leg formalizes the checks it CAN assert (headless, no network) as
## numbered release-critical PASS/FAIL, matching dm-calamares-install's vocabulary.
## These lock the numbering, the per-leg selection, the verdict wiring, and the
## honest "what this leg does NOT cover" summary.

def _plan_args(**kw):
    base: dict[str, object] = dict(disk='/x.qcow2', iso=None, arch='', firmware='bios', session='user',
                login_user='user', run=None, expect_rc=0,
                timeout=1800, smbios_append='', serial_log='', dm_smbios_reader_qemu='dm-smbios-reader-qemu',
                dm_smbios_reader_qemu_args=[])
    base.update(kw)
    return types.SimpleNamespace(**base)


def test_release_checks_catalog_numbers():
    ## The single source of truth lists exactly the checks a serial leg can assert.
    m = _load_dm_image_test()
    assert set(m.RELEASE_CHECKS) == {1, 2, 5, 8}, m.RELEASE_CHECKS
    ## The delegated set must not overlap -- a number is either asserted here or
    ## delegated, never both (else a reader can't tell who owns it).
    delegated = {num for num, _ in m.DELEGATED_CHECKS}
    assert delegated.isdisjoint(m.RELEASE_CHECKS), (delegated, set(m.RELEASE_CHECKS))
    assert delegated == {0, 3, 4, 6, 7}, delegated


def test_resolve_effective_firmware_single_source():
    ## grok #4/#5: single source for the boot arg + the firmware sentinel. An explicit
    ## --firmware wins. vbox is x86-only, so an omitted --firmware ALWAYS boots bios
    ## (closes the old 'or "bios"' vs empty-sentinel silent-green). qemu boots bios
    ## ONLY for an explicit amd64; an EMPTY arch may be an arm64 host (qemu defaults to
    ## the host arch -> edk2 UEFI), so it is left unasserted, not wrongly 'bios'.
    m = _load_dm_image_test()
    assert m.resolve_effective_firmware("qemu", "arm64", "efi-secureboot") == "efi-secureboot"
    assert m.resolve_effective_firmware("vbox", "amd64", "") == "bios"
    assert m.resolve_effective_firmware("vbox", "", "") == "bios"
    assert m.resolve_effective_firmware("qemu", "amd64", "") == "bios"
    assert m.resolve_effective_firmware("qemu", "", "") == ""     # arm64 host unknown
    assert m.resolve_effective_firmware("qemu", "arm64", "") == ""
    ## the resolved 'bios' DOES drive the no-EFI sentinel; empty would skip it.
    assert m.firmware_sentinels("bios") and not m.firmware_sentinels("")


def test_build_check_plan_user_leg_numbers_check_1_not_2():
    m = _load_dm_image_test()
    plan = m.build_check_plan(_plan_args(session='user'))
    nums = [num for *_rest, num in plan if num is not None]
    assert nums == [1, 5, 8], nums  ## order: session-boot, CLI login, systemcheck


def test_build_check_plan_sysmaint_leg_numbers_check_2_not_1():
    m = _load_dm_image_test()
    plan = m.build_check_plan(_plan_args(session='sysmaint'))
    nums = [num for *_rest, num in plan if num is not None]
    assert nums == [2, 5, 8], nums


def test_build_check_plan_integrity_and_diag_are_unnumbered():
    ## firmware sentinels, the ISO hardening guard and the diagnostic are NOT
    ## release-critical checks -- they must carry num None so they never appear as a
    ## numbered check in the summary.
    m = _load_dm_image_test()
    plan = m.build_check_plan(_plan_args(iso='/x.iso', disk=None,
                                         firmware='efi-secureboot', session='user'))
    ## The diagnostic is the only want_rc=None (exempt) entry, and it is unnumbered.
    diag = [e for e in plan if e[2] is None]
    assert len(diag) == 1 and diag[0][3] is None, plan
    ## Every firmware/hardening guard (force_root True, want_rc 0) that is not the
    ## role check is unnumbered.
    role_cmd = m.boot_role_sentinel('user')
    guards = [e for e in plan if e[1] and e[2] == 0 and e[0] != role_cmd]
    assert guards, plan
    assert all(e[3] is None for e in guards), guards


def test_build_check_plan_run_override_keeps_role_check_only():
    ## --run replaces the functional checks but the session-boot check (1/2) still
    ## guards the leg; no check 5/8 are injected into a custom run.
    m = _load_dm_image_test()
    plan = m.build_check_plan(_plan_args(run=['echo hi'], session='sysmaint'))
    nums = [num for *_rest, num in plan if num is not None]
    assert nums == [2], nums


def test_build_check_plan_never_skips_apt_repository():
    ## A DISABLED apt repo on the live ISO is a REAL defect, never tolerated: the
    ## systemcheck command must NOT carry --skip check_apt_repository on ANY leg
    ## (masking it would be a forbidden silent-green). Guards against re-adding it.
    m = _load_dm_image_test()
    for a in (_plan_args(iso='/x.iso', disk=None), _plan_args(disk='/x.qcow2', iso=None)):
        cmd = next(e[0] for e in m.build_check_plan(a) if e[3] == 8)
        assert '--skip check_apt_repository' not in cmd, cmd


def test_check_5_cli_login_failure_fails_the_verdict():
    ## Canary: a login that yields the WRONG identity (check 5 rc != 0) FAILS the
    ## leg, and the failure is reported as numbered 'check 5'. The all-pass inverse
    ## (cli_login_rc=0) must stay PASS, proving the assertion is not inert.
    m = _load_dm_image_test()
    args = _plan_args(timeout=30, session='user', login_user='user')
    ok_logs: list[str] = []
    ok = m.run_checks(_FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0,
                                 cli_login_rc=0), args, ok_logs.append)
    assert ok == m.PASS, ok_logs
    bad_logs: list[str] = []
    bad = m.run_checks(_FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0,
                                  cli_login_rc=1), args, bad_logs.append)
    assert bad == m.FAIL, bad_logs
    assert any('check 5' in line and 'FAIL' in line for line in bad_logs), bad_logs


def test_check_8_systemcheck_failure_reported_by_number():
    ## A systemcheck failure must surface as numbered 'check 8', not a bare command.
    m = _load_dm_image_test()
    args = _plan_args(timeout=30, session='user', login_user='user')
    logs: list[str] = []
    bad = m.run_checks(_FakeChild(os.getpid(), systemcheck_rc=1, diag_rc=0),
                       args, logs.append)
    assert bad == m.FAIL, logs
    assert any('check 8' in line and 'FAIL' in line for line in logs), logs


@pytest.mark.parametrize("shell", ["bash", "zsh"])
@pytest.mark.parametrize("results, want_rc, want_runs", [
    ([75, 75, 0], 0, 3),
    ([75, 1, 0], 1, 2),
    ([0], 0, 1),
    ([75] * 70, 75, 60),
])
def test_check_8_waits_for_the_autostarted_systemcheck(tmp_path, shell, results,
                                                       want_rc, want_runs):
    """The desktop session starts systemcheck by itself, and a second instance exits 75.
    Runs the real command line in the login shells of the images."""
    m = _load_dm_image_test()
    command = next(e[0] for e in m.build_check_plan(_plan_args()) if e[3] == 8)
    (tmp_path / "results").write_text("".join("%d\n" % rc for rc in results))
    for name, body in (
            ("systemcheck", 'echo run >> runs\n'
                            'exit "$(sed -n "$(wc -l < runs)p" results)"\n'),
            ("sleep", "")):
        path = tmp_path / name
        path.write_text("#!/bin/bash\n" + body)
        path.chmod(0o755)
    env = dict(os.environ, PATH="%s:%s" % (tmp_path, os.environ["PATH"]))
    rc = subprocess.run([shell, "-c", " " + command], cwd=tmp_path, env=env,
                        check=False, timeout=60).returncode
    assert rc == want_rc
    assert len((tmp_path / "runs").read_text().splitlines()) == want_runs


def test_runtime_dir_login_check_fails_the_verdict():
    m = _load_dm_image_test()
    args = _plan_args(timeout=30)
    for rc, want in ((0, m.PASS), (1, m.FAIL)):
        logs: list[str] = []
        got = m.run_checks(_FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0,
                                      runtime_dir_rc=rc), args, logs.append)
        assert got == want, logs


def test_runtime_dir_login_check_is_valid_single_line_shell():
    m = _load_dm_image_test()
    cmd = m.runtime_dir_login_check()
    assert cmd.isascii() and cmd.isprintable(), cmd
    subprocess.run(["bash", "-n", "-c", cmd], check=True)


def test_summary_reports_verdicts_and_delegated_checks():
    ## The leg must log each numbered verdict AND an honest line naming the checks it
    ## does NOT run, so a green serial leg is never read as "all release checks pass".
    m = _load_dm_image_test()
    args = _plan_args(timeout=30, session='user', login_user='user')
    logs: list[str] = []
    rc = m.run_checks(_FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0),
                      args, logs.append)
    assert rc == m.PASS, logs
    blob = "\n".join(logs)
    assert 'release-critical check summary' in blob, logs
    assert 'check 1 (user session boots): PASS' in blob, logs
    assert 'check 5 (CLI login works): PASS' in blob, logs
    ## No network here: the name must not claim that leaks were tested.
    assert ('check 8 (systemcheck passes, network and leak checks skipped): PASS'
            in blob), logs
    ## the delegation line names every check this serial leg does not cover.
    for token in ('0 (install)', '3 (upgrade-nonroot)', '4 (networking)',
                  '6 (GUI login)', '7 (LUKS)'):
        assert token in blob, (token, logs)
    assert 'dm-calamares-install' in blob, logs


## --- cross-file numbering contract --------------------------------------------
## The serial RELEASE_CHECKS numbers MUST mean the same thing as the VBox-path
## gate's numbered checks; a drift (someone renumbering one side) would make the two
## halves of the gate disagree on what "check N" asserts. The VBox numbered checks
## now live in ONE place -- release-checks.bsh's RELEASE_CHECK_CMD table, which both
## dm-calamares-install (install gate) and dm-upgrade-regression (R6 upgrade gate)
## iterate -- so this contract reads that single source, not a per-file run_check grep.

RELEASE_CHECKS_BSH = Path(__file__).resolve().parent / 'release-checks.bsh'


def _release_check_cmds():
    ## Map check number -> command string from release-checks.bsh RELEASE_CHECK_CMD
    ## (the single source of truth for the VBox-path numbered checks). Scoped to that
    ## table so the sibling [N]=... arrays (session/timeout/...) cannot match.
    text = RELEASE_CHECKS_BSH.read_text(encoding='utf-8')
    block = re.search(r'declare -A RELEASE_CHECK_CMD=\((.*?)\n\)', text, re.DOTALL)
    assert block, 'RELEASE_CHECK_CMD table not found in release-checks.bsh'
    return {int(num): cmd
            for num, cmd in re.findall(r"\[(\d+)\]='([^']*)'", block.group(1))}


## The boot-role (session) the serial leg assumes for each shared number. The serial harness's
## RELEASE_CHECKS dict carries only labels, so this pins what session each shared check runs in;
## the contract asserts the bsh's authored RELEASE_CHECK_SESSION agrees, so a bsh edit that moved
## a shared check to a different session (e.g. user->sysmaint, which needs a reboot the serial leg
## does not do) is caught here instead of silently diverging.
_SERIAL_SHARED_SESSION = {1: 'user', 2: 'sysmaint', 5: 'user', 8: 'user'}


def test_cross_file_numbering_contract():
    assert RELEASE_CHECKS_BSH.is_file(), f"VBox check table not found: {RELEASE_CHECKS_BSH}"
    m = _load_dm_image_test()
    cal = _release_check_cmds()
    assert cal, 'RELEASE_CHECK_CMD parsed empty -- the contract would be vacuous'
    ## Every serial release-check number must exist in the VBox table (the bsh single source) with
    ## the same meaning (so the number is not reused for a different guarantee across files). The
    ## serial catalog is a derived SUBSET of the bsh's authored numbers; the bsh MAY carry more
    ## (e.g. 4/6 networking+GUI, 9 SBOM opt-in, 10 degraded) that the headless serial leg does not
    ## run -- those are covered by its check 8 / the VBox+KVM OCR lanes.
    for num in m.RELEASE_CHECKS:
        assert num in cal, (
            f"RELEASE_CHECKS[{num}] has no [{num}] in release-checks.bsh "
            "RELEASE_CHECK_CMD; the two halves disagree on check numbering")
        ## Session must agree too: the serial leg's boot-role assumption for a shared number must
        ## match the bsh's authored session, or a bsh edit could silently break the serial leg.
        assert _release_check_session(num).strip() == _SERIAL_SHARED_SESSION[num], (
            num, _release_check_session(num), _SERIAL_SHARED_SESSION[num])
    ## Polarity + intent of the shared numbers:
    assert 'boot-role=sysmaint' in cal[1] and cal[1].lstrip().startswith('!'), cal[1]
    assert 'boot-role=sysmaint' in cal[2] and not cal[2].lstrip().startswith('!'), cal[2]
    assert 'whoami' in cal[5] or 'id -un' in cal[5], cal[5]  ## both assert CLI identity
    assert 'systemcheck' in cal[8], cal[8]
    ## Check 10 (degraded-boot) is authored in the bsh single source, consumed by the VBox + KVM
    ## OCR lanes (the serial leg's check 8 covers the same guarantee on its transport). Pin its
    ## shape here so a future edit cannot quietly weaken it: user session, is-system-running intent,
    ## and NO degraded tolerance -- it must PASS iff `running`, matching check 8's no-masking stance.
    ## Every consumer of this battery boots a context where healthy == running (KVM: no Secure Boot;
    ## Calamares/upgrade/whonix-pair: MOK-enrolled, signed tirdad loads). The one unenrolled-SB context
    ## where healthy is legitimately `degraded` is the serial harness, which does NOT consume this file
    ## (its precise tirdad verdict is systemcheck --ci). So check 10 must NOT carry a --ignore-failed-unit
    ## mask NOR a hand-rolled modules-load tolerance approximating --ci.
    assert 10 in cal, 'release-checks.bsh must author check 10 (degraded-boot)'
    assert 'is-system-running' in cal[10], cal[10]
    assert '--ignore-failed-unit' not in cal[10], cal[10]
    ## No degraded tolerance: the command must not special-case systemd-modules-load (that was a
    ## misapplied serial-harness approximation -- re-adding it re-opens the masking edge cases).
    assert 'systemd-modules-load' not in cal[10], cal[10]
    assert 'mokutil' not in cal[10], cal[10]
    assert _release_check_session(10).strip() == 'user', 'check 10 must run in the user session'


def _release_check_cmd(num, firmware=None):
    ## Exercise the REAL bash command-builder (release_check_cmd) by sourcing
    ## release-checks.bsh, so the test tracks the single source, not a reimplementation.
    ## firmware -> RELEASE_CHECK_FIRMWARE, the caller context a firmware-gated mask reads;
    ## set it so the no-masking canary actually exercises that branch.
    env = dict(os.environ)
    if firmware is not None:
        env['RELEASE_CHECK_FIRMWARE'] = firmware
    script = f'source "{RELEASE_CHECKS_BSH}"; release_check_cmd {int(num)}'
    out = subprocess.run(['bash', '-c', script],
                         capture_output=True, text=True, check=True, env=env)
    return out.stdout


def test_release_check8_no_firmware_masking():
    ## check 8 (systemcheck) runs the IDENTICAL command on every firmware -- no
    ## --ignore-failed-unit masking. Under efi-secureboot the MOK enrolls cleanly and
    ## the DKMS-signed modules (tirdad, GA) load, so a vboxadd/module failure MUST fail
    ## check 8, never be tolerated. The dropped mask gated on
    ## RELEASE_CHECK_FIRMWARE=efi-secureboot, so the canary asserts UNDER that firmware
    ## -- a run leaving it unset would not trip a re-added gate.
    base = _release_check_cmds()[8]
    cmd = _release_check_cmd(8, firmware='efi-secureboot')
    assert '--ignore-failed-unit' not in cmd, cmd
    assert cmd == base, cmd


def _order_after(*calls):
    ## Source the REAL registry, run the given helper call(s), print the resulting
    ## RELEASE_CHECK_ORDER -- so the test tracks the single source, never a copy.
    body = '; '.join([f'source "{RELEASE_CHECKS_BSH}"', *calls,
                      'printf "%s\\n" "${RELEASE_CHECK_ORDER[*]}"'])
    out = subprocess.run(['bash', '-c', body],
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


def _release_check_session(num):
    script = (f'source "{RELEASE_CHECKS_BSH}"; '
              f'printf "%s" "${{RELEASE_CHECK_SESSION[{int(num)}]}}"')
    return subprocess.run(['bash', '-c', script],
                          capture_output=True, text=True, check=True).stdout


def test_release_check9_sbom_opt_in():
    ## Check 9 (debsbom SBOM) is NOT in the base battery: debsbom is a system invariant
    ## (dist-general-cli hard-depends it; derivative-sbom relies on it) but ships only in
    ## images built from the current tree until a release carries the deb.kicksecure.com
    ## mirror, so only a BUILT-image lane opts it in via release_check_enable_sbom. An
    ## official downloaded release predates the mirror and must not red check 9.
    base = _order_after().split()
    assert base == ['1', '5', '6', '4', '8', '10', '2', '3'], base
    assert '9' not in base, base
    ## Opt-in splices 9 into the USER group, before the single user->sysmaint transition
    ## (so it lands after check 10, which is also a user check, and before 2/3).
    enabled = _order_after('release_check_enable_sbom').split()
    assert enabled == ['1', '5', '6', '4', '8', '10', '9', '2', '3'], enabled
    ## The driver requires all user checks before any sysmaint check. 9 is a user check,
    ## so it MUST land before the first sysmaint one (else the battery rejects the
    ## sysmaint->user transition). Canary: splice-at-end would put 9 after 2/3 and fail.
    first_sysmaint = next(i for i, n in enumerate(enabled) if n in ('2', '3'))
    assert enabled.index('9') < first_sysmaint, enabled
    assert _release_check_session(9).strip() == 'user', 'check 9 must run in the user session'
    ## Idempotent: a second opt-in does not duplicate 9.
    twice = _order_after('release_check_enable_sbom', 'release_check_enable_sbom').split()
    assert twice == enabled, twice
    ## Check 9 asserts debsbom is present AND derivative-sbom emits a CycloneDX SBOM.
    ## command -v (not dpkg -s, which passes half-configured) + grep the bomFormat VALUE anchored in
    ## its JSON quotes (grep -Eq, not a bare `grep -q bomFormat` substring, which false-passes '{}',
    ## SPDX, a near-miss value, or a mere co-mention); brace-grouped so the executor's redirect
    ## captures the whole chain's diagnostics. Behaviour is pinned by release_checks_sbom_test.sh.
    cmd9 = _release_check_cmds()[9]
    assert cmd9.startswith('{ ') and cmd9.endswith('; }'), cmd9
    assert 'command -v debsbom' in cmd9, cmd9
    assert 'dpkg -s' not in cmd9, cmd9
    assert 'derivative-sbom --out' in cmd9, cmd9
    assert 'grep -Eq' in cmd9, cmd9
    assert 'grep -q bomFormat' not in cmd9, cmd9
    assert 'bomFormat' in cmd9 and 'CycloneDX' in cmd9, cmd9


def test_release_check9_enable_fails_closed_when_incomplete():
    ## A built-image lane REQUESTS check 9 via release_check_enable_sbom. If the library is
    ## stale/partial, the opt-in must FAIL CLOSED at the splice (non-zero + diagnostic), never
    ## splice a 9 that would either run a no-op (empty/whitespace command -> trivial rc 0 ->
    ## legacy-battery green as if check 9 ran) or crash release_check_one mid-battery on an
    ## unbound array under nounset. Cover every array release_check_one reads for 9 without a
    ## default, plus the whitespace-only command. Canary: the pre-guard splice returned 0 here.
    perturbations = [
        'unset "RELEASE_CHECK_CMD[9]"',
        'RELEASE_CHECK_CMD[9]=" "',   # whitespace-only: a bare redirect, trivially rc 0
        'unset "RELEASE_CHECK_SESSION[9]"',
        'unset "RELEASE_CHECK_TIMEOUT[9]"',
        'unset "RELEASE_CHECK_RETRIES[9]"',
        'unset "RELEASE_CHECK_DESKTOP[9]"',
        'unset "RELEASE_CHECK_DESC[9]"',
    ]
    for perturb in perturbations:
        body = '; '.join([f'source "{RELEASE_CHECKS_BSH}"', perturb,
                          'release_check_enable_sbom'])
        out = subprocess.run(['bash', '-c', body],
                             capture_output=True, text=True, check=False)
        assert out.returncode != 0, (perturb, out.returncode, out.stdout, out.stderr)
        assert 'not fully defined' in out.stderr, (perturb, out.stderr)


## --- target selection (public --target {auto,kvm,virtualbox}; internal resolve_backend) ---

def test_resolve_backend_explicit_qemu():
    m = _load_dm_image_test()
    assert m.resolve_backend(types.SimpleNamespace(backend="qemu"),
                             lambda _: None) == "qemu"


def test_resolve_backend_explicit_vbox_without_vboxmanage_is_setup(monkeypatch):
    import shutil
    m = _load_dm_image_test()
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(SystemExit) as exc:
        m.resolve_backend(types.SimpleNamespace(backend="vbox"), lambda _: None)
    assert exc.value.code == SETUP_RC


def test_resolve_backend_auto_qemu_when_kvm_usable(monkeypatch):
    import shutil
    m = _load_dm_image_test()
    ## VBoxManage present but /dev/kvm usable -> qemu (KVM accelerates, no need for vbox).
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/VBoxManage")
    monkeypatch.setattr(m.os, "access", lambda path, mode: True)
    assert m.resolve_backend(types.SimpleNamespace(backend="auto", arch="amd64"),
                             lambda _: None) == "qemu"


def test_resolve_backend_auto_vbox_amd64_without_kvm(monkeypatch):
    import shutil
    m = _load_dm_image_test()
    ## VBoxManage present, no usable /dev/kvm, amd64 target -> vbox (qemu = slow TCG).
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/VBoxManage")
    monkeypatch.setattr(m.os, "access", lambda path, mode: False)
    assert m.resolve_backend(types.SimpleNamespace(backend="auto", arch="amd64"),
                             lambda _: None) == "vbox"


def test_resolve_backend_auto_arm64_stays_qemu(monkeypatch):
    import shutil
    m = _load_dm_image_test()
    ## Even with VBox + no /dev/kvm, an arm64 target MUST stay on qemu -- VBox is x86-only
    ## and cannot run a foreign-ISA guest (qemu cross-emulates via TCG).
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/VBoxManage")
    monkeypatch.setattr(m.os, "access", lambda path, mode: False)
    assert m.resolve_backend(types.SimpleNamespace(backend="auto", arch="arm64"),
                             lambda _: None) == "qemu"


def test_resolve_backend_explicit_vbox_rejects_arm64(monkeypatch):
    import shutil
    m = _load_dm_image_test()
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/VBoxManage")
    with pytest.raises(SystemExit) as exc:
        m.resolve_backend(types.SimpleNamespace(backend="vbox", arch="arm64"),
                          lambda _: None)
    assert exc.value.code == SETUP_RC


## --- vbox serial seam: fdspawn-over-socket, lock, backend error mapping --------

def test_fdspawn_over_unix_socket_drives_run_checks():
    """The vbox backend drives run_checks over a UNIX-socket UART via pexpect fdspawn,
    not a spawned child. Prove that works: a server thread scripts the serial
    conversation (reusing _FakeChild's logic) over a real AF_UNIX socketpair, and
    run_checks(fdspawn(client)) -> PASS -- the core vbox mechanism, no VBox needed."""
    import pexpect.fdpexpect
    m = _load_dm_image_test()
    guest, driver = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    def serve():
        fake = _FakeChild(os.getpid(), systemcheck_rc=0, diag_rc=0)
        guest.settimeout(15)
        buf = b""
        try:
            while True:
                try:
                    data = guest.recv(4096)
                except socket.timeout:
                    break
                if not data:
                    break
                buf += data
                ## Frame on CR or LF (or CRLF) as a single terminator, mirroring a real tty
                ## line discipline: serialdrive submits CR (an interactive zsh zle accepts
                ## only CR as accept-line), so a \n-only split would never see a command and
                ## the root shell would "never come up". Tolerating either terminator keeps
                ## this fake correct whichever serialdrive sends.
                while True:
                    sep = re.search(b"\r\n|\r|\n", buf)
                    if sep is None:
                        break
                    line, buf = buf[:sep.start()], buf[sep.end():]
                    fake.sendline(line.decode("utf-8", "replace"))
                    if fake.buf:
                        guest.sendall(fake.buf.encode("utf-8"))
                        fake.buf = ""
        finally:
            guest.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    child = pexpect.fdpexpect.fdspawn(driver, timeout=20, encoding="utf-8",
                                      codec_errors="replace")
    child.delaybeforesend = 0.0
    args = types.SimpleNamespace(
        timeout=20, run=None, login_user="root", expect_rc=0, firmware="",
        iso=None, session="user")
    logs: list[str] = []
    try:
        rc = m.run_checks(child, args, logs.append)
    finally:
        ## fdspawn.close() closes the underlying fd, so driver.close() double-closes
        ## (EBADF) -- tolerate it, exactly as the production cleanup() does.
        try:
            child.close()
        except Exception:
            ## fdspawn.close() already closed the fd; a double-close/already-dead child is fine.
            pass
        try:
            driver.close()
        except OSError:
            ## driver.close() double-closes the fd fdspawn owns (EBADF) -- tolerated, as production cleanup() does.
            pass
        thread.join(timeout=5)
    assert rc == m.PASS, logs


def test_amd_v_lock_serialises_boot_test_runs(monkeypatch, tmp_path):
    m = _load_dm_image_test()
    monkeypatch.setenv("DM_SMBIOS_READER_VBOX_LOCK", str(tmp_path / "amd-v.lock"))
    held = m._acquire_amd_v_lock(5, lambda _: None)
    try:
        ## a second acquire while the first is held must time out -> SETUP.
        with pytest.raises(SystemExit) as exc:
            m._acquire_amd_v_lock(1, lambda _: None)
        assert exc.value.code == SETUP_RC
    finally:
        m._release_lock(held)
    ## released -> acquirable again.
    again = m._acquire_amd_v_lock(5, lambda _: None)
    m._release_lock(again)


def _vbox_args(**over):
    base = dict(dm_smbios_reader_qemu="dm-smbios-reader-qemu", arch="amd64",
                session="user", smbios_append="", disk="/d.vdi", iso=None,
                firmware="efi", timeout=30, serial_log="", isolated_nics=2)
    base.update(over)
    return types.SimpleNamespace(**base)


@pytest.mark.parametrize("mode", [[], ["--resolve-target"]])
def test_isolated_nics_refused_for_kvm(monkeypatch, capsys, mode):
    """qemu has no such adapters: refuse instead of booting without them. Also when
    only asked for the target, else a front-end without qemu reports a skip."""
    m = _load_dm_image_test()
    monkeypatch.setattr(sys, "argv", ["dm-smbios-reader-image-test", "--target", "kvm",
                                      "--disk", "/d.vdi", "--isolated-nics", "2"] + mode)
    with pytest.raises(SystemExit) as exc:
        m.main()
    assert exc.value.code == SETUP_RC
    assert "--isolated-nics needs --target virtualbox" in capsys.readouterr().err


def test_start_vbox_backend_emit_cmdline_failure_is_setup(monkeypatch):
    m = _load_dm_image_test()

    def fake_run(cmd, *a, **k):
        raise FileNotFoundError("dm-smbios-reader-qemu missing")

    monkeypatch.setattr(m.subprocess, "run", fake_run)
    with pytest.raises(SystemExit) as exc:
        m.start_vbox_backend(_vbox_args(), lambda _: None)
    assert exc.value.code == SETUP_RC


def test_start_vbox_backend_propagates_serial_up_rc_and_tears_down(monkeypatch,
                                                                   tmp_path):
    m = _load_dm_image_test()
    monkeypatch.setenv("DM_SMBIOS_READER_VBOX_LOCK", str(tmp_path / "l.lock"))
    calls = []

    class _R:
        def __init__(self, rc, out=""):
            self.returncode = rc
            self.stdout = out
            self.stderr = ""

    def fake_run(cmd, *a, **k):
        calls.append(cmd)
        if "--emit-cmdline" in cmd:
            return _R(0, "console=ttyS0,115200n8 loglevel=3")
        if "serial-up" in cmd:
            return _R(m.FAIL)          # serial-up FAIL (5)
        return _R(0)                   # serial-down etc.

    monkeypatch.setattr(m.subprocess, "run", fake_run)
    args = _vbox_args()
    args.disk, args.iso = "/d.vmdk", None
    with pytest.raises(SystemExit) as exc:
        m.start_vbox_backend(args, lambda _: None)
    ## serial-up's rc is already our contract (5 FAIL) -- propagated verbatim.
    assert exc.value.code == m.FAIL
    up = next(c for c in calls if "serial-up" in c)
    assert up[up.index("--isolated-nics") + 1] == "2"
    ## the half-built VM was torn down (serial-down ran), and told which disk to release.
    down = [c for c in calls if "serial-down" in c]
    assert down and down[0][-2:] == ["--disk", "/d.vmdk"], calls


def test_no_root_shell_diagnostic_login_prompt_names_smbios_reader():
    ## A --test-console boot that lands on a normal login getty means the GRUB SMBIOS
    ## cmdline reader did not apply the injected cmdline. The diagnostic must name BOTH
    ## arch-independent causes -- (1) image built WITHOUT the reader (point at the
    ## --smbios-reader build flag) and (2) reader present but SMBIOS manufacturer != "QEMU"
    ## (01_smbios-reader only injects under a QEMU vendor) -- so a healthy arm64/amd64 boot
    ## is not mistaken for a boot failure, a guest-arch bug, OR a missing reader when the real
    ## cause is a non-QEMU vendor (e.g. a VirtualBox boot).
    ## CANARY: the pre-fix code logged only the generic "never came up" string, so these
    ## assertions (login prompt -> actionable two-cause message) FAIL on it.
    m = _load_dm_image_test()
    transcript = (
        "Welcome to Kicksecure (TM)!\n"
        "Default username: user\n"
        "localhost login: printf 'DM<>%s<>\\n' DMRDY123\n"
        "faillock: Error no such user: printf 'DM<>%s<>'\n"
        "Password: \n"
    )
    msg = m.no_root_shell_diagnostic(transcript)
    assert "LOGIN PROMPT" in msg
    assert "--smbios-reader true" in msg
    assert "QEMU" in msg
    assert "manufacturer" in msg


def test_no_root_shell_diagnostic_silent_is_generic():
    ## No login prompt (a genuinely silent/stuck console) keeps the generic message --
    ## we must not misattribute an actual no-boot to the reader flag.
    m = _load_dm_image_test()
    msg = m.no_root_shell_diagnostic("UEFI firmware\nBdsDxe: starting Boot0001\n")
    assert msg == "root serial shell (--test-console) never came up"
    assert "smbios" not in msg.lower()


## --- login_user is a shell token: quoted everywhere, newline rejected --------
## login_user must never reach a shell unquoted.

def test_cli_login_check_quotes_shell_metachars():
    ## cli_login_check runs under `su -c` over the serial console; a metachar
    ## login must become a byte-exact LITERAL token, never an expandable one.
    ## 'root$x' would otherwise expand to 'root' and spoof the identity check.
    m = _load_dm_image_test()
    evil = 'root$x`id`"y'
    got = m.cli_login_check(evil)
    ## The account appears exactly once, shlex-quoted (single-quoted literal).
    assert got == 'test "$(id -un)" = %s' % shlex.quote(evil)
    assert shlex.quote(evil) in got
    ## No raw, shell-active occurrence of the metachars outside the quoting.
    assert '= root$x' not in got


def test_su_payload_quotes_login_user():
    ## The real su invocation must shlex-quote the account (no raw interpolation).
    source = HARNESS.read_text(encoding='utf-8')
    assert 'su - %s -c %s" % (shlex.quote(args.login_user)' in source, \
        'su payload must shlex.quote the login account'


def test_login_user_newline_rejected(monkeypatch):
    ## A newline in --login-user is nonsense and a future unquoted use would split
    ## it; fail closed at parse time with SETUP(2), matching --run.
    m = _load_dm_image_test()
    monkeypatch.setattr(
        m.sys, 'argv',
        ['dm-smbios-reader-image-test', '--disk', '/x.qcow2',
         '--login-user', 'user\nextra'])
    with pytest.raises(SystemExit) as exc:
        m.parse_args()
    assert exc.value.code == SETUP_RC


def test_login_user_carriage_return_rejected(monkeypatch):
    ## \r (not just \n) must fail closed at parse time with SETUP(2): CR is a
    ## line break too (the serial console's icrnl maps it to LF). Canary: the old
    ## "\n"-only guard let \r through.
    m = _load_dm_image_test()
    monkeypatch.setattr(
        m.sys, 'argv',
        ['dm-smbios-reader-image-test', '--disk', '/x.qcow2',
         '--login-user', 'user\rextra'])
    with pytest.raises(SystemExit) as exc:
        m.parse_args()
    assert exc.value.code == SETUP_RC


def test_run_carriage_return_rejected():
    ## A \r in a --run command can split the statement on the serial console
    ## (icrnl), dropping an earlier line's exit code; it must fail closed like \n.
    ## Canary: the old "\n"-only guard let \r through and returned a plan.
    m = _load_dm_image_test()
    with pytest.raises(SystemExit) as exc:
        m.build_check_plan(_plan_args(run=['echo hi\rrm -rf /tmp/x']))
    assert exc.value.code == SETUP_RC


def test_run_control_char_rejected():
    ## A non-linebreak control byte (Ctrl-U here) is still acted on by the
    ## interactive serial shell's readline/TTY -- it can false-green a leg or erase
    ## back into the `su - <user> -c '` wrapper and run as root -- so it must fail
    ## closed like a newline. Canary: the "\n"/"\r"-only guard let every other
    ## control byte through.
    m = _load_dm_image_test()
    with pytest.raises(SystemExit) as exc:
        m.build_check_plan(_plan_args(run=['false\x15touch /root/x']))
    assert exc.value.code == SETUP_RC


def test_login_user_empty_rejected(monkeypatch):
    ## An empty --login-user is falsy in run_checks and silently runs the command
    ## as root instead of the account; reject it at parse time. Canary: a bare
    ## isprintable() check accepts '' ("".isprintable() is True), as did the old
    ## "\n"-only guard.
    m = _load_dm_image_test()
    monkeypatch.setattr(
        m.sys, 'argv',
        ['dm-smbios-reader-image-test', '--disk', '/x.qcow2', '--login-user', ''])
    with pytest.raises(SystemExit) as exc:
        m.parse_args()
    assert exc.value.code == SETUP_RC


def test_login_user_non_ascii_rejected(monkeypatch):
    ## A non-ASCII login user passes isprintable() but its high UTF-8 bytes become
    ## readline Meta edit commands on the C-locale (convert-meta) serial debug shell
    ## -- breaking out of `su -c` to root. Must fail closed with SETUP(2). Canary:
    ## an isprintable()-only guard accepts U+00A3 (it is printable but non-ASCII).
    m = _load_dm_image_test()
    monkeypatch.setattr(
        m.sys, 'argv',
        ['dm-smbios-reader-image-test', '--disk', '/x.qcow2',
         '--login-user', 'user' + chr(0xA3) + 'x'])
    with pytest.raises(SystemExit) as exc:
        m.parse_args()
    assert exc.value.code == SETUP_RC


def test_run_non_ascii_rejected():
    ## Same convert-meta hazard for a --run command: a high UTF-8 byte edits the
    ## line on the serial shell. isprintable() alone accepts it; isascii() rejects.
    m = _load_dm_image_test()
    with pytest.raises(SystemExit) as exc:
        m.build_check_plan(_plan_args(run=['echo ' + chr(0xA3)]))
    assert exc.value.code == SETUP_RC


def test_run_empty_rejected():
    ## An empty / whitespace-only --run yields `( )` on the serial shell -- a bash
    ## syntax error that prints no sentinel and hangs to --timeout (a slow FAIL).
    ## Fail fast with SETUP(2). Canary: isprintable() accepts '' and '   '.
    m = _load_dm_image_test()
    for bad in ('', '   '):
        with pytest.raises(SystemExit) as exc:
            m.build_check_plan(_plan_args(run=[bad]))
        assert exc.value.code == SETUP_RC, bad


def test_root_run_command_wrapped_in_bash_c():
    ## On the root/empty-login path a user --run command runs directly in the guest's
    ## INTERACTIVE debug-shell; an unquoted '#' comments out exec_line's rc sentinel
    ## (unclosed '(' -> hang to --timeout) and '!' triggers history expansion.
    ## run_checks must wrap it in `bash -c <shlex.quote>` (like the su path) so the
    ## single-quoting neutralizes '#', '!' and parens. Canary: the raw path
    ## interpolated the command verbatim into exec_line's `( ... )`.
    m = _load_dm_image_test()
    child = _RecordingChild(os.getpid(), systemcheck_rc=0, diag_rc=0)
    args = types.SimpleNamespace(
        timeout=30, run=['echo ok # c'], login_user='root', expect_rc=0,
        firmware='', iso=None, session='user')
    assert m.run_checks(child, args, lambda *a: None) == m.PASS
    assert ('bash -c -- ' + shlex.quote('echo ok # c')) in child.sent, child.sent
    ## not interpolated raw (the '#' would otherwise comment out the rc sentinel).
    assert '( echo ok # c )' not in child.sent


def test_root_run_dash_command_uses_option_terminator():
    ## A --run command beginning with '-' (or '+') must still be RUN, not parsed as
    ## a bash option. run_checks must emit `bash -c -- <quoted>`; without the `--`,
    ## `bash -c '-e'` treats '-e' as an option (false FAIL, or a false PASS when the
    ## option-error rc matches --expect-rc). Canary: the no-`--` wrap omits it.
    m = _load_dm_image_test()
    child = _RecordingChild(os.getpid(), systemcheck_rc=0, diag_rc=0)
    args = types.SimpleNamespace(
        timeout=30, run=['-e; echo ok'], login_user='root', expect_rc=0,
        firmware='', iso=None, session='user')
    assert m.run_checks(child, args, lambda *a: None) == m.PASS
    assert ('bash -c -- ' + shlex.quote('-e; echo ok')) in child.sent, child.sent


def test_nonroot_run_dash_command_space_prefixed():
    ## On the non-root su path the login shell runs `-c <command>`; a command
    ## beginning with '-'/'+' would be read as a SHELL OPTION ('su - user -c
    ## --version' prints the version and exits 0 -- a false PASS). The su path has
    ## no `--` slot, so run_checks space-prefixes the command (ignored by every
    ## POSIX shell). Canary: the raw su payload quoted the command with no space.
    m = _load_dm_image_test()
    child = _RecordingChild(os.getpid(), systemcheck_rc=0, diag_rc=0)
    args = types.SimpleNamespace(
        timeout=30, run=['--version'], login_user='user', expect_rc=0,
        firmware='', iso=None, session='user')
    assert m.run_checks(child, args, lambda *a: None) == m.PASS
    assert ('-c ' + shlex.quote(' --version')) in child.sent, child.sent
    ## not quoted without the leading space (which the shell would read as an option).
    assert ('-c ' + shlex.quote('--version')) not in child.sent


## --- no_root_shell_diagnostic: SILENT console -> disabled-reader / release-image message ----

def test_no_root_shell_diagnostic_empty_transcript_names_disabled_reader():
    ## ZERO serial output = the image has no ENABLED dm-smbios-reader (no console=ttyS0), the
    ## release/production default. The diagnostic MUST name that cause and point at the native
    ## VGA/screenshot boot-test path -- not the generic "never came up", which reads as a defect
    ## and sent an operator hunting a non-bug (the ~7.5-min hang + opaque reset this fix removes).
    m = _load_dm_image_test()
    for transcript in ("", "   \n\t  "):
        msg = m.no_root_shell_diagnostic(transcript)
        assert "dm-smbios-reader" in msg, msg
        assert "console=ttyS0" in msg, msg
        assert "UNAVAILABLE" in msg, msg
        assert ("screenshot" in msg or "VGA" in msg), msg
        ## Must QUALIFY, not assert: zero bytes can also be a stalled boot / short --timeout,
        ## so the message keeps those alternatives rather than declaring the reader disabled.
        assert "stalled" in msg, msg
        ## It must NOT fall through to the login-prompt / generic wording.
        assert "LOGIN PROMPT" not in msg, msg
        assert msg != "root serial shell (--test-console) never came up", msg


def test_no_root_shell_diagnostic_login_prompt_unchanged():
    ## A non-empty transcript with a login prompt keeps the EXISTING reader-did-not-engage
    ## wording -- the empty-transcript branch must not swallow it.
    m = _load_dm_image_test()
    msg = m.no_root_shell_diagnostic("host login: ")
    assert "LOGIN PROMPT" in msg, msg
