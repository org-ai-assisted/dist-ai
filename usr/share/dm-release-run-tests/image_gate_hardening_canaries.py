#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Direct canaries for image_gate's OCR-read hardening -- the privilege-crossing properties the
shell/binary suites cannot isolate, driving the REAL functions:

  1. SNAPSHOT isolation (content-mutation TOCTOU): open_checked_fd pins the INODE, but the account
     OWNS the file and may rewrite it. open_regular_fd must hand tesseract an immutable snapshot, so
     a post-open ftruncate+pwrite of a path-list cannot reach the OCR read (which would fopen()
     arbitrary paths as root).
  2. SHORT-MAGIC: an 8-11 byte file (even with a valid 8-byte PNG signature) is what leptonica
     classifies as truncated -> IFF_UNKNOWN -> tesseract path-list fallback, so it must be refused.
  3. TRAILING-SLASH: a '<img>/' write path must not strip to the preceding component and clobber the
     input image (pre-walk os.open ENOTDIR'd it).
  4. WRITE-PATH ANCESTOR: open_checked_write_fd must refuse an ancestor-symlink path DIRECTLY -- the
     sidecar binary rejects it on the read first, so only a direct call exercises the write guard.
  5. SHORT-WRITE fail-closed: the memfd snapshot must hold the WHOLE validated image -- a short
     os.write that silently truncates it below 12 bytes re-opens the list-fallback, so open_regular_fd
     must raise (not yield a truncated snapshot) when the copy cannot complete.

The dm_test_results package is imported from IMAGE_GATE_LIB_DIR (set by the wrapper), so the suite
can point at a pre-fix tree to prove each canary RED."""

import atexit
import os
import resource
import shutil
import signal
import sys
import tempfile

from dm_test_results.image_gate import open_checked_write_fd, open_regular_fd

## A valid PNG: 8-byte signature + >= 12 bytes total so _assert_image_magic accepts it.
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64

fails = 0
passes = 0


def check(label, ok):
    global fails, passes
    if ok:
        print("PASS: " + label)
        passes += 1
    else:
        print("FAIL: " + label)
        fails += 1


def main():
    ## realpath: open_regular_fd/open_checked_write_fd reject a symlinked ANCESTOR, so a symlinked
    ## TMPDIR (e.g. /tmp/link -> /tmp/real) would false-RED canary 1 -- resolve it away up front.
    work = os.path.realpath(tempfile.mkdtemp(prefix="image-gate-hardening."))
    atexit.register(shutil.rmtree, work, ignore_errors=True)

    ## 1. SNAPSHOT isolation.
    d1 = os.path.join(work, "d1")
    os.mkdir(d1)
    shot = os.path.join(d1, "shot.png")
    with open(shot, "wb") as handle:
        handle.write(PNG)
    pathlist = b"/root/secret.png\n/dev/watchdog\n"
    with open_regular_fd(shot) as fd:
        ## the account overwrites its OWN file in place AFTER the open + magic check.
        with open(shot, "wb") as handle:
            handle.write(pathlist)
        snap = os.pread(fd, len(PNG) + len(pathlist) + 16, 0)
    check("snapshot isolates tesseract from a post-open content swap (TOCTOU)",
          snap == PNG and pathlist not in snap)

    ## 2. SHORT-MAGIC (exactly 8 bytes: valid signature, below leptonica's 12-byte classify).
    tiny = os.path.join(d1, "tiny.png")
    with open(tiny, "wb") as handle:
        handle.write(b"\x89PNG\r\n\x1a\n")
    try:
        with open_regular_fd(tiny):
            pass
        check("an 8-byte PNG-magic-only file is refused (leptonica-truncated -> list-fallback)", False)
    except OSError:
        check("an 8-byte PNG-magic-only file is refused (leptonica-truncated -> list-fallback)", True)

    ## 3. TRAILING-SLASH write path must not clobber the input file.
    d3 = os.path.join(work, "d3")
    os.mkdir(d3)
    victim = os.path.join(d3, "shot.png")
    with open(victim, "wb") as handle:
        handle.write(b"ORIGINAL")
    clobbered = True
    try:
        os.close(open_checked_write_fd(victim + os.sep))
    except OSError:
        clobbered = False
    with open(victim, "rb") as handle:
        still = handle.read()
    check("a trailing-slash write path is refused; the input file is not clobbered",
          (not clobbered) and still == b"ORIGINAL")

    ## 4. WRITE-PATH ANCESTOR symlink refused by open_checked_write_fd directly.
    base = os.path.join(work, "base")
    os.makedirs(os.path.join(base, "sub"))
    anclink = os.path.join(work, "anclink")
    os.symlink(base, anclink)
    try:
        os.close(open_checked_write_fd(os.path.join(anclink, "sub", "x.ocr.txt")))
        check("open_checked_write_fd refuses an ancestor-symlink path", False)
    except OSError:
        check("open_checked_write_fd refuses an ancestor-symlink path", True)

    ## 5. SHORT-WRITE fail-closed. _snapshot_memfd must write the WHOLE image, not accept a short
    ## os.write: a snapshot truncated below 12 bytes re-opens the leptonica list-fallback the magic
    ## check blocks. Force a short memfd write with RLIMIT_FSIZE below the image size (SIGXFSZ
    ## ignored), in a forked child so the rlimit change is isolated. The child exits 0 iff
    ## open_regular_fd RAISED (failed closed); RED on the pre-fix single os.write, which yields a
    ## silently truncated snapshot and the child exits 1.
    big = os.path.join(d1, "big.png")
    with open(big, "wb") as handle:
        handle.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8192)
    pid = os.fork()
    if pid == 0:
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (4096, hard))
        raised = False
        try:
            with open_regular_fd(big):
                pass
        except OSError:
            raised = True
        os._exit(0 if raised else 1)
    _, status = os.waitpid(pid, 0)
    check("a short memfd write fails closed (snapshot never silently truncated)",
          os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0)

    print("%d pass, %d fail, 0 skip" % (passes, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
