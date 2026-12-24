## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Shared primitives for the screenshot gates (image-blank-check, image-dup-check):
image iteration, the fail-closed --allow name matcher, and a deterministic content
hash. One authoritative copy of the allow-matching semantics -- a bare '' / '.' / '-'
must exempt NOTHING (fail-closed), a property worth keeping in a single place.

PIL only, no numpy (same leaf-module contract as imaging.py).

Security boundary (the gates read an ACCOUNT-OWNED shot dir AS ROOT):
  CLOSED -- the privilege-crossing vectors, where the account harms ROOT:
    - a FIFO frame hanging the root reader forever (DoS)        -> open_image O_NONBLOCK
    - opening a device as root via a symlink (/dev/watchdog,    -> open_image O_NOFOLLOW
      a PTY: open() side effects run before the type check)
    - reading a root-only file's bytes via a symlink            -> O_NOFOLLOW + fstat(S_ISREG)
    - a symlink-to-dir scanned as a dir, passing the gate       -> iter_images lstat (no-follow)
      vacuously (0 frames) before O_NOFOLLOW is reached
  CLOSED additionally, for the OCR / sidecar consumers whose OUTPUT flows back to the account
  (open_regular_fd -> tesseract -> published text; open_checked_write_fd -> published sidecar), so an
  ancestor-redirect that merely sabotages a quality gate becomes a real disclosure/clobber here:
    - an ANCESTOR symlink (not just the leaf) redirecting the root    -> open_checked_fd +
      read/write into /root or /etc -- /root bytes disclosed via the      open_checked_write_fd
      published OCR text, or a sidecar written THROUGH it to clobber      per-component O_NOFOLLOW
      a root config (/etc/logrotate.d/*.ocr.txt: an LPE) -- AND the       openat walk over the WHOLE
      dir-swap TOCTOU, since the dir-fd chain pins the real inodes        path (not just the leaf)
    - tesseract reading a planted non-image's CONTENT as a newline     -> open_regular_fd
      list of image paths to fopen() unguarded (/root read, /dev, hang)   snapshot + _assert_image_magic
      -- and the CONTENT-mutation TOCTOU: the account OWNS the inode, so
      anchoring the open is not enough; it can ftruncate+pwrite a path-
      list between a live-fd magic check and tesseract's reopen. Closed by
      reading an immutable root-owned memfd SNAPSHOT and validating its
      magic (>= 12 bytes), so tesseract reads bytes the account cannot touch
  ACCEPTED RESIDUAL (out of model, by decision) -- does NOT cross a privilege boundary:
    - enumeration race: the account can rename its own shot dir between iter_images' lstat and the
      listdir, changing WHICH of its OWN frames a capture-quality gate (blank/dup) scans -- making
      its own gate pass vacuously / hide its own broken frame. That gate catches an ACCIDENTAL
      broken capture (an accident does not race); the files finally opened are anchored
      (open_checked_fd), and the account owns the dir/VM/run anyway, so nothing of root's leaks.
    - lstat follows a trailing-slash dir symlink ('frame.png/'): latent only -- no caller passes a
      trailing-slash frame path (dm-release-run / dm-calamares-install pass a dir or a plain file)."""

import contextlib
import errno
import fcntl
import hashlib
import os
import stat

## PIL is imported LAZILY inside open_image (its only user) -- the write/walk helpers
## (open_checked_write_fd, open_regular_fd, _walk_to_leaf_dir) are reused by status/OCR writers
## (image-sidecar-stamp, image-ocr-sidecar) that never decode an image, so a module-top import would
## force the heavy PIL dependency onto them for nothing.

IMAGE_EXTS = (".png", ".webp")


def _walk_to_leaf_dir(path):
    """Open the directory holding PATH's leaf via a per-component O_NOFOLLOW openat chain and return
    (dir_fd, leaf); the CALLER closes dir_fd and opens the leaf relative to it. A symlinked ANY
    component -- a parent/ancestor, not only the leaf -- fails closed (ELOOP/ENOTDIR). Anchors the
    WHOLE path against an account-owned shot dir whose ancestor the account could swap for a symlink
    into /root; the dir-fd chain pins the real inodes, so a rename after the walk cannot redirect an
    already-opened component (TOCTOU-resistant). Mirrors image-test-result-emit's openat walk."""
    ## A path ending in '/' or '/.' (or '/..') denotes a DIRECTORY, not a named leaf file: a pre-walk
    ## os.open would ENOTDIR/EISDIR on a regular target. Reject it so the walk does not silently strip
    ## the trailing segment and open the PRECEDING component as the leaf -- which would, for a sidecar
    ## path like '<img>/', truncate the input image itself.
    tail = path.rsplit(os.sep, 1)[-1] if os.sep in path else path
    if tail in ("", os.curdir, os.pardir):
        raise OSError("path denotes a directory, not a file leaf: %r" % path)
    parts = [p for p in path.split(os.sep) if p and p != os.curdir]
    for comp in parts:
        if comp == os.pardir:
            raise OSError("unsafe '..' component in %r" % path)
    if not parts:
        raise OSError("no filename component in %r" % path)
    leaf = parts[-1]
    dir_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    anchor = os.sep if os.path.isabs(path) else os.curdir
    dir_fd = os.open(anchor, dir_flags)
    try:
        for comp in parts[:-1]:
            try:
                next_fd = os.open(comp, dir_flags, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise OSError("symlinked path component %r in %r" % (comp, path))
                raise
            os.close(dir_fd)
            dir_fd = next_fd
    except BaseException:
        os.close(dir_fd)
        raise
    return dir_fd, leaf


def _ensure_fd_above_stderr(fd):
    """Guarantee fd > 2. os.open returns the lowest free fd, which can be 0/1/2 when a parent closed
    stdin/stdout/stderr; a later subprocess capture_output then dup2's its pipes onto 1/2, colliding
    with a passed image fd and deadlocking tesseract reading /proc/self/fd/N. F_DUPFD_CLOEXEC to >=3:
    _CLOEXEC preserves the non-inheritable bit os.open set (PEP 446), so a root-opened fd does not leak
    across an unrelated exec; subprocess.run(pass_fds=(fd,)) re-enables inheritance for tesseract."""
    if fd > 2:
        return fd
    newfd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
    os.close(fd)
    return newfd


def open_checked_fd(path):
    """Open PATH read-only, hardened against a hostile entry in an ACCOUNT-OWNED shot dir, and
    return the fd (the CALLER owns and closes it). The shared hostile-entry guard behind open_image
    (PIL) and open_regular_fd (the OCR path). Guards, none a pre-open stat the account can race:
      - the WHOLE path is opened via a per-component O_NOFOLLOW openat walk (_walk_to_leaf_dir), so
        neither the leaf NOR any ancestor can be a symlink the account planted to redirect the root
        read into /root (byte disclosure) -- not just the final component.
      - O_NONBLOCK: a FIFO returns a fd at once instead of blocking the root reader forever (a DoS).
      - O_NOFOLLOW on the leaf: a symlink leaf is not followed, so its open() side effects (a device
        /dev/watchdog, a PTY, ...) never run as root before the type check. An account cannot mknod a
        real device node (needs CAP_MKNOD), so a symlink is the only device vector.
      - fstat(S_ISREG): reject FIFO/socket/device/dir; only a regular file is handed back.
      - the fd is forced > 2 (see _ensure_fd_above_stderr)."""
    dir_fd, leaf = _walk_to_leaf_dir(path)
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise OSError("not a regular file (st_mode %#o)" % mode)
        fd = _ensure_fd_above_stderr(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_checked_write_fd(path, mode=0o644):
    """Anchored WRITE open for a sidecar beside an account-owned shot. Per-component O_NOFOLLOW walk
    (_walk_to_leaf_dir: no ancestor symlink, TOCTOU-resistant), then openat the leaf
    O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_NONBLOCK relative to the final dir fd: a symlinked leaf
    fails ELOOP (root never writes THROUGH it to clobber a root-owned file -- the LPE), a FIFO fails
    ENXIO (no hang), a plain sidecar is truncated+rewritten (a legit re-run). fstat(S_ISREG) rejects
    a planted non-regular that opened anyway. 0o644 is world-READABLE by design: the sidecar is
    published evidence served world-read; it is not world-WRITABLE. Returns an open fd (caller
    closes)."""
    dir_fd, leaf = _walk_to_leaf_dir(path)
    try:
        ## mode defaults 0o644: world-READABLE by design (see docstring; Layer 3, no LPE). The
        ## codeql[] token silences the LOCAL ai-review codeql reviewer (AlertSuppression.ql);
        ## GitHub code scanning does not honor inline suppression in ANY setup -- the GitHub
        ## alert is API/UI-dismissed instead. Do not strip.
        # codeql[py/overly-permissive-file]
        fd = os.open(
            leaf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK,
            mode, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("destination exists and is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def remove_checked(path):
    """Unlink PATH through the SAME per-component O_NOFOLLOW walk as open_checked_write_fd, so a
    stale sidecar can be cleared fail-closed WITHOUT ever following a planted symlink. The leaf is
    unlinked relative to the pinned real parent dir fd (unlinkat, flag 0): a symlink LEAF is removed
    AS THE LINK -- its target (a root-owned file the account aimed it at) is never touched -- and a
    symlinked ANCESTOR raises (the walk refuses), so root never deletes THROUGH an account-planted
    ancestor redirect (the same LPE open_checked_write_fd refuses on write). An ALREADY-ABSENT leaf
    (ENOENT) is success -- absence is the desired cleared state. Any other failure (EISDIR on a
    planted dir, a refused ancestor) raises, so the caller fails CLOSED. Returns None on success."""
    dir_fd, leaf = _walk_to_leaf_dir(path)
    try:
        try:
            os.unlink(leaf, dir_fd=dir_fd)
        except FileNotFoundError:
            pass  ## already absent: absence == unvalidated, the cleared state we want
    finally:
        os.close(dir_fd)


## Cap on the snapshot read below -- a screenshot is small; this bounds an account planting a huge
## regular "image" to exhaust root memory. Comfortably above any real capture.
_IMAGE_SNAPSHOT_MAX = 64 * 1024 * 1024


def _assert_image_magic(data, path):
    """Refuse a non-image from its leading bytes. Require PNG or WebP magic AND at least 12 bytes:
    leptonica's findFileFormatStream reads 12 bytes to classify, and an 8-11 byte file (even with a
    valid 8-byte PNG signature) classifies as truncated -> IFF_UNKNOWN -> tesseract's content-as-
    pathlist fallback. That fallback reads each LINE of the content as an image path and fopen()s it
    WITH NO O_NOFOLLOW/S_ISREG, so a planted path-list (or a short magic-only file) would make root
    read /root, open /dev, or hang on a FIFO. Validated on the IMMUTABLE snapshot (see
    open_regular_fd), so the account cannot swap the bytes after this check."""
    if len(data) < 12:
        raise OSError(
            "truncated/too-short image (%d bytes): %r (tesseract list-fallback guard)"
            % (len(data), path))
    is_png = data.startswith(b"\x89PNG\r\n\x1a\n")
    is_webp = data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if not (is_png or is_webp):
        raise OSError("not a PNG/WebP image: %r (tesseract list-fallback guard)" % path)


def _read_all_bounded(fd, cap):
    """Read the whole fd into memory, refusing past CAP bytes (a huge-file memory DoS)."""
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise OSError("image exceeds %d-byte OCR snapshot cap" % cap)
        chunks.append(chunk)
    return b"".join(chunks)


def _snapshot_memfd(data):
    """Copy DATA into a fresh anonymous ROOT-owned memfd and return its fd (caller closes). The
    account holds no path or fd to it, so -- unlike the original account-owned inode -- it cannot
    mutate the bytes tesseract will read. Forced > 2 for the capture_output/pass_fds dup2 safety."""
    fd = os.memfd_create("ocr-image", os.MFD_CLOEXEC)
    try:
        ## os.write is a single write(2) that may short-write (RLIMIT_FSIZE, tmpfs ENOSPC); loop so
        ## the snapshot holds EXACTLY the validated bytes -- a truncated copy would defeat the magic
        ## check (a <12-byte prefix re-triggers tesseract's list-fallback). Fail closed on a 0 return.
        view = memoryview(data)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("short write snapshotting image into memfd (%d/%d bytes)"
                              % (written, len(view)))
            written += count
        os.lseek(fd, 0, os.SEEK_SET)
        fd = _ensure_fd_above_stderr(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def open_regular_fd(path):
    """Yield a read-only fd of an IMMUTABLE root-owned SNAPSHOT of the validated image, closing it on
    exit. For handing tesseract /proc/self/fd/N. open_checked_fd anchors the open (per-component
    O_NOFOLLOW walk, O_NONBLOCK, S_ISREG) against a symlink/FIFO/device; but it pins the INODE, which
    the account still OWNS and may rewrite. So a magic check on the live fd then a tesseract reopen is
    a TOCTOU: the account ftruncate+pwrites a path-list in the window and tesseract list-fallbacks to
    fopen() arbitrary paths as root. Snapshotting the bytes into a root-only memfd closes it -- magic
    is validated on the snapshot (_assert_image_magic) and tesseract reads the snapshot, which the
    account cannot touch."""
    src = open_checked_fd(path)
    try:
        data = _read_all_bounded(src, _IMAGE_SNAPSHOT_MAX)
    finally:
        os.close(src)
    _assert_image_magic(data, path)
    fd = _snapshot_memfd(data)
    try:
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def open_image(path):
    """Open PATH as a PIL image, hardened against a hostile entry in an ACCOUNT-OWNED shot dir
    (see open_checked_fd for the guards). A context manager so the fd is ALWAYS closed -- Image.open
    on a passed fileobj is non-owning, so a plain return would leak one fd per frame across the many
    a gate scans. Lazy decode (not read-all) keeps memory bounded and preserves PIL's
    decompression-bomb guard."""
    from PIL import Image  ## lazy: only this path needs PIL (see the module-top note)
    fd = open_checked_fd(path)
    try:
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with handle, Image.open(handle) as image:
        yield image


def iter_images(paths):
    """Yield each image path to check. A directory expands to its *.png/*.webp entries
    (non-recursive, sorted); an explicitly named file is yielded as-is whatever its
    extension (so a caller can check one arbitrary file).

    Classify dir-vs-file with lstat, NOT os.path.isdir: isdir FOLLOWS a symlink, so a
    symlink to an (empty) directory named NN-*.png -- which the gates read from an
    account-owned shot dir -- would be SCANNED, yield nothing, and the fail-closed blank
    gate would pass vacuously (0 checked, rc 0). lstat does not follow, so only a REAL
    directory is scanned; a symlink (to a dir or anything else) is yielded to open_image,
    whose O_NOFOLLOW refuses it -- fail-closed. A missing path likewise falls through to be
    surfaced as an error, never silently skipped."""
    for path in paths:
        try:
            is_real_dir = stat.S_ISDIR(os.lstat(path).st_mode)
        except OSError:
            is_real_dir = False
        if is_real_dir:
            for name in sorted(os.listdir(path)):
                if name.lower().endswith(IMAGE_EXTS):
                    yield os.path.join(path, name)
        else:
            yield path


def name_matches(base, name):
    """Whether basename BASE is named NAME, matched as the whole stem or a dash-delimited
    suffix token of it (e.g. 'firmware-logo' matches '43-installed-firmware-logo.png'),
    never a raw substring: a bare substring is fail-OPEN -- '' or '.' is a substring of
    every basename, so it would silently match EVERY frame. A token with no alphanumeric
    character (so '', '.', '-') is not a real frame name and matches NOTHING -- otherwise
    '.' would still match a stem ending in '-.' (e.g. 'shot-..png'). Fail-closed."""
    if not any(c.isalnum() for c in name):
        return False
    stem = os.path.splitext(base)[0]
    return stem == name or stem.endswith("-" + name)


def is_allowed(base, allow):
    """Whether basename BASE is exempted by any of the --allow values (see name_matches)."""
    return any(name_matches(base, name) for name in allow)


def content_hash(path):
    """Deterministic sha256 of the decoded RGBA pixels: identical iff two frames are
    pixel-for-pixel equal INCLUDING alpha, so two frames differing only in transparency are
    NOT collapsed (an RGB-only hash would, and the dup gate could then fail a good run on
    distinct frames). Robust to container/metadata differences (a PNG and a lossless WEBP of
    the same frame hash equal). The size is bound into the digest, so two differently-sized
    frames can never collide even if one pixel stream is a shifted view of the other."""
    with open_image(path) as image:
        rgba = image.convert("RGBA")
        digest = hashlib.sha256()
        digest.update(("%dx%d\n" % rgba.size).encode())
        digest.update(rgba.tobytes())
    return digest.hexdigest()
