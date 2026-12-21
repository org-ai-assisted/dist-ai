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
  ACCEPTED RESIDUAL (out of model, by decision) -- does NOT cross a privilege boundary:
    - dir-walk TOCTOU: the account can rename its own shot dir and swap a symlink BETWEEN
      iter_images' lstat and the listdir/child-opens, making its OWN capture-quality gate pass
      vacuously / hide its OWN broken frame. A dirfd-anchored walk (O_DIRECTORY + openat) would
      close it, but this gate exists to catch an ACCIDENTAL broken capture (a black/stuck frame)
      -- and an accident does not race. A compromised account owns the dir, the VM and the whole
      run, so it can invalidate the test countless other ways; the files read stay account-owned
      (O_NOFOLLOW + S_ISREG on the final component), so nothing of root's leaks. Not worth a
      structural rewrite for nil cross-privilege gain.
    - lstat follows a trailing-slash dir symlink ('frame.png/'): latent only -- no caller passes a
      trailing-slash frame path (dm-release-run / dm-calamares-install pass a dir or a plain file)."""

import contextlib
import hashlib
import os
import stat

from PIL import Image

IMAGE_EXTS = (".png", ".webp")


def open_checked_fd(path):
    """Open PATH read-only, hardened against a hostile entry in an ACCOUNT-OWNED shot dir, and
    return the fd (the CALLER owns and closes it). The shared hostile-entry guard behind open_image
    (PIL) and open_regular_fd (the OCR path). Three guards, all on the OPENED fd -- never a pre-open
    stat the account can race:
      - O_NONBLOCK: a FIFO returns a fd at once instead of blocking the root reader forever (a
        local DoS that stalls the orchestrator holding its locks).
      - O_NOFOLLOW: a symlink entry is NOT followed, so a symlink to a device (/dev/watchdog, a
        PTY, ...) cannot run its open() side effects as root before the type check, and a symlink
        to a root-only file's bytes is never read. An account cannot mknod a real device node
        (needs CAP_MKNOD), so a symlink is the only device vector.
      - fstat(S_ISREG): reject FIFO/socket/device/dir; only a regular file is handed back."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode):
            raise OSError("not a regular file (st_mode %#o)" % mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextlib.contextmanager
def open_regular_fd(path):
    """Yield a validated read-only fd for PATH (see open_checked_fd), closing it on exit. For a
    consumer that needs a FILE DESCRIPTOR rather than a PIL image -- e.g. handing tesseract
    /proc/self/fd/N so it reads the VALIDATED inode and never re-resolves (and re-follows) the
    account-controlled path, closing the symlink/FIFO read TOCTOU the plain path would leave open."""
    fd = open_checked_fd(path)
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
