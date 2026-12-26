## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Rasterize an SVG to a minimized PNG, safely -- the reusable middle of the webcheck
SVG family (sanitize -> RASTERIZE -> optimize).

Pipeline (rasterize_svg):
  1. svg_safety.scan_svg -- FAIL-CLOSED: any finding refuses the input (nothing written).
  2. bounded source read -- an O(1) stat size check against the 2MB envelope BEFORE the body
     is read (a file grown past the cap after the scan is still refused).
  3. hardened rsvg-convert on STDIN -- input `-` so librsvg leaves base_uri UNSET (an
     <xi:include>/<image href>/<use href>/CSS @import cannot read sibling files into the
     pixels, and the untrusted path stays out of rsvg's stderr); env pins LC_ALL/LANG=C,
     clears LANGUAGE (GLib consults it ahead of LC_ALL for <switch>), and sets
     RAYON_NUM_THREADS=1 (librsvg's filter pool otherwise scales address-space reservations
     per core past the rlimit); a wall-clock timeout and a soft RLIMIT_AS cap bound a
     filter / data:-URI decompression bomb.
  4. image-optimize --quiet -- the same lossless minimization + metadata strip every other
     site raster gets. Rendered to memory, written into a private per-call workdir under dest's
     dir, optimized in place, then os.replace'd onto dest atomically; on ANY failure the workdir
     (and every optimizer temporary in it) is removed so dest never appears and nothing is left
     behind.

THREAT MODEL (named per the threat-model skill) -- dual-principal, like the svg_safety
module beside it:
  - UNTRUSTED caller (wiki editor SVG): Layer 2 CONTAINMENT is the boundary. The caller MUST
    run this CONFINED (sandbox qube + bwrap), exactly as svg_safety mandates ("against
    untrusted input this runs CONFINED in the sandbox, never on the trusted host"). The
    rsvg hardening above is DEFENSE-IN-DEPTH, NOT the boundary -- do not read it as a licence
    to rasterize untrusted SVG in-process on the host.
  - FIRST-PARTY caller (e.g. site-generate's favicon.svg): in-process on the host is fine.
  - scan-vs-render TOCTOU: OUT of scope under Layer 3 -- the source lives in a checkout owned
    by the SAME principal running this, so a mid-run swap needs code-exec as that principal
    already (rsvg's stdin/no-base_uri/rlimit/timeout hardening further bounds a swapped SVG to
    garbage pixels or a timeout -- a secondary note, not the rationale).

The module is pure logic; WHERE it runs (host vs sandbox) is the caller's call.
"""
from __future__ import annotations

import contextlib
import os
import resource
import shutil
import signal
# subprocess: only trusted which-resolved tools (rsvg-convert, image-optimize) on fixed
# argv; the untrusted SVG is fed on STDIN, never as a path. B603/B607 waived inline.
import subprocess  # nosec
import sys
import tempfile
from pathlib import Path

from . import svg_safety

from dist_ai.printable import printable

# Address-space / wall-clock bounds on the rsvg child (ported from mw-static media.py). A
# legitimate 1600px RGBA is ~10MB, so the 2GiB cap is pure headroom against a data:-URI
# decompression bomb; the timeout bounds a filter bomb.
_RSVG_BIN = "rsvg-convert"
_RSVG_TIMEOUT_S = 120
_RSVG_AS_BYTES = 2 * 1024 * 1024 * 1024
_OPTIMIZE_BIN = "image-optimize"
# Wall-clock bound on the optimize stage. On expiry (or any other exception in the wait) the whole
# optimizer PROCESS GROUP is SIGKILLed (image-optimize runs in its own session -- see _run_optimize),
# so optipng -o7 (CPU-linear in pixel count) and its command-substitution subshell are all killed,
# not just the direct child -- bounding the caller's wait AND the optimizer's CPU. A legitimate
# low-entropy raster optimizes in seconds.
_OPTIMIZE_TIMEOUT_S = 120
# Default raster box (the pinned svg-rasterize contract default): fit a 1600x1600 box,
# aspect preserved.
_DEFAULT_PX = 1600
# One 2MB envelope across the SVG family -- REUSE svg_safety's rather than hand-sync a third
# copy of the value. scan_svg already refuses an over-cap file; this bounds a post-scan grow.
_MAX_SVG_BYTES = svg_safety._MAX_SVG_BYTES


class SvgRasterError(Exception):
    """Rasterization failed; dest was NOT written (render/optimize/environment failure)."""


class SvgUnsafeError(SvgRasterError):
    """Input refused by the safety scan, or undecodable / oversize -- dest NOT written."""


def _require(tool: str) -> str:
    path = shutil.which(tool)
    if not path:
        raise SvgRasterError("required tool not found: %s" % tool)
    return path


def _rsvg_as_cap(soft: int, hard: int) -> int:
    """SOFT address-space cap for the rsvg child: the TIGHTEST of our bound and whatever the
    parent already imposes. Never RAISE an inherited limit (a tighter inherited soft is a
    deliberate outer policy, and a soft above the inherited hard makes setrlimit raise)."""
    caps = [_RSVG_AS_BYTES]
    if soft != resource.RLIM_INFINITY:
        caps.append(soft)
    if hard != resource.RLIM_INFINITY:
        caps.append(hard)
    return min(caps)


def _rsvg_rlimit() -> None:
    """Child preexec: lower only the SOFT RLIMIT_AS so a decompression bomb cannot OOM the
    host. The hard limit is left untouched (raising it, or soft > hard, makes setrlimit raise
    IN the child)."""
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    resource.setrlimit(resource.RLIMIT_AS, (_rsvg_as_cap(soft, hard), hard))


def _size_args(width: int, height: int, keep_aspect: bool) -> "list[str]":
    args = ["--width", str(width), "--height", str(height)]
    if keep_aspect:
        # librsvg fits the box preserving the SVG's TRUE intrinsic aspect.
        args.append("--keep-aspect-ratio")
    return args


def _rsvg_render(rsvg: str, data: bytes, size_args: "list[str]") -> bytes:
    """Run rsvg-convert on the SVG bytes (STDIN) and return the PNG bytes on STDOUT. Raises
    subprocess.SubprocessError on a content / bomb / preexec failure."""
    args = [rsvg, "--format=png", *size_args, "-"]
    env = {**os.environ, "LC_ALL": "C", "LANG": "C", "LANGUAGE": "", "RAYON_NUM_THREADS": "1"}
    # Fixed argv (which-resolved rsvg), untrusted SVG on stdin, hardened env + rlimit +
    # timeout. B603 waived. preexec_fn runs only the single setrlimit (async-signal-safe).
    proc = subprocess.run(args, input=data, check=True, capture_output=True,  # nosec
                          timeout=_RSVG_TIMEOUT_S, preexec_fn=_rsvg_rlimit, env=env)
    return proc.stdout


def _read_svg_bytes(src: Path) -> bytes:
    """SVG source bytes, rejecting an oversize file via an O(1) stat BEFORE its body is read
    (scan_svg already refused > cap; this bounds a post-scan grow and feeds rsvg the SAME
    bytes). stat cannot be out-bombed."""
    if src.stat().st_size > _MAX_SVG_BYTES:
        raise SvgUnsafeError(
            "%s: SVG is over the %d-byte cap -- refused" % (src, _MAX_SVG_BYTES))
    return src.read_bytes()


def _run_optimize(optimize: str, scratch: Path) -> None:
    """Run image-optimize on `scratch` (a file in a PRIVATE throwaway dir -- see rasterize_svg),
    bounding its wall-clock and CPU. On timeout OR any other exception during the wait, SIGKILL the
    whole optimizer PROCESS GROUP.

    image-optimize runs optipng inside a `$(make_minimized ...)` command-substitution SUBSHELL, so
    killing only the direct bash child would leave that subshell (and optipng) reparented and alive,
    burning CPU (optipng -o7 is CPU-linear in pixel count) past the timeout. start_new_session makes
    the child a session/group leader (pgid == its pid), so killpg reaps the subshell + optipng too.
    The handler catches BaseException (not just TimeoutExpired) so a KeyboardInterrupt mid-wait also
    reaps the group.

    A perfect pre-cleanup DRAIN of the group is deliberately NOT attempted: the scratch dir is
    private and ephemeral, so a member that briefly out-races the SIGKILL and creates/renames an
    inode there is harmless -- it never touches dest.parent (the site checkout), and tmpreaper
    collects the throwaway dir. std fds are DEVNULL (image-optimize is --quiet), so even a
    necessarily-uncleanable orphan after an EXTERNAL SIGKILL of this whole process (which runs no
    Python cleanup at all) cannot hold a capturing caller's stdout/stderr open and hang it.

    The killpg is GUARDED by `proc.returncode is None`: CPython's wait() reaps the child in its
    SIGINT grace on a KeyboardInterrupt, and a bare killpg(proc.pid) could then signal a REUSED pid.
    Raises TimeoutExpired on expiry and CalledProcessError on a nonzero exit (both SubprocessError,
    which rasterize_svg maps to SvgRasterError). Fixed argv, our own temp path; B603/B607 waived.
    """
    proc = subprocess.Popen([optimize, "--quiet", "--", str(scratch)],  # nosec
                            start_new_session=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        proc.wait(timeout=_OPTIMIZE_TIMEOUT_S)
    except BaseException:
        if proc.returncode is None:
            # Not yet reaped -> the group is live; SIGKILL it (ProcessLookupError if it raced to
            # exit first), then reap the leader so no zombie lingers.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        raise
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, optimize)


def rasterize_svg(src, dest, width: int = _DEFAULT_PX, height: int = _DEFAULT_PX,
                  keep_aspect: bool = True, public: bool = False) -> None:
    """Rasterize a safe SVG at `src` to a minimized PNG at `dest`.

    Fit a width x height box (aspect preserved when keep_aspect). Returns None on success
    (dest written). Raises SvgUnsafeError if the safety scan refuses the input or it is
    undecodable / oversize, or SvgRasterError on a render / optimize / environment failure.
    On ANY failure nothing is written at dest.

    `public` selects the output's permission policy -- the two callers genuinely differ:
      - public=True (site-generate's web asset): chmod 0644 unconditionally, so a server user
        (www-data) can read it REGARDLESS of the deployer's umask (a hardened umask 027/077 would
        otherwise strip other-read -> 403). Public content, world-readable by design, never
        world-writable.
      - public=False (DEFAULT; svg-rasterize CLI on an untrusted SVG): no chmod -- the file keeps
        its create mode (0o644 & ~umask), so under a restrictive umask (077) it stays 0600 and is
        NOT widened world-readable on a multi-user host, and it is never group/other-writable even
        under a permissive umask. The caller's umask governs the read bits.
    """
    src = Path(src)
    dest = Path(dest)
    # 0. Regular file only. A FIFO/pipe/char-device/dir would let scan_svg drain a non-seekable
    # stream (the re-read below then sees empty) and bypasses the stat-based size cap (st_size is
    # 0 for a FIFO); a real SVG source is always a regular file. (is_file() is False for a missing
    # file too -- scan_svg would report it unreadable; this just refuses earlier and clearer.)
    try:
        regular = src.is_file()
    except OSError as exc:
        # Path.is_file() (unlike os.path.isfile) re-raises EACCES / ENAMETOOLONG instead of
        # returning False; map to the SvgRasterError contract callers rely on.
        raise SvgRasterError("%s: cannot access source: %s" % (src, exc)) from exc
    if not regular:
        raise SvgUnsafeError("%s: not a regular file -- refused" % src)
    # 1. FAIL-CLOSED safety scan (empty list == clean).
    issues = svg_safety.scan_svg(src)
    if issues:
        raise SvgUnsafeError("%s: refused by svg-safety scan: %s" % (src, "; ".join(issues)))
    # 2. bounded read (same bytes handed to rsvg on stdin).
    try:
        data = _read_svg_bytes(src)
    except OSError as exc:
        raise SvgRasterError("%s: cannot read source: %s" % (src, exc)) from exc
    # 3. hardened render to memory.
    rsvg = _require(_RSVG_BIN)
    try:
        png = _rsvg_render(rsvg, data, _size_args(width, height, keep_aspect))
    except (subprocess.SubprocessError, OSError) as exc:
        raise SvgRasterError(
            "%s: rsvg-convert could not rasterize (%s)" % (src, type(exc).__name__)) from exc
    # 4. optimize + ATOMIC place. IMAGE_OPTIMIZE_BIN override mirrors site-generate (a
    # same-principal env var, Layer 3 -- not a trust crossing).
    optimize = os.environ.get("IMAGE_OPTIMIZE_BIN") or _require(_OPTIMIZE_BIN)
    # Render-scratch + image-optimize run in a PRIVATE, ephemeral dir in the SYSTEM tempdir, NOT
    # under dest.parent. image-optimize makes a sibling imgopt.XXXXXX.png next to its input and runs
    # optipng in a `$(...)` subshell, so a timeout/kill-orphaned optimizer child can briefly out-race
    # cleanup and create/rename an inode in its workdir. Keeping that workdir OUT of dest.parent
    # means such an orphan litters only this throwaway dir (tmpreaper's, auto-cleaned), NEVER dest's
    # dir -- so for site-generate the site checkout stays clean and its git-clean check cannot trip
    # on an svg-raster-* orphan, no matter how cleanly the group-kill drains. (TemporaryDirectory
    # honors TMPDIR; Layer 3 (threat-model): pointing TMPDIR INTO dest.parent is a same-principal
    # self-misconfig -- it dirties only that caller's OWN next run, like the source-swap TOCTOU, and
    # is out of scope. We do not fight the caller's own env.) The dir is a 0700 mkdtemp we
    # own; the fixed .png basename (image-optimize dispatches on extension; a helper-scripts-safe
    # name, no ".." / leading "-") needs no O_EXCL dance. ignore_cleanup_errors: a cleanup failure
    # here must not mask a real render/optimize result.
    try:
        with tempfile.TemporaryDirectory(prefix="svg-raster-",
                                         ignore_cleanup_errors=True) as scratch_dir:
            scratch = Path(scratch_dir) / "raster.png"
            # 0o600: the scratch render is a private, EPHEMERAL file whose mode never reaches dest
            # (the optimized BYTES are read back and re-written under the publish policy below), so
            # keep it owner-only -- no need to be world-readable here. O_EXCL: a fresh name we own.
            with os.fdopen(os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                fh.write(png)
            # Drop the in-memory render before the read-back so peak memory stays ONE PNG, not two
            # (a large raster must not OOM into a raw MemoryError past the SvgRasterError contract).
            del png
            _run_optimize(optimize, scratch)
            optimized = scratch.read_bytes()
        # ATOMIC publish: write the optimized bytes to a temp beside dest (same filesystem, so
        # os.replace is atomic) and rename onto dest. ONLY python touches dest.parent here -- no
        # subprocess -- so nothing can race this dir's cleanup, dissolving the orphan class entirely.
        # The temp lives in its own TemporaryDirectory under dest.parent: on success os.replace has
        # moved the file out (empty dir -> clean rmdir); on failure only our temp remains (race-free
        # rmtree). ignore_cleanup_errors so a cleanup failure cannot turn a SUCCESSFUL os.replace
        # (dest already written) into a contract-violating SvgRasterError.
        # Layer 3 (threat-model): dest.parent is a SAME-PRINCIPAL dir (the caller's own checkout/
        # path), like the source -- a symlink/rename race there needs an attacker who can already
        # write dest.parent (a peer principal); out of scope, as the source-swap TOCTOU already is.
        with tempfile.TemporaryDirectory(prefix=".svg-raster-", dir=str(dest.parent),
                                         ignore_cleanup_errors=True) as pub_dir:
            tmp = Path(pub_dir) / "raster.png"
            # Create at mode 0o644 (-> 0o644 & ~umask), NOT write_bytes's 0o666: never group/other-
            # WRITABLE even under a permissive umask (000 -> 0644, not 0666), while a restrictive
            # umask still strips read bits (077 -> 0600, owner-private). O_EXCL: a fresh name we own.
            ## codeql[] token silences the LOCAL ai-review codeql reviewer (AlertSuppression.ql):
            ## 0o644 here is umask-GOVERNED (0o644 & ~umask) -- a rendered PNG readable per the
            ## caller's own umask (restrictive umask -> 0600), the ordinary output-file mode, not a
            ## sensitive secret. GitHub CodeQL alert #467 is the separate repo-wide UI backlog item.
            # codeql[py/overly-permissive-file]
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "wb") as fh:
                fh.write(optimized)
            if public:
                # Public web asset: world-readable (www-data serves it) REGARDLESS of the deployer's
                # umask (a hardened 027/077 would otherwise strip other-read -> 403), never world-
                # writable. Flat 0644, NOT a process-wide os.umask read-modify-write (racy under a
                # thread pool). Scoped to public=True so the untrusted CLI path is never widened.
                ## codeql[] token silences the LOCAL ai-review codeql reviewer: world-readable is
                ## intentional for a public web asset served by www-data.
                # codeql[py/overly-permissive-file]
                os.chmod(tmp, 0o644)
            os.replace(tmp, dest)
    except (subprocess.SubprocessError, OSError) as exc:
        # SubprocessError (optimize failure / timeout) OR OSError (TemporaryDirectory create, write,
        # chmod, replace -- e.g. a bad IMAGE_OPTIMIZE_BIN or a directory dest) -- keep the
        # SvgRasterError contract so a caller (site-generate) need not also catch OSError.
        raise SvgRasterError(
            "%s: could not render/finalize (%s)" % (dest, type(exc).__name__)) from exc


class _UsageError(Exception):
    """A CLI argument error -> exit 2."""


def _need_value(argv: "list[str]", i: int, flag: str) -> str:
    if i + 1 >= len(argv):
        raise _UsageError("%s requires a value" % flag)
    return argv[i + 1]


def _pos_int(val: str, flag: str) -> int:
    # isascii() guards against str.isdigit() accepting Unicode super/subscript digits (U+00B2 ...)
    # that int() then rejects; the try guards int()'s >4300-digit ValueError (Python 3.11+).
    # Either path must be a usage error (exit 2), never an uncaught ValueError (exit 1 + traceback).
    if not (val.isascii() and val.isdigit()):
        raise _UsageError("%s requires a positive integer, got %r" % (flag, val))
    try:
        parsed = int(val)
    except ValueError:
        raise _UsageError("%s value is out of range, got %r" % (flag, val)) from None
    if parsed <= 0:
        raise _UsageError("%s requires a positive integer, got %r" % (flag, val))
    return parsed


_USAGE = ("usage: svg-rasterize [--width N] [--height N] [--keep-aspect] "
          "<in.svg> <out.png>")


def main(argv: "list[str]") -> int:
    """CLI: exit 0 + out.png on success, 1 on unsafe/undecodable/unrenderable (nothing
    written), 2 on usage error. Default 1600x1600 keep-aspect."""
    width = height = _DEFAULT_PX
    keep_aspect = True
    positionals: "list[str]" = []
    try:
        i = 0
        while i < len(argv):
            arg = argv[i]
            if arg == "--width":
                width = _pos_int(_need_value(argv, i, arg), arg)
                i += 2
                continue
            if arg == "--height":
                height = _pos_int(_need_value(argv, i, arg), arg)
                i += 2
                continue
            if arg == "--keep-aspect":
                keep_aspect = True
                i += 1
                continue
            if arg == "--":
                positionals.extend(argv[i + 1:])
                break
            if arg.startswith("-") and arg != "-":
                raise _UsageError("unknown option %s" % arg)
            positionals.append(arg)
            i += 1
        if len(positionals) != 2:
            raise _UsageError("expected exactly <in.svg> <out.png>")
    except _UsageError as exc:
        print("svg-rasterize: %s\n%s" % (printable(exc), _USAGE), file=sys.stderr)
        return 2
    src, dest = positionals
    try:
        rasterize_svg(src, dest, width=width, height=height, keep_aspect=keep_aspect)
    except (SvgRasterError, OSError) as exc:
        print("svg-rasterize: %s" % printable(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
