#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Regression tests for webcheck.svg_raster (safe SVG -> minimized PNG), its svg-rasterize
CLI, and the site-generate favicon path that consumes it. Run by the website-tests launcher
(a required unit) or directly: ./check_svg_raster_test.py

CANARY: a benign SVG MUST rasterize to a valid PNG at the REQUESTED size, and EVERY unsafe /
undecodable / oversize fixture MUST be refused fail-closed (the importable call raises and
writes nothing; the CLI exits non-zero and leaves no output file). A rasterizer that renders
everything has 0 safety coverage, so weakening the fail-closed path re-fails this test.

The REAL in-tree tools are driven (no synthetic copies): the svg_raster module, the
usr/bin/svg-rasterize shim, usr/bin/image-optimize (as the final optimize stage, via
IMAGE_OPTIMIZE_BIN), and usr/bin/site-generate's _render_favicon (imported by path so the
favicon path tested is the actual script's)."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_HERE = os.path.dirname(os.path.realpath(__file__))


def _load():
    # The rasterize logic lives in the importable core; import it (its real home).
    _dp = os.path.normpath(os.path.join(_HERE, '..', '..', 'lib', 'python3', 'dist-packages'))
    if os.path.isdir(_dp) and _dp not in sys.path:
        sys.path.insert(0, _dp)
    from dist_ai.webcheck import svg_raster
    return svg_raster


svgraster = _load()

# The REAL in-tree tools (usr/bin), relative to this test (usr/share/website-tests).
_BIN = os.path.normpath(os.path.join(_HERE, '..', '..', 'bin'))
_SVG_RASTERIZE = os.path.join(_BIN, 'svg-rasterize')
_IMAGE_OPTIMIZE = os.path.join(_BIN, 'image-optimize')
_SITE_GENERATE = os.path.join(_BIN, 'site-generate')

# Point svg_raster's final stage at the in-tree image-optimize (no install needed). The CLI
# subprocess below inherits this via the environment. Assigned UNCONDITIONALLY (not setdefault):
# an inherited IMAGE_OPTIMIZE_BIN (e.g. /bin/true, which leaves a renderer-produced PNG that still
# passes the size/signature checks) would silently test the wrong optimizer -- the suite must
# drive the ACTUAL checkout script (dist-ai CLAUDE.md).
os.environ['IMAGE_OPTIMIZE_BIN'] = _IMAGE_OPTIMIZE

_SVG = 'xmlns="http://www.w3.org/2000/svg"'
_XL = 'xmlns:xlink="http://www.w3.org/1999/xlink"'
# A clean, square, construct-free SVG (the canary).
BENIGN = (f'<svg {_SVG} viewBox="0 0 10 10" width="10" height="10">'
          '<rect width="10" height="10" fill="#369"/></svg>')

# name -> an unsafe SVG source; each MUST be refused fail-closed (reuses svg_safety shapes).
UNSAFE = {
    "script": f'<svg {_SVG}><script>alert(1)</script></svg>',
    "onload": f'<svg {_SVG} onload="alert(1)"><rect/></svg>',
    "entity-bomb": ('<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY a "x">]>'
                    f'<svg {_SVG}><text>&a;</text></svg>'),
    "external-dtd": ('<?xml version="1.0"?>'
                     '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" '
                     '"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">'
                     f'<svg {_SVG}><rect/></svg>'),
    "external-image": f'<svg {_SVG} {_XL}><image xlink:href="https://evil.test/x.png"/></svg>',
    "fill-remote-url": f'<svg {_SVG}><rect fill="url(https://evil.test/f.svg#a)"/></svg>',
}


def _png_size(path):
    from PIL import Image
    with Image.open(path) as im:
        return im.size


def _load_site_generate():
    # Import the REAL usr/bin/site-generate (no .py suffix) BY PATH, so the favicon code the
    # test drives is the actual script's -- not a copy. Its shebang is a comment and the
    # bash-invocation-guard line is a harmless adjacent-string-literal statement under a python
    # import; the __main__ guard keeps main() from running on import.
    loader = importlib.machinery.SourceFileLoader("site_generate_under_test", _SITE_GENERATE)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None  # spec_from_loader returns None only without a loader; we pass one
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write_stub(path, body):
    """Write an executable optimizer stub."""
    path.write_text(body)
    path.chmod(0o755)


@contextlib.contextmanager
def _optimizer(path, timeout=None):
    """Point svg_raster's optimize stage at `path` (optionally shrinking the timeout) for the
    block, restoring IMAGE_OPTIMIZE_BIN + _OPTIMIZE_TIMEOUT_S after."""
    saved_bin = os.environ.get("IMAGE_OPTIMIZE_BIN")
    saved_to = svgraster._OPTIMIZE_TIMEOUT_S
    os.environ["IMAGE_OPTIMIZE_BIN"] = str(path)
    if timeout is not None:
        svgraster._OPTIMIZE_TIMEOUT_S = timeout
    try:
        yield
    finally:
        svgraster._OPTIMIZE_TIMEOUT_S = saved_to
        if saved_bin is None:
            os.environ.pop("IMAGE_OPTIMIZE_BIN", None)
        else:
            os.environ["IMAGE_OPTIMIZE_BIN"] = saved_bin


def run() -> int:
    stats = {"pass": 0, "fail": 0}

    def ck(cond: bool, label: str) -> None:
        stats["pass" if cond else "fail"] += 1
        status = "pass" if cond else "FAIL"
        (sys.stdout if cond else sys.stderr).write(
            f"check_svg_raster_test: {status} {label}\n")

    # Model the website deploy's umask (022) as the baseline so the 0644 web-asset mode assertions
    # are deterministic regardless of the runner's ambient umask; the restrictive-umask case below
    # sets 077 locally. Restored before return.
    saved_umask = os.umask(0o022)

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        benign = root / "benign.svg"
        benign.write_text(BENIGN, encoding="utf-8")

        # CANARY: benign SVG -> valid PNG at the requested size (keep-aspect square box).
        out = root / "benign.png"
        svgraster.rasterize_svg(benign, out, width=64, height=64, keep_aspect=True)
        ck(out.is_file() and out.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n",
           "benign -> real PNG (magic bytes)")
        ck(_png_size(out) == (64, 64), f"benign keep-aspect 64x64 (canary): got {_png_size(out)}")
        # Under the deploy umask (022 baseline) the output is world-readable 0644 so a server user
        # (www-data) can read it -- the os.open(0o644) create mode (0o644 & ~022), no explicit chmod.
        ck((out.stat().st_mode & 0o777) == 0o644,
           f"output PNG mode {oct(out.stat().st_mode & 0o777)} == 0644 under deploy umask 022")
        # The publish path must NOT call os.umask (process-wide: racy under a thread pool). The
        # private default touches neither os.umask nor os.chmod -- the os.open(0o644) create mode
        # stands. Make os.umask fatal: a publish path that called it would raise here.
        um_out = root / "no_umask.png"
        real_umask = os.umask
        os.umask = lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("rasterize_svg must not call os.umask"))
        touched_umask = False
        try:
            svgraster.rasterize_svg(benign, um_out)
        except AssertionError:
            touched_umask = True
        finally:
            os.umask = real_umask
        ck(not touched_umask and um_out.is_file() and (um_out.stat().st_mode & 0o777) == 0o644,
           "publish path never calls os.umask (private default: no chmod, os.open create mode stands)")
        # Under a restrictive umask the two policies diverge, both verified here at umask 077:
        #  - private DEFAULT (svg-rasterize CLI on an untrusted SVG): no chmod -> the os.open(0o644)
        #    create mode & ~077 = 0600, NOT widened world/group-readable. An unconditional 0644 chmod
        #    (the info-disclosure bug) would FAIL this.
        #  - public=True (site-generate web asset): pinned 0644 so www-data can read it REGARDLESS
        #    of the deployer's umask. Removing that guarantee (0o644 create & ~077 = 0600) would
        #    FAIL this -> www-data 403.
        priv_out = root / "private.png"
        priv_cli = root / "private_cli.png"
        pub_out = root / "public_asset.png"
        prev_umask = os.umask(0o077)
        try:
            svgraster.rasterize_svg(benign, priv_out)
            cli_rc = subprocess.run([_SVG_RASTERIZE, str(benign), str(priv_cli)]).returncode
            svgraster.rasterize_svg(benign, pub_out, public=True)
        finally:
            os.umask(prev_umask)
        priv_mode = priv_out.stat().st_mode & 0o777
        cli_mode = priv_cli.stat().st_mode & 0o777 if priv_cli.exists() else None
        pub_mode = pub_out.stat().st_mode & 0o777
        ck(priv_out.is_file() and (priv_mode & 0o077) == 0,
           f"private default under umask 077 -> no group/other bits (got {oct(priv_mode)})")
        ck(cli_rc == 0 and cli_mode is not None and (cli_mode & 0o077) == 0,
           f"svg-rasterize CLI under umask 077 -> no group/other bits (got {oct(cli_mode) if cli_mode is not None else None})")
        ck(pub_out.is_file() and pub_mode == 0o644,
           f"public=True under umask 077 -> 0644 for www-data regardless of umask (got {oct(pub_mode)})")
        # Permissive umask (000) must NOT yield a group/other-WRITABLE asset: tmp is created at mode
        # 0o644 via os.open (not write_bytes's 0o666), so the private default is 0644 here, never
        # 0666. A write_bytes-based publish would be 0666 -> FAILS (agy/grok/codex). public=True
        # stays pinned 0644.
        ww_priv = root / "ww_private.png"
        ww_pub = root / "ww_public.png"
        prev0 = os.umask(0o000)
        try:
            svgraster.rasterize_svg(benign, ww_priv)
            svgraster.rasterize_svg(benign, ww_pub, public=True)
        finally:
            os.umask(prev0)
        ww_priv_mode = ww_priv.stat().st_mode & 0o777
        ww_pub_mode = ww_pub.stat().st_mode & 0o777
        ck(ww_priv.is_file() and (ww_priv_mode & 0o022) == 0,
           f"umask 000 private -> never group/other-writable (got {oct(ww_priv_mode)})")
        ck(ww_pub.is_file() and ww_pub_mode == 0o644,
           f"umask 000 public=True -> 0644 (got {oct(ww_pub_mode)})")

        # Exact (stretch) mode at a non-square size.
        out2 = root / "benign_rect.png"
        svgraster.rasterize_svg(benign, out2, width=120, height=40, keep_aspect=False)
        ck(_png_size(out2) == (120, 40), f"stretch (keep_aspect=False) 120x40: got {_png_size(out2)}")

        # Contract default: 1600 keep-aspect, square source -> 1600x1600.
        out3 = root / "benign_default.png"
        svgraster.rasterize_svg(benign, out3)
        ck(_png_size(out3) == (1600, 1600), f"default 1600 keep-aspect: got {_png_size(out3)}")

        # Deterministic SIZE across runs (raster BYTES may vary across librsvg versions).
        out3b = root / "benign_default_b.png"
        svgraster.rasterize_svg(benign, out3b)
        ck(_png_size(out3) == _png_size(out3b), "repeated render -> same size (deterministic)")

        # Each UNSAFE fixture: rasterize_svg refuses (raises) AND nothing is written.
        for name, src in UNSAFE.items():
            p = root / f"{name}.svg"
            p.write_text(src, encoding="utf-8")
            dest = root / f"{name}.png"
            raised = False
            try:
                svgraster.rasterize_svg(p, dest)
            except svgraster.SvgRasterError:
                raised = True
            ck(raised and not dest.exists(),
               f"{name}: refused fail-closed + no dest written")

        # Undecodable (UTF-16 w/ NUL) -> refused, nothing written.
        u16 = root / "u16.svg"
        u16.write_bytes(f'<svg {_SVG}><rect/></svg>'.encode("utf-16"))
        u16out = root / "u16.png"
        raised = False
        try:
            svgraster.rasterize_svg(u16, u16out)
        except svgraster.SvgRasterError:
            raised = True
        ck(raised and not u16out.exists(), "utf-16 (NUL) refused + no dest")

        # Oversize (> the 2MB cap) -> refused before any render.
        big = root / "big.svg"
        big.write_text(f'<svg {_SVG}><text>' + "a" * (svgraster._MAX_SVG_BYTES + 1)
                       + '</text></svg>', encoding="utf-8")
        bigout = root / "big.png"
        raised = False
        try:
            svgraster.rasterize_svg(big, bigout)
        except svgraster.SvgRasterError:
            raised = True
        ck(raised and not bigout.exists(), "oversize (> cap) refused + no dest")

        # Directory dest -> SvgRasterError, not a raw OSError (contract: callers catch one type).
        adir = root / "adir"
        adir.mkdir()
        raised = False
        try:
            svgraster.rasterize_svg(benign, adir)
        except svgraster.SvgRasterError:
            raised = True
        ck(raised, "directory dest -> SvgRasterError (OSError wrapped)")

        # Non-regular src (FIFO) refused fail-closed, nothing written.
        fifo = root / "fifo.svg"
        os.mkfifo(fifo)
        fifoout = root / "fifo.png"
        raised = False
        try:
            svgraster.rasterize_svg(fifo, fifoout)
        except svgraster.SvgUnsafeError:
            raised = True
        ck(raised and not fifoout.exists(), "non-regular (FIFO) src refused + no dest")

        # is_file() on a too-long name raises OSError(ENAMETOOLONG) -- pathlib does NOT swallow it
        # (unlike os.path.isfile), so it must surface as SvgRasterError, never a raw OSError the
        # caller (site-generate) does not catch. uid-independent (a 0000-dir EACCES case a root
        # runner would mask). Distinguish the two so the regression reads as a clean FAIL.
        longsrc = root / ("x" * 300 + ".svg")
        got = None
        try:
            svgraster.rasterize_svg(longsrc, root / "long.png")
        except svgraster.SvgRasterError:
            got = "svgraster"
        except OSError:
            got = "oserror"
        ck(got == "svgraster", f"over-long src name -> SvgRasterError (is_file OSError wrapped), got {got}")

        # --- optimizer cleanup guarantees (dest's dir stays clean on EVERY optimizer failure) ---
        # image-optimize makes a sibling imgopt.XXXXXX.png next to its input and runs optipng in a
        # $(...) subshell. rasterize_svg runs it in a PRIVATE, ephemeral scratch dir that is NOT under
        # dest.parent, so a kill-orphaned / failing optimizer litters only that throwaway dir, never
        # dest's dir. Each failure path below MUST leave no imgopt.* / svg-raster-* orphan and no dest
        # in dest.parent -- the guarantee that keeps site-generate's git-clean check honest.

        # (0) STRUCTURAL isolation (deterministic -- the primary guard for the above): the optimizer's
        # workdir is NOT under dest.parent, so no optimizer temp/orphan can EVER land in dest's dir,
        # regardless of kill-race timing (blocks a/b below exercise the race but are probabilistic).
        # A stub records the dir it was invoked in; it must be outside dest.parent. Regression
        # (scratch beside dest) -> the recorded dir IS under dest.parent -> FAIL.
        isodir = root / "iso"
        isodir.mkdir()
        where = isodir / "optimizer-cwd"
        _write_stub(isodir / "where-optimize",
                    '#!/bin/bash\n'
                    'tmp="${@: -1}"\n'
                    'printf "%s" "$(dirname -- "${tmp}")" > "${SVG_RASTER_TEST_WHERE}"\n')
        os.environ["SVG_RASTER_TEST_WHERE"] = str(where)
        try:
            with _optimizer(isodir / "where-optimize"):
                svgraster.rasterize_svg(benign, isodir / "out.png")
        finally:
            os.environ.pop("SVG_RASTER_TEST_WHERE", None)
        scratch_used = where.read_text() if where.exists() else ""
        ck(bool(scratch_used) and not os.path.commonpath([scratch_used, str(isodir)]) == str(isodir),
           f"optimizer scratch is isolated from dest.parent (ran in {scratch_used or '?'})")

        # (a) optimize TIMEOUT: stub backgrounds a subshell (image-optimize's $(make_minimized)
        # shape) that keeps creating imgopt.* next to its input, then hangs past the (shortened)
        # timeout -> the whole process group is SIGKILLed (bounding CPU). Because the scratch dir is
        # isolated from dest.parent, a subshell that out-races the kill cannot leave an orphan in
        # dest's dir. Regression (scratch BACK under dest.parent) -> a leaked imgopt.*/svg-raster-*
        # orphan reappears in dest.parent (agy/grok).
        todir = root / "timeout"
        todir.mkdir()
        _write_stub(todir / "slow-optimize",
                    '#!/bin/bash\n'
                    'tmp="${@: -1}"; dir="$(dirname -- "${tmp}")"\n'
                    '( while : ; do : > "${dir}/imgopt.${RANDOM}.png" 2>/dev/null; done ) &\n'
                    'sleep 30\n')
        raised = False
        with _optimizer(todir / "slow-optimize", timeout=1):
            try:
                svgraster.rasterize_svg(benign, todir / "out.png")
            except svgraster.SvgRasterError:
                raised = True
        time.sleep(0.3)  # a LEAKED subshell under dest.parent would repopulate dest's dir here
        ck(raised and not list(todir.rglob("imgopt.*")) and not list(todir.rglob("svg-raster-*"))
           and not (todir / "out.png").exists(),
           "optimize timeout: dest's dir stays clean (scratch isolated) -- no orphan, no dest")

        # (b) optimizer FAILS (nonzero) after making an imgopt.* sibling: it lands in the isolated
        # scratch dir, so dest's dir stays clean. Regression (scratch beside dest) -> the imgopt.*
        # orphan survives in dest's dir.
        fdir = root / "optfail"
        fdir.mkdir()
        _write_stub(fdir / "fail-optimize",
                    '#!/bin/bash\n'
                    'tmp="${@: -1}"\n'
                    ': > "$(dirname -- "${tmp}")/imgopt.ORPHAN.png"\n'
                    'exit 1\n')
        raised = False
        with _optimizer(fdir / "fail-optimize"):
            try:
                svgraster.rasterize_svg(benign, fdir / "out.png")
            except svgraster.SvgRasterError:
                raised = True
        ck(raised and not list(fdir.rglob("imgopt.*")) and not (fdir / "out.png").exists(),
           "optimizer failure: dest's dir stays clean -- no imgopt.* orphan, no dest")

        # (c) KeyboardInterrupt MID-WAIT: _run_optimize must group-kill the reparented subshell on
        # ANY exception, not only TimeoutExpired. Make the FIRST optimizer Popen.wait raise
        # KeyboardInterrupt; the stub backgrounds a subshell (image-optimize's $(make_minimized)
        # command-substitution shape) that, IF it survives, writes a sentinel after a delay. A whole-
        # session-group kill reaps it -> no sentinel; a direct-child-only kill leaks it -> sentinel.
        kidir = root / "ki"
        kidir.mkdir()
        probe = kidir / "started"          # readiness marker: proves the subshell actually spawned
        sentinel = kidir / "subshell-ran"  # written by the backgrounded subshell IF it survives
        stub_path = str(kidir / "hang-optimize")
        # The readiness marker is written INSIDE the backgrounded subshell BEFORE its sleep (not in
        # the parent shell): so once `probe` exists the very subshell under test is live, closing the
        # race where KI could fire before the subshell was even spawned. Paths come via the
        # ENVIRONMENT, never interpolated into the script text. The sentinel lives OUTSIDE the
        # rmtree'd workdir; liveness is read from its filesystem effect, not a killpg(pgid,0) probe.
        os.environ["SVG_RASTER_TEST_STARTED"] = str(probe)
        os.environ["SVG_RASTER_TEST_SENTINEL"] = str(sentinel)
        _write_stub(kidir / "hang-optimize",
                    '#!/bin/bash\n'
                    '( : > "${SVG_RASTER_TEST_STARTED}"; sleep 2; '
                    ': > "${SVG_RASTER_TEST_SENTINEL}" ) &\n'
                    'wait\n')
        real_wait = subprocess.Popen.wait
        state = {"fired": False, "ready": False}

        def _fake_wait(self, timeout=None):
            # Fire only on the OPTIMIZER wait (not rsvg's), and only once.
            if not state["fired"] and getattr(self, "args", None) and self.args[0] == stub_path:
                state["fired"] = True
                for _ in range(300):  # let the subshell reach its start marker first (<= ~3s)
                    if probe.exists():
                        state["ready"] = True
                        break
                    time.sleep(0.01)
                raise KeyboardInterrupt
            return real_wait(self, timeout)

        subprocess.Popen.wait = _fake_wait  # type: ignore[method-assign]  # intentional monkeypatch; restored in finally
        got_ki = False
        try:
            with _optimizer(kidir / "hang-optimize"):
                try:
                    svgraster.rasterize_svg(benign, kidir / "out.png")
                except KeyboardInterrupt:
                    got_ki = True
        finally:
            subprocess.Popen.wait = real_wait  # type: ignore[method-assign]  # restore the monkeypatched method
            os.environ.pop("SVG_RASTER_TEST_STARTED", None)
            os.environ.pop("SVG_RASTER_TEST_SENTINEL", None)
        time.sleep(3)  # > the subshell's 2s delay: a surviving (un-killed) subshell writes sentinel
        # state["ready"] guards against a vacuous pass: the poll raises KI unconditionally on
        # timeout, so a stub that never started would give got_ki + no sentinel without ever
        # exercising the kill. Require that the subshell was observed live BEFORE the interrupt.
        ck(got_ki and state["ready"] and not sentinel.exists() and not (kidir / "out.png").exists(),
           "KeyboardInterrupt mid-wait: group-killed the live subshell (no sentinel, no dest)")

        # (d) a detached optimizer child must NOT hang an output-CAPTURING caller. image-optimize's
        # $(...) subshell can outlive the direct child; were it to inherit the caller's stdout/stderr
        # it would hold those pipes open and a capture_output caller would block on EOF long past the
        # optimizer's own exit (agy/codex/grok F2). svg_raster runs the optimizer with DEVNULL std
        # fds, so a lingering child holds /dev/null, never the caller's pipes. Stub: background a long
        # subshell, exit 0 at once -> the CLI under capture must return promptly, not stall on the
        # child. Regression (optimizer inherits the caller's std fds) -> this hangs to the timeout.
        hangdir = root / "devnull"
        hangdir.mkdir()
        _write_stub(hangdir / "bg-optimize",
                    '#!/bin/bash\n'
                    '( sleep 30 ) &\n'
                    'exit 0\n')
        hang_out = hangdir / "out.png"
        timed_out = False
        rc = None
        t0 = time.monotonic()
        try:
            rc = subprocess.run(
                [_SVG_RASTERIZE, "--width", "16", "--height", "16", str(benign), str(hang_out)],
                env={**os.environ, "IMAGE_OPTIMIZE_BIN": str(hangdir / "bg-optimize")},
                capture_output=True, timeout=12).returncode
        except subprocess.TimeoutExpired:
            timed_out = True
        elapsed = time.monotonic() - t0
        ck(not timed_out and rc == 0 and hang_out.is_file() and elapsed < 8,
           f"detached optimizer: capturing caller returns promptly, not hung "
           f"(timed_out={timed_out}, rc={rc}, elapsed={elapsed:.1f}s)")

        # --- main() exit-code contract ---
        ok_out = root / "cli_ok.png"
        ck(svgraster.main([str(benign), str(ok_out)]) == 0 and ok_out.is_file(),
           "main() success -> 0 + out written")
        bad_out = root / "cli_bad.png"
        ck(svgraster.main([str(root / "script.svg"), str(bad_out)]) == 1 and not bad_out.exists(),
           "main() unsafe -> 1 + NO out written")
        ck(svgraster.main([]) == 2, "main() usage (no args) -> 2")
        ck(svgraster.main([str(benign)]) == 2, "main() usage (missing out.png) -> 2")
        ck(svgraster.main(["--width", "0", str(benign), str(root / "z.png")]) == 2,
           "main() bad --width value -> 2")
        # chr(0xb2) = superscript-two: str.isdigit() True but int() rejects it. chr() keeps this
        # source ASCII (the real codepoint lands only in the argv passed to main()).
        ck(svgraster.main(["--width", chr(0xb2), str(benign), str(root / "z.png")]) == 2,
           "main() Unicode-digit --width -> 2 (not exit-1 traceback)")
        ck(svgraster.main(["--width", "1" * 4301, str(benign), str(root / "z.png")]) == 2,
           "main() over-long --width -> 2 (not exit-1 traceback)")
        ck(svgraster.main(["--bogus", str(benign), str(root / "z.png")]) == 2,
           "main() unknown option -> 2")
        # A file name starting with '-' reads as an unknown option: shown escaped, never raw.
        usage_err = io.StringIO()
        with contextlib.redirect_stderr(usage_err):
            rc = svgraster.main(["-\x1b]52;c;x\x07\u202e.svg", str(root / "z.png")])
        shown = usage_err.getvalue()
        ck(rc == 2 and not any(ch in shown for ch in "\x1b\x07\u202e")
           and r"-\x1b]52;c;x\x07\u202e.svg" in shown and "\nusage: " in shown,
           "main() shows an unknown option escaped, usage on its own line")
        wout = root / "cli_w.png"
        ck(svgraster.main(["--width", "48", "--height", "48", "--keep-aspect",
                           str(benign), str(wout)]) == 0 and _png_size(wout) == (48, 48),
           "main() --width/--height/--keep-aspect honored")

    # --- the REAL svg-rasterize binary end-to-end (shim + argv parse + sys.path bootstrap) ---
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        benign = root / "b.svg"
        benign.write_text(BENIGN, encoding="utf-8")
        okp = root / "b.png"
        rc = subprocess.run([_SVG_RASTERIZE, "--width", "32", "--height", "32",
                             str(benign), str(okp)]).returncode
        ck(rc == 0 and okp.is_file(), f"svg-rasterize CLI: benign -> 0 + file (rc={rc})")
        evil = root / "e.svg"
        evil.write_text(f'<svg {_SVG}><script>x</script></svg>', encoding="utf-8")
        evilp = root / "e.png"
        rc = subprocess.run([_SVG_RASTERIZE, str(evil), str(evilp)],
                            capture_output=True).returncode
        ck(rc != 0 and not evilp.exists(),
           f"svg-rasterize CLI: unsafe -> nonzero + NO file (rc={rc})")

    # --- site-generate favicon path consumes the hardened rasterizer + fails closed ---
    sg = _load_site_generate()

    class _CS:  # minimal check_site: _render_favicon reads only FAVICON_SIZE.
        FAVICON_SIZE = 32

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "favicon.svg").write_text(BENIGN, encoding="utf-8")
        changed = sg._render_favicon(str(root), _CS)
        fav = root / "favicon.png"
        ck(changed is True and fav.is_file() and _png_size(fav) == (32, 32),
           "site-generate favicon: benign -> favicon.png at FAVICON_SIZE")
        # WRONG mode on an existing favicon.png -> always-publish yields a fresh regular 0644 file
        # (a committed 100644 blob checks out 0600 under a hardened umask -> www-data 403 otherwise).
        # No special case: os.replace just overwrites it.
        os.chmod(fav, 0o600)
        changed2 = sg._render_favicon(str(root), _CS)
        ck(changed2 is True and fav.is_file() and (fav.stat().st_mode & 0o777) == 0o644,
           f"site-generate favicon: wrong-mode dest -> fresh regular 0644 "
           f"(got {oct(fav.stat().st_mode & 0o777)}, changed={changed2})")
        # SYMLINK SAFETY: a favicon.png symlink to an EXTERNAL file must be REPLACED (os.replace),
        # never followed to mutate the target (agy). Victim 0600 holding the rendered bytes, point
        # favicon.png at it, re-render: the symlink becomes a real 0644 file, the victim keeps 0600.
        victim = root / "victim.png"
        victim.write_bytes(fav.read_bytes())
        os.chmod(victim, 0o600)
        fav.unlink()
        fav.symlink_to(victim)
        changed4 = sg._render_favicon(str(root), _CS)
        ck(changed4 is True and not fav.is_symlink() and (fav.stat().st_mode & 0o777) == 0o644
           and (victim.stat().st_mode & 0o777) == 0o600,
           f"site-generate favicon: symlink replaced, external target mode untouched "
           f"(victim={oct(victim.stat().st_mode & 0o777)}, changed={changed4})")
        # FIFO at favicon.png: always-publish must REPLACE it with a regular 0644 file and NEVER read
        # it -- a read (the old byte-compare) would BLOCK forever on the FIFO. No hang + regular file
        # proves favicon.png is never opened for read. (A re-added read regresses to a suite hang.)
        fav.unlink()
        os.mkfifo(fav)
        changed5 = sg._render_favicon(str(root), _CS)
        ck(changed5 is True and not fav.is_fifo() and fav.is_file()
           and (fav.stat().st_mode & 0o777) == 0o644,
           f"site-generate favicon: FIFO dest replaced by regular 0644, never read (changed={changed5})")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "favicon.svg").write_text(BENIGN, encoding="utf-8")
        # An UNREPLACEABLE favicon.png (here: a directory -> os.replace raises EISDIR) must surface
        # as _FaviconError, the contract _generate catches -- never a raw OSError traceback (grok).
        favdir = root / "favicon.png"
        favdir.mkdir()
        got = None
        try:
            sg._render_favicon(str(root), _CS)
        except sg._FaviconError:
            got = "favicon"
        except OSError:
            got = "oserror"
        ck(got == "favicon" and favdir.is_dir() and not (root / ".favicon.generate.png").exists(),
           f"site-generate favicon: unreplaceable dest -> _FaviconError (not raw OSError), got {got}")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "favicon.svg").write_text(f'<svg {_SVG}><script>x</script></svg>',
                                          encoding="utf-8")
        refused = False
        try:
            sg._render_favicon(str(root), _CS)
        except sg._FaviconError:
            refused = True
        ck(refused and not (root / "favicon.png").exists(),
           "site-generate favicon: unsafe favicon.svg refused + NO favicon.png")

    # _generate must fail CLOSED on an unsafe favicon.svg BEFORE writing sitemap/robots, so a
    # rejected favicon never leaves a partial write that dirties the tree (write-ordering guard).
    class _CSGen:
        FAVICON_SIZE = 32

        @staticmethod
        def seo_host(root):
            return "example.com"

        @staticmethod
        def render_sitemap(root, host):
            return "SITEMAP\n"

        @staticmethod
        def _site_no_index(root):
            return False

        @staticmethod
        def robots_artifact_exts(policy):
            return ()

        @staticmethod
        def render_robots(host, no_index, exts):
            return "ROBOTS\n"

    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "index.html").write_text(
            '<link rel="canonical" href="https://example.com/">', encoding="utf-8")
        (root / "favicon.svg").write_text(f'<svg {_SVG}><script>x</script></svg>',
                                          encoding="utf-8")
        rc = sg._generate(str(root), True, _CSGen, None)  # force=True skips the git dirty check
        ck(rc == 1 and not (root / "sitemap.xml").exists() and not (root / "robots.txt").exists(),
           "site-generate: unsafe favicon fails BEFORE any sitemap/robots write")

    os.umask(saved_umask)
    sys.stdout.write(
        f"check_svg_raster_test: {stats['pass']} pass, {stats['fail']} fail, 0 skip\n")
    return 1 if stats["fail"] else 0


if __name__ == "__main__":
    sys.exit(run())
