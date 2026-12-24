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
import os
import subprocess
import sys
import tempfile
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
        # (www-data) can read it -- the file's natural write_bytes mode, no explicit chmod.
        ck((out.stat().st_mode & 0o777) == 0o644,
           f"output PNG mode {oct(out.stat().st_mode & 0o777)} == 0644 under deploy umask 022")
        # The publish path must NOT call os.umask (process-wide: racy under a thread pool). With no
        # chmod it touches neither os.umask nor os.chmod -- the write_bytes mode stands. Make
        # os.umask fatal: a publish path that called it would raise here.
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
           "publish path never calls os.umask (no chmod, write_bytes mode stands)")
        # Restrictive umask (svg-rasterize CLI on an untrusted SVG) must NOT be widened
        # world/group-readable: with no chmod the output keeps write_bytes's umask-respecting mode,
        # which under umask 077 is 0600. The old flat os.chmod(tmp, 0o644) forced 0644 here, so this
        # assertion FAILS on that code (canary). Also drive the real CLI end-to-end under the umask.
        priv_out = root / "private.png"
        priv_cli = root / "private_cli.png"
        prev_umask = os.umask(0o077)
        try:
            svgraster.rasterize_svg(benign, priv_out)
            cli_rc = subprocess.run([_SVG_RASTERIZE, str(benign), str(priv_cli)]).returncode
        finally:
            os.umask(prev_umask)
        priv_mode = priv_out.stat().st_mode & 0o777
        cli_mode = priv_cli.stat().st_mode & 0o777 if priv_cli.exists() else None
        ck(priv_out.is_file() and (priv_mode & 0o077) == 0,
           f"restrictive umask 077 -> no group/other bits (got {oct(priv_mode)}; old flat-0644 fails)")
        ck(cli_rc == 0 and cli_mode is not None and (cli_mode & 0o077) == 0,
           f"svg-rasterize CLI under umask 077 -> no group/other bits (got {oct(cli_mode) if cli_mode is not None else None})")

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

        # --- optimizer cleanup guarantees (no orphan left in dest's dir) ---
        # image-optimize makes a sibling imgopt.XXXXXX.png next to its input; rasterize_svg runs it
        # inside a private workdir under dest's dir, rmtree'd on ANY exit. Each failure path below
        # MUST leave no imgopt.* / svg-raster-* orphan and no dest.

        # (a) optimize TIMEOUT: stub makes an imgopt.* sibling at once, then hangs past the
        # (shortened) timeout -> subprocess.run SIGKILLs the child and the workdir is rmtree'd, so no
        # imgopt.*/svg-raster-* orphan survives and no dest is written. (A reparented background
        # `sleep` is harmless -- it writes nothing; kept short so it does not linger past the test.)
        todir = root / "timeout"
        todir.mkdir()
        _write_stub(todir / "slow-optimize",
                    '#!/bin/bash\n'
                    'tmp="${@: -1}"\n'
                    ': > "$(dirname -- "${tmp}")/imgopt.SLOW.png"\n'
                    'sleep 3\n')
        raised = False
        with _optimizer(todir / "slow-optimize", timeout=1):
            try:
                svgraster.rasterize_svg(benign, todir / "out.png")
            except svgraster.SvgRasterError:
                raised = True
        ck(raised and not list(todir.rglob("imgopt.*")) and not list(todir.rglob("svg-raster-*"))
           and not (todir / "out.png").exists(),
           "optimize timeout -> SvgRasterError + workdir rmtree'd (no orphan, no dest)")

        # (b) optimizer FAILS (nonzero) after making an imgopt.* sibling: the workdir (orphan and
        # all) is rmtree'd. Regression (temp beside dest, only the raster temp unlinked) -> the
        # imgopt.* orphan survives in dest's dir.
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
           "optimizer failure: workdir rmtree'd -- no imgopt.* orphan, no dest")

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
