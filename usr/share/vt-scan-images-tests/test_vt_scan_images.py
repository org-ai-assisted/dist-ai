#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Regression tests for the vt-scan-images VirusTotal media lane. NO network: the vtai subprocess
is stubbed and VT verdicts are seeded into a temp cache dir (VTAI_CACHE_DIR). Pure stdlib, no
decode -> runs on the host or confined.

Subject: the REAL usr/bin/vt-scan-images (resolved from VT_SCAN_IMAGES_BIN, else the sibling under
this checkout's usr/bin); no copy, no re-embedded body (dist-ai: test the real script).

CANARY: the lane must (a) scan ONLY media files (never the thousands of .mw), skipping symlinks and
.git; (b) FAIL (exit 1) on malicious/suspicious; (c) report unknown/pending/awaiting WITHOUT
counting them clean; (d) chunk the lookup argv and stop at the daily-cap exit; (e) --upload-unknown
SUBMIT images still unknown WITHOUT waiting and ledger them (one request each); (f) COLLECT reap a
submitted verdict via a forced re-fetch and clear the ledger; (g) give up re-checking after
_MAX_TRIES; (h) write the state/queue file with awaiting-analysis vs to-upload; (j) leave _HEADROOM
of VT's daily quota UNUSED for other sessions (no queries at the cap; capped above the line);
(k) fail SAFE on a corrupt/hostile counter (clamp negatives, fail closed, never crash); (l) a
rate-only env override never orphans the quota-file path; (m) no trees given -> usage error exit 2."""
import atexit
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

_CACHE = tempfile.mkdtemp(prefix="vt-lane-test-cache-")
atexit.register(lambda: shutil.rmtree(_CACHE, ignore_errors=True))
os.environ["VTAI_CACHE_DIR"] = _CACHE
os.environ["VT_SCAN_STATE"] = str(Path(_CACHE) / "state.json")
os.environ["VT_SCAN_LEDGER"] = str(Path(_CACHE) / "ledger.json")
# Pin the daily-quota counter the lane reads (rate stays 500) to a temp file this test owns, so the
# headroom budget is deterministic and never touches the operator's real vtai counter. Absent file
# == 0 used today == full budget, which is what every pre-(j) case assumes.
os.environ["VT_SCAN_QUOTA_FILE"] = str(Path(_CACHE) / "daily-quota.json")
# An always-present file so main()'s _VTAI.is_file() guard passes without the real vtai installed
# (the drive paths stub the subprocess anyway).
os.environ["VTAI_BIN"] = sys.executable

# Resolve + load the REAL subject tool (no .py suffix, so load via an explicit SourceFileLoader).
# VT_SCAN_IMAGES_BIN (set by the suite entrypoint) wins; else the sibling usr/bin/ of this checkout.
_TOOL = os.environ.get("VT_SCAN_IMAGES_BIN") or str(
    Path(__file__).resolve().parents[2] / "bin" / "vt-scan-images")
assert Path(_TOOL).is_file(), f"subject tool not found: {_TOOL}"
_loader = importlib.machinery.SourceFileLoader("vtlane", _TOOL)
_spec = importlib.util.spec_from_loader("vtlane", _loader)
assert _spec is not None
vtlane: Any = importlib.util.module_from_spec(_spec)   # Any: attrs set by exec_module (_BATCH etc.)
_loader.exec_module(vtlane)

_LEDGER = Path(os.environ["VT_SCAN_LEDGER"])
# The drive cases monkeypatch vtlane.subprocess.run -- which, since `subprocess` is a singleton,
# also rebinds this module's subprocess.run. Capture the genuine function for the real subprocess
# launches in case (p) so they are not intercepted by a leftover stub.
_REAL_SUBPROCESS_RUN = subprocess.run


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _seed(sha: str, verdict: str) -> None:
    (Path(_CACHE) / f"{sha}.json").write_text(json.dumps({"verdict": verdict}), encoding="utf-8")


def _R(code):
    return type("R", (), {"returncode": code})()


def _stub(hash_verdict="undetected", refresh_verdict=None, upload_verdict=None,
          rc=0, upload_rc=0):
    """Fake vtai: dispatch on the argv shape. `hash <files>` and `--refresh hash <files>` seed the
    given verdict for each file; `upload <file> ...` seeds upload_verdict (None = leave as-is, as a
    submit-without-wait does). Returns an object with .returncode, all the lane reads."""
    def fake(cmd, check=False, input=None, text=None, **kw):
        a = cmd[2:]                                   # drop [python, vtai]
        if a[0] == "upload":
            if upload_verdict is not None:
                _seed(_sha(Path(a[1])), upload_verdict)
            return _R(upload_rc)
        if a[0] == "--refresh":                       # --refresh hash <files>
            for raw in a[2:]:
                if refresh_verdict is not None:
                    _seed(_sha(Path(raw)), refresh_verdict)
            return _R(rc)
        for raw in a[1:]:                             # hash <files>
            _seed(_sha(Path(raw)), hash_verdict)
        return _R(rc)
    return fake


def _run_main(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = vtlane.main(argv)
    return rc, buf.getvalue()


def _state():
    return json.loads((Path(_CACHE) / "state.json").read_text(encoding="utf-8"))


def _ledger():
    return json.loads(_LEDGER.read_text(encoding="utf-8")) if _LEDGER.exists() else {}


def run() -> int:
    stats = {"pass": 0, "fail": 0}

    def ck(cond, label):
        stats["pass" if cond else "fail"] += 1
        print(f"{'PASS' if cond else 'FAIL'}: {label}")

    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "clone"
        (tree / "sub").mkdir(parents=True)
        (tree / ".git").mkdir()
        png = tree / "Logo.png";        png.write_bytes(b"\x89PNG\r\n\x1a\nlogo")
        svg = tree / "Icon.svg";        svg.write_bytes(b"<svg/>")
        jpg = tree / "sub" / "Shot.jpg"; jpg.write_bytes(b"\xff\xd8\xffshot")
        (tree / "Page.mw").write_text("content", encoding="utf-8")
        (tree / "notes.txt").write_text("x", encoding="utf-8")
        (tree / ".git" / "obj.png").write_bytes(b"\x89PNGgit")
        outside = Path(d) / "outside.png"; outside.write_bytes(b"\x89PNGout")
        os.symlink(outside, tree / "leak.png")
        # Symlinked ANCESTOR dir pointing OUTSIDE the tree: a real media file under it is NOT itself
        # a symlink, so a leaf-only is_symlink() guard would miss it IF the walker descended the
        # symlinked dir. This guards that egress boundary. NOTE: it is NOT a reproduced-escape canary
        # -- CPython rglob did not descend dir-symlinks on 3.10-3.13 either (old == new there), so this
        # asserts os.walk(followlinks=False)'s documented guarantee holds against future pathlib drift.
        outside_dir = Path(d) / "outside_dir"; outside_dir.mkdir()
        (outside_dir / "escaped.png").write_bytes(b"\x89PNGesc")
        os.symlink(outside_dir, tree / "linkdir", target_is_directory=True)

        # (a) enumeration
        media = {p.name for p in vtlane._iter_media([tree])}
        ck(media == {"Logo.png", "Icon.svg", "Shot.jpg"},
           f"_iter_media yields only media files, skips .mw/.txt/.git/symlink: {sorted(media)}")
        ck("escaped.png" not in media,
           "symlinked-ANCESTOR-dir escape: out-of-tree file never enumerated (dev1887)")
        # The scan ROOT being (under) a .git dir must STILL exclude its media (codex/grok): dirnames
        # pruning only skips .git as a CHILD, so the per-file `.git in p.parts` guard is what covers a
        # .git root. tree/.git/obj.png exists; enumerating tree/.git directly must yield nothing.
        git_root_media = {p.name for p in vtlane._iter_media([tree / ".git"])}
        ck(git_root_media == set(),
           f"root under .git still excluded (obj.png not yielded): {sorted(git_root_media)}")

        # The .git exclusion is on the RESOLVED path, so a SYMLINK whose target is .git does not
        # leak repo-private media (codex/grok/agy): a lexical `.git in p.parts` saw no ".git" in the
        # symlink's spelling and yielded it. Canary RED on the lexical check (leaks obj.png).
        notgit = Path(d) / "notgit"; os.symlink(tree / ".git", notgit, target_is_directory=True)
        via_symlink = {p.name for p in vtlane._iter_media([notgit])}
        ck(via_symlink == set(),
           f"symlink-to-.git root: .git media still excluded via resolved path: {sorted(via_symlink)}")
        # Conversely a root SPELLED through `.git/..` must NOT false-exclude legit media outside .git
        # (the lexical check saw a spurious ".git" component and dropped everything). Canary RED there.
        via_dotdot = {p.name for p in vtlane._iter_media([tree / ".git" / ".." / "sub"])}
        ck(via_dotdot == {"Shot.jpg"},
           f"`.git/../sub` root: legit media NOT false-excluded by a lexical .git match: {sorted(via_dotdot)}")
        # A `.git` SYMLINK root pointing at a DIFFERENTLY-named dir still excludes its media (grok):
        # resolve() loses the ".git" (target not named .git), so the `..`-collapsed walk-path check is
        # what catches it. Canary RED on the resolved-only check (leaks secret.png).
        realobj = Path(d) / "realgit" / "objects"; realobj.mkdir(parents=True)
        (realobj / "secret.png").write_bytes(b"\x89PNGsecret")
        repo2 = Path(d) / "repo2"; repo2.mkdir()
        os.symlink(Path(d) / "realgit", repo2 / ".git", target_is_directory=True)
        via_gitlink = {p.name for p in vtlane._iter_media([repo2 / ".git"])}
        ck(via_gitlink == set(),
           f"symlink-.git root -> non-.git target: media excluded via normpath walk-path: {sorted(via_gitlink)}")

        # (a2) an UNREADABLE media file must NOT be silently skipped (that would DROP a malicious-but-
        # unreadable file -> false "clean", codex/grok). It RAISES OSError, which the top-level guard
        # maps to exit 70 (never 1=finding, never 0=clean). Canary RED on the fail-open skip variant
        # (which returned rc 0). Subprocess check below asserts the actual exit 70 via __main__.
        _seed(_sha(png), "undetected")
        _seed(_sha(svg), "undetected")
        _orig_sha = vtlane._sha256

        def _sha_denied(p, _o=_orig_sha, _deny=str(jpg)):
            if str(p) == _deny:
                raise OSError(13, "Permission denied")
            return _o(p)

        vtlane._sha256 = _sha_denied
        crashed = False
        try:
            rc_sk, _ = _run_main([str(tree), "--report-only"])
        except OSError:
            rc_sk, crashed = None, True
        finally:
            vtlane._sha256 = _orig_sha
        ck(crashed,
           f"unreadable media RAISES (propagates as an error, never a silent false-clean skip): "
           f"crashed={crashed} rc={rc_sk}")

        # (b,c,h) report-only tally: malicious -> exit 1 + FLAGGED; unknown not clean; state written
        _seed(_sha(png), "malicious")
        _seed(_sha(svg), "harmless")
        _seed(_sha(jpg), "unknown")
        rc, out = _run_main([str(tree), "--report-only"])
        ck(rc == 1, f"malicious verdict -> exit 1 (got {rc})")
        ck("FLAGGED" in out and "Logo.png" in out, "malicious image listed as FLAGGED")
        ck("UNKNOWN to VT" in out, "unknown image surfaced, not silently clean")
        st = _state()
        ck(st["total"] == 3 and st.get("pending_upload") == 1
           and any(f["verdict"] == "malicious" for f in st["flagged"]),
           f"state records total + to-upload + flagged: {st}")
        hostile = tree / "a\x1b[2J\nb.png"
        hostile.write_bytes(png.read_bytes())
        _, hostile_out = _run_main([str(tree), "--report-only"])
        hostile.unlink()
        ck(r"a\x1b[2J\nb.png" in hostile_out and "\x1b" not in hostile_out,
           "a flagged file name prints on one line without control bytes")

    # (e) upload phase: SUBMIT unknowns without waiting, ledger them (cache stays unknown)
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c2"; tree.mkdir()
        a = tree / "A.png"; a.write_bytes(b"\x89PNGaaa")
        b = tree / "B.jpg"; b.write_bytes(b"\xff\xd8\xffbbb")
        if _LEDGER.exists():
            _LEDGER.unlink()
        vtlane.subprocess.run = _stub(hash_verdict="unknown", upload_verdict=None)
        rc, out = _run_main([str(tree), "--upload-unknown"])
        led = _ledger()
        ck(rc == 0 and _sha(a) in led and _sha(b) in led
           and vtlane._cached_verdict(_sha(a)) == "unknown",
           f"--upload-unknown SUBMITS (no wait) + ledgers unknowns, cache still unknown (led={len(led)})")
        ck(_state().get("awaiting_analysis") == 2,
           f"state: both counted awaiting-analysis, not to-upload: {_state()}")

        # (f) collect phase: a later run re-fetches the ledgered shas; VT now returns a verdict,
        # so they resolve and the ledger clears
        vtlane.subprocess.run = _stub(refresh_verdict="undetected")
        rc, out = _run_main([str(tree), "--upload-unknown"])
        ck(rc == 0 and _ledger() == {}
           and vtlane._cached_verdict(_sha(a)) == "undetected"
           and vtlane._cached_verdict(_sha(b)) == "undetected",
           f"collect reaps submitted verdicts and clears the ledger (led={_ledger()})")

    # (g) collect retry cap: a submitted image VT keeps returning unknown for becomes a TOMBSTONE
    # after _MAX_TRIES -- it stays in the ledger (never re-submitted) but is no longer refreshed,
    # so it cannot loop (drop-then-resubmit).
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c3"; tree.mkdir()
        c = tree / "C.png"; c.write_bytes(b"\x89PNGccc")
        csha = _sha(c)
        if _LEDGER.exists():
            _LEDGER.unlink()
        vtlane._MAX_TRIES = 2
        vtlane.subprocess.run = _stub(hash_verdict="unknown", upload_verdict=None)
        _run_main([str(tree), "--upload-unknown"])            # submit C (tries 0)
        ck(csha in _ledger() and _ledger()[csha].get("tries", 0) == 0, "image submitted + ledgered")
        vtlane.subprocess.run = _stub(refresh_verdict="unknown")
        _run_main([str(tree), "--upload-unknown"])            # collect: tries 0 -> 1
        _run_main([str(tree), "--upload-unknown"])            # collect: tries 1 -> 2 == MAX (tombstone)
        tries_at_max = _ledger().get(csha, {}).get("tries")
        _run_main([str(tree), "--upload-unknown"])            # excluded from collect; NOT re-submitted
        tries_stable = _ledger().get(csha, {}).get("tries")
        ck(tries_at_max == 2 and tries_stable == 2,
           f"tombstoned after _MAX_TRIES -- stays in ledger, no further refresh/re-submit "
           f"(at_max={tries_at_max}, stable={tries_stable})")
        vtlane._MAX_TRIES = 6

    # (d) lookup chunking + daily-cap stop
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c4"; tree.mkdir()
        for n in ("a", "b", "c"):
            (tree / f"{n}.png").write_bytes(("\x89PNG" + n).encode())
        if _LEDGER.exists():
            _LEDGER.unlink()
        vtlane._BATCH = 2
        calls = {"n": 0}

        def counting(cmd, check=False, **kw):
            calls["n"] += 1
            for raw in cmd[3:]:
                _seed(_sha(Path(raw)), "undetected")
            return _R(0)
        vtlane.subprocess.run = counting
        rc, _ = _run_main([str(tree)])
        ck(calls["n"] == 2 and rc == 0,
           f"lookup splits the argv into _BATCH-sized calls (calls={calls['n']})")
        for n in ("a", "b", "c"):
            os.remove(Path(_CACHE) / f"{_sha(tree / f'{n}.png')}.json")
        calls["n"] = 0
        vtlane.subprocess.run = lambda cmd, check=False, **kw: (
            calls.update(n=calls["n"] + 1) or _R(1))
        _run_main([str(tree)])
        ck(calls["n"] == 1,
           f"lookup stops at the daily-cap exit -- one batch then break (calls={calls['n']})")
        vtlane._BATCH = 500

    # (i) a capped collect must NOT bump tries for shas it never re-queried (ai-review): if the
    # daily cap stops the refresh partway, the un-queried remainder keeps its tries (else images
    # VT was never asked about would be tombstoned/abandoned after MAX capped runs).
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c5"; tree.mkdir()
        x = tree / "X.png"; x.write_bytes(b"\x89PNGxxx")
        y = tree / "Y.png"; y.write_bytes(b"\xff\xd8\xffyyy")
        if _LEDGER.exists():
            _LEDGER.unlink()
        vtlane._BATCH = 1
        vtlane.subprocess.run = _stub(hash_verdict="unknown", upload_verdict=None)
        _run_main([str(tree), "--upload-unknown"])            # submit both (tries 0)
        led0 = _ledger()
        ck(led0.get(_sha(x), {}).get("tries") == 0 and led0.get(_sha(y), {}).get("tries") == 0,
           "both submitted with tries 0")
        # collect's refresh immediately hits the daily cap (rc 1) -> queried 0 -> no tries bump
        vtlane.subprocess.run = _stub(refresh_verdict="unknown", rc=1)
        _run_main([str(tree), "--upload-unknown"])
        led1 = _ledger()
        ck(led1.get(_sha(x), {}).get("tries") == 0 and led1.get(_sha(y), {}).get("tries") == 0,
           f"capped collect leaves un-queried tries untouched (x={led1.get(_sha(x))}, y={led1.get(_sha(y))})")
        vtlane._BATCH = 500

    # (j) daily headroom: the lane must leave _HEADROOM of the daily quota UNUSED for other sessions.
    # It reads vtai's live counter (pinned to a temp file here) and caps each phase to what stays
    # above the headroom line.
    qfile = Path(os.environ["VT_SCAN_QUOTA_FILE"])
    _, rate = vtlane._quota_limits()
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c6"; tree.mkdir()
        for n in ("p", "q", "r"):
            (tree / f"{n}.png").write_bytes(("\x89PNG" + n).encode())
        if _LEDGER.exists():
            _LEDGER.unlink()

        def _count_paths(store):
            def fake(cmd, check=False, input=None, text=None, **kw):
                store["n"] += len(cmd[3:])          # hash <paths>: paths start at argv[3]
                for raw in cmd[3:]:
                    _seed(_sha(Path(raw)), "undetected")
                return _R(0)
            return fake

        # Counter at the cap -> 0 budget -> the lane makes NO VT queries at all.
        qfile.write_text(json.dumps({"date": vtlane._today(), "count": rate}), encoding="utf-8")
        at_cap = {"n": 0}
        vtlane.subprocess.run = _count_paths(at_cap)
        rc, _ = _run_main([str(tree)])
        ck(at_cap["n"] == 0 and rc == 0,
           f"quota at cap -> lane makes NO VT queries, full headroom preserved (paths={at_cap['n']})")

        # Two slots above the headroom line -> at most two images queried, the rest deferred.
        for n in ("p", "q", "r"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(Path(_CACHE) / f"{_sha(tree / f'{n}.png')}.json")
        qfile.write_text(json.dumps({"date": vtlane._today(),
                                     "count": rate - vtlane._HEADROOM - 2}), encoding="utf-8")
        some = {"n": 0}
        vtlane.subprocess.run = _count_paths(some)
        _run_main([str(tree)])
        ck(some["n"] == 2,
           f"budget caps queried images to rate-headroom-used, leaving {vtlane._HEADROOM} "
           f"for others (queried={some['n']})")
    qfile.unlink()                                  # restore full budget for later cases

    # (k) corrupt / hostile counter files must fail SAFE, never crash and never inflate the budget
    # (ai-review findings): a negative/garbage count clamps to 0 used; a present-but-unparseable
    # counter yields the whole quota (budget 0, no queries) instead of spending the reserved tail.
    today = vtlane._today()
    ck(vtlane._used_today() == 0 and vtlane._budget_remaining() == rate - vtlane._HEADROOM,
       "missing counter -> 0 used, full headroom budget")
    qfile.write_text(json.dumps({"date": today, "count": -10000}), encoding="utf-8")
    ck(vtlane._used_today() == 0 and vtlane._budget_remaining() == rate - vtlane._HEADROOM,
       f"negative count clamps to 0 used, budget not inflated (budget={vtlane._budget_remaining()})")
    for bad in ("null", "[1,2]", '{"date": "%s", "count": null}' % today,
                '{"date": "%s", "count": "nope"}' % today, '{"date": "%s", "count":' % today,
                '{"date": "%s", "count": 1e999}' % today,     # json.loads -> inf -> int() overflows
                '{"date": "%s", "count": NaN}' % today,       # json.loads -> nan -> int() ValueError
                '{"date": "%s", "count": -Infinity}' % today):
        qfile.write_text(bad, encoding="utf-8")
        ck(vtlane._used_today() is None and vtlane._budget_remaining() == 0,
           f"corrupt counter fails closed (no crash, budget 0): {bad!r}")
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c7"; tree.mkdir()
        (tree / "z.png").write_bytes(b"\x89PNGzzz")
        if _LEDGER.exists():
            _LEDGER.unlink()
        qfile.write_text("null", encoding="utf-8")   # corrupt -> fail closed
        crash = {"n": 0}
        vtlane.subprocess.run = lambda cmd, check=False, input=None, text=None, **kw: (
            crash.update(n=crash["n"] + len(cmd[3:])) or _R(0))
        rc, _ = _run_main([str(tree)])
        ck(rc == 0 and crash["n"] == 0,
           f"corrupt counter -> lane runs cleanly and makes NO queries (paths={crash['n']})")
    qfile.unlink()

    # (l) pinning ONLY the rate env must not orphan the quota-file path to None (ai-review finding).
    _saved_file = os.environ.pop("VT_SCAN_QUOTA_FILE", None)
    os.environ["VT_SCAN_RATE_PER_DAY"] = "500"
    vtlane._LIMITS = None
    _qf, _rt = vtlane._quota_limits()
    ck(_qf is not None and _rt == 500,
       f"rate-only env still resolves a quota-file path, not None (qf={_qf})")
    os.environ.pop("VT_SCAN_RATE_PER_DAY", None)
    if _saved_file is not None:
        os.environ["VT_SCAN_QUOTA_FILE"] = _saved_file
    vtlane._LIMITS = None                            # re-resolve to the test's pinned file next call

    # (n) a MALFORMED ledger entry (value not a dict) must NOT crash the collect phase -- the bad
    # entry is dropped at load (fail-safe, like the corrupt-counter case), the run completes clean.
    # Canary: on the pre-fix code _collect_phase does `ledger[sha].get(...)` and raises AttributeError.
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c8"; tree.mkdir()
        m = tree / "m.png"; m.write_bytes(b"\x89PNGmmm")
        _LEDGER.parent.mkdir(parents=True, exist_ok=True)
        _LEDGER.write_text(json.dumps({_sha(m): 5, "stale": "x"}), encoding="utf-8")   # int + str values
        vtlane.subprocess.run = _stub(hash_verdict="undetected")
        rc, _ = _run_main([str(tree)])
        ck(rc == 0, f"malformed ledger entry dropped, run does not crash (got rc {rc})")

    # (o) --report-only with a ledgered sha whose verdict RESOLVED out-of-band must not produce a
    # NEGATIVE pending_upload / "to upload" count. Canary: pre-fix awaiting counts every ledgered
    # sha, so pending_upload = unknown(0) - awaiting(1) = -1 and awaiting_analysis = 1.
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c9"; tree.mkdir()
        u = tree / "u.png"; u.write_bytes(b"\x89PNGuuu")
        usha = _sha(u)
        _LEDGER.write_text(json.dumps({usha: {"submitted": "x", "tries": 0}}), encoding="utf-8")
        _seed(usha, "undetected")                      # resolved out-of-band while still ledgered
        rc, _ = _run_main([str(tree), "--report-only"])
        st = _state()
        ck(rc == 0 and st.get("pending_upload", 0) >= 0 and st.get("awaiting_analysis") == 0,
           f"resolved-but-ledgered sha under --report-only: no negative count (state={st})")

    # (p) exit-code hygiene via the REAL __main__ guard (subprocess, not _run_main which calls main()
    # directly). 1 is reserved for a finding, so neither a crash nor a config error may exit 1 and
    # read as malware. A bad int env is parsed at MODULE load (before the guard) -> usage exit 2; an
    # unreadable media file -> internal exit 70.
    def _run_tool(argv, extra_env=None):
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        return _REAL_SUBPROCESS_RUN([sys.executable, _TOOL, *argv],
                                    capture_output=True, text=True, env=env)
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c10"; tree.mkdir()
        bad_png = tree / "bad.png"; bad_png.write_bytes(b"\x89PNGbad")
        r = _run_tool([str(tree), "--report-only"], {"VT_SCAN_BATCH": "not-an-int"})
        ck(r.returncode == 2,
           f"malformed VT_SCAN_BATCH -> usage exit 2, not a ValueError exit 1 (got {r.returncode})")
        os.chmod(bad_png, 0o000)
        r = _run_tool([str(tree), "--report-only"])
        if os.geteuid() != 0:
            ck(r.returncode == 70,
               f"unreadable media -> internal exit 70 via __main__ guard, never 1 (got {r.returncode})")
        else:                                        # root bypasses DAC: the 000 file reads fine
            ck(r.returncode == 0,                    # no seeded verdict -> pending -> not a finding
               f"root reads the 000 file; non-malware fixture completes clean, exit 0 (got {r.returncode})")
        os.chmod(bad_png, 0o600)                      # owner-readable is all cleanup needs (CodeQL)

    # (p2) an unlistable DIRECTORY must also fail closed to exit 70, never a silent false-clean.
    # os.walk's default onerror would swallow the scandir error, skip the dir, and (with the media
    # only inside it) report exit 2 "no media" -- dropping those files unseen. _walk_onerror re-raises
    # so an unreadable dir crashes into the same exit-70 path as an unreadable file.
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d) / "c10b"; tree.mkdir()
        sub = tree / "locked"; sub.mkdir()
        (sub / "hidden.png").write_bytes(b"\x89PNGok")
        os.chmod(sub, 0o000)
        try:
            r = _run_tool([str(tree), "--report-only"])
            if os.geteuid() != 0:
                ck(r.returncode == 70,
                   f"unlistable dir -> internal exit 70 (fail-closed), not a silent skip (got {r.returncode})")
            else:                                     # root bypasses DAC: the 000 dir lists fine
                ck(r.returncode == 0,                 # no seeded verdict -> pending -> not a finding
                   f"root lists the 000 dir; non-malware fixture completes clean, exit 0 (got {r.returncode})")
        finally:
            os.chmod(sub, 0o700)                       # restore so TemporaryDirectory cleanup works

    # (setup errors)
    with tempfile.TemporaryDirectory() as d:
        empty = Path(d) / "empty"; empty.mkdir()
        rc, _ = _run_main([str(empty), "--report-only"])
        ck(rc == 2, f"a tree with no media -> exit 2 (got {rc})")
    rc, _ = _run_main(["/nonexistent/xyz", "--report-only"])
    ck(rc == 2, f"no existing tree -> exit 2 (got {rc})")

    # (m) no trees given at all (no args, no VT_SCAN_TREES) -> usage error exit 2.
    _saved_trees = os.environ.pop("VT_SCAN_TREES", None)
    rc, _ = _run_main(["--report-only"])
    ck(rc == 2, f"no trees given -> usage exit 2 (got {rc})")
    if _saved_trees is not None:
        os.environ["VT_SCAN_TREES"] = _saved_trees

    print(f"\ntest_vt_scan_images: {stats['pass']} pass, {stats['fail']} fail")
    return 1 if stats["fail"] else 0


if __name__ == "__main__":
    sys.exit(run())
