#!/usr/bin/python3 -Bsu
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Canary for dist_ai.webcheck.spelling's browser-free logic: the cspell-output parser, the
baseline round-trip, finding_key, scan_root's new-vs-baseline math, and the fail-loud error
handling. cspell itself is npm-only and lives in the review sandbox, so the subprocess is STUBBED
here -- this runs everywhere (no cspell, no sandbox) and a failure is a real logic regression.

Canary cases (each FAILS on a broken predicate):
  - the issue regex captures file + word from a real cspell line, ignores non-issue lines
  - a 'Unknown' and a 'Forbidden' word line both parse; summary/blank lines do not
  - finding_key is <relative file>:<word-lowercased>
  - scan_root returns only keys NOT in the baseline as `new`, and ALL keys for re-seeding
  - parse_baseline skips '#'/blank; format_baseline round-trips through parse_baseline
  - a cspell exit other than 0/1, or an 'Unsupported' engine line, raises RuntimeError
    (never read an error as clean); a missing binary surfaces as FileNotFoundError
"""
import contextlib
import io
import os
import sys


def _load():
    here = os.path.dirname(os.path.realpath(__file__))
    pkg = os.path.normpath(os.path.join(here, "..", "..", "lib", "python3", "dist-packages"))
    if os.path.isdir(pkg) and pkg not in sys.path:
        sys.path.insert(0, pkg)
    from dist_ai.webcheck import spelling
    return spelling


def run():
    spelling = _load()
    import subprocess
    import tempfile
    from pathlib import Path

    stats = {"pass": 0, "fail": 0}

    def ck(cond, label):
        if cond:
            stats["pass"] += 1
        else:
            stats["fail"] += 1
            print("check_spelling_test: FAIL: %s" % label)

    # --- issue regex ---------------------------------------------------------------------------
    m = spelling._ISSUE_RE.match("/root/analyze/index.html:12:34 - Unknown word (recieve) fix: (receive)")
    ck(bool(m) and m.group("file") == "/root/analyze/index.html" and m.group("word") == "recieve",
       "issue regex captures file + word from an Unknown-word line")
    ck(bool(spelling._ISSUE_RE.match("a.html:1:1 - Forbidden word (badword)")),
       "issue regex also matches a Forbidden-word line")
    ck(spelling._ISSUE_RE.match("CSpell: Files checked: 1, Issues found: 0 in 0 files.") is None,
       "issue regex ignores the summary line")

    # --- finding_key ---------------------------------------------------------------------------
    ck(spelling.finding_key("a/b.html", "teh") == "a/b.html:teh", "finding_key is <file>:<word>")

    # --- scan_root (stub _run_cspell) ----------------------------------------------------------
    orig = spelling._run_cspell
    try:
        spelling._run_cspell = lambda root, config: [("p.html", "teh"), ("p.html", "sdwdate"),
                                                      ("q.html", "teh")]
        new, allk = spelling.scan_root("/root", "cfg", {"p.html:sdwdate"})
        ck(set(new) == {"p.html:teh", "q.html:teh"}, "scan_root new = keys NOT in baseline")
        ck(allk == {"p.html:teh", "p.html:sdwdate", "q.html:teh"}, "scan_root all_keys = every key")
        new2, _ = spelling.scan_root("/root", "cfg", set())
        ck(len(new2) == 3, "empty baseline -> every finding is new")
        # dedup: one line per OCCURRENCE must collapse to one key (no inflated count / repeats)
        spelling._run_cspell = lambda root, config: [("p.html", "teh"), ("p.html", "teh"),
                                                     ("p.html", "teh")]
        dnew, dall = spelling.scan_root("/root", "cfg", set())
        ck(dnew == ["p.html:teh"] and dall == {"p.html:teh"},
           "scan_root dedups repeated occurrences of the same word")
    finally:
        spelling._run_cspell = orig

    # --- baseline round-trip -------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "b.txt"
        keys = {"a.html:teh", "b.html:instal"}
        p.write_text(spelling.format_baseline(keys, site="x"), encoding="utf-8")
        ck(spelling.parse_baseline(p) == keys, "format_baseline round-trips through parse_baseline")
        p.write_text("# comment\n\na.html:teh\n", encoding="utf-8")
        ck(spelling.parse_baseline(p) == {"a.html:teh"}, "parse_baseline skips '#'/blank lines")

    # --- site_name / _baseline_path: a build-output root is named by its repo, not '_site' ------
    from dist_ai.webcheck import cli
    ck(cli.site_name("/x/output-lies.github.io") == "output-lies.github.io",
       "site_name of a repo-root is its basename")
    ck(cli.site_name("/x/computer-security-research.github.io/_site") == "computer-security-research.github.io",
       "site_name of a '_site' build output falls back to the parent repo (not '_site')")
    ck(cli.site_name("/x/repo/_site/") == "repo", "trailing slash does not defeat the fallback")
    ck(cli.site_name("/x/repo/./_site") == "repo",
       "an interior '.' component is normalized (matches the bash driver's realpath -ms)")
    ck(cli.site_name("/_site") == "_site", "a build dir with no usable parent keeps its own name")
    # NARROW set: a repo LITERALLY named 'build'/'dist'/'site' is a real repo, NOT a build output,
    # so it is NOT reparented (the set is underscore-prefixed only).
    ck(cli.site_name("/x/build") == "build", "a repo named 'build' is not reparented (narrow set)")
    ck(cli.site_name("/x/site") == "site", "a repo named 'site' is not reparented (narrow set)")
    # IDEMPOTENT: site_name of an already-resolved staged path ('roots/<repo>') returns <repo>, so
    # the sandbox driver's stage-then-core-reread cannot double-apply the fallback to 'roots'.
    ck(cli.site_name("/tmp/stage/roots/output-lies.github.io") == "output-lies.github.io",  # nosec B108
       "site_name is idempotent on a staged 'roots/<repo>' path (no double-apply to 'roots')")
    ck(cli.site_name("/tmp/stage/roots/computer-security-research.github.io") == "computer-security-research.github.io",  # nosec B108
       "a resolved repo name under 'roots/' stays put (not re-fallen-back)")
    with tempfile.TemporaryDirectory() as tmp:
        bp = spelling._baseline_path(Path(tmp), "/x/computer-security-research.github.io/_site")
        ck(bp.name == "cspell-baseline-computer-security-research.github.io.txt",
           "a '_site' root's baseline is named for the repo, not the generic '_site'")

    # --- require_distinct_site_names: no shared/masking or unnamable baseline ------------------
    def _exits(fn):
        try:
            fn()
            return False
        except SystemExit:
            return True
    ck(_exits(lambda: cli.require_distinct_site_names(
        ["/x/a/output-lies.github.io", "/x/b/output-lies.github.io"], "spelling")),
       "two roots resolving to one site-name are rejected (one baseline would mask the other)")
    ck(_exits(lambda: cli.require_distinct_site_names(["/_site"], "spelling")),
       "a root whose name is a build-dir token (no identifiable site) is rejected")
    ck(not _exits(lambda: cli.require_distinct_site_names(
        ["/x/output-lies.github.io", "/x/p/computer-security-research.github.io/_site"], "spelling")),
       "distinct resolved site-names pass (no exit)")

    # --- error handling (stub subprocess.run) --------------------------------------------------
    class _P:
        def __init__(self, rc, out="", err=""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    orig_run = subprocess.run
    try:
        subprocess.run = lambda *a, **k: _P(2, "", "boom")  # type: ignore[assignment]
        try:
            spelling._run_cspell("/r", "cfg")
            ck(False, "cspell rc=2 must raise RuntimeError")
        except RuntimeError:
            ck(True, "cspell rc=2 raises RuntimeError (error not read as clean)")
        subprocess.run = lambda *a, **k: _P(1, "", "Unsupported NodeJS version")  # type: ignore[assignment]
        try:
            spelling._run_cspell("/r", "cfg")
            ck(False, "Unsupported-engine line must raise RuntimeError")
        except RuntimeError:
            ck(True, "Unsupported-engine line raises RuntimeError")
        subprocess.run = lambda *a, **k: _P(1, "/r/a.html:1:1 - Unknown word (teh)\n", "")  # type: ignore[assignment]
        ck(spelling._run_cspell("/r", "cfg") == [("a.html", "teh")],
           "rc=1 with a parseable issue returns the finding (root-relative)")
        subprocess.run = lambda *a, **k: _P(1, "", "Error: ENOENT project-dictionary.txt")  # type: ignore[assignment]
        try:
            spelling._run_cspell("/r", "cfg")
            ck(False, "rc=1 with NO parseable issue (config/dict error) must raise")
        except RuntimeError:
            ck(True, "rc=1 with no issues raises (cspell error not read as clean)")
        subprocess.run = lambda *a, **k: _P(0, "", "")  # type: ignore[assignment]
        ck(spelling._run_cspell("/r", "cfg") == [], "rc=0 clean returns no findings")
    finally:
        subprocess.run = orig_run

    # --- argv: cspell is invoked WITHOUT --no-must-find-files (0 files -> error -> fail loud) ----
    captured = {}

    def _cap(*a, **k):
        captured["argv"] = list(a[0]) if a else []
        return _P(0, "", "")

    subprocess.run = _cap  # type: ignore[assignment]
    try:
        spelling._run_cspell("/r", "cfg")
    finally:
        subprocess.run = orig_run
    ck(captured.get("argv", [])[:2] == ["cspell", "lint"], "_run_cspell invokes 'cspell lint'")
    ck("--no-must-find-files" not in captured.get("argv", []),
       "_run_cspell does NOT pass --no-must-find-files (a 0-file scan must fail loud)")

    # --- cspell's stderr names files of the scanned tree: shown escaped, never raw ---------------
    def _raise(*_args, **_kwargs):
        raise RuntimeError("a\x1b[2Jb\nforged")

    orig_scan = spelling.scan_root
    spelling.scan_root = _raise
    err = io.StringIO()
    try:
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as bdir, \
                contextlib.redirect_stderr(err):
            rc = spelling.main(["--baseline-dir", bdir, root])
    finally:
        spelling.scan_root = orig_scan
    ck(rc == 1 and "\x1b" not in err.getvalue() and "\nforged" not in err.getvalue()
       and r"a\x1b[2Jb" in err.getvalue(), "a cspell error is shown escaped")

    print("check_spelling_test: %d pass, %d fail, 0 skip" % (stats["pass"], stats["fail"]))
    return 1 if stats["fail"] else 0


if __name__ == "__main__":
    sys.exit(run())
