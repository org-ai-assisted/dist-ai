## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Secret-scan of the BUILT site tree: flag an accidentally-published API key, token, private
key, or credential in the emitted HTML/CSS/JS.

The one security category with ZERO N/A for a static site: the bytes are public, so a secret
in them is an irreversible leak. Delegates detection to `gitleaks` (regex + entropy, offline,
read-only) over the built tree -- the industry baseline -- and gates on a per-site accepted
baseline so a reviewed false positive does not re-fail (like the extlinks lane).

gitleaks output is REDACTED (`--redact`), so the secret value never reaches a log / CI output /
this gate's stderr -- only the rule id + file:line locate it for a human to rotate + remove.

gitleaks is a hard dependency of this package (debian/control Depends): it is ASSUMED present
and called directly. Its absence -- or any condition where it could not produce a trustworthy
result (no report, bad JSON, error exit, FTL log) -- is an ENVIRONMENT/INSTALL BUG: the scan
did NOT run, so main() exits a DISTINCT env-unmet code (ENV_UNMET_EXIT, 78), NEVER 0 and NEVER
the exit-1 of a real secret finding. The wrapper maps that distinct code to a BROKEN INSTALL
(suppress suite-complete), so a secret-scan that silently did not run can never read as green --
exactly the false green this gate exists to prevent. Pure JSON parsing + baseline; only
`_run_gitleaks` shells out.
"""
from __future__ import annotations

import json
import os
import subprocess  # nosec B404 -- invokes the fixed gitleaks binary, no shell, no user input in argv
import sys
import tempfile
from pathlib import Path
from typing import List, Optional, Set, Tuple

from dist_ai.printable import printable

# gitleaks finding fields we keep (RuleID + location); Secret/Match are intentionally dropped --
# never echo a secret value, even redacted upstream. (gitleaks' own Fingerprint is intentionally
# NOT kept: it embeds the ABSOLUTE source path, so it is not a checkout-stable baseline key.)
_KEEP = ("RuleID", "File", "StartLine")
# A config/ignore file shipped IN the scanned tree -- gitleaks auto-loads a source .gitleaks.toml
# when no trusted --config is given, so the scanned content could weaken its own scan.
_FORBIDDEN_IN_TREE = (".gitleaks.toml", ".gitleaksignore")

# gitleaks absent, or unrunnable (no report, bad JSON, error exit, FTL, nonzero-but-empty): the
# scan did NOT run. main() returns THIS distinct code -- not 0, not the exit-1 of a real finding
# -- so the wrapper treats it as a BROKEN INSTALL and suppresses suite-complete. 78 == the
# suite-exit.bash env-unmet value; a runtime capability (the scanner) is simply absent here.
ENV_UNMET_EXIT = 78


class GitleaksUnavailable(RuntimeError):
    """gitleaks could not produce a trustworthy result (binary absent is a separate
    FileNotFoundError routed to main()'s install hint; this covers: un-launchable binary
    (a directory / non-executable / other OSError at launch), no report written, non-JSON
    report, error exit code, an FTL log line, or a nonzero exit with an empty report). The
    scan did NOT run -- an environment/install bug, NEVER a clean result and NEVER a secret
    finding. Distinct from
    a plain RuntimeError (an adversarial tree shipping its own gitleaks config), which is a
    real content FAILURE of the published tree."""


def _run_gitleaks(root: str) -> List[dict]:
    """Run gitleaks over `root` (no git, read-only, redacted) and return its JSON findings.

    gitleaks is a hard dependency, so it is called directly (no has-X preflight). A missing
    binary surfaces as FileNotFoundError and any scan ERROR as RuntimeError; main() turns either
    into a loud exit-1 FAILURE, never a skip. A scan error must NEVER read as 'clean'."""
    # Refuse a tree that carries its own gitleaks config: it could disable rules and produce a
    # false clean. A published site tree has no business shipping one.
    for cfg in _FORBIDDEN_IN_TREE:
        if os.path.exists(os.path.join(root, cfg)):
            raise RuntimeError("scanned tree ships %s, which could weaken the scan -- remove it"
                               % cfg)
    with tempfile.TemporaryDirectory() as tmp:
        report = os.path.join(tmp, "gitleaks.json")
        # Debian gitleaks 8.16 -> `detect --no-git --source`; --redact keeps secret values out of
        # the report; --exit-code 1 is gitleaks' leaks-found code (0 = clean) so we can tell a
        # real scan error (any other outcome) from a clean run and never read an error as clean.
        try:
            proc = subprocess.run(  # nosec B603 -- fixed argv, no shell=True, paths are ours
                ["gitleaks", "detect", "--no-git", "--source", root,
                 "--report-format", "json", "--report-path", report,
                 "--redact", "--no-banner", "--exit-code", "1"],
                capture_output=True, text=True)
        except FileNotFoundError:
            # Binary ABSENT: propagate to main()'s dedicated handler, which prints the
            # required-dependency install hint and returns the distinct env-unmet code.
            raise
        except OSError as exc:
            # gitleaks is on PATH but could NOT be launched -- a directory, a
            # non-executable file, ETXTBSY, ... (PermissionError and the other OSError
            # subclasses). The scan did NOT run: the SAME env/install-bug class as
            # absence, so raise GitleaksUnavailable (never an uncaught exit-1 the wrapper
            # would misread as a real secret finding and keep suite-complete).
            raise GitleaksUnavailable("gitleaks could not be launched: %s" % exc)
        try:
            with open(report, encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            raise GitleaksUnavailable("gitleaks wrote no report (rc=%d): %s"
                                      % (proc.returncode, (proc.stderr or "")[-300:]))
        except json.JSONDecodeError as exc:
            raise GitleaksUnavailable("gitleaks report is not valid JSON: %s" % exc)
    findings = data if isinstance(data, list) else []
    stderr = proc.stderr or ""
    # rc 0 = clean, rc 1 = leaks found. Anything else, a fatal (FTL) log, or rc 1 with an EMPTY
    # report (exited nonzero yet found nothing -- a scan error, e.g. an unreadable file) is an
    # ERROR -> fail loud, never the false-clean this gate exists to prevent.
    if proc.returncode not in (0, 1) or "FTL" in stderr:
        raise GitleaksUnavailable("gitleaks errored (rc=%d): %s" % (proc.returncode, stderr[-300:]))
    if proc.returncode == 1 and not findings:
        raise GitleaksUnavailable("gitleaks exit 1 with an empty report (scan error): %s"
                                  % stderr[-300:])
    return findings


def finding_key(finding: dict) -> str:
    """Checkout-INDEPENDENT baseline key `<File>:<RuleID>:<StartLine>`, where File is already
    ROOT-RELATIVE (set by scan_root). Deliberately NOT gitleaks' own Fingerprint, which embeds
    the ABSOLUTE source path and so never matches a committed baseline on a different checkout."""
    return "%s:%s:%s" % (finding.get("File", ""), finding.get("RuleID", ""),
                         finding.get("StartLine", ""))


def scan_root(root: str, baseline: Set[str]) -> Tuple[List[dict], Set[str]]:
    """(new_findings, all_keys): new_findings are those whose key is NOT in `baseline` (the gate
    failures); all_keys is every finding's key (for re-seeding a baseline).

    A key is <root-relative file>:<rule>:<line> -- checkout-independent AND value-free (the secret
    is redacted and must never be stored). A baseline thus excuses a LOCATION: re-review a
    baselined location whenever its content changes, since a different secret at the same
    file:line would be excused (the inherent limit of a redacted baseline)."""
    findings = _run_gitleaks(root)
    new: List[dict] = []
    all_keys: Set[str] = set()
    for f in findings:
        rel = os.path.relpath(f.get("File", root), root) if f.get("File") else ""
        trimmed = {k: f.get(k) for k in _KEEP}
        trimmed["File"] = rel
        key = finding_key(trimmed)      # relative -> checkout-independent
        all_keys.add(key)
        if key not in baseline:
            trimmed["_key"] = key
            new.append(trimmed)
    return new, all_keys


def parse_baseline(path: Path) -> Set[str]:
    out: Set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            out.add(line)
    return out


def format_baseline(keys: Set[str], site: Optional[str] = None) -> str:
    who = (" for %s" % site) if site else ""
    header = [
        "# Secret-scan: accepted finding keys%s, one per line: <relative file>:<rule>:<line>." % who,
        "# A key listed here is tolerated (reviewed false positive / documentation example). It",
        "# excuses a LOCATION, not a value -- re-review if the content at that file:line changes.",
        "# The gate flags only a NEWLY-found secret. Prune when the cause is removed.",
    ]
    return "\n".join(header + sorted(keys)) + "\n"


def _baseline_path(baseline_dir: Path, root: str) -> Path:
    from dist_ai.webcheck import cli
    return baseline_dir / ("secrets-baseline-%s.txt" % cli.site_name(root))


def main(argv: List[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Secret-scan the built site tree (gitleaks).")
    ap.add_argument("--baseline-dir", required=True,
                    help="dir holding secrets-baseline-<site>.txt")
    ap.add_argument("--write-baseline", action="store_true",
                    help="record the current findings as the accepted baseline instead of gating")
    ap.add_argument("roots", nargs="+")
    args = ap.parse_args(argv)
    from dist_ai.webcheck import cli
    # A named root that does not resolve FAILS loud (not a silent drop / skip). nargs="+"
    # guarantees at least one named root, so there is no genuinely-empty case to skip.
    roots = cli.require_existing_dirs(args.roots, "secrets")
    cli.require_distinct_site_names(roots, "secrets")
    baseline_dir = Path(args.baseline_dir)
    overall = 0
    env_unmet = 0
    for root in roots:
        bpath = _baseline_path(baseline_dir, root)
        baseline = parse_baseline(bpath) if bpath.is_file() else set()
        try:
            new, all_keys = scan_root(root, set() if args.write_baseline else baseline)
        except FileNotFoundError:
            # gitleaks is a Depends; its absence is an ENVIRONMENT/INSTALL BUG -- the scan did
            # NOT run, so exit the DISTINCT env-unmet code (not the exit-1 of a real finding).
            # The wrapper maps it to a broken install and suppresses suite-complete.
            print("secrets: FATAL: gitleaks not found -- it is a required dependency "
                  "(dist-ai Depends); install it, do not skip the scan", file=sys.stderr)
            return ENV_UNMET_EXIT
        except GitleaksUnavailable as exc:
            # gitleaks ran but produced no trustworthy result: the scan did NOT execute, an
            # env/install bug -- the SAME distinct code, never a clean pass nor a secret finding.
            print("secrets: FATAL %s: gitleaks could not run (scan did NOT execute): %s"
                  % (cli.site_name(root), printable(exc)), file=sys.stderr)
            env_unmet = 1
            continue
        except RuntimeError as exc:
            # A real content FAILURE of the published tree (e.g. it ships its own gitleaks
            # config to weaken the scan): a genuine finding-class failure, exit 1.
            print("secrets: FAIL %s: gitleaks error: %s" % (cli.site_name(root), printable(exc)),
                  file=sys.stderr)
            overall = 1
            continue
        name = cli.site_name(root)
        if args.write_baseline:
            baseline_dir.mkdir(parents=True, exist_ok=True)
            bpath.write_text(format_baseline(all_keys, site=name), encoding="utf-8")
            print("secrets: seeded %d accepted finding(s) -> %s" % (len(all_keys), bpath),
                  file=sys.stderr)
            continue
        if new:
            for f in new:
                print("%s: SECRET %s in %s:%s -- rotate + remove (value redacted)"
                      % (name, printable(f.get("RuleID")), printable(f.get("File")), f.get("StartLine")))
            print("%s: FAIL -- %d newly-detected secret(s)" % (name, len(new)))
            overall = 1
        else:
            print("%s: ok -- no newly-detected secrets" % name)
    # A broken/unrunnable scan dominates: return the distinct env-unmet code so the wrapper
    # suppresses suite-complete even if another root also had a real finding (overall was set,
    # the SECRET lines were already printed -- nothing is masked, the result is just not green).
    if env_unmet:
        return ENV_UNMET_EXIT
    return overall


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
