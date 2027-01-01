#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Assertion checker for root_lpe_audit_test.sh.

Standalone (reads the report JSON named on argv, NOT stdin) and eval-free.
Asserts: every planted vuln is found at its expected rule + minimum severity;
each SAFE counterpart is clean (no finding); the reachability engine resolved
the cross-submodule, root-guarded and '#pkg'-suffix cases; and coverage is
non-trivial (a zero-coverage run is not a silent green). Prints 'N pass, N fail'.
"""

import json
import sys

SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH")

## (path substring, rule, minimum severity) that MUST appear.
EXPECTED = [
    ("vuln-boot", "home-recursive-write", "HIGH"),
    ("vuln-guarded", "home-recursive-write", "HIGH"),      ## find -delete
    ("vuln-guarded", "symlink-follow", "HIGH"),            ## cp -L
    ("vuln-guarded", "world-writable-perms", "MEDIUM"),    ## chmod 777
    ("vuln-guarded", "tmp-race", "MEDIUM"),                ## > /dev/shm/...
    ("vuln-guarded", "path-hijack", "MEDIUM"),             ## PATH=.:...
    ("vuln-guarded", "untrusted-source-eval", "HIGH"),     ## . "$home/..."
    ("postinst", "home-recursive-write", "HIGH"),          ## chown -R $SUDO_USER
    ("postinst", "trust-sudo-user", "HIGH"),               ## $SUDO_USER unvalidated
    ("vuln-wrappers", "home-recursive-write", "MEDIUM"),   ## command-peel + --target-directory + declare
    ("vuln-wrappers", "world-writable-perms", "MEDIUM"),   ## chmod --recursive 777
    ("vuln-round2", "home-recursive-write", "HIGH"),       ## find -L ... -delete
    ("vuln-round2", "symlink-follow", "HIGH"),             ## dd of= home
    ("vuln-round2", "world-writable-perms", "MEDIUM"),     ## chmod a=w
    ("vuln-env-single", "home-recursive-write", "MEDIUM"), ## env -- VAR=val chown
    ("vuln-env-multi", "home-recursive-write", "MEDIUM"),  ## env -- A=1 B=2 chown (loop)
    ("vuln-env-nonid", "home-recursive-write", "MEDIUM"),  ## env -- X-Y=1 chown (non-identifier name)
    ("vuln-env-expand", "home-recursive-write", "MEDIUM"), ## env -- "PATH=$PATH" chown (raw '=' test)
    ("vuln-env-dash", "home-recursive-write", "MEDIUM"),   ## env -- - PATH=.. chown (lone '-')
    ("vuln-dashdash-mktemp", "root-write-user-path", "LOW"), ## mv -- dest: a write, but LOW (no follow)
    ("vuln-mktemp-tainted-suffix", "symlink-follow", "HIGH"), ## mktemp dir + tainted ../-escape suffix
    ("vuln-refusal-elsewhere", "home-recursive-write", "HIGH"),  ## refusal text outside root_check body
    ("vuln-mixed-body", "home-recursive-write", "HIGH"),         ## refusal text inside a real root_check
    ("vuln-text-cross-clause", "home-recursive-write", "HIGH"),  ## 'do not run ...' spanning clauses
    ("vuln-text-both", "home-recursive-write", "HIGH"),          ## separate refusal beside a root gate
    ("vuln-selfsudo", "home-recursive-write", "MEDIUM"),         ## sudo ... -- "$0" "$@"
    ("vuln-exec-selfsudo", "home-recursive-write", "MEDIUM"),    ## exec sudo --user root "${BASH_SOURCE[0]}"
    ("vuln-number-selfsudo", "home-recursive-write", "MEDIUM"),  ## exec -- sudo -u '#0' ${BASH_SOURCE[0]}
    ("vuln-bash-selfsudo", "home-recursive-write", "MEDIUM"),    ## sudo "VAR=..." bash "$0"
    ("vuln-python-selfsudo", "home-recursive-write", "MEDIUM"),  ## sudo python3 -u -B "$0"
    ("vuln-group-selfsudo", "home-recursive-write", "MEDIUM"),  ## sudo -gusers -u root
    ("vuln-dashes-selfsudo", "home-recursive-write", "MEDIUM"),  ## sudo -- "${interpreter[@]}" -u
    ("vuln-hop-source", "home-recursive-write", "MEDIUM"),       ## source "${BASE:-}"/usr/...
    ("vuln-hop-env", "home-recursive-write", "MEDIUM"),          ## env ... "${BASE:-}/usr/..."
]

## Paths that must have ZERO findings: the safe counterparts, AND a root-guarded
## home-write vuln under ci/ that must never enter the root surface (no FHS
## install path -> not a shipped root entry point), AND a launcher whose own
## root_check refuses root, AND an inline refusal message, AND a script that only
## mentions root_check in a string literal, AND a ${SUDO_TO_ROOT}-escalation
## script that calls the refusing help-steps/pre root_check.
SAFE_PATHS = ("safe-boot", "safe-guarded", "safe-round2", "vuln-ci",
              "safe-env-dashdash", "safe-env-expand", "safe-refuses-root",
              "safe-text-refusal", "safe-string-mention", "safe-sudo-escalation",
              "safe-selfsudo")


def _sev_ok(actual, minimum):
    return SEVERITY_ORDER.index(actual) >= SEVERITY_ORDER.index(minimum)


def main(argv):
    if len(argv) != 2:
        print("FATAL: usage: root_lpe_audit_check.py <report.json>", file=sys.stderr)
        return 1
    with open(argv[1], "r", encoding="utf-8") as handle:
        report = json.load(handle)
    findings = report.get("findings", [])
    suppressed = report.get("suppressed", [])
    coverage = report.get("coverage", {})

    ## has() (and reason_of / cols below) match path_sub and op_sub by SUBSTRING,
    ## not equality. So a NEW fixture whose sink-path basename CONTAINS an existing
    ## one as a substring silently cross-matches: e.g. adding '.decoparenflush'
    ## next to '.decoparen' made has(..., ".decoparen") also match '.decoparenflush'
    ## and flip the original assertion. Rule for fixtures: pick operand basenames
    ## that are NOT substrings of any other fixture's -- unique full suffixes like
    ## '.ifheader', '.excepthdr', '.caseguard' -- and canary-run after adding one.
    def has(items, path_sub, rule, op_sub=None, need_reason=False):
        for f in items:
            if path_sub not in f["path"] or f["rule"] != rule:
                continue
            if op_sub is not None and op_sub not in f["tainted_operand"]:
                continue
            if need_reason and not f.get("waiver_reason", "").strip():
                continue
            return True
        return False

    def reason_of(path_sub, rule, op_sub):
        for f in suppressed:
            if (path_sub in f["path"] and f["rule"] == rule
                    and op_sub in f["tainted_operand"]):
                return f.get("waiver_reason", "")
        return None

    def cols(items, path_sub, rule, op_sub):
        ## Byte columns of the matching sinks -- so a multi-sink line can be
        ## checked per OCCURRENCE (operand is the whole line, shared by both).
        return {f.get("col") for f in items
                if path_sub in f["path"] and f["rule"] == rule
                and op_sub in f["tainted_operand"]}

    checks = []

    ## Schema pin.
    checks.append(("schema is dm-root-lpe-audit/1",
                   report.get("schema") == "dm-root-lpe-audit/1"))

    ## Planted vulns found at the right rule + severity.
    for path_sub, rule, min_sev in EXPECTED:
        hit = any(
            path_sub in f["path"] and f["rule"] == rule
            and _sev_ok(f["severity"], min_sev)
            for f in findings)
        checks.append(("planted %s in %s at >= %s" % (rule, path_sub, min_sev),
                       hit))

    ## Safe counterparts clean.
    for path_sub in SAFE_PATHS:
        clean = not any(path_sub in f["path"] for f in findings)
        checks.append(("safe %s has no findings" % path_sub, clean))

    ## Reachability engine: cross-submodule unit -> ExecStart target.
    cross = any(
        "vuln-boot" in f["path"] and "systemd-unit" in f["root_reason"]
        for f in findings)
    checks.append(("cross-submodule unit resolves to its ExecStart target", cross))

    ## Reachability engine: self-gated root helper found via root-guard signal.
    guarded = any(
        "vuln-guarded" in f["path"] and "root-guarded-script" in f["root_reason"]
        for f in findings)
    checks.append(("root-guarded self-gated script is reached", guarded))

    ## Per-line by-design waiver: routes ONLY the named rule to 'suppressed'
    ## (still visible), surgically, without over- or under-suppressing.
    checks.append(("report carries a 'suppressed' list", "suppressed" in report))
    checks.append((
        "waived symlink-follow routed to suppressed with a reason",
        has(suppressed, "vuln-waived", "symlink-follow", ".bashrc",
            need_reason=True)))
    checks.append((
        "waived symlink-follow removed from findings",
        not has(findings, "vuln-waived", "symlink-follow", ".bashrc")))
    ## REGRESSION (dashdash + mktemp-redirect false symlink-follow): the '--'
    ## terminator must not read as --dereference, and a mktemp-named redirect
    ## target is unpredictable -- so NEITHER line of vuln-dashdash-mktemp is a
    ## symlink-follow (both were HIGH false positives before the fix). The mv
    ## write itself stays flagged at LOW (asserted via EXPECTED), so the fix did
    ## not blind the scanner to the real write.
    checks.append((
        "'--' terminator + mktemp redirect are NOT symlink-follow",
        not has(findings, "vuln-dashdash-mktemp", "symlink-follow")))

    ## REGRESSION (mktemp over-exemption false-CLEAN): a mktemp PREFIX plus an
    ## INDEPENDENT tainted component ("${tmpdir}/${arg}") is NOT covered by the
    ## mktemp randomness -- the tainted component can '../'-escape the temp dir
    ## into an arbitrary root write. The redirect MUST stay flagged; the coarse
    ## "exempt if any mktemp var present" check silently passed it (RED on the
    ## pre-fix tool). Guards the narrowed exemption against re-widening.
    checks.append((
        "mktemp prefix + tainted suffix IS symlink-follow (not exempted)",
        has(findings, "vuln-mktemp-tainted-suffix", "symlink-follow")))

    checks.append((
        "continuation waiver (line above a '\\' split) suppresses the sink",
        has(suppressed, "vuln-waived", "home-recursive-write", ".config",
            need_reason=True)))
    checks.append((
        "continuation-waived home-recursive-write removed from findings",
        not has(findings, "vuln-waived", "home-recursive-write", ".config")))
    checks.append((
        "per-rule: other rule on the waived line stays flagged",
        has(findings, "vuln-waived", "root-write-user-path", ".bashrc")))
    checks.append((
        "un-waived identical-rule sink stays flagged",
        has(findings, "vuln-waived", "symlink-follow", ".profile")))
    checks.append((
        "reason-less waiver is NOT honored (finding still fires)",
        has(findings, "vuln-waived", "world-writable-perms")))
    ## Mis-association guard: a waiver above a DIFFERENT statement must not leak
    ## onto a sink below it via a comment/'\\' line (the AST-truthful boundary,
    ## not a textual continuation scan).
    checks.append((
        "sink below a comment-'\\' line stays flagged (no mis-association)",
        has(findings, "vuln-waived", "symlink-follow", ".bash_logout")))
    checks.append((
        "that sink is NOT wrongly suppressed",
        not has(suppressed, "vuln-waived", "symlink-follow", ".bash_logout")))
    ## A 'style-ok' sitting in a QUOTED STRING (on a line whose real comment is
    ## unrelated) is data, not a waiver -- the sink below must stay flagged.
    checks.append((
        "quoted-string '#style-ok' does not waive the sink below",
        has(findings, "vuln-waived", "symlink-follow", ".bash_history")))
    checks.append((
        "quoted-string smuggle sink is NOT suppressed",
        not has(suppressed, "vuln-waived", "symlink-follow", ".bash_history")))
    ## A TRAILING waiver on the code line directly above a finding belongs to
    ## THAT line's statement, not the finding below -- only a STANDALONE comment
    ## above a statement waives it. Guards both the shell and Python paths.
    checks.append((
        "trailing waiver on the line above a shell sink does not suppress it",
        has(findings, "vuln-waived", "symlink-follow", ".inputrc")
        and not has(suppressed, "vuln-waived", "symlink-follow", ".inputrc")))
    ## Same boundary, but the line above is a real COMMAND (not an assignment):
    ## an inline waiver there is still trailing, so it must NOT waive the sink
    ## below -- only a STANDALONE comment above a statement waives it.
    checks.append((
        "inline waiver on a COMMAND line above a shell sink does not suppress it",
        has(findings, "vuln-waived", "symlink-follow", ".echowaiver")
        and not has(suppressed, "vuln-waived", "symlink-follow", ".echowaiver")))
    ## A comment that is a '\\' line-continuation of the statement ABOVE it is not
    ## a standalone waiver, so it must not suppress the sink below.
    checks.append((
        "continuation-comment above a sink does not suppress it",
        has(findings, "vuln-waived", "symlink-follow", ".dircolors")
        and not has(suppressed, "vuln-waived", "symlink-follow", ".dircolors")))
    ## A waiver wrapped over a CONTIGUOUS standalone comment block is honored
    ## wherever it sits in the block; a blank or code line ends the block.
    for op_sub in (".wrap2", ".wrap3", ".wrapmid"):
        checks.append((
            "wrapped waiver block suppresses the %s sink" % op_sub,
            has(suppressed, "vuln-waived", "symlink-follow", op_sub,
                need_reason=True)
            and not has(findings, "vuln-waived", "symlink-follow", op_sub)))
    for op_sub, sep in ((".blanksep", "blank"), (".codesep", "code")):
        checks.append((
            "waiver cut off by a %s line does not suppress the %s sink"
            % (sep, op_sub),
            has(findings, "vuln-waived", "symlink-follow", op_sub)
            and not has(suppressed, "vuln-waived", "symlink-follow", op_sub)))
    checks.append((
        "wrapped waiver reason carries every wrapped line",
        reason_of("vuln-waived", "symlink-follow", ".wrap3")
        == "wrapped reason, first line of a three-line waiver block, third line."))
    checks.append((
        "waiver syntax quoted mid-comment is not a waiver",
        has(findings, "vuln-waived", "symlink-follow", ".quoted")
        and not has(suppressed, "vuln-waived", "symlink-follow", ".quoted")))
    checks.append((
        "a comment-ending backslash does not cut the waiver block",
        has(suppressed, "vuln-waived", "symlink-follow", ".cbs",
            need_reason=True)
        and not has(findings, "vuln-waived", "symlink-follow", ".cbs")))
    checks.append((
        "the nearest waiver's reason wins",
        reason_of("vuln-waived", "symlink-follow", ".near")
        == "near trailing reason"))
    checks.append((
        "python waiver in a deeper-indented suite does not reach a dedented op",
        has(findings, "vuln_py_waived", "python-advisory", ".cache")
        and not has(suppressed, "vuln_py_waived", "python-advisory", ".cache")))
    checks.append((
        "python wrapped waiver block suppresses the advisory",
        has(suppressed, "vuln_py_waived", "python-advisory", ".local",
            need_reason=True)
        and not has(findings, "vuln_py_waived", "python-advisory", ".local")))
    ## Python path: a 'style-ok' inside a MULTI-LINE string is a string token,
    ## not a comment, so it must not waive the advisory finding below it. The
    ## 'in findings' half also proves the python-advisory path is exercised (no
    ## vacuous pass).
    checks.append((
        "python-advisory finding emitted for the py fixture",
        has(findings, "vuln_py_waived", "python-advisory", ".config")))
    checks.append((
        "python multi-line-string '#style-ok' does not waive the advisory",
        not has(suppressed, "vuln_py_waived", "python-advisory", ".config")))
    checks.append((
        "python trailing waiver above an advisory does not suppress it",
        has(findings, "vuln_py_waived", "python-advisory", ".ssh")
        and not has(suppressed, "vuln_py_waived", "python-advisory", ".ssh")))
    ## Per-sink attribution: a line with TWO sinks yields a finding per sink at
    ## its OWN column. A waiver scoped to the leading statement (here the
    ## '/dev/null' chown) must NOT swallow the unwaived post-';' sink -- else the
    ## audit silently MISSES a real LPE (a security false negative). The waived
    ## first sink stays visible under 'suppressed'.
    ## Per-OCCURRENCE: the unwaived post-';' sink (col > 0) is EMITTED while the
    ## waived leading '/dev/null' sink (col 0) is SUPPRESSED. Checked by column
    ## (operand is the whole line, shared by both sinks), so a swapped split
    ## would fail, not pass vacuously.
    _tw_f = cols(findings, "vuln_py_waived", "python-advisory", ".twosink")
    _tw_s = cols(suppressed, "vuln_py_waived", "python-advisory", ".twosink")
    checks.append((
        "python multi-sink line: unwaived post-';' sink (col>0) stays flagged",
        bool(_tw_f) and all(c and c > 0 for c in _tw_f)))
    checks.append((
        "python multi-sink line: waived leading '/dev/null' sink (col 0) suppressed",
        0 in _tw_s and has(suppressed, "vuln_py_waived", "python-advisory",
                           ".twosink", need_reason=True)))
    ## A trailing waiver on a statement that OPENED on a prior line (a wrapped
    ## 'x = (\\n sink); other()  # waiver') must still not reach that earlier sink.
    checks.append((
        "python trailing waiver does not reach a sink from a wrapped prior-line statement",
        has(findings, "vuln_py_waived", "python-advisory", ".wrapmissed")))
    ## Converse: a waiver on the OPENING line of a wrapped statement DOES waive
    ## its sink, even when a later statement (';pass') follows on the final line.
    checks.append((
        "python opening-line waiver reaches a wrapped sink despite a later final-line statement",
        has(suppressed, "vuln_py_waived", "python-advisory", ".openwaive",
            need_reason=True)
        and not has(findings, "vuln_py_waived", "python-advisory", ".openwaive")))
    ## A sink on a '#'-led line INSIDE a multiline string is STILL scanned (a
    ## crude 'line starts with #' skip would hide it, yet exec() makes it live).
    checks.append((
        "python sink on a '#'-led line inside a string is still flagged",
        has(findings, "vuln_py_waived", "python-advisory", ".instr")))
    ## A sink pattern inside a COMMENT is documentation, never a privileged op:
    ## a trailing '# ... os.chown(...)' must not be emitted at all (the analogue
    ## of the whole-line '#' skip). 'not in findings AND not in suppressed'; the
    ## other .py findings here prove the path is exercised (no vacuous pass).
    checks.append((
        "python sink pattern inside a comment is not a finding",
        not has(findings, "vuln_py_waived", "python-advisory", ".doccomment")
        and not has(suppressed, "vuln_py_waived", "python-advisory",
                    ".doccomment")))
    ## Opposite for a STRING: exec()/eval() make a string LIVE, so a sink inside
    ## a string must STAY flagged (skipping strings would hide exec'd ops -- a
    ## false negative). A data string being flagged too is acceptable INFO noise.
    checks.append((
        "python sink inside an exec'd string stays flagged",
        has(findings, "vuln_py_waived", "python-advisory", ".execstr")))
    ## A TRAILING waiver trails the LAST statement on its line, so it must not
    ## waive an EARLIER same-line sink: 'sink; sink2  # style-ok' waives only
    ## sink2 -- else a '/dev/null only' comment silently clears a live /home sink.
    ## Per-column: the leading .trailpre sink (col 0) EMITTED, trailing /dev/null
    ## (col > 0) SUPPRESSED.
    _tp_f = cols(findings, "vuln_py_waived", "python-advisory", ".trailpre")
    _tp_s = cols(suppressed, "vuln_py_waived", "python-advisory", ".trailpre")
    checks.append((
        "python trailing waiver does not reach the earlier same-line sink",
        0 in _tp_f and bool(_tp_s) and all(c and c > 0 for c in _tp_s)))
    ## SECURITY (false-negative guard): indentation uses Python's tab width (8),
    ## so a TAB-indented waiver comment is DEEPER than a 4-space sink and must NOT
    ## reach it. Counting a tab as one column would route this live sink to
    ## suppressed -- a missed root LPE.
    checks.append((
        "python tab-indented deeper waiver does not suppress a space sink",
        has(findings, "vuln_py_waived", "python-advisory", ".tabdeep")
        and not has(suppressed, "vuln_py_waived", "python-advisory",
                    ".tabdeep")))
    ## Python statement spans (ast): a finding on a LATER line of a multi-line
    ## statement resolves to its first line, where the waiver sits above it; a
    ## compound statement's span is its header only, so a waiver above 'if'
    ## does not reach the body; an unparseable file honors no waiver.
    checks.append((
        "python waiver above a multi-line statement suppresses a later-line op",
        has(suppressed, "vuln_py_waived", "python-advisory", ".multiline",
            need_reason=True)
        and not has(findings, "vuln_py_waived", "python-advisory", ".multiline")))
    checks.append((
        "python waiver above an 'if' header does not reach its body",
        has(findings, "vuln_py_waived", "python-advisory", ".ifbody")
        and not has(suppressed, "vuln_py_waived", "python-advisory", ".ifbody")))
    ## One-liner colon-suites (header + body share a physical line) and a post-';'
    ## statement: the comment block above the line documents the LEADING
    ## statement, so a sink in the body/trailing statement must stay FLAGGED.
    for op_sub, header in ((".if1liner", "if"), (".for1liner", "for"),
                           (".with1liner", "with"), (".def1liner", "def"),
                           (".semicolon", "';'"), (".ifwrap1liner", "wrapped if"),
                           (".else1liner", "else"), (".finally1liner", "finally")):
        checks.append((
            "python waiver above a one-liner %s does not reach its body" % header,
            has(findings, "vuln_py_waived", "python-advisory", op_sub)
            and not has(suppressed, "vuln_py_waived", "python-advisory", op_sub)))
    ## Precision canary: when the sink IS in the header of a one-liner, the block
    ## above legitimately waives it -- proving the fix is column-precise, not a
    ## blunt refusal of every one-liner block-above waiver.
    checks.append((
        "python waiver above a one-liner header reaches a sink in that header",
        has(suppressed, "vuln_py_waived", "python-advisory", ".ifheader",
            need_reason=True)
        and not has(findings, "vuln_py_waived", "python-advisory", ".ifheader")))
    ## A decorated def leads its line at the '@' (not an ast node); a waiver
    ## block above the decorator MUST still reach a sink in the def header.
    checks.append((
        "python waiver above a decorated def reaches a header sink",
        has(suppressed, "vuln_py_waived", "python-advisory", ".decohdr",
            need_reason=True)
        and not has(findings, "vuln_py_waived", "python-advisory", ".decohdr")))
    ## Fail safe: a comment INTERIOR to a multi-line decorator grouping must NOT
    ## waive a header sink (the '@' is not confidently line-leading there).
    checks.append((
        "python comment inside a multi-line decorator does not waive a header sink",
        has(findings, "vuln_py_waived", "python-advisory", ".decoparen")
        and not has(suppressed, "vuln_py_waived", "python-advisory", ".decoparen")))
    ## Fail safe (flush-left regression): a comment INTERIOR to a multi-line
    ## decorator must NOT waive a header sink even when the decorator expression
    ## begins at or before the statement indent (owner_col <= indent would read as
    ## leading). The span start anchors to the '@' LINE, so the interior comment is
    ## never block-above the header.
    checks.append((
        "python interior comment in a flush-left decorator does not waive a header sink",
        has(findings, "vuln_py_waived", "python-advisory", ".decoflush")
        and not has(suppressed, "vuln_py_waived", "python-advisory",
                    ".decoflush")))
    ## Precision canary: a waiver ABOVE the whole multi-line decorator DOES reach
    ## the header sink -- proving the fix anchors to the '@' line, not a blunt
    ## refusal of every decorator block-above waiver.
    checks.append((
        "python waiver above a multi-line decorator reaches a header sink",
        has(suppressed, "vuln_py_waived", "python-advisory", ".decoabove",
            need_reason=True)
        and not has(findings, "vuln_py_waived", "python-advisory",
                    ".decoabove")))
    checks.append((
        "python trailing waiver on a wrapped case pattern does not reach the guard",
        has(findings, "vuln_py_waived", "python-advisory", ".casetrail")
        and not has(suppressed, "vuln_py_waived", "python-advisory",
                    ".casetrail")))
    for op_sub, header in ((".excepthdr", "except"), (".caseguard", "case"),
                           (".caseparen", "case (")):
        checks.append((
            "python waiver above a wrapped '%s' header suppresses its op"
            % header,
            has(suppressed, "vuln_py_waived", "python-advisory", op_sub,
                need_reason=True)
            and not has(findings, "vuln_py_waived", "python-advisory", op_sub)))
    checks.append((
        "python form feed does not shift the advisory onto a waiver line",
        has(findings, "vuln_py_formfeed", "python-advisory", ".formfeed")
        and not has(suppressed, "vuln_py_formfeed", "python-advisory",
                    ".formfeed")))
    ## A form-feed-led statement LEADS its line (so its directly-preceding
    ## module-level waiver reaches it), via the form-feed-aware leader test --
    ## NOT by counting form feeds in _indent.
    checks.append((
        "python waiver above a form-feed-led statement reaches its sink",
        has(suppressed, "vuln_py_formfeed", "python-advisory", ".ffwaived",
            need_reason=True)
        and not has(findings, "vuln_py_formfeed", "python-advisory",
                    ".ffwaived")))
    ## SECURITY (false-negative guard): a form-feed-led statement keeps nesting
    ## level 0, so a DEEPER suite's waiver must NOT reach it. If _indent counted
    ## the form feeds as indent width, the inflated stmt_indent would let the
    ## if-body waiver suppress this module-level sibling -- a MISSED root LPE.
    checks.append((
        "python deeper-suite waiver does not suppress a form-feed-led sibling",
        has(findings, "vuln_py_formfeed", "python-advisory", ".ffsibling")
        and not has(suppressed, "vuln_py_formfeed", "python-advisory",
                    ".ffsibling")))
    ## SECURITY (false-negative guard): a form feed AFTER spaces still resets the
    ## indentation to the level following it, so '    \x0cop' is module-level. If
    ## _indent counted the leading spaces (0-4 here) the deeper if-body waiver
    ## would suppress this module-level sibling -- a MISSED root LPE.
    checks.append((
        "python deeper-suite waiver does not suppress a space-then-ff sibling",
        has(findings, "vuln_py_formfeed", "python-advisory", ".ffspace")
        and not has(suppressed, "vuln_py_formfeed", "python-advisory",
                    ".ffspace")))
    ## SECURITY (false-negative guard): a COMMENT with a form feed in its own
    ## indentation reads shallow (the form feed resets the column), so it must
    ## NOT act as a block-above waiver -- else this dead-if-body comment would
    ## suppress the live function-body chown below it.
    checks.append((
        "python form-feed-indented comment does not waive a shallower sink",
        has(findings, "vuln_py_formfeed", "python-advisory", ".ffcomment")
        and not has(suppressed, "vuln_py_formfeed", "python-advisory",
                    ".ffcomment")))
    checks.append((
        "python waiver in an unparseable file is not honored",
        has(findings, "vuln_py_unparsed", "python-advisory", ".unparsed")
        and not has(suppressed, "vuln_py_unparsed", "python-advisory",
                    ".unparsed")))
    checks.append(("coverage.suppressed >= 2", coverage.get("suppressed", 0) >= 2))

    ## Coverage is real, not a silent green.
    checks.append(("root_files coverage >= 5", coverage.get("root_files", 0) >= 5))
    checks.append(("shell_scanned coverage >= 5",
                   coverage.get("shell_scanned", 0) >= 5))
    checks.append(("no parse errors", not coverage.get("parse_errors")))
    checks.append(("no walk errors", not coverage.get("walk_errors")))

    passed = 0
    failed = 0
    for description, ok in checks:
        if ok:
            passed += 1
            print("PASS: %s" % description)
        else:
            failed += 1
            print("FAIL: %s" % description)
    print("")
    print("root-lpe-audit: %d pass, %d fail" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
