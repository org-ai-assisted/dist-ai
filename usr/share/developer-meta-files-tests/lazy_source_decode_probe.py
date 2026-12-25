#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression probe for test_pre_push_engine_hardening.sh. Invariants of the
## source-decode hardening, each RED on a pre-fix variant:
##
## (A) OOM-SAFE AND FAIL-CLOSED: a file over the decode cap is NOT decoded
##     (source None, so no whole-file str that OOMs the gate), and a non-binary
##     one FAILS LOUDLY -- engine.detect returns an 'oversized' finding rather
##     than silently skipping the source rules (which would let a multi-MB-padded
##     script bypass every shell/config security check). Uses a shell-shaped blob.
##     The FAIL carries a line, so cli._emit_findings formats it for the machine
##     --detect channel without the 'path:%d' TypeError a None line once raised.
## (B) SHEBANG CLASSIFICATION on a long first line is correct BOTH ways:
##     (B1) a real shell script whose line 1 exceeds the scan window (interpreter
##          within it, whitespace-terminated) reads is_shell TRUE -- the kernel
##          runs it, so the gate must too; a naive "return ''" dropped it.
##     (B2) a non-shell file whose line 1 is truncated at the window does NOT
##          read as shell -- the '$' end-anchor must not match an interpreter
##          word sliced at the bound.
## (C) CONFIG RULES do not crash on an undecodable file: detect runs config rules
##     only when source decodes, so a non-binary, non-UTF-8 (NUL-free) cron file
##     is skipped by them, never dereferenced as None. R-001 still flags the byte.
## (D) GATE INTEGRITY: a NUL byte must NOT exempt an executable shell script from
##     the rules (bash sniffs only the first 80 bytes). A NUL shell script with an
##     unquoted expansion still yields findings.
##
## Drives the REAL dist_ai package (PYTHONPATH set by the harness). Prints
## True/False.
import os
import shutil
import tempfile

from dist_ai import cli, context, engine, model

work = tempfile.mkdtemp(prefix="lazy-source-probe.")
try:
    ## (A) over-cap non-binary blob: not decoded (source None, no OOM), but
    ## FAILED loudly with the 'oversized' finding specifically (include_external
    ## =False, so a shellcheck finding cannot mask a missing oversized check), and
    ## the finding carries a line so the machine --detect channel does not crash
    ## formatting it. A SYNTHETIC context (raw set, binary cleared) -- no from_disk
    ## and no git repo, so no GIT_DIR / GIT_TEMPLATE_DIR seeding .git/info/attributes
    ## can flip is_binary True and silently void the oversized check.
    prefix = b"#!/bin/bash\necho $UNQUOTED\n"
    ctx_a = context.FileContext(
        "big.sh",
        raw=prefix + b"#" * (context._MAX_DECODE_BYTES + 1 - len(prefix)))
    ctx_a._binary = False
    ctx_a._vendored = False
    a_capped = ctx_a.source is None
    a_findings = engine.detect(ctx_a, include_text=True, include_external=False)
    ## FAIL severity, not merely present: a NOTE fail-open (exit 0) must not pass.
    a_failed_loud = any(f.rule == "oversized" and f.severity == model.FAIL
                        for f in a_findings)
    a_has_line = all(f.line is not None for f in a_findings)
    ## Drive the REAL cli._emit_findings over the oversized finding (the machine
    ## --detect channel) and assert three things the deleted shell test covered:
    ## it does NOT raise (a None line once crashed 'path:%d'); its return any_fail
    ## -- which detect_main turns into the nonzero --detect exit -- is truthy (so a
    ## FAIL emitted yet returning False, a fail-open at exit 0, is caught); and a
    ## FAIL record carries the message in its MESSAGE field, matched on the cli.US
    ## split so a 'too large' path or a NOTE record cannot false-pass it.
    emit_out: list[str] = []
    a_any_fail = cli._emit_findings(a_findings, emit_out)
    a_records = [rec.split(cli.US) for rec in emit_out]
    a_detect_ok = bool(a_any_fail) and any(
        len(rec) >= 2 and rec[0] == model.FAIL
        and "too large to style-gate" in rec[1]
        for rec in a_records)

    ## (B1) a real shell script with a >256-byte first line is still is_shell.
    b1 = context.FileContext(
        "tool_sh", raw=b"#!/bin/bash" + b" " * 245 + b"x\necho $UNQUOTED\n")
    b1._binary = False
    b1._vendored = False
    b1_is_shell = b1.is_shell is True
    ## (B2) a non-shell file whose long first line is cut at the window is NOT
    ## shell: the slice must not '$'-match a truncated interpreter word.
    b2 = context.FileContext(
        "tool_py",
        raw=b"#!/usr/bin/python3 " + b"a" * 229 + b" /usr/share/dash"
            + b"\ndef main():\n    return 1\n")
    b2._binary = False
    b2._vendored = False
    b2_not_shell = b2.is_shell is False
    ## (B3) a COMPLETE first line of EXACTLY _SHEBANG_SCAN_BYTES bytes (its newline
    ## one past the scanned head) is NOT truncated: a '/sh' interpreter then matches
    ## the full '$'-anchored regex and is_shell is True. Off-by-one pre-fix scanned
    ## only [:_SHEBANG_SCAN_BYTES], missed that newline, read the line as truncated,
    ## and the whitespace-requiring truncated regex dropped the real shell script.
    b3line = b"#!/" + b"x" * (context._SHEBANG_SCAN_BYTES - 6) + b"/sh"
    assert len(b3line) == context._SHEBANG_SCAN_BYTES
    b3 = context.FileContext("tool_b3", raw=b3line + b"\necho $UNQUOTED\n")
    b3._binary = False
    b3._vendored = False
    b3_is_shell = b3.is_shell is True

    ## (C) an undecodable (NUL-free, non-UTF-8) cron file must not crash detect.
    cron = context.FileContext("etc/cron.d/job", raw=b"* * * * * root echo \xff\n")
    cron._binary = False
    cron._vendored = False
    c_source_none = cron.source is None
    try:
        c_findings = engine.detect(cron, include_text=True)
        c_no_crash = True
    except Exception:  # noqa: BLE001 -- pre-fix raised AttributeError here
        c_findings = []
        c_no_crash = False
    c_flagged = len(c_findings) > 0  ## R-001 reads the raw bytes

    ## (D) NUL-in-shell-script must still be gated. include_external exercises
    ## bash -n + shellcheck.
    evil = os.path.join(work, "evil.sh")
    with open(evil, "wb") as handle:
        handle.write(b"#!/bin/bash\n" + b"#" * 80 + b"\necho $UNQUOTED\n# \x00\n")
    ctx_d = context.FileContext.from_disk(evil)
    d_is_shell = ctx_d.is_shell is True
    d_flagged = len(engine.detect(
        ctx_d, include_text=True, include_external=True)) > 0

    ## (E) oversized_finding -- the refusal detect() and the --fix path SHARE --
    ## fires for a plain over-cap file but EXEMPTS a binary / linguist-vendored one
    ## (read without decoding). This is what keeps --fix / --fix --check from
    ## reading an oversized file as clean while leaving genuine large data alone.
    big_raw = b"x" * (context._MAX_DECODE_BYTES + 1)
    e_plain = context.FileContext("big.txt", raw=big_raw)
    e_plain._binary = False
    e_plain._vendored = False
    e_bin = context.FileContext("big.bin", raw=big_raw)
    e_bin._binary = True
    e_bin._vendored = False
    e_vend = context.FileContext("big.gen", raw=big_raw)
    e_vend._binary = False
    e_vend._vendored = True
    e_ok = (engine.oversized_finding(e_plain) is not None
            and engine.oversized_finding(e_bin) is None
            and engine.oversized_finding(e_vend) is None)

    print(a_capped and a_failed_loud and a_has_line and a_detect_ok
          and b1_is_shell and b2_not_shell and b3_is_shell
          and c_source_none and c_no_crash and c_flagged
          and d_is_shell and d_flagged and e_ok)
finally:
    shutil.rmtree(work, ignore_errors=True)
