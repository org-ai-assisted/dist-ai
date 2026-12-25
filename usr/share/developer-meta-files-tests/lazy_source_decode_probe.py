#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression probe for test_pre_push_engine_hardening.sh. Four invariants of the
## source-decode hardening, each RED on a pre-fix variant:
##
## (A) OOM SAFETY: a file over the decode-size cap is NOT decoded. `source` reads
##     None for it, so the shell/config rules and the waiver scan skip it rather
##     than build a whole-file str (peak ~2-5x filesize) that OOMs the gate on a
##     huge blob. Asserts a >cap blob has source None and engine.detect over it
##     (text + external) completes without decoding it.
## (B) CLASSIFICATION never false-positives: _first_line reads a BOUNDED prefix,
##     and a first line that runs past that window with no newline is NOT a
##     shebang. Asserts a long newline-free '#!...' line reads is_shell False --
##     the naive truncated prefix let SHELL_SHEBANG_RE's '(\\s|$)' match an
##     interpreter word landing at the window edge (python3 -> false "shell").
## (C) CONFIG RULES do not crash on an undecodable file: detect runs config rules
##     only when source decodes, so a non-binary, non-UTF-8 (NUL-free) cron/
##     workflow file is skipped by them, never dereferenced as None. Asserts
##     engine.detect over a 0xff cron path does not raise AND R-001 still flags
##     the stray byte. (Pre-fix: CronTable did source.split(None) -> AttributeError
##     aborting the whole --detect run.)
## (D) GATE INTEGRITY: a NUL byte must NOT exempt an executable shell script from
##     the rules (bash sniffs only the first 80 bytes, so a NUL-in-script still
##     runs). Asserts engine.detect on a NUL shell script with an unquoted
##     expansion still yields findings -- a blanket is_binary skip returned [].
##
## Drives the REAL dist_ai package (PYTHONPATH set by the harness). Prints
## True/False.
import os
import shutil
import subprocess
import tempfile

from dist_ai import context, engine

work = tempfile.mkdtemp(prefix="lazy-source-probe.")
try:
    ## A git toplevel so from_disk's .gitattributes lookup (is_binary/is_vendored)
    ## runs against a real repo rather than probing the host filesystem.
    subprocess.run(
        ["git", "-c", "init.defaultBranch=main", "init", "--quiet", work],
        check=True)

    ## (A) OOM safety: a blob one byte over the cap must read as undecodable.
    big = os.path.join(work, "big.dat")
    with open(big, "wb") as handle:
        handle.write(b"A" * (context._MAX_DECODE_BYTES + 1))
    ctx_a = context.FileContext.from_disk(big)
    a_capped = ctx_a.source is None
    try:
        engine.detect(ctx_a, include_text=True, include_external=True)
        a_detect_ok = True
    except Exception:  # noqa: BLE001 -- any decode/crash fails the invariant
        a_detect_ok = False
    a_still_capped = ctx_a.source is None

    ## (B) a long newline-free '#!' line must NOT be misclassified as shell. The
    ## window-edge byte must not become a false '$' boundary after an interpreter
    ## word (here 'python3', with 'sh' from '/usr/sh...' landing near byte 256).
    bait = (b"#!/usr/bin/python3 " + b"a" * 229 + b" /usr/share/doc"
            + b"\ndef main():\n    return 1\n")
    ctx_b = context.FileContext("tool", raw=bait)
    ctx_b._binary = False
    ctx_b._vendored = False
    b_first_bounded = len(ctx_b._first_line()) <= context._SHEBANG_SCAN_BYTES
    b_not_shell = ctx_b.is_shell is False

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
    ## R-001 reads the raw bytes, so the stray 0xff is still reported.
    c_flagged = len(c_findings) > 0

    ## (D) NUL-in-shell-script must still be gated (unquoted expansion -> a shell /
    ## shellcheck finding). include_external exercises bash -n + shellcheck.
    evil = os.path.join(work, "evil.sh")
    with open(evil, "wb") as handle:
        handle.write(b"#!/bin/bash\n" + b"#" * 80 + b"\necho $UNQUOTED\n# \x00\n")
    ctx_d = context.FileContext.from_disk(evil)
    d_is_shell = ctx_d.is_shell is True
    d_flagged = len(engine.detect(
        ctx_d, include_text=True, include_external=True)) > 0

    print(a_capped and a_detect_ok and a_still_capped
          and b_first_bounded and b_not_shell
          and c_source_none and c_no_crash and c_flagged
          and d_is_shell and d_flagged)
finally:
    shutil.rmtree(work, ignore_errors=True)
