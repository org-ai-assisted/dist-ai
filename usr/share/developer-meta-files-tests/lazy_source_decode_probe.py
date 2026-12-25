#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression probe for test_pre_push_engine_hardening.sh. Three invariants of
## the lazy-source-decode change, each RED on a pre-fix variant:
##
## (A) Classifying a file must NOT decode its whole content. from_disk used to
##     eager-decode raw into a whole-file str even for a binary / non-shell blob
##     later skipped -> ~2-3x RAM spike, OOMed the gate and the R-230 sweep.
##     Asserts from_disk + is_binary + is_shell + engine.detect on a binary blob
##     leave source UNRESOLVED (it materializes only on explicit access).
## (B) is_shell must classify from a BOUNDED prefix, never the whole file. A
##     naive `raw.split(b"\n",1)[0]` materializes the whole buffer when there is
##     no newline -> still OOMs. Asserts _first_line() of a large newline-free
##     blob is bounded AND did not resolve source.
## (C) GATE INTEGRITY: a NUL byte must NOT exempt an executable shell script from
##     the rules (bash sniffs only the first 80 bytes, so a NUL-in-script still
##     runs). Asserts engine.detect on a NUL shell script with an unquoted
##     expansion still yields findings -- a blanket is_binary skip returned [].
##
## Drives the REAL dist_ai package (PYTHONPATH set by the harness). Prints
## True/False.
import os
import shutil
import tempfile

from dist_ai import context, engine

work = tempfile.mkdtemp(prefix="lazy-source-probe.")
try:
    ## (A) binary blob: NUL -> is_binary; no shell extension / shebang.
    blob = os.path.join(work, "blob.bin")
    with open(blob, "wb") as handle:
        handle.write(b"\x00" + b"A" * 8192)
    ctx_a = context.FileContext.from_disk(blob)
    a_lazy_built = getattr(ctx_a, "_source_resolved", True) is False
    a_binary = ctx_a.is_binary is True
    a_shell = ctx_a.is_shell is False
    a_unresolved_classify = getattr(ctx_a, "_source_resolved", True) is False
    a_detect_empty = engine.detect(ctx_a, include_text=True) == []
    a_unresolved_detect = getattr(ctx_a, "_source_resolved", True) is False
    a_source_on_demand = ctx_a.source is not None
    a_resolved_after = getattr(ctx_a, "_source_resolved", False) is True

    ## (B) large newline-free NON-binary blob: is_shell must read a bounded prefix
    ## only. 2 MiB with no '\n' and no NUL -- a pre-fix split()/decode would build
    ## a 2 MiB str; the bounded prefix keeps _first_line tiny and leaves source
    ## unresolved (the file is not shell).
    nolf = os.path.join(work, "nolf.dat")
    with open(nolf, "wb") as handle:
        handle.write(b"A" * (2 * 1024 * 1024))
    ctx_b = context.FileContext.from_disk(nolf)
    b_first_bounded = len(ctx_b._first_line()) <= context._SHEBANG_SCAN_BYTES
    b_not_shell = ctx_b.is_shell is False
    b_unresolved = getattr(ctx_b, "_source_resolved", True) is False

    ## (C) NUL-in-shell-script must still be gated (unquoted expansion -> a shell /
    ## shellcheck finding). include_external exercises bash -n + shellcheck.
    evil = os.path.join(work, "evil.sh")
    with open(evil, "wb") as handle:
        handle.write(b"#!/bin/bash\n" + b"#" * 80 + b"\necho $UNQUOTED\n# \x00\n")
    ctx_c = context.FileContext.from_disk(evil)
    c_is_shell = ctx_c.is_shell is True
    c_flagged = len(engine.detect(
        ctx_c, include_text=True, include_external=True)) > 0

    print(a_lazy_built and a_binary and a_shell and a_unresolved_classify
          and a_detect_empty and a_unresolved_detect and a_source_on_demand
          and a_resolved_after
          and b_first_bounded and b_not_shell and b_unresolved
          and c_is_shell and c_flagged)
finally:
    shutil.rmtree(work, ignore_errors=True)
