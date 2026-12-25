#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression probe for test_pre_push_engine_hardening.sh: classifying a file
## must NOT decode its whole content. Canary: from_disk used to eagerly do
## `raw.decode("utf-8")`, building a whole-file str even for a binary / non-shell
## blob that is then skipped -- so a large blob spiked RAM ~2-3x filesize and
## OOMed both the gate and the R-230 sweep (reproduced at
## `( ulimit -v 262144; multi_arg_parser_probe.py <dir with a 128MB blob> )`
## -> MemoryError in the decode). The fix makes source LAZY; this pins the
## root-cause invariant deterministically (no large file / ulimit flakiness):
## from_disk + is_binary + is_shell + engine.detect on a binary blob leave the
## decoded source UNRESOLVED, and it materializes only on explicit access.
## Drives the REAL dist_ai package (PYTHONPATH set by the harness). Prints
## True/False.
import os
import tempfile

from dist_ai import context, engine

work = tempfile.mkdtemp(prefix="lazy-source-probe.")
blob = os.path.join(work, "blob.bin")
## A NUL byte -> is_binary (git's heuristic); no shell extension / shebang.
with open(blob, "wb") as handle:
    handle.write(b"\x00" + b"A" * 8192)

ctx = context.FileContext.from_disk(blob)

## getattr default True: on the PRE-FIX code the attribute does not exist AND
## source was eagerly decoded, so the "unresolved" assertions below fail -> False.
built_lazy = getattr(ctx, "_source_resolved", True) is False
is_binary = ctx.is_binary is True
is_shell = ctx.is_shell is False
## Classification above must not have forced the decode.
unresolved_after_classify = getattr(ctx, "_source_resolved", True) is False
## The gate skips a binary blob without decoding it.
no_findings = engine.detect(ctx, include_text=True) == []
unresolved_after_detect = getattr(ctx, "_source_resolved", True) is False
## Lazy, not broken: the decoded text is still available on demand.
source_on_demand = ctx.source is not None
resolved_after_access = getattr(ctx, "_source_resolved", False) is True

print(built_lazy and is_binary and is_shell and unresolved_after_classify
      and no_findings and unresolved_after_detect and source_on_demand
      and resolved_after_access)
