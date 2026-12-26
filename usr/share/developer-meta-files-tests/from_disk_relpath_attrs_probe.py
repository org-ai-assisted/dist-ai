#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression probe for test_pre_push_engine_hardening.sh.
##
## FileContext.from_disk must normalize its on-disk path to ABSOLUTE, so the
## gitattributes query ('git -C dirname(abspath) check-attr ... -- abspath',
## see context._query_attrs) cannot double a relative dir prefix. Pre-fix, a
## RELATIVE 'vend/data.sh' became 'git -C vend check-attr -- vend/data.sh' ->
## 'vend/vend/data.sh', which matches nothing, so check-attr returned {} and the
## file's '.gitattributes' classification was SILENTLY LOST (is_binary / is_vendored
## read False). The sweep CLI (multi_arg_parser_probe _run_sweep) is hand-runnable
## with a relative subdir path, so this was a latent wrong-answer in the gate's
## own reader.
##
## Canary (RED pre-fix): a NUL-FREE shell file marked 'binary' in .gitattributes,
## queried via a RELATIVE path from the repo root, must read is_binary True -- with
## no NUL the result is driven PURELY by the attribute lookup. Also asserts the
## DISPLAY path (ctx.path) stays the caller's relative value and ctx.abspath is
## absolute, so the fix normalizes the git query WITHOUT changing what is reported.
##
## Drives the REAL dist_ai package (PYTHONPATH set by the harness). Prints
## True/False.
import os
import subprocess
import sys

from dist_ai import context

work = sys.argv[1]
rel = os.path.join("vend", "data.sh")

repo = os.path.join(work, "repo")
vend = os.path.join(repo, "vend")
os.makedirs(vend)
subprocess.run(["git", "init", "--quiet", repo], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
## NUL-free shell content: is_binary is then decided SOLELY by the attribute.
with open(os.path.join(vend, "data.sh"), "w", encoding="utf-8") as handle:
    handle.write("#!/bin/bash\necho hello\n")
## Mark the file binary via a repo-root .gitattributes (working-tree scan; no
## commit needed -- from_disk's source_rev is None).
with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as handle:
    handle.write("vend/data.sh binary\n")

## Build the context via a RELATIVE path from the repo root -- the hand-run
## sweep's exact shape.
os.chdir(repo)
ctx = context.FileContext.from_disk(rel)

ok = (ctx is not None
      and ctx.is_binary is True          ## attribute resolved (RED pre-fix)
      and ctx.path == rel                ## display path preserved (not absolutized)
      and os.path.isabs(ctx.abspath))    ## abspath normalized for the git query
if not ok and ctx is not None:
    sys.stderr.write(
        "is_binary=%r path=%r abspath=%r\n"
        % (ctx.is_binary, ctx.path, ctx.abspath))
print("True" if ok else "False")
