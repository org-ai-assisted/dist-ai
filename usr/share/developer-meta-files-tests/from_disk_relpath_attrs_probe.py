#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression probe for test_pre_push_engine_hardening.sh.
##
## _query_attrs must canonicalize the path for its 'git -C dirname -- path'
## gitattributes query. Pre-fix it passed self.abspath verbatim, so a RELATIVE
## path doubled the dir prefix (-C sub -- sub/f -> sub/sub/f), git read NO
## attributes, and the .gitattributes classification (is_binary / is_vendored)
## was SILENTLY LOST. The sweep CLI (multi_arg_parser_probe _run_sweep) is
## hand-runnable with a relative subdir path, so this was a latent wrong-answer
## in the gate's own reader.
##
## Canary (RED pre-fix): a NUL-FREE shell file marked 'binary' in .gitattributes,
## queried via a RELATIVE path, must read is_binary True -- with no NUL the result
## is driven PURELY by the attribute lookup. Checked BOTH ways the class is
## reached: FileContext.from_disk(rel) and a directly-built FileContext(rel) (the
## fix lives at the query, so it covers every caller, not just from_disk).
##
## Drives the REAL dist_ai package (PYTHONPATH set by the harness). Prints
## True/False.
import os
import subprocess
import sys

## Clear inherited git redirection so 'git init' lands in the fixture repo and
## the later check-attr runs against it -- not a caller's GIT_DIR (hooks,
## 'git submodule foreach') or index.
for _var in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
    os.environ.pop(_var, None)

from dist_ai import context

work = sys.argv[1]
rel = os.path.join("vend", "data.sh")
shell = "#!/bin/bash\necho hello\n"

repo = os.path.join(work, "repo")
vend = os.path.join(repo, "vend")
os.makedirs(vend)
## cwd=repo (not a path argument) so a work dir beginning with '-' is not parsed
## as a git option.
subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
## NUL-free shell content: is_binary is then decided SOLELY by the attribute.
with open(os.path.join(vend, "data.sh"), "w", encoding="utf-8") as handle:
    handle.write(shell)
## Mark the file binary via a repo-root .gitattributes (working-tree scan; no
## commit needed -- source_rev is None).
with open(os.path.join(repo, ".gitattributes"), "w", encoding="utf-8") as handle:
    handle.write("vend/data.sh binary\n")

## Build the context via a RELATIVE path from the repo root -- the hand-run
## sweep's exact shape.
os.chdir(repo)
from_disk_ctx = context.FileContext.from_disk(rel)
## A directly-built context with a relative path reaches the SAME query -- guards
## the fix's placement at _query_attrs, not at one call site.
direct_ctx = context.FileContext(rel, abspath=rel, raw=shell.encode("utf-8"))

ok = (from_disk_ctx is not None
      and from_disk_ctx.is_binary is True   ## attribute resolved (RED pre-fix)
      and from_disk_ctx.path == rel         ## display path unchanged
      and direct_ctx.is_binary is True)     ## same, via a direct relative abspath
if not ok:
    fd = None if from_disk_ctx is None else from_disk_ctx.is_binary
    sys.stderr.write("from_disk.is_binary=%r direct.is_binary=%r\n"
                     % (fd, direct_ctx.is_binary))
print("True" if ok else "False")
