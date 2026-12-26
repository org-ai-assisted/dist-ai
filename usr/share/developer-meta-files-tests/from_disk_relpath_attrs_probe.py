#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression probe for test_pre_push_engine_hardening.sh.
##
## FileContext.from_disk must canonicalize its on-disk path (os.path.realpath,
## AFTER the symlink/regular-file checks) for the gitattributes query. Pre-fix it
## stored the caller's path verbatim, so a RELATIVE path doubled the dir prefix
## in _query_attrs ('git -C sub check-attr -- sub/f' -> 'sub/sub/f'), git read NO
## attributes, and the .gitattributes classification (is_binary / is_vendored)
## was SILENTLY LOST. The sweep CLI (multi_arg_parser_probe _run_sweep) is
## hand-runnable with a relative subdir path, so this was a latent wrong-answer
## in the gate's own reader.
##
## The fix lives in from_disk (NOT the shared _query_attrs): from_disk's content
## IS the on-disk file, so resolving symlinks is correct. _query_attrs must stay
## verbatim -- in blob mode (--range/--staged) the content is the LOGICAL path's
## committed blob, and following a worktree symlink there would exempt the wrong
## file (fail-open).
##
## Canary (RED pre-fix): a NUL-FREE shell file marked 'binary' in .gitattributes,
## read via a RELATIVE subdir path, must be is_binary True -- with no NUL the
## result is driven PURELY by the attribute lookup. Also asserts the DISPLAY path
## (ctx.path) stays the caller's relative value while ctx.abspath is absolute.
##
## Drives the REAL dist_ai package (PYTHONPATH set by the harness). Prints
## True/False.
import os
import subprocess
import sys

## Isolate git from the caller's environment so the fixture repo and its
## check-attr are governed only by its own '.gitattributes': drop redirection
## (GIT_DIR / work-tree / index), discovery ceilings, and init template; neutralize
## global/system config (which could set init.templateDir or core.attributesFile).
for _var in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
             "GIT_CEILING_DIRECTORIES", "GIT_TEMPLATE_DIR"):
    os.environ.pop(_var, None)
os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
os.environ["GIT_CONFIG_SYSTEM"] = os.devnull

from dist_ai import context

work = sys.argv[1]
rel = os.path.join("vend", "data.sh")

repo = os.path.join(work, "repo")
vend = os.path.join(repo, "vend")
os.makedirs(vend)
## cwd=repo (not a path argument) so a work dir beginning with '-' is not parsed
## as a git option.
subprocess.run(["git", "init", "--quiet"], cwd=repo, check=True,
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
      and ctx.path == rel                ## display path preserved (not canonicalized)
      and os.path.isabs(ctx.abspath))    ## abspath canonicalized for the git query
if not ok and ctx is not None:
    sys.stderr.write(
        "is_binary=%r path=%r abspath=%r\n"
        % (ctx.is_binary, ctx.path, ctx.abspath))
print("True" if ok else "False")
