#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Direct unit probe of dist_ai.gitdiff._repo_root's memoization key. The root is
## resolved by 'git rev-parse --show-toplevel', whose answer is a function of
## (cwd, GIT_DIR, GIT_WORK_TREE). The cache MUST key on all three: a multi-
## invocation harness driving the gate from one process at a REUSED cwd under a
## changed hook env (GIT_DIR/GIT_WORK_TREE) must still resolve each repo's own
## root. A cwd-only key returns the first repo's root for the second -- the gate
## would then scan the wrong repo's blobs. Canary: fails on the cwd-only key.
## Drives the REAL shipped module (no copy). Used by test_repo_root_env_key.sh.

import os
import subprocess
import sys
import tempfile

_LIB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.realpath(__file__)))),
    "lib", "python3", "dist-packages")
if os.path.isdir(_LIB) and _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from dist_ai import gitdiff  # noqa: E402

_failures = 0


def _check(name, ok):
    global _failures
    if ok:
        print("PASS: %s" % name)
    else:
        print("FAIL: %s" % name)
        _failures += 1


def _git_init(path):
    subprocess.run(
        ["git", "-c", "init.defaultBranch=master", "init", "--quiet", path],
        check=True)


def _use_env(repo):
    os.environ["GIT_DIR"] = os.path.join(repo, ".git")
    os.environ["GIT_WORK_TREE"] = repo


root = tempfile.mkdtemp()
repo_a = os.path.realpath(os.path.join(root, "A"))
repo_b = os.path.realpath(os.path.join(root, "B"))
_git_init(repo_a)
_git_init(repo_b)

## Fixed, NEUTRAL cwd (not a repo): only GIT_DIR/GIT_WORK_TREE differ between the
## two calls, so os.getcwd() is identical -- isolating the env dimension of the key.
neutral = os.path.join(root, "neutral")
os.mkdir(neutral)
os.chdir(neutral)

for stale in ("GIT_DIR", "GIT_WORK_TREE"):
    os.environ.pop(stale, None)

_use_env(repo_a)
got_a = gitdiff._repo_root()
_check("env->A resolves repo A (%s)" % got_a, got_a == repo_a)

## THE CANARY: same cwd, env now points at B. A cwd-only cache returns the cached
## A here; the full key returns B.
_use_env(repo_b)
got_b = gitdiff._repo_root()
_check("env->B resolves repo B, not cached A (%s)" % got_b, got_b == repo_b)

## Memoization is intact: a repeat of an already-seen (cwd, GIT_DIR, GIT_WORK_TREE)
## is served from cache, not re-forked -- the whole point of the change.
before = gitdiff._repo_root_for.cache_info().hits
_use_env(repo_a)
gitdiff._repo_root()
after = gitdiff._repo_root_for.cache_info().hits
_check("repeat key is a cache hit (hits %d->%d)" % (before, after),
       after == before + 1)

subprocess.run(["rm", "-rf", "--", root], check=False)

if _failures:
    print("")
    print("FAILED (%d)" % _failures)
    sys.exit(1)
print("")
print("OK")
