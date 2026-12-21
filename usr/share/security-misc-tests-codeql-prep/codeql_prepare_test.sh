#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for ci/codeql-prepare.sh. Builds a throwaway git repo
## of tagged source files, runs the script, and asserts:
##
## - a header '.h#<tag>' becomes a REAL '.h' copy (CodeQL flags a
##   symlinked #include target as a non-header);
## - a '.c#<tag>' / '.py#<tag>' becomes a symlink;
## - a '.c' whose path merely CONTAINS '.h#' stays a symlink (the arm
##   keys on the clean name's '.h' suffix, not a substring);
## - a genuinely tracked untagged file at the clean path is preserved;
## - a re-run on a dirty tree refreshes a changed header (idempotent);
## - a tracked source that is ITSELF a symlink is REFUSED (fail-closed): no
##   security-misc source is a symlink, and following one would scan a file
##   outside the tree, so the prep must exit non-zero rather than propagate it.
##
## Pass an alternate script path as $1 to canary the test against an
## older codeql-prepare.sh (it must FAIL there -- the pre-fix script degraded a
## symlinked source to a clean symlink instead of refusing it).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

prepare="${1:-${SECURITY_MISC_REPO:-}/ci/codeql-prepare.sh}"
prepare="$(readlink -f -- "${prepare}")"

## The subject under test is a HARD dependency: if it is absent or unreadable,
## FAIL the suite (environment bug), never let it pass silently. Without this, a
## missing script makes 'bash "${prepare}"' exit 127, which the symlink-refusal
## check's 'rc != 0' would count as a genuine refusal -- masking a broken prep.
if [ ! -f "${prepare}" ] || [ ! -r "${prepare}" ] ; then
  printf '%s\n' "FATAL: codeql-prepare script absent or unreadable: ${prepare}" >&2
  exit 1
fi

work="$(mktemp -d)"
symlink_root="$(mktemp -d)"
## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work}" "${symlink_root}"
}
trap cleanup EXIT

fail=0
check() {
  local desc="$1"
  shift
  if "$@"; then
    printf '%s\n' "ok   ${desc}"
  else
    printf '%s\n' "FAIL ${desc}" >&2
    fail=1
  fi
}

## The clean path must be ENTIRELY absent -- neither a symlink (test -e follows a
## symlink, so a dangling one would read absent) nor a regular file (a symlink
## header pre-fix was cp'd to a real file holding the TARGET's content, which
## test -L would miss). Only "no symlink AND no entry at all" proves no artifact.
absent() {
  ! test -L "$1" && ! test -e "$1"
}

## A tracked source that is itself a symlink of ANY extension must be refused
## (exit non-zero) with no clean artifact. codeql-prepare refuses globally, before
## the per-extension arm; exercising every extension guards against a regression
## that moved the check into one arm (the refusal exits on the first symlink hit,
## so each extension needs its own fixture).
assert_symlink_refused() {
  local ext="$1" sw rc
  sw="${symlink_root}/${ext}"
  mkdir -p -- "${sw}/usr"
  (
    cd -- "${sw}"
    git init -q .
    git config user.email 'test@example.invalid'
    git config user.name 'test'
    printf '%s\n' 'SECRET' > 'usr/secret_target'   ## stands in for a sensitive file
    ln -s 'secret_target' "usr/evil.${ext}#pkg"     ## symlinked tracked SOURCE
    git add -A
    git -c commit.gpgsign=false commit -qm 'symlink fixture'
  )
  rc=0
  ( cd -- "${sw}" && bash "${prepare}" ) >/dev/null 2>&1 || rc=$?
  check "symlinked .${ext} source refused (non-zero exit)" test "${rc}" -ne 0
  check "symlinked .${ext} source left no clean artifact" absent "${sw}/usr/evil.${ext}"
}

cd -- "${work}"
git init -q .
git config user.email 'test@example.invalid'
git config user.name 'test'

mkdir -p 'usr' 'usr/d.h#x'
printf '%s\n' 'HDR_V1' > 'usr/foo.h#pkg'
printf '%s\n' 'SRC'    > 'usr/bar.c#pkg'
printf '%s\n' 'LOOSE'  > 'usr/d.h#x/baz.c#pkg'   ## '.h#' mid-path, clean name is a .c
printf '%s\n' 'REAL'        > 'usr/real.h'       ## tracked untagged clean file
printf '%s\n' 'REAL_TAGGED' > 'usr/real.h#pkg'   ## collides with the tracked clean name

git add -A
git -c commit.gpgsign=false commit -qm 'fixture'

bash "${prepare}" >/dev/null

check 'header is a regular file'           test -f 'usr/foo.h'
check 'header is NOT a symlink'            test ! -L 'usr/foo.h'
check 'header content copied'              test "$(cat -- 'usr/foo.h')" = HDR_V1
check '.c is a symlink'                    test -L 'usr/bar.c'
check 'loose-glob .c stays a symlink'      test -L 'usr/d.h#x/baz.c'
check 'tracked clean file preserved'       test "$(cat -- 'usr/real.h')" = REAL
check 'tracked clean file still regular'   test ! -L 'usr/real.h'

## Idempotency: change the tagged header, re-run on the dirty tree, expect refresh.
printf '%s\n' 'HDR_V2' > 'usr/foo.h#pkg'
bash "${prepare}" >/dev/null
check 'header refreshed on re-run'         test "$(cat -- 'usr/foo.h')" = HDR_V2

## Fail-closed: a tracked source that is itself a symlink is pathological and must
## be REFUSED (exit non-zero), not materialized at the clean path (a symlink CodeQL
## follows out of the tree, or a copy of the target's content). This is the
## regression guard -- the pre-fix script materialized it and exited 0, so these
## FAIL there (the canary). Covered for a header (cp arm), a C source and a Python
## source (symlink arm).
assert_symlink_refused h
assert_symlink_refused c
assert_symlink_refused py

if [ "${fail}" -ne 0 ]; then
  printf '%s\n' 'FAIL: codeql-prepare regression test' >&2
  exit 1
fi
printf '%s\n' 'PASS: codeql-prepare regression test'
