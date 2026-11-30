#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dm-clean-regenerable-caches: auto-remove regenerable
## Python tool caches (__pycache__, .mypy_cache, .pytest_cache) that local
## test/mypy runs leave in the source tree, so they never FATAL a packaging run
## or the dm-check-unicode scan (a manual pre-clean is a step easy to forget).
##
## Safe by construction, and this guards it:
##   * removes ONLY a cache dir holding ZERO git-tracked files (untracked
##     residue); a cache dir with a tracked file is a real surprise -> FATAL
##     (exit 1), never deleted;
##   * '--dry-run' reports, mutates nothing, but STILL surfaces a tracked
##     surprise (exit 1) so it cannot pass silently;
##   * usage errors (no dir, bad dir, unknown option) -> exit 2.
##
## Also asserts dm-packaging-helper-script actually WIRES the tool (not merely
## ships it beside it): an unwired tool would leave check_prerequisites FATALing
## on the very caches this is meant to auto-clean -- the false-green an
## existence-only check misses.
##
## Drives the REAL scripts from the checkout (no synthetic copy): resolved from
## DEVELOPER_META_FILES_DIR (standalone component checkout) or the
## derivative-maker submodule path. A missing REQUIRED subject is FATAL, not a
## skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## GIT_DIR and friends override 'git -C'; a caller with them set (a hook, a submodule
## foreach) would make the fixture's git ops touch the CALLER's repo instead of the
## temp tree. Scrub them before any git command.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
  dm_checkout="${HOME}/derivative-maker"
fi
dmf_bin="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}/usr/bin"
tool="${dmf_bin}/dm-clean-regenerable-caches"
helper="${dmf_bin}/dm-packaging-helper-script"
if [ ! -x "${tool}" ]; then
  printf '%s\n' "FATAL: dm-clean-regenerable-caches not found/executable at '${tool}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi
if [ ! -r "${helper}" ]; then
  printf '%s\n' "FATAL: dm-packaging-helper-script not found at '${helper}'." >&2
  exit 1
fi

pass() {
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  printf '%s\n' "FAIL: $*" >&2
  test_failures=$((test_failures + 1))
}
## check <msg> <got> <want>
check() {
  if [ "$2" = "$3" ]; then
    pass "$1"
  else
    fail "$1 (got [$2] want [$3])"
  fi
}
## run the tool WITHOUT aborting this errexit shell on its non-zero exit (several
## cases EXPECT a non-zero rc). Sets RC and OUT.
run() {
  OUT="$("${tool}" "$@" 2>&1)" && RC=0 || RC=$?
}
## count cache dirs remaining under a tree.
has_cache() {
  find "$1" -type d \( -name __pycache__ -o -name .mypy_cache -o -name .pytest_cache \) | wc -l
}
## present/gone state of a path, as printf output (R-034: no echo).
dir_state() {
  if [ -d "$1" ]; then printf '%s' present; else printf '%s' gone; fi
}
file_state() {
  if [ -f "$1" ]; then printf '%s' present; else printf '%s' gone; fi
}

## ---- INTEGRATION: dm-packaging-helper-script WIRES the tool ------------------
## STRUCTURAL smoke-test (NOT a proof of invocation): confirm the helper references
## dm-clean-regenerable-caches by its path-call ("${MYDIR}/...") and that --dry-run
## reaches it, so the realistic regressions -- tool shipped-but-unwired, or the
## --dry-run flag dropped -- are caught before check_prerequisites FATALs on caches.
## Deliberately a DEAD-SIMPLE grep, NOT a shell parser: it CAN be fooled by crafted
## non-invocations (a string echoing the path form, a trailing '# --dry-run' comment,
## a one-branch helper, a '/'-split line continuation) and does not prove BOTH code
## paths invoke the tool. Growing the matcher to chase those just reinvents a shell
## parser -- each patch surfaces the next edge; full invocation proof is the
## BEHAVIORAL follow-up (see CLAUDE.md: recorder stub + run check_prerequisites).
## Match '/dm-clean-regenerable-caches' not the bare basename so a bare-word MENTION
## is not read as wired; strip comment-only lines before joining continuations so a
## comment backslash cannot fuse onto the real line; '|| true' so an all-comment /
## empty helper fails cleanly instead of aborting the runner under errexit.
helper_code="$( grep -vE '^[[:space:]]*#' -- "${helper}" || true )"
helper_joined="$( printf '%s\n' "${helper_code}" | sed -e ':a' -e '/\\$/{N;s/\\\n/ /;ba}' )"
wire_lines="$( printf '%s\n' "${helper_joined}" | grep -E '/dm-clean-regenerable-caches' || true )"
if [ -n "${wire_lines}" ]; then
  pass "dm-packaging-helper-script invokes dm-clean-regenerable-caches (wired, not just shipped)"
else
  fail "dm-packaging-helper-script never calls dm-clean-regenerable-caches -- the auto-clean is unwired"
fi
case "${wire_lines}" in
  *'--dry-run'*)
    pass "dm-packaging-helper-script wires the --dry-run path (batch_meta_dry_run)"
    ;;
  *)
    fail "dm-packaging-helper-script does not wire the --dry-run path of the tool"
    ;;
esac

## ---- BEHAVIORAL: drive the real tool ----------------------------------------
work="$(mktemp --directory)"
test_cleanup_handler() {
  safe-rm --recursive --force -- "${work}"
}
trap test_cleanup_handler EXIT
root="${work}/tree"
mkdir --parents -- "${root}"
git -C "${root}" init --quiet
git -C "${root}" config user.email test@example.com
git -C "${root}" config user.name test

seed_untracked_caches() {
  ## untracked __pycache__ (binary .pyc), untracked .mypy_cache (text json, no
  ## trailing newline -- the dm-check-unicode trigger), untracked .pytest_cache,
  ## and a plain tracked-able dir that must be left alone.
  mkdir --parents -- "${root}/a/__pycache__" "${root}/b/.mypy_cache" "${root}/c/.pytest_cache" "${root}/plain"
  printf '%s'       'x'        > "${root}/a/__pycache__/m.cpython-313.pyc"
  printf '%s'       '{"k":1}'  > "${root}/b/.mypy_cache/x.json"
  printf '%s'       'p'        > "${root}/c/.pytest_cache/CACHEDIR.TAG"
  printf '%s'       'keep'     > "${root}/plain/file.txt"
}

## Phase A: only untracked caches -> --dry-run reports, mutates nothing, exit 0.
seed_untracked_caches
run --dry-run -- "${root}"
check "A: dry-run exit 0" "${RC}" "0"
check "A: dry-run mutates nothing (3 caches remain)" "$(has_cache "${root}")" "3"
case "${OUT}" in
  *'would remove'*)
    pass "A: dry-run reports what it would remove"
    ;;
  *)
    fail "A: dry-run did not report a would-remove line"
    ;;
esac

## Phase B: a TRACKED file inside a __pycache__ is a surprise. Staged == tracked
## for ls-files (a commit would trip a cruft pre-commit hook anyway).
mkdir --parents -- "${root}/tracked/__pycache__"
printf '%s' 'realsource' > "${root}/tracked/__pycache__/committed.pyc"
git -C "${root}" add --force -- tracked/__pycache__/committed.pyc
## dry-run SURFACES the surprise (exit 1) yet still mutates nothing.
run --dry-run -- "${root}"
check "B: dry-run surfaces tracked surprise (exit 1)" "${RC}" "1"
check "B: dry-run still mutates nothing (4 caches remain)" "$(has_cache "${root}")" "4"
## real run: removes the 3 untracked, FATALs (exit 1) on the tracked one, keeps it.
run -- "${root}"
check "B: real run exit 1 on tracked surprise" "${RC}" "1"
check "B: removed untracked __pycache__" "$(dir_state "${root}/a/__pycache__")" "gone"
check "B: removed untracked .mypy_cache" "$(dir_state "${root}/b/.mypy_cache")" "gone"
check "B: removed untracked .pytest_cache" "$(dir_state "${root}/c/.pytest_cache")" "gone"
check "B: PRESERVED the tracked cache dir" "$(dir_state "${root}/tracked/__pycache__")" "present"
check "B: PRESERVED the tracked cache FILE content" \
  "$(cat -- "${root}/tracked/__pycache__/committed.pyc" 2>/dev/null)" "realsource"
check "B: preserved the plain dir" "$(dir_state "${root}/plain")" "present"
case "${OUT}" in
  *'git-tracked files'*)
    pass "B: FATAL message names the tracked-files reason"
    ;;
  *)
    fail "B: FATAL message did not explain the tracked-files refusal"
    ;;
esac

## Phase C: unstage + drop the surprise, add a fresh untracked cache -> clean run
## exit 0, tree cache-free, the plain file untouched.
git -C "${root}" rm --quiet --cached --force -- tracked/__pycache__/committed.pyc
safe-rm --recursive --force -- "${root}/tracked/__pycache__"
mkdir --parents -- "${root}/d/__pycache__"
printf '%s' 'y' > "${root}/d/__pycache__/n.pyc"
run -- "${root}"
check "C: clean run exit 0" "${RC}" "0"
check "C: removed all caches" "$(has_cache "${root}")" "0"
check "C: plain file untouched" "$(file_state "${root}/plain/file.txt")" "present"

## Phase D: no caches at all -> exit 0 (nothing to do).
run -- "${root}"
check "D: no-cache run exit 0" "${RC}" "0"

## Phase E: usage errors -> exit 2.
run
check "E: no argument -> exit 2" "${RC}" "2"
run -- "/nonexistent/does/not/exist"
check "E: non-existent dir -> exit 2" "${RC}" "2"
run --bogus -- "${root}"
check "E: unknown option -> exit 2" "${RC}" "2"

## Phase F: a NON-git tree makes the 'git ls-files' verification FAIL. Swallowing
## that failure into an empty listing would authorize deleting a cache whose
## tracked contents were never verified, so cleanup must REFUSE (exit 1) and
## PRESERVE the cache rather than delete on an unverifiable query.
nogit="$(mktemp --directory)"
mkdir --parents -- "${nogit}/a/__pycache__"
printf '%s' 'x' > "${nogit}/a/__pycache__/m.pyc"
run -- "${nogit}"
check "F: non-git tree refuses (exit 1)" "${RC}" "1"
check "F: non-git tree PRESERVES the unverifiable cache" \
  "$(dir_state "${nogit}/a/__pycache__")" "present"
check "F: non-git tree PRESERVES the unverifiable cache FILE content" \
  "$(cat -- "${nogit}/a/__pycache__/m.pyc" 2>/dev/null)" "x"
case "${OUT}" in
  *'git query failed'*)
    pass "F: message names the git-query-failed reason"
    ;;
  *)
    fail "F: message did not name the git-query-failed refusal"
    ;;
esac
safe-rm --recursive --force -- "${nogit}"

## Phase G: a cache whose PARENT path embeds a NEWLINE must not be split on that
## newline (line-splitting would target an unrelated prefix). NUL-delimited
## discovery keeps the full path intact, so an unrelated real dir sharing the
## prefix SURVIVES while the newline cache itself is still removed.
gtree="$(mktemp --directory)"
git -C "${gtree}" init --quiet
git -C "${gtree}" config user.email t@t
git -C "${gtree}" config user.name t
mkdir --parents -- "${gtree}/scratch"
printf '%s' 'KEEPME' > "${gtree}/scratch/sentinel"
## A parent dir whose name embeds a literal newline (ANSI-C quoting, no printf format).
weird="${gtree}/scratch"$'\n'"x"
mkdir --parents -- "${weird}/__pycache__"
printf '%s' 'y' > "${weird}/__pycache__/n.pyc"
run -- "${gtree}"
check "G: newline-path run exit 0" "${RC}" "0"
check "G: unrelated 'scratch' dir SURVIVES the newline split" \
  "$(file_state "${gtree}/scratch/sentinel")" "present"
check "G: the newline cache dir was removed" \
  "$(dir_state "${weird}/__pycache__")" "gone"
safe-rm --recursive --force -- "${gtree}"

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-clean-regenerable-caches auto-clean + wiring."
