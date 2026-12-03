#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent, matching the developer-meta-files-tests siblings

## Guards dm-packaging-helper-script's git-remote idempotency:
## - git_remote_is_noop is TRUE exactly when a 'git remote add/set-url/rm' would have no
##   effect (remote already at that url, already present, or already absent), so dry_run_or_run
##   skips the fork. This is what lets pkg_git_remotes_add re-run cheaply over ~60 repos when
##   the remotes already match (dm-tidy phase-1's free speedup) and stops it erroring on the
##   already-removed 'origin'.
## - dry_run_or_run in LIVE mode skips a no-op git-remote write and still RUNS a real one.
##   In particular 'git remote rm origin' with no origin is a clean no-op (rc 0, no error),
##   where the pre-fix code forked 'git remote rm' and failed "No such remote".
##
## Unit test of the REAL functions (extracted from the current script text, so no drift)
## against throwaway git repos. No root, no network, no build. Pre-fix dm-packaging-helper-script
## has no git_remote_is_noop, so extraction fails with a clear cause -> genuine regression gate.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
   dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
   dm_checkout="${HOME}/derivative-maker"
fi

pass_count=0
pass() {
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
   test_failures=$(( test_failures + 1 ))
   printf '%s\n' "FAIL: $*" >&2
}

rel='usr/bin/dm-packaging-helper-script'
candidates=()
[ -z "${DM_PACKAGING_HELPER_SCRIPT:-}" ] || candidates+=( "${DM_PACKAGING_HELPER_SCRIPT}" )
[ -z "${DEVELOPER_META_FILES_DIR:-}" ] || candidates+=( "${DEVELOPER_META_FILES_DIR}/${rel}" )
candidates+=( "${dm_checkout}/packages/kicksecure/developer-meta-files/${rel}" )
candidates+=( "/${rel}" )
subject=""
for candidate in "${candidates[@]}"; do
   if [ -r "${candidate}" ]; then
      subject="${candidate}"
      break
   fi
done
if [ -z "${subject}" ]; then
   printf '%s\n' "FATAL: dm-packaging-helper-script not found (set DM_PACKAGING_HELPER_SCRIPT)." >&2
   exit 1
fi

## Extract a function body: the closing brace is the only '}' at column 0.
extract_func() {
   local name="$1"
   awk -v n="${name}" '
      $0 ~ "^" n "\\(\\) \\{" { f=1 }
      f                        { print }
      f && /^\}/               { exit }
   ' "${subject}"
}

noop_text="$(extract_func git_remote_is_noop)"
dryrun_text="$(extract_func dry_run_or_run)"
if [ -z "${noop_text}" ]; then
   printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') predates git_remote_is_noop; point DEVELOPER_META_FILES_DIR at a checkout that has the git-remote idempotency change." >&2
   exit 1
fi
if [ -z "${dryrun_text}" ]; then
   printf '%s\n' "FATAL: could not extract dry_run_or_run from '${subject}'." >&2
   exit 1
fi
if [[ "${dryrun_text}" != *git_remote_is_noop* ]]; then
   printf '%s\n' "FATAL: resolved dry_run_or_run does not call git_remote_is_noop; subject '${subject}' predates the idempotent-skip wiring." >&2
   exit 1
fi

tmp_root="$(mktemp -d)"
## Scrub inherited git location vars so 'git' operates on the fixture, not a hook's repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
   GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

## A throwaway repo with remote 'foo' at URL_FOO (a syntactic url; never fetched).
URL_FOO='git@example.com:org/foo.git'
repo="$(mktemp -d -p "${tmp_root}")"
git -C "${repo}" init -q -b master
git -C "${repo}" remote add foo "${URL_FOO}"

## Run git_remote_is_noop inside the fixture repo; return its status (0 = would be a no-op).
is_noop() {
   (
      cd -- "${repo}"
      eval "${noop_text}"
      git_remote_is_noop "$@"
   )
}

## Assert git_remote_is_noop's result class for a command. want: 0 = no-op expected,
## 1 = change expected. Explicit if/else (no 'A && B || C', which SC2015 flags).
expect_noop() {
   local want="$1" msg="$2"
   shift 2
   local got=0
   is_noop "$@" || got=1
   if [ "${got}" -eq "${want}" ]; then
      pass "${msg}"
   else
      fail "${msg} (result class ${got}, wanted ${want})"
   fi
}

## --- git_remote_is_noop truth table --------------------------------------------------------
expect_noop 0 "set-url matching url -> no-op"                  git remote set-url foo "${URL_FOO}"
expect_noop 1 "set-url differing url -> change needed"         git remote set-url foo 'git@example.com:org/other.git'
expect_noop 0 "add existing remote -> no-op"                   git remote add foo "${URL_FOO}"
expect_noop 1 "add absent remote -> change needed"             git remote add bar "${URL_FOO}"
expect_noop 0 "rm absent 'origin' -> no-op (no spurious fork)" git remote rm origin
expect_noop 0 "remove absent remote (alias) -> no-op"          git remote remove bar
git -C "${repo}" remote add origin "${URL_FOO}"
expect_noop 1 "rm present 'origin' -> change needed"           git remote rm origin
git -C "${repo}" remote remove origin
## A non git-remote-write command is never a no-op (must execute normally).
expect_noop 1 "git clone -> not a git-remote write, executes"  git clone "${URL_FOO}" dest
expect_noop 1 "non-git command -> not matched"                 cp a b

## --- dry_run_or_run live-mode behavior -----------------------------------------------------
run_dry_or_run() {
   (
      cd -- "${repo}"
      # shellcheck disable=SC2034  ## read by the extracted dry_run_or_run
      batch_meta_dry_run='false'
      eval "${noop_text}"
      eval "${dryrun_text}"
      dry_run_or_run "$@"
   )
}

## A real change executes: set-url to a new url actually updates it.
run_dry_or_run git remote set-url foo 'git@example.com:org/changed.git' >/dev/null 2>&1 || true
if [ "$(git -C "${repo}" remote get-url foo)" = 'git@example.com:org/changed.git' ]; then
   pass "dry_run_or_run runs a real set-url (url updated)"
else
   fail "dry_run_or_run did not perform a needed set-url"
fi
## A matching set-url is skipped and returns success without error.
err="${tmp_root}/err"
if run_dry_or_run git remote set-url foo 'git@example.com:org/changed.git' 2>"${err}" && [ ! -s "${err}" ]; then
   pass "dry_run_or_run skips a matching set-url cleanly"
else
   fail "dry_run_or_run did not cleanly skip a matching set-url"
fi
## The headline behavioral fix: 'rm origin' with no origin is a clean no-op, not an error.
if run_dry_or_run git remote rm origin 2>"${err}" && [ ! -s "${err}" ]; then
   pass "dry_run_or_run: 'rm origin' with no origin is a clean no-op"
else
   printf '%s\n' "  (stderr: $(cat -- "${err}" 2>/dev/null))" >&2
   fail "dry_run_or_run: 'rm origin' with no origin errored (pre-fix behavior)"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
