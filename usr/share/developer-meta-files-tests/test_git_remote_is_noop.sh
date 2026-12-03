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
## Unit test of the REAL functions: it SOURCES the actual dm-packaging-helper-script (which is
## source-able -- its top-level body is behind a was_executed guard) and calls git_remote_is_noop
## / dry_run_or_run directly, so the subject's own init/dep bindings are in force and the test
## cannot drift from a copied function body. Drives throwaway git repos only; no root, no network,
## no build. The subject MUST be a checkout (never the installed /usr copy): a pre-fix checkout
## lacks git_remote_is_noop, so sourcing + the predates check below fail loud -> genuine gate.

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

## Resolve a CHECKOUT subject ONLY. The installed /usr/bin copy is deliberately NOT a candidate:
## production is byte-identical, but the point of this suite is to gate the CHECKOUT before it
## ships -- falling back to the installed file would silently test the wrong tree once the
## idempotency change is released. dist-ai-tests-all's wire sets DEVELOPER_META_FILES_DIR.
rel='usr/bin/dm-packaging-helper-script'
candidates=()
[ -z "${DM_PACKAGING_HELPER_SCRIPT:-}" ] || candidates+=( "${DM_PACKAGING_HELPER_SCRIPT}" )
[ -z "${DEVELOPER_META_FILES_DIR:-}" ] || candidates+=( "${DEVELOPER_META_FILES_DIR}/${rel}" )
candidates+=( "${dm_checkout}/packages/kicksecure/developer-meta-files/${rel}" )
subject=""
for candidate in "${candidates[@]}"; do
   if [ -r "${candidate}" ]; then
      subject="${candidate}"
      break
   fi
done
if [ -z "${subject}" ]; then
   printf '%s\n' "FATAL: dm-packaging-helper-script CHECKOUT not found -- set DEVELOPER_META_FILES_DIR (or DM_PACKAGING_HELPER_SCRIPT) to a developer-meta-files checkout inside a full derivative-maker tree. The installed /usr copy is intentionally not used." >&2
   exit 1
fi

## Scrub inherited git location vars BEFORE sourcing: run from a git hook, an inherited GIT_DIR
## makes every 'git -C "${repo}"' operate on the hook's repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
   GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE

## Source-safety probe. dm-packaging-helper-script sources its helper-scripts + genmkfile SIBLING
## packages at top level, OUTSIDE the was_executed guard, from a dir it derives itself (five levels
## up from its own usr/bin). So sourcing it needs a FULL derivative-maker checkout; otherwise the
## top-level 'source .../helper-scripts/...' aborts THIS test under errexit with git's terse "No
## such file". Turn an absent dependency into a clear FATAL (dist-ai rule: a required dep absent is
## a loud FATAL, never a skip).
subject_dir="$(cd -- "$(dirname -- "${subject}")" && pwd)"
dm_src_dir="$(cd -- "${subject_dir}/../../../../.." 2>/dev/null && pwd)" || dm_src_dir=''
helper_probe="${dm_src_dir}/packages/kicksecure/helper-scripts/usr/libexec/helper-scripts/has.bsh"
if [ -z "${dm_src_dir}" ] || [ ! -r "${helper_probe}" ]; then
   printf '%s\n' "FATAL: cannot source '${subject}': its helper-scripts sibling ('${helper_probe}') is absent. Point DEVELOPER_META_FILES_DIR at a developer-meta-files checkout INSIDE a full derivative-maker tree, or install the helper-scripts package." >&2
   exit 1
fi

## Source the real script. The was_executed guard means sourcing defines its functions + globals
## (including batch_meta_dry_run) without running main(); top-level strict mode is armed only on
## the executed path, so this test's own options are unaffected.
# shellcheck disable=SC1090  # subject path resolved at runtime from DEVELOPER_META_FILES_DIR
source "${subject}"

## Predates checks: fail with a clear cause (not a misleading assertion) when the resolved subject
## lacks the idempotency change or its wiring into dry_run_or_run.
if ! declare -F git_remote_is_noop >/dev/null; then
   printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') predates git_remote_is_noop; point DEVELOPER_META_FILES_DIR at a checkout that has the git-remote idempotency change." >&2
   exit 1
fi
dryrun_def="$(declare -f dry_run_or_run)"
if [[ "${dryrun_def}" != *git_remote_is_noop* ]]; then
   printf '%s\n' "FATAL: resolved dry_run_or_run does not call git_remote_is_noop; subject '${subject}' predates the idempotent-skip wiring." >&2
   exit 1
fi

tmp_root="$(mktemp -d)"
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

## Recording 'git' shim: logs every git invocation's argv, then forwards to the REAL git (captured
## by absolute path BEFORE the shim goes on PATH, so no recursion). Used to PROVE whether the real
## 'git remote set-url' is actually invoked -- a same-value set-url ALSO exits 0 with empty stderr,
## so success alone cannot distinguish a genuine SKIP from a redundant WRITE.
real_git="$(type -P git)"
bin_dir="${tmp_root}/bin"
mkdir -- "${bin_dir}"
gitlog="${tmp_root}/gitcalls.log"
cat > "${bin_dir}/git" <<EOF
#!/bin/bash
printf '%s\n' "git \$*" >> "${gitlog}"
exec "${real_git}" "\$@"
EOF
chmod +x -- "${bin_dir}/git"

## Run the REAL git_remote_is_noop inside the fixture; return its status (0 = would be a no-op).
is_noop() {
   ( cd -- "${repo}" && git_remote_is_noop "$@" )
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
## Run the REAL dry_run_or_run in the fixture (LIVE mode); return its exit status. PATH carries
## the recording git shim so a genuine-vs-skipped write is observable in ${gitlog}.
run_dry() {
   printf '%s' '' > "${gitlog}"
   (
      cd -- "${repo}"
      PATH="${bin_dir}:${PATH}"
      ## Read by the real (sourced) dry_run_or_run; 'false' selects LIVE (non-dry) mode.
      # shellcheck disable=SC2034  ## consumed by the sourced dry_run_or_run, not locally
      batch_meta_dry_run='false'
      dry_run_or_run "$@"
   )
}

CHANGED='git@example.com:org/changed.git'
## A real change EXECUTES and its exit status is 0: assert BOTH (a '|| true' would mask a set-url
## that updated the url yet returned nonzero).
rc=0
run_dry git remote set-url foo "${CHANGED}" >/dev/null 2>&1 || rc=$?
new_url="$(git -C "${repo}" remote get-url foo)"
if [ "${rc}" -eq 0 ] && [ "${new_url}" = "${CHANGED}" ] && grep --quiet 'git remote set-url' "${gitlog}"; then
   pass "dry_run_or_run runs a real set-url (exit 0, url updated, set-url invoked)"
else
   fail "dry_run_or_run did not perform a needed set-url (rc=${rc}, url=${new_url})"
fi

## foo is now at CHANGED. A matching set-url must be SKIPPED: prove the real 'git remote set-url'
## is NOT invoked (success+empty-stderr cannot prove it -- a redundant same-value write succeeds
## silently too). The ONLY git calls recorded must be git_remote_is_noop's get-url probe.
rc=0
run_dry git remote set-url foo "${CHANGED}" >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ] && ! grep --quiet 'git remote set-url' "${gitlog}"; then
   pass "dry_run_or_run skips a matching set-url (real 'git remote set-url' never invoked)"
else
   printf '%s\n' "  (git calls: $(tr '\n' ';' < "${gitlog}" 2>/dev/null))" >&2
   fail "dry_run_or_run did not skip a matching set-url (rc=${rc})"
fi

## The headline behavioral fix: 'rm origin' with no origin is a clean no-op (exit 0, no error) and
## the real 'git remote rm' is NOT invoked; the pre-fix code forked it and failed "No such remote".
rc=0
run_dry git remote rm origin >/dev/null 2>&1 || rc=$?
if [ "${rc}" -eq 0 ] && ! grep --quiet 'git remote rm' "${gitlog}"; then
   pass "dry_run_or_run: 'rm origin' with no origin is a clean no-op (not invoked, no error)"
else
   printf '%s\n' "  (git calls: $(tr '\n' ';' < "${gitlog}" 2>/dev/null))" >&2
   fail "dry_run_or_run: 'rm origin' with no origin was invoked or errored (pre-fix behavior)"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
