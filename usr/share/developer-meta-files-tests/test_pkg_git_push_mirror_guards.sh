#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards the destination + signature gates of dm-packaging-helper-script's
## pkg_git_push_atomic_mirror (the bot-mirror-ONLY AI push). Threat model: an AI
## ACCIDENT / config drift misdirecting the mirror push, not a crafted-URL
## adversary.
##   1. The guard must validate the EFFECTIVE PUSH url, not the fetch url -- an
##      added/re-pointed --push url must be rejected (old code read the fetch url
##      and pushed anyway).
##   2. The host must match START-ANCHORED, not as a substring -- a url carrying
##      'github.com/<org>/' only inside its PATH (non-github host) must be
##      rejected (old code's unanchored '*...*' glob accepted it).
##   3. The push-time signature gate must reject an UNSIGNED branch tip (old code
##      verified nothing and pushed).
##   4. Every known-good mirror url FORM must still be accepted (the anchored
##      match must not over-reject a legitimate mirror remote).
##
## Sources the REAL script (source-able via was_executed) and drives the REAL
## function against throwaway git repos. No root, no network, no build, no push
## (dry_run_or_run is overridden with a recording sink). Tips are UNSIGNED, so no
## signing key is required; the destination tests stub the signature gate, and
## the signature test (case 3) relies on git verify-commit failing on an unsigned
## commit (which it does before invoking any gpg program).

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

## Scrub inherited git location vars BEFORE sourcing: run from a git hook, an
## inherited GIT_DIR makes every 'git -C "${repo}"' operate on the hook's repo.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE

## Source-safety probe (see the sibling includes-ai test): the script sources its
## helper-scripts + genmkfile siblings at top level from a dir it derives itself,
## so sourcing needs a FULL derivative-maker checkout, not a lone tree. Turn an
## absent dependency into a clear FATAL naming the cause.
subject_dir="$(cd -- "$(dirname -- "${subject}")" && pwd)"
if [ "${subject_dir}" = '/usr/bin' ]; then
  dm_src_dir="${HOME}/derivative-maker"
else
  dm_src_dir="$(cd -- "${subject_dir}/../../../../.." 2>/dev/null && pwd)" || dm_src_dir=''
fi
helper_probe="${dm_src_dir}/packages/kicksecure/helper-scripts/usr/libexec/helper-scripts/has.bsh"
if [ -z "${dm_src_dir}" ] || [ ! -r "${helper_probe}" ]; then
  printf '%s\n' "FATAL: cannot source '${subject}': its helper-scripts sibling ('${helper_probe}') is absent. Point DEVELOPER_META_FILES_DIR (or DM_PACKAGING_HELPER_SCRIPT) at a developer-meta-files checkout INSIDE a full derivative-maker tree, or install the helper-scripts package." >&2
  exit 1
fi

## Source the real script. was_executed means sourcing defines its functions and
## globals without running main(); top-level strict mode is armed only on the
## executed path, so this test's own options are unaffected.
# shellcheck disable=SC1090  # subject path resolved at runtime from DEVELOPER_META_FILES_DIR
source "${subject}"

## Fail with a clear cause if the resolved subject predates the dedicated AI push
## universe (and thus the mirror push this test drives).
if [ -z "${DM_AI_PUSH_BRANCHES_UNIVERSE+x}" ]; then
  printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') predates DM_AI_PUSH_BRANCHES_UNIVERSE; point DEVELOPER_META_FILES_DIR at a developer-meta-files checkout that has it." >&2
  exit 1
fi

tmp_root="$(mktemp -d)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

## A throwaway repo on 'master' with an 'ai' branch; both tips are UNSIGNED
## (commit.gpgsign forced off, so no signing key is needed). The caller wires the
## bot-mirror remote. Nothing is pushed (dry_run_or_run records).
make_repo() {
  local repo
  repo="$(mktemp -d -p "${tmp_root}")"
  git -C "${repo}" init -q -b master
  git -C "${repo}" -c commit.gpgsign=false -c user.name=t -c user.email=t@t \
    commit -q --allow-empty -m init
  git -C "${repo}" branch ai
  printf '%s\n' "${repo}"
}

## Drive the real pkg_git_push_atomic_mirror in ${repo}; set globals run_out
## (combined stdout+stderr) and run_rc (the function's exit status).
##
## The capture must NOT disable errexit inside the subshell: a push-time
## verification failure (internal_git_verify_ref -> git verify-commit, which
## fails on an unsigned tip) must abort BEFORE the push. A '|| '/'if' capture
## puts the whole subshell in bash's errexit-ignore context (even an inner
## 'set -o errexit' is overridden there), which would wrongly let the push
## proceed. So: a plain assignment under a scoped 'set +o errexit', with the
## command-substitution subshell re-arming errexit itself.
## stub_verify=true isolates the destination-url tests from the signature gate.
run_mirror_push() {
  local repo="${1}" stub_verify="${2:-false}"
  ## errexit briefly off: capture the exit status via a PLAIN assignment, not a
  ## '||'/'if' test -- the latter's errexit-ignore context propagates into the
  ## subshell and would suppress the push-time verify abort (see the note above).
  ## style-ok: R-011
  set +o errexit
  run_out="$(
    exec 2>&1
    set -o errexit
    cd -- "${repo}"
    ## Read by the real pkg_git_push_atomic_mirror (derivative-maker skip + messages).
    # shellcheck disable=SC2034
    batch_current_package_reponame='testrepo'
    ## Recording sink (allowed stub): capture the push argv instead of running it.
    # shellcheck disable=SC2317  # invoked indirectly by the sourced function
    dry_run_or_run() { printf '%s\n' "PUSH $*"; }
    if [ "${stub_verify}" = 'true' ]; then
      ## Isolation stub: force past the signature gate to test destination logic.
      # shellcheck disable=SC2317  # invoked indirectly by the sourced function
      internal_git_verify_ref() { :; }
    fi
    pkg_git_push_atomic_mirror
  )"
  run_rc=$?
  set -o errexit
}

## Assert the guard REFUSED: non-zero exit AND no push was recorded.
assert_rejected() {
  if [ "${run_rc}" -ne 0 ] && ! grep --quiet --fixed-strings -- 'PUSH ' <<< "${run_out}"; then
    pass "$1"
  else
    fail "$1 (rc=${run_rc}, out: '${run_out}')"
  fi
}

## Assert the guard ACCEPTED: zero exit AND a push recorded to the mirror org.
## DM_GITHUB_MIRROR provided by the sourced dm-packaging-helper-script.
# shellcheck disable=SC2154
assert_pushed_mirror() {
  if [ "${run_rc}" -eq 0 ] \
    && grep --quiet --fixed-strings -- 'PUSH ' <<< "${run_out}" \
    && grep --quiet --extended-regexp -- "(^|[[:space:]])${DM_GITHUB_MIRROR}([[:space:]]|\$)" <<< "${run_out}"; then
    pass "$1"
  else
    fail "$1 (rc=${run_rc}, out: '${run_out}')"
  fi
}

## 1. Valid mirror FETCH url, but the effective PUSH url re-pointed elsewhere.
##    The guard must validate the push url -> reject. (Old code read the fetch
##    url and pushed to the re-pointed target.)
repo1="$(make_repo)"
git -C "${repo1}" remote add "${DM_GITHUB_MIRROR}" "git@github.com:${DM_GITHUB_MIRROR}/testrepo.git"
git -C "${repo1}" remote set-url --add --push "${DM_GITHUB_MIRROR}" "${tmp_root}/elsewhere.git"
run_mirror_push "${repo1}" true
assert_rejected "re-pointed --push url is rejected (effective push url is validated, not the fetch url)"

## 2. A url whose 'github.com/<org>/' appears only inside the PATH, with a
##    non-github host. Start-anchored host match must reject it. example.com is
##    RFC 2606 (non-resolving).
repo2="$(make_repo)"
git -C "${repo2}" remote add "${DM_GITHUB_MIRROR}" \
  "ssh://git@example.com/github.com/${DM_GITHUB_MIRROR}/testrepo.git"
run_mirror_push "${repo2}" true
assert_rejected "path-embedded github.com host is rejected (host matched start-anchored, not as a substring)"

## 3. Valid mirror url, but an UNSIGNED branch tip -> the push-time signature
##    gate must reject (verify NOT stubbed). (Old code had no gate and pushed.)
repo3="$(make_repo)"
git -C "${repo3}" remote add "${DM_GITHUB_MIRROR}" "git@github.com:${DM_GITHUB_MIRROR}/testrepo.git"
run_mirror_push "${repo3}" false
assert_rejected "unsigned branch tip is rejected by the push-time signature gate"
## Bind the rejection to the SIGNATURE gate itself, not just any nonzero exit:
## the valid url passes step 1/2, so a nonzero-without-push could otherwise come
## from an unrelated failure in the push path and still read as a signature
## rejection. Require the gate's own diagnostic. (The gate fails closed on ANY
## verify-commit non-zero, including a missing verify dependency -- that is the
## intended behavior, so matching this message is sufficient.)
if grep --quiet --fixed-strings -- 'commit signature verification failed' <<< "${run_out}"; then
  pass "the unsigned-tip rejection came from the signature gate (its diagnostic is present)"
else
  fail "unsigned-tip rejection did not originate in the signature gate: '${run_out}'"
fi

## 4. Each known-good mirror url FORM is accepted and reaches the push (verify
##    stubbed). Guards against the anchored match over-rejecting a real remote.
for form_url in \
  "git@github.com:${DM_GITHUB_MIRROR}/testrepo.git" \
  "https://github.com/${DM_GITHUB_MIRROR}/testrepo.git" \
  "ssh://git@github.com/${DM_GITHUB_MIRROR}/testrepo.git"; do
  repo_ok="$(make_repo)"
  git -C "${repo_ok}" remote add "${DM_GITHUB_MIRROR}" "${form_url}"
  run_mirror_push "${repo_ok}" true
  assert_pushed_mirror "valid mirror url form accepted and pushed: '${form_url}'"
done

## 4b. The accepted push carries EXACTLY the verified branch refspecs, to EXACTLY
##     the validated url: it must disable server redirects (github 301-redirects a
##     transferred repo) and pin off ambient 'push.followTags' (unverified tag) and
##     'push.recurseSubmodules=on-demand' (unvalidated submodule remote). run_out
##     holds the last accepted push from case 4.
if grep --quiet --fixed-strings -- '-c http.followRedirects=false' <<< "${run_out}" \
  && grep --quiet --fixed-strings -- '--no-follow-tags' <<< "${run_out}" \
  && grep --quiet --fixed-strings -- '--recurse-submodules=no' <<< "${run_out}"; then
  pass "mirror push disables redirects and pins off tag-follow / submodule recursion"
else
  fail "mirror push does not fail closed on redirect / tag-follow / submodule recursion: '${run_out}'"
fi

## 5. A push url that passes the host+org PREFIX but carries a dot-segment
##    ('..' / '%2e%2e') or an extra path component. git/libcurl normalizes the
##    dot-segment AFTER the check and would reach another org, so the remainder
##    after '<org>/' must be a single clean repo component. 'other-org' is a
##    neutral placeholder.
for bad_url in \
  "https://github.com/${DM_GITHUB_MIRROR}/../other-org/testrepo.git" \
  "https://github.com/${DM_GITHUB_MIRROR}/%2e%2e/other-org/testrepo.git" \
  "git@github.com:${DM_GITHUB_MIRROR}/../other-org/testrepo.git"; do
  repo_bad="$(make_repo)"
  git -C "${repo_bad}" remote add "${DM_GITHUB_MIRROR}" "${bad_url}"
  run_mirror_push "${repo_bad}" true
  assert_rejected "dot-segment / multi-path push url rejected: '${bad_url}'"
done

## 6. Fail CLOSED even when the caller SUPPRESSES errexit. A function called on
##    the LHS of '||' (or an 'if'/'while' condition) runs its whole body with
##    errexit disabled, even under inherit_errexit -- so a gate that relies on
##    errexit alone would push regardless. Running pkg_git_push_atomic_mirror in
##    exactly that '( ... ) || true' context, an unsigned tip must still be
##    rejected (no push recorded). The sink appends to a file because the
##    suppressed subshell's own stdout is not captured here.
repo_ctx="$(make_repo)"
git -C "${repo_ctx}" remote add "${DM_GITHUB_MIRROR}" "git@github.com:${DM_GITHUB_MIRROR}/testrepo.git"
ctx_rec="$(mktemp -p "${tmp_root}")"
(
  cd -- "${repo_ctx}"
  # shellcheck disable=SC2034
  batch_current_package_reponame='testrepo'
  # shellcheck disable=SC2317  # invoked indirectly by the sourced function
  dry_run_or_run() { printf '%s\n' "PUSH $*" >> "${ctx_rec}"; }
  pkg_git_push_atomic_mirror
) || true
if [ -s "${ctx_rec}" ]; then
  fail "errexit-suppressed caller context still pushed an unsigned tip (fail-open): $(cat -- "${ctx_rec}")"
else
  pass "unsigned tip rejected even in an errexit-suppressed ('||'/'if') caller context"
fi

## 7. DM_GITHUB_MIRROR is interpolated into the url prefix, so it must itself be
##    ONE clean org component. A value carrying a path separator (here
##    'org-ai-assisted/sub') makes the prefix strip leave a clean-looking repo
##    name while the push lands under a different path -- it must be rejected
##    BEFORE any push. The scp form avoids an ambient insteadOf rewrite.
repo_org="$(make_repo)"
git -C "${repo_org}" remote add 'org-ai-assisted/sub' \
  'git@github.com:org-ai-assisted/sub/testrepo.git'
org_rec="$(mktemp -p "${tmp_root}")"
(
  cd -- "${repo_org}"
  # shellcheck disable=SC2030
  DM_GITHUB_MIRROR='org-ai-assisted/sub'
  # shellcheck disable=SC2034
  batch_current_package_reponame='testrepo'
  # shellcheck disable=SC2317  # invoked indirectly by the sourced function
  dry_run_or_run() { printf '%s\n' "PUSH $*" >> "${org_rec}"; }
  # shellcheck disable=SC2317  # invoked indirectly by the sourced function
  internal_git_verify_ref() { :; }
  pkg_git_push_atomic_mirror
) || true
if [ -s "${org_rec}" ]; then
  fail "a DM_GITHUB_MIRROR with a path separator was accepted (should die before push): $(cat -- "${org_rec}")"
else
  pass "DM_GITHUB_MIRROR with a path separator is rejected before any push"
fi

## 8. The signature gate must resolve the SAME object the push sends: verify runs
##    with --no-replace-objects, so a 'git replace' ref cannot swap a signed
##    object in for the unsigned tip that is actually pushed. Captured via a
##    recording stub -- no signing key or replace ref needed, and portable in CI.
verify_rec="$(mktemp -p "${tmp_root}")"
(
  # shellcheck disable=SC2317  # invoked indirectly by internal_git_verify_ref
  log_run_silent_if_success() { printf '%s\n' "$*" >> "${verify_rec}"; }
  internal_git_verify_ref 'refs/heads/ai'
  internal_git_verify_ref 'refs/tags/v1'
) || true
if [ "$(grep --count --fixed-strings -- '--no-replace-objects' "${verify_rec}")" -eq 2 ]; then
  pass "signature verification runs with --no-replace-objects (commit and tag)"
else
  fail "signature verification does not disable replacement refs: $(cat -- "${verify_rec}")"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
