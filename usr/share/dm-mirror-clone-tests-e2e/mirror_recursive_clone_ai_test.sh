#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## e2e: the published fork mirror's derivative-maker 'ai' branch MUST recursively
## clone clean -- every submodule gitlink pinned on parent 'ai' reachable on its
## resolved fork remote. This is the invariant the whole fork workflow relies on:
## 'ai' is the clean workflow branch, pinned ONLY to published (CI-fetchable) fork
## 'ai' tips. (Parent 'master' mirrors upstream Kicksecure/Whonix verbatim, INCLUDING
## upstream's own stale one-sided gitlink bumps, so 'master' is NOT expected to
## recursively clone -- that is the operator's 'not our ref <sha>' report, an
## accepted property of the mirror, not a bug. See the SKILL.md note and the
## test_pkg_git_push_unsigned_includes_ai.sh regression in developer-meta-files-tests.)
##
## Reproduces the operator report AND guards the fix: if a future parent-'ai'
## re-pin ever lands an unpublished / unreachable submodule gitlink, the recursive
## clone here fails with the same 'not our ref' this test's clean-'ai' baseline must
## never show.
##
## NETWORK e2e: clones ~60 submodules from github over the wire. Runs the REAL mirror
## config the cloned tree ships (ci/configure-fork-mirror), nothing hand-rolled. The
## whole flow runs under a PRISTINE, ANONYMOUS git context (see below), so it tests the
## TRUE external invariant -- that anyone can recursively clone the PUBLIC mirror's 'ai'
## clean -- not an artifact of the operator's personal ssh key / cached token.
##
## FAIL vs SKIP -- the detectability boundary (do NOT "improve" this by adding a
## 'repository not found' pattern; see WHY):
##  - FAIL only on a signal that UNAMBIGUOUSLY means a workflow regression and that
##    actually SURVIVES to stderr: 'not our ref <sha>' (a reachable remote missing a
##    pinned object -- the operator's exact report), 'No url found for submodule path'
##    (a gitlink with no '.gitmodules' URL), or a reachable mirror missing the 'ai' ref.
##  - SKIP (env-unmet) on ANY inability to REACH a remote. No git access mode yields an
##    unambiguous "deleted" signal, so a deletion cannot be told apart from a transient
##    outage and must NOT red the build:
##      * anonymous https to an absent/private repo -> github answers 401 (auth
##        required, to not leak existence), so git emits 'could not read Username ...
##        terminal prompts disabled', NEVER 'Repository not found'.
##      * authenticated access to an absent repo -> 'Repository not found', but that
##        SAME text is also a bad/stale/underscoped token on a repo that still exists.
##      * on the recursive submodule path git SWALLOWS the per-submodule cause (bad
##        transport, 404, DNS, refused, timeout) into one ambiguous wrapper, 'could not
##        get a repository handle for submodule <name>' -- so no stderr pattern there
##        can separate a structural defect from a flaky network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

suite_exit_helper="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common/suite-exit.bash"
[ -r "${suite_exit_helper}" ] || suite_exit_helper='/usr/share/dist-ai-tests-common/suite-exit.bash'
# shellcheck source=../dist-ai-tests-common/suite-exit.bash
source "${suite_exit_helper}"

mirror_org='org-ai-assisted'
mirror_url="https://github.com/${mirror_org}/derivative-maker.git"
branch='ai'

## Inherited git location vars would redirect every 'git -C <clone>' at the wrong
## repo (e.g. run from a git hook); scrub them before any git call.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE

## git is a hard dependency -- its ABSENCE is an ENVIRONMENT BUG (FATAL), never a
## skip (dist-ai rule: a required dependency that vanished must red the build, not
## quietly stop gating). Assert it loud BEFORE the network probe, so an absent git
## (exit 127) is not swallowed into env-unmet by the ls-remote guard below. No
## 'command -v' (R-090) -- a bare version call fails just as loud.
git --version >/dev/null 2>&1 || result_fail "git not installed -- required dependency absent (ENVIRONMENT BUG, not a skip)"

tmp_root="$(mktemp -d)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

clone_dir="${tmp_root}/dm"
log="${tmp_root}/clone.log"
probe_err="${tmp_root}/ls-remote.err"

## FORCE a pristine, ANONYMOUS git context for the ENTIRE flow, closing EVERY ambient
## channel that could inject a credential or rewrite the mirror URL. The test's whole
## value is proving PUBLIC anonymous cloneability, so any leaked credential/rewrite would
## either hang it on a prompt or let a NON-public pin clone as some identity -- a false
## PASS. Belt-and-braces, because git takes credentials / URL rewrites from many places:
##  - HOME -> scratch: drops ~/.gitconfig, ~/.netrc (a 'default'/'machine' entry
##    authenticates after a 401), ~/.ssh keys, ~/.config/git credential helpers.
##  - GIT_CONFIG_GLOBAL -> scratch (ci/configure-fork-mirror writes its https rewrites
##    HERE); GIT_CONFIG_NOSYSTEM=1 -> ignore /etc/gitconfig.
##  - unset GIT_CONFIG (singular) -> an old-style single-file override that CONFLICTS with
##    GIT_CONFIG_GLOBAL, so `git config --global` below aborts "only one config file at a
##    time" (exit 129) if inherited -> a spurious FAIL before the probe even runs.
##  - unset GIT_CONFIG_COUNT / GIT_CONFIG_PARAMETERS -> drop command-scope '-c' config
##    injected via env, which OUTRANKS the scratch global (an insteadOf / credential.helper
##    there would otherwise win). Unsetting COUNT disables the GIT_CONFIG_KEY_*/VALUE_* pairs
##    (git reads no keys without a count), so no per-key unset is needed.
##  - git init the scratch dir + run from it -> the scratch dir is its OWN repo boundary,
##    so git never ascends to a surrounding checkout's repo-local .git/config (whose
##    insteadOf would rewrite the mirror URL; NOSYSTEM / the scratch global do not cover
##    repo-local scope). A boundary repo is colon-proof, unlike GIT_CEILING_DIRECTORIES --
##    a colon-separated list with no escaping, so a ':' anywhere in the scratch path
##    silently disables it.
##  - GIT_SSH_COMMAND=/bin/false -> ssh is never needed (anonymous https only); forbid it
##    OUTRIGHT so no ssh-agent key, default key, or host-key path can authenticate OR hang
##    (BatchMode alone does NOT disable agent/key auth; SSH_AUTH_SOCK is then moot).
##  - unset GIT_ASKPASS + SSH_ASKPASS + GIT_TERMINAL_PROMPT=0 -> no credential prompt can
##    authenticate. BOTH askpass vars matter: git also falls back to SSH_ASKPASS for HTTPS
##    prompts (not only ssh), and GIT_TERMINAL_PROMPT=0 ALONE does NOT stop askpass.
##  - unset GIT_TEMPLATE_DIR -> git clone would otherwise copy its config (incl. an
##    insteadOf) into the new repo and rewrite the fetch (the ls-remote probe does not
##    use the template, so the probe passes and the clone silently goes elsewhere). Unset
##    BEFORE 'git init' below so the boundary repo gets no hostile template config either.
##  - credential.helper '' -> empty helper list (no stored/cached token).
gc="${tmp_root}/gitconfig-global"
export HOME="${tmp_root}"
export GIT_CONFIG_GLOBAL="${gc}"
export GIT_CONFIG_NOSYSTEM=1
export GIT_TERMINAL_PROMPT=0
export GIT_SSH_COMMAND='/bin/false'
unset GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_ASKPASS SSH_ASKPASS GIT_TEMPLATE_DIR NETRC
git init --quiet "${tmp_root}"
git config --global credential.helper ''
cd -- "${tmp_root}"

## Reachability + branch-presence probe:
##  - ls-remote fails (rc != 0) -> mirror unreachable (network, or absent/private which
##    anonymously is indistinguishable from an outage): env-unmet, never a FAIL.
##  - reachable but NO '${branch}' ref -> the clean workflow branch is gone/renamed:
##    FAIL. The exact regression the suite guards; 'git clone --branch' alone would
##    fall through to the env-unmet path, so the ref is asserted here while reachable.
##  - reachable WITH the ref -> proceed to the clone.
## The refspec is ANCHORED to refs/heads/${branch}: a bare '${branch}' pattern
## tail-matches (ls-remote matches the last path component), so 'ai' would also
## match a stray 'refs/heads/backup/ai' and mask a genuinely-missing refs/heads/ai
## as present. Require the EXACT ref line, so branch-absent still FAILs.
heads=""
ls_rc=0
heads="$(git ls-remote --heads -- "${mirror_url}" "refs/heads/${branch}" 2>"${probe_err}")" || ls_rc=$?
if [ "${ls_rc}" -ne 0 ]; then
  result_skip_env_unmet "github mirror unreachable: ${mirror_url}: $(grep --ignore-case --extended-regexp 'fatal|error' "${probe_err}" | head -1)"
fi
if ! grep --quiet --extended-regexp -- "[[:space:]]refs/heads/${branch}\$" <<< "${heads}"; then
  result_fail "mirror reachable but branch 'refs/heads/${branch}' absent on ${mirror_url}: the clean workflow branch is gone/renamed (workflow regression, not a network issue)"
fi

## Shallow superproject (history irrelevant; the pinned gitlink SHAs ride the tree),
## then the REAL fork-mirror rewrite the cloned tree ships, then a full recursive
## submodule update -- the step that fetches each pinned gitlink from its resolved
## fork remote and surfaces 'not our ref' on an unreachable pin.
if ! git clone --quiet --depth 1 --branch "${branch}" -- "${mirror_url}" "${clone_dir}" > "${log}" 2>&1; then
  ## A hard ref error is a FAIL; any other clone failure is treated as network (the
  ## probe above already proved the mirror reachable + branch present).
  if grep --quiet --fixed-strings -- 'not our ref' "${log}"; then
    result_fail "superproject clone of '${branch}' hit 'not our ref' (mirror pin unreachable): $(grep --only-matching --extended-regexp 'not our ref [0-9a-f]{40}' "${log}" | sort -u | tr '\n' ' ')"
  fi
  result_skip_env_unmet "superproject clone failed (treated as network): $(grep --ignore-case --extended-regexp 'fatal|error' "${log}" | head -1)"
fi

configure_fork_mirror="${clone_dir}/ci/configure-fork-mirror"
[ -x "${configure_fork_mirror}" ] || result_fail "cloned tree lacks executable ci/configure-fork-mirror"

## Single-org mirror: rewrite BOTH Kicksecure/* and Whonix/* to the one fork org.
## Writes its https rewrites into GIT_CONFIG_GLOBAL (the scratch config above), so the
## operator's ~/.gitconfig is untouched and resolution stays anonymous https.
##
## ACCEPTED, documented boundary -- this EXECUTES a script from the freshly-cloned
## mirror tree as the test user, UNSANDBOXED, on purpose. The trust boundary is the ORG
## ACCOUNT, not the ref: the only way a malicious configure-fork-mirror reaches this line
## is a push to org-ai-assisted/derivative-maker@ai, i.e. org write access -- at which
## point the attacker already owns derivative-maker's OWN CI, which clones this same tree
## and runs its ci/* helpers + full build unconfined. Confining this one exec while the
## project runs the whole cloned tree would be theater, and the suite's POINT is to run
## the REAL shipped ci/configure-fork-mirror, not a hand-rolled rewrite. (Same class as
## the settled cross-repo SHA-pin false positive: org account == trust boundary.)
"${configure_fork_mirror}" "${mirror_org}" "${mirror_org}" >> "${log}" 2>&1

sub_rc=0
git -C "${clone_dir}" submodule update --init --recursive --jobs 6 >> "${log}" 2>&1 || sub_rc=$?

## 'not our ref' survives the recursive path (it comes from a reachable remote whose
## pinned object is missing -- the operator's report) and is UNAMBIGUOUSLY structural.
if grep --quiet --fixed-strings -- 'not our ref' "${log}"; then
  result_fail "recursive submodule update hit 'not our ref' on '${branch}' (unreachable fork pin): $(grep --only-matching --extended-regexp 'not our ref [0-9a-f]{40}' "${log}" | sort -u | tr '\n' ' ')"
fi
if [ "${sub_rc}" -ne 0 ]; then
  ## No 'not our ref' but non-zero. The ONLY other structural signal that reliably
  ## survives is 'No url found for submodule path' (a gitlink with no '.gitmodules'
  ## URL), raised at the superproject level before the per-submodule clone. Every
  ## per-submodule cause (bad transport, 404, DNS, refused, timeout) is collapsed by
  ## git into the ambiguous 'could not get a repository handle for submodule <name>'
  ## and cannot be classified from stderr -- so anything else stays env-unmet (the
  ## suite's stated bias: never a false FAIL on a flaky network). See the header.
  if grep --quiet --fixed-strings -- 'No url found for submodule path' "${log}"; then
    result_fail "recursive submodule update hit a structural defect (rc=${sub_rc}): $(grep --fixed-strings 'No url found for submodule path' "${log}" | head -1)"
  fi
  result_skip_env_unmet "recursive submodule update failed, no structural signal (treated as network, rc=${sub_rc}): $(grep --ignore-case --extended-regexp 'fatal|error' "${log}" | tail -1)"
fi

printf '%s\n' "PASS: ${mirror_org}/derivative-maker @ ${branch} recursively cloned clean (no 'not our ref')"
result_pass
