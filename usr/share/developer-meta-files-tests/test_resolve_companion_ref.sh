#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pin the companion-ref resolution in developer-meta-files'
## .github/actions/resolve-companion-ref/resolve-companion-ref.sh.
##
## WHY IT EXISTS: a companion pinned to a fixed branch cannot test a
## cross-repo change atomically. dist-ai holds the tests, consumers hold the
## behaviour those tests assert, and helper-scripts / genmkfile hold libraries
## the consumer's code builds against. A consumer change needing a matching
## companion change has no green path: the consumer runs against the
## companion's OLD state (red), and landing the companion half first breaks its
## CI against the consumer's unchanged side (also red).
##
## THE RULE (first match wins):
##   1. the companion's own commit when it IS the repo under test;
##   2. a SAME-NAMED companion branch, so both halves of a coordinated change
##      travel under one branch name -- EXCEPT the branch name 'master' (and an
##      empty / unusable name), which is EXEMPT from this same-named lookup and
##      falls through to step 3 (a consumer's master must test against the live
##      integration line, not its own stale master);
##   3. else the companion's 'ai' integration line ('master' is a lagging
##      upstream mirror);
##   4. else 'master' as the final safety net, only when 'ai' is absent or
##      unprobeable.
##
## The fallback DIRECTION is what actually matters: every probe failure -- an
## unreachable repo, a missing git -- must land on a real ref, never fail the
## unrelated job it runs in front of.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Isolate every git invocation below from an inherited git environment, so the
## whole fixture (the seed repo, every push, the hooksPath pins) operates only on
## its own temp repos (matches the sibling idiom in test_pkg_git_* ).
## - UNSET the location overrides: GIT_DIR and friends BEAT `git -C` (which only
##   changes the cwd), so an inherited one would misdirect a fixture git write.
## - UNSET GIT_CONFIG (single-file redirect) and the inline-config vars
##   GIT_CONFIG_COUNT / GIT_CONFIG_PARAMETERS, which inject command-scope config
##   that overrides even the /dev/null files below (e.g. core.fsmonitor, a
##   pushInsteadOf URL rewrite, protocol.file.allow=never).
## - EXPORT (not unset) GIT_CONFIG_GLOBAL / GIT_CONFIG_SYSTEM = /dev/null: that is
##   git's mechanism to SUPPRESS user/system config. Unsetting them is backwards --
##   it drops a caller's isolation and falls back to the real ~/.gitconfig,
##   $XDG_CONFIG_HOME/git/config and /etc/gitconfig. Exported so child git inherits.
## (unset is a no-op under nounset when the var is already unset.)
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
   GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR \
   GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

## The subject lives in the developer-meta-files checkout, wired by
## dist-ai-tests-all via --component developer-meta-files. Absent
## subject -> exit 1 (FATAL): a required subject absent is an environment
## bug that must fail loud, not skip (R-220).
if [ -z "${DEVELOPER_META_FILES_DIR:-}" ]; then
   printf '%s\n' 'FATAL: test_resolve_companion_ref: DEVELOPER_META_FILES_DIR unset.' >&2
   exit 1
fi

resolver="${DEVELOPER_META_FILES_DIR}/.github/actions/resolve-companion-ref/resolve-companion-ref.sh"
if [ ! -x "${resolver}" ]; then
   printf '%s\n' "FATAL: test_resolve_companion_ref: '${resolver}' not found." >&2
   exit 1
fi

work=''
pass_count=0
fail_count=0

# shellcheck disable=SC2317  # invoked via the EXIT trap, not inline
cleanup() {
   ## '|| true': a failing cleanup must not replace the suite's verdict.
   [ -z "${work}" ] || safe-rm --recursive --force -- "${work}" || true
}
trap cleanup EXIT

work="$(mktemp --directory)"

## Hermetic LOCAL stand-ins for a companion repo -- no network, no dependence
## on which branches happen to exist on github.com. An earlier version probed
## a real branch, and merging the PR that carried it auto-deleted the branch,
## so the test silently began measuring the fallback and failed. An assertion
## whose subject can be deleted by unrelated work is not an assertion.
##
## with_ai:  a companion carrying 'master' + 'ai' + a non-ai coordinated
##           branch 'coordx' (the common case: the 'ai' integration line is
##           present, so the 'else ai' fallback is reachable).
## without_ai: a companion carrying ONLY 'master' (no integration line, so the
##           'else master' safety net is reached).
with_ai="${work}/companion-with-ai"
without_ai="${work}/companion-without-ai"
git -c init.defaultBranch=master init --quiet --bare -- "${with_ai}"
git -c init.defaultBranch=master init --quiet --bare -- "${without_ai}"
## core.hooksPath=/dev/null on the sender only covers pre-push; the local-path
## receiving repos run their OWN receive hooks, and a global ~/.gitconfig
## core.hooksPath would apply a failing hook here and abort the fixture push
## under errexit. Pin it off on each bare repo (local config beats global).
git -C "${with_ai}" config core.hooksPath /dev/null
git -C "${without_ai}" config core.hooksPath /dev/null

seed="${work}/seed"
git -c init.defaultBranch=master init --quiet -- "${seed}"
printf '%s\n' 'seed' > "${seed}/file"
git -C "${seed}" -c core.hooksPath=/dev/null add --all
git -C "${seed}" \
   -c core.hooksPath=/dev/null \
   -c user.name='test' -c user.email='test@example.com' \
   commit --quiet --message 'seed'
git -C "${seed}" -c core.hooksPath=/dev/null branch ai
git -C "${seed}" -c core.hooksPath=/dev/null branch coordx
## without_ai gets master only; with_ai gets the full set.
git -C "${seed}" -c core.hooksPath=/dev/null push --quiet -- "${without_ai}" master
git -C "${seed}" -c core.hooksPath=/dev/null push --quiet -- "${with_ai}" master ai coordx

## Bait for the ls-remote tail-match hole: a TAG literally named
## 'refs/heads/tagbait' (stored at refs/tags/refs/heads/tagbait) with NO branch
## of that name. An exit-code-only probe of pattern 'refs/heads/tagbait'
## tail-matches this tag and false-positives; an exact field compare must not
## (it then falls through to the 'ai' line, not the bait name).
git -C "${seed}" -c core.hooksPath=/dev/null tag 'refs/heads/tagbait' ai
git -C "${seed}" -c core.hooksPath=/dev/null push --quiet -- "${with_ai}" 'refs/tags/refs/heads/tagbait'

## Bait for the C-unescape hole: a real branch 'a"i' (a double quote is a valid
## refname char). ls-remote's wildmatch unescapes the pattern 'refs/heads/a\"i'
## to 'refs/heads/a"i' and returns this branch, so a compare target that ALSO
## unescapes the backslash (the old 'awk -v ref=') false-matches and emits the
## invalid raw name 'a\"i'. A byte-exact bash compare keeps the backslash and
## falls through to the 'ai' line. '\"' not '\/': mawk -- the default
## /usr/bin/awk on the Debian/Ubuntu CI images -- does NOT unescape '\/' (so a
## '\/' canary silently passes even on the regressed awk), while '\"' is a
## standard escape unescaped by mawk, gawk, busybox awk AND git wildmatch alike.
git -C "${seed}" -c core.hooksPath=/dev/null branch 'a"i' ai
git -C "${seed}" -c core.hooksPath=/dev/null push --quiet -- "${with_ai}" 'a"i'

## Run the resolver and echo the ref it chose.
## Args: repo, sha, branch, companion-repo, [remote-url], [path-prefix].
## path-prefix (6th, optional) is prepended to PATH so a test can shim 'git'.
resolve() {
   local out
   out="${work}/github_output"
   ## Truncate with printf, not ':' -- R-130 forbids ':' as a command.
   printf '%s' '' > "${out}"
   GITHUB_OUTPUT="${out}" \
   PATH="${6:+$6:}${PATH}" \
   THIS_REPO="$1" THIS_SHA="$2" BRANCH_NAME="$3" COMPANION_REPO="$4" \
   COMPANION_REMOTE_URL="${5:-}" \
      "${resolver}" 2>/dev/null || true
   sed -n 's/^ref=//p' "${out}"
}

## Args: description, expected, then up to six resolve() arguments.
check() {
   local desc want got
   desc="$1"
   want="$2"
   shift 2
   got="$(resolve "$@")"
   if [ "${got}" = "${want}" ]; then
      pass_count=$(( pass_count + 1 ))
      printf '%s\n' "PASS: ${desc} -> ${got}"
   else
      fail_count=$(( fail_count + 1 ))
      printf '%s\n' "FAIL: ${desc} -> got ${got:-<empty>}, want ${want}" >&2
   fi
}

## --- step 1: the companion is testing itself -> its own commit -------------
check 'dist-ai resolves to its own commit' 'deadbeefcafe' \
   'org-ai-assisted/dist-ai' 'deadbeefcafe' 'ai' 'org-ai-assisted/dist-ai'

## --- step 2: a same-named companion branch wins ----------------------------
## The 'ai' branch under test resolves to the companion 'ai'. (On its own this
## cannot distinguish step 2 from the step-3 'ai' fallback -- 'coordx' below
## does, by proving a NON-ai same-named branch wins OVER the 'ai' fallback.)
check 'the ai branch resolves to the companion ai branch' 'ai' \
   'org-ai-assisted/some-consumer' 'sha1' 'ai' 'org-ai-assisted/dist-ai' "${with_ai}"
## Same-named precedence: branch 'coordx' exists in the companion AND so does
## 'ai'; the same-named branch must win, NOT the 'ai' fallback. got 'ai' here
## would mean step 2 was skipped.
check 'a non-ai same-named branch wins over the ai fallback' 'coordx' \
   'org-ai-assisted/some-consumer' 'sha1' 'coordx' 'org-ai-assisted/dist-ai' "${with_ai}"

## --- step 3: else the companion ai line (CANARIES: old code emitted master) -
## The core of this change: a consumer's MASTER must resolve to the companion's
## 'ai' integration line, not stale master -- this is what lets a consumer's
## master CI see a coordinated library change that has not yet reached the
## companion's master. Old code short-circuited 'master' straight to 'master'.
check 'the master branch resolves to the companion ai line' 'ai' \
   'org-ai-assisted/some-consumer' 'sha1' 'master' 'org-ai-assisted/dist-ai' "${with_ai}"
## An empty branch name (unusable as a probe pattern) also reaches the ai line.
## Old code fell straight to 'master'.
check 'an empty branch name resolves to the companion ai line' 'ai' \
   'org-ai-assisted/some-consumer' 'sha1' '' 'org-ai-assisted/dist-ai' "${with_ai}"
## A named branch with NO same-named companion falls through to the ai line
## (not master). Old code fell to 'master'.
check 'a branch with no same-named companion resolves to the ai line' 'ai' \
   'org-ai-assisted/some-consumer' 'sha1' 'no-such-branch-9f3a2b' 'org-ai-assisted/dist-ai' "${with_ai}"

## --- step 4: safety net -> master, only when there is no ai line -----------
## The companion has master only (no 'ai'); master must be the result -- the
## fallback is a real ref, never a hard failure.
check 'master branch falls back to master when the companion has no ai line' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'master' 'org-ai-assisted/dist-ai' "${without_ai}"
check 'an unresolvable branch falls back to master when there is no ai line' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'no-such-branch-9f3a2b' 'org-ai-assisted/dist-ai' "${without_ai}"
## An unreachable remote: BOTH the same-named probe and the 'ai' probe fail
## (fail-open), so the safety net 'master' is reached -- the job is never
## reddened by the probe.
check 'an unreachable remote falls back to master, does not fail' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'ai' 'org-ai-assisted/dist-ai' "${work}/no-such-repo-9f3a2b"

## --- ls-remote discipline: exact match, no C-unescape, exit-status gate -----
## A tag whose name tail-matches refs/heads/<branch> must NOT be taken for the
## branch: only an exact refs/heads/<branch> output line counts. A regression
## would emit the bait name 'tagbait'; a correct resolver falls through to the
## companion 'ai' line.
check 'a tag tail-matching refs/heads/<branch> does not false-positive' 'ai' \
   'org-ai-assisted/some-consumer' 'sha1' 'tagbait' 'org-ai-assisted/dist-ai' "${with_ai}"
## A backslash in the branch name must NOT C-unescape into a different ref.
## ls-remote returns the real 'refs/heads/a"i', but the probed name is the
## literal 'a\"i'; a byte-exact compare keeps the backslash and falls through
## to the 'ai' line. The old 'awk -v ref=' unescaped '\"' to '"', false-matched,
## and emitted the invalid raw 'a\"i'.
check 'a backslash branch name does not C-unescape into a different ref' 'ai' \
   'org-ai-assisted/some-consumer' 'sha1' 'a\"i' 'org-ai-assisted/dist-ai' "${with_ai}"
## A probe that prints a matching ref line and THEN fails must NOT select it:
## git can emit matched refs before detecting a mid-stream transport
## disconnect, so the resolver gates on ls-remote's EXIT STATUS, not partial
## stdout. A fake 'git' writes refs/heads/topic then exits 1 regardless of args,
## so BOTH the same-named and the 'ai' probe fail -> 'master'.
probe_shim="${work}/probe-shim"
mkdir -p "${probe_shim}"
cat > "${probe_shim}/git" <<'SHIM'
#!/bin/bash
printf '%s\t%s\n' '0000000000000000000000000000000000000001' 'refs/heads/topic'
exit 1
SHIM
chmod +x "${probe_shim}/git"
check 'a probe that prints a ref then fails falls back to master' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'topic' 'org-ai-assisted/dist-ai' \
   'https://example.invalid/x.git' "${probe_shim}"

printf '%s\n' '' "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ]
