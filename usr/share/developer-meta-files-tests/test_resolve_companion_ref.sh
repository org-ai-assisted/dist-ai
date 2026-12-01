#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pin the companion-branch resolution in developer-meta-files'
## .github/actions/resolve-companion-ref/resolve-companion-ref.sh.
##
## WHY IT EXISTS: dist-ai was pinned to 'master' for every consumer.
## dist-ai holds the tests; consumers hold the behaviour those tests
## assert. A change altering both could not be tested atomically -- the
## consumer PR ran against dist-ai@master with the OLD expectations
## (red), and pushing new expectations to dist-ai master first broke
## dist-ai's own CI against the consumer's unchanged master (also red).
## No green path between the two states.
##
## The resolver breaks that: a same-named branch in dist-ai wins, so both
## halves of a cross-repo change travel under one branch name.
##
## The fallback direction is what actually matters. Every failure mode --
## no companion, no branch name, an unreachable repo -- must land on
## 'master', because this runs in front of unrelated jobs and must never
## be the thing that fails them.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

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

## A LOCAL repository standing in for dist-ai, carrying one companion
## branch named 'ai'.
##
## Hermetic on purpose. An earlier version probed github.com for a branch
## that really existed -- and merging the PR which carried that branch
## auto-deleted it, so the test silently started measuring the fallback
## path and failed. An assertion whose subject can be deleted by
## unrelated work is not an assertion. This also takes the network out of
## every case.
companion_remote="${work}/fake-dist-ai"
git -c init.defaultBranch=master init --quiet --bare -- "${companion_remote}"
seed="${work}/seed"
git -c init.defaultBranch=master init --quiet -- "${seed}"
printf '%s\n' 'seed' > "${seed}/file"
git -C "${seed}" -c core.hooksPath=/dev/null add --all
git -C "${seed}" \
   -c core.hooksPath=/dev/null \
   -c user.name='test' -c user.email='test@example.com' \
   commit --quiet --message 'seed'
git -C "${seed}" -c core.hooksPath=/dev/null branch ai
git -C "${seed}" push --quiet -- "${companion_remote}" master ai

## Bait for the ls-remote tail-match hole: a TAG literally named
## 'refs/heads/tagbait' (stored at refs/tags/refs/heads/tagbait) with NO branch
## of that name. An exit-code-only probe of pattern 'refs/heads/tagbait'
## tail-matches this tag and false-positives; an exact field compare must not.
git -C "${seed}" -c core.hooksPath=/dev/null tag 'refs/heads/tagbait' ai
git -C "${seed}" push --quiet -- "${companion_remote}" 'refs/tags/refs/heads/tagbait'

## Bait for the C-unescape hole: a real branch 'a"i' (a double quote is a
## valid refname char). ls-remote's wildmatch unescapes the pattern
## 'refs/heads/a\"i' to 'refs/heads/a"i' and returns this branch, so a
## compare target that ALSO unescapes the backslash (the old
## 'awk -v ref=') false-matches and emits the invalid raw name 'a\"i'. A
## byte-exact bash compare keeps the backslash and falls through.
## '\"' not '\/': mawk -- the default /usr/bin/awk on the Debian/Ubuntu CI
## images -- does NOT unescape '\/' (so a '\/' canary silently passes even
## on the regressed awk there), while '\"' is a standard escape unescaped
## by mawk, gawk, busybox awk AND git wildmatch alike.
git -C "${seed}" -c core.hooksPath=/dev/null branch 'a"i' ai
git -C "${seed}" push --quiet -- "${companion_remote}" 'a"i'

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

## dist-ai is the repo under test there, not a dependency.
check 'dist-ai resolves to its own commit' 'deadbeefcafe' \
   'org-ai-assisted/dist-ai' 'deadbeefcafe' 'ai' 'org-ai-assisted/dist-ai'

## The companion hit, against the local stand-in above. A branch that
## does NOT exist would make this indistinguishable from the fallback,
## which is the whole point of asserting it.
check 'an existing companion branch wins' 'ai' \
   'org-ai-assisted/some-consumer' 'sha1' 'ai' 'org-ai-assisted/dist-ai' "${companion_remote}"

## Every fallback path. All must reach 'master' rather than fail.
check 'no companion branch falls back' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'no-such-branch-9f3a2b' 'org-ai-assisted/dist-ai' "${companion_remote}"
check 'an empty branch name falls back' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' '' 'org-ai-assisted/dist-ai'
check 'the branch literally named master falls back' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'master' 'org-ai-assisted/dist-ai'
check 'an unreachable remote falls back, does not fail' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'ai' 'org-ai-assisted/dist-ai' "${work}/no-such-repo-9f3a2b"
## A tag whose name tail-matches refs/heads/<branch> must NOT be taken for the
## branch -- only an exact refs/heads/<branch> output line counts.
check 'a tag tail-matching refs/heads/<branch> does not false-positive' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'tagbait' 'org-ai-assisted/dist-ai' "${companion_remote}"
## A backslash in the branch name must NOT C-unescape into a different ref.
## ls-remote returns the real 'refs/heads/a"i', but the probed name is the
## literal 'a\"i' -- a byte-exact compare keeps the backslash and falls to
## 'master'; the old 'awk -v ref=' unescaped '\"' to '"', false-matched,
## and emitted the invalid raw 'a\"i'.
check 'a backslash branch name does not C-unescape into a different ref' 'master' \
   'org-ai-assisted/some-consumer' 'sha1' 'a\"i' 'org-ai-assisted/dist-ai' "${companion_remote}"
## A probe that prints a matching ref line and THEN fails must still fall to
## 'master': git can emit matched refs before detecting a mid-stream
## transport disconnect, so the resolver must gate the match on ls-remote's
## EXIT STATUS, not trust partial stdout. A fake 'git' on PATH forces the
## print-then-fail: it writes refs/heads/topic, then exits 1.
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
