#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards publishing when the remote holds a commit the local checkout lacks (a merged Dependabot
## PR). test-results-deploy must merge it BEFORE regenerating, and site-deploy must refuse BEFORE
## the long gate -- otherwise the push is a non-fast-forward and every run fails at its very end.
##
## Drives the REAL tools against a real bare origin; rsync, the gate and the Pages API are stubbed.
##
## CANARY: without the merge, the pushed history lacks the remote commit and the push is refused.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
repo_root="$(cd -- "${script_dir}/../../.." && pwd)"
deploy="${repo_root}/usr/bin/test-results-deploy"
[ -x "${deploy}" ] || deploy='/usr/bin/test-results-deploy'
site_deploy="${repo_root}/usr/bin/site-deploy"
[ -x "${site_deploy}" ] || site_deploy='/usr/bin/site-deploy'
if [ ! -x "${deploy}" ] || [ ! -x "${site_deploy}" ]; then
   printf '%s\n' "test-results-deploy / site-deploy not found" >&2
   exit 1
fi

pass=0
fail=0
result() {
   if [ "$2" = 'true' ]; then
      printf '%s\n' "PASS: $1"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: $1" "  output: ${3:-}" >&2
      fail=$((fail + 1))
   fi
}

work="$(mktemp --directory)"
cleanup() {
   # shellcheck disable=SC2317  ## invoked via the EXIT trap
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## Only this fixture's git config: no operator hooks, signing or merge settings.
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL="${work}/gitconfig"
git config --global user.email 'test@example.com'
git config --global user.name 'Test'
git config --global init.defaultBranch master
## The operator's settings that a plain merge would trip over.
git config --global merge.ff false
git config --global merge.verifySignatures true

origin="${work}/origin.git"
git init --quiet --bare "${origin}"
pages="${work}/org-ai-assisted.github.io"
git init --quiet "${pages}"
git -C "${pages}" remote add origin "${origin}"
mkdir --parents -- "${pages}/automated-test-results"
printf '%s\n' 'one' > "${pages}/workflow"
git -C "${pages}" add -- workflow
git -C "${pages}" commit --quiet -m 'init'
git -C "${pages}" push --quiet origin master

other="${work}/other"
git clone --quiet "${origin}" "${other}"
## land_remote_commit CONTENT: a commit reaches the remote behind the checkout's back.
land_remote_commit() {
   git -C "${other}" -c merge.verifySignatures=false pull --quiet --ff-only origin master
   printf '%s\n' "$1" > "${other}/workflow"
   git -C "${other}" commit --quiet --all -m "remote $1"
   git -C "${other}" push --quiet origin master
   git -C "${other}" rev-parse HEAD
}

bin="${work}/bin"
mkdir --parents -- "${bin}"
gate_calls="${work}/gate.calls"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${bin}/rsync"
printf '%s\n' '#!/bin/bash' "printf '%s\n' ran >> '${gate_calls}'" > "${bin}/gate"
cat > "${bin}/github-api" <<'STUB'
#!/bin/bash
case "$2" in
   *'/deployments?'*) printf '%s\n' '[{"id":1}]' ;;
   *'/deployments/'*'/statuses'*) printf '%s\n' '[{"state":"success"}]' ;;
   *) printf '%s\n' '[]' ;;
esac
STUB
chmod +x -- "${bin}/rsync" "${bin}/gate" "${bin}/github-api"

out=''
rc=0
run_driver() {
   rc=0
   out="$(PATH="${bin}:${PATH}" HOME="${work}" SOURCE_DATE_EPOCH=1700000000 \
      SITE_DEPLOY_WEBSITE_TESTS="${bin}/gate" \
      TEST_RESULTS_SITE_DEPLOY="${site_deploy}" \
      TEST_RESULTS_DEPLOY_TARGET='stub' TEST_RESULTS_PAGES_REPO="${pages}" \
      TEST_RESULTS_PAGES_OWNER_REPO='org-ai-assisted/org-ai-assisted.github.io' \
      TEST_RESULTS_CONFIRM_TIMEOUT=5 \
         "${deploy}" 2>&1)" || rc="$?"
}
run_site_deploy() {
   rc=0
   safe-rm --force -- "${gate_calls}"
   out="$(PATH="${bin}:${PATH}" HOME="${work}" SITE_DEPLOY_NO_CONFIRM=1 \
      SITE_DEPLOY_WEBSITE_TESTS="${bin}/gate" \
         "${site_deploy}" --repo "${pages}" "$@" 2>&1)" || rc="$?"
}
is_published() {
   [ "$(git -C "${origin}" rev-parse master)" = "$(git -C "${pages}" rev-parse HEAD)" ] \
      && git -C "${origin}" merge-base --is-ancestor "$1" master
}

## A diverged checkout: an unpublished local commit plus a commit only the remote has.
git -C "${pages}" commit --quiet --allow-empty -m 'stranded local commit'
stranded="$(git -C "${pages}" rev-parse HEAD)"
remote_commit="$(land_remote_commit two)"

run_site_deploy
ok='false'
[ "${rc}" -ne 0 ] && [ ! -e "${gate_calls}" ] && [[ "${out}" == *"${remote_commit}"* ]] && ok='true'
result 'site-deploy refuses a diverged checkout before running the gate' "${ok}" "${out}"

run_site_deploy --check-only
ok='false'
[ "${rc}" -eq 0 ] && [ -e "${gate_calls}" ] && ok='true'
result 'site-deploy --check-only still gates a diverged checkout' "${ok}" "${out}"

run_driver
ok='false'
[ "${rc}" -eq 0 ] && is_published "${remote_commit}" && is_published "${stranded}" && ok='true'
result 'test-results-deploy merges the remote commit and publishes both sides' "${ok}" "${out}"
ok='false'
[ "$(cat -- "${pages}/workflow")" = 'two' ] && [ -z "$(git -C "${pages}" status --porcelain)" ] && ok='true'
result 'the merged file is checked out and the worktree is clean' "${ok}" "$(git -C "${pages}" status --porcelain)"

## A checkout that is only behind needs no merge commit.
remote_commit="$(land_remote_commit three)"
run_driver
ok='false'
[ "${rc}" -eq 0 ] && is_published "${remote_commit}" \
   && [ "$(git -C "${pages}" rev-list --merges --count "${remote_commit}..HEAD")" -eq 0 ] && ok='true'
result 'a merely-behind checkout fast-forwards' "${ok}" "${out}"

## An earlier run committed results but could not refresh the shared index, and was not pushed.
printf '%s\n' 'result' > "${pages}/automated-test-results/stale.html"
cp -- "${pages}/.git/index" "${work}/index.before"
git -C "${pages}" add -- automated-test-results
git -C "${pages}" commit --quiet -m 'unpushed results'
cp -- "${work}/index.before" "${pages}/.git/index"
remote_commit="$(land_remote_commit stale-index)"
run_driver
ok='false'
[ "${rc}" -eq 0 ] && is_published "${remote_commit}" && ok='true'
result 'a stale shared index does not block the merge' "${ok}" "${out}"

## A conflicted `git am` has no MERGE_HEAD; its conflict stages survive a deploy run.
printf '%s\n' 'patched' > "${pages}/automated-test-results/stale.html"
git -C "${pages}" commit --quiet --all -m 'patch'
git -C "${pages}" format-patch --quiet -1 --output="${work}/results.patch"
git -C "${pages}" reset --quiet --hard HEAD~1
printf '%s\n' 'local' > "${pages}/automated-test-results/stale.html"
git -C "${pages}" commit --quiet --all -m 'local result'
git -C "${pages}" am --quiet --3way "${work}/results.patch" > /dev/null 2>&1 || true
land_remote_commit during-am > /dev/null
before="$(git -C "${pages}" ls-files --unmerged)"
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [ -n "${before}" ] \
   && [ "$(git -C "${pages}" ls-files --unmerged)" = "${before}" ] && ok='true'
result 'an unresolved git am conflict is left alone' "${ok}" "${out}"
## Resolved but not yet continued: no conflict stages left, only the state directory.
git -C "${pages}" add -- automated-test-results
before="$(git -C "${pages}" rev-parse HEAD)"
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [ "$(git -C "${pages}" rev-parse HEAD)" = "${before}" ] && ok='true'
result 'a resolved but unfinished git am is left alone' "${ok}" "${out}"
git -C "${pages}" am --abort

## A cherry-pick of two commits, the first resolved and committed: only the sequencer is left.
git -C "${pages}" checkout --quiet -b picks HEAD~1
for pick in 1 2; do
   printf '%s\n' "pick ${pick}" > "${pages}/automated-test-results/stale.html"
   git -C "${pages}" commit --quiet --all -m "pick ${pick}"
done
git -C "${pages}" checkout --quiet master
git -C "${pages}" cherry-pick picks~1 picks > /dev/null 2>&1 || true
printf '%s\n' 'resolved' > "${pages}/automated-test-results/stale.html"
git -C "${pages}" commit --quiet --all -m 'pick 1 resolved'
before="$(git -C "${pages}" rev-parse HEAD)"
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [ -e "${pages}/.git/sequencer" ] && [ ! -e "${pages}/.git/CHERRY_PICK_HEAD" ] \
   && [ "$(git -C "${pages}" rev-parse HEAD)" = "${before}" ] && ok='true'
result 'a half-done cherry-pick sequence is left alone' "${ok}" "${out}"
git -C "${pages}" cherry-pick --quit
git -C "${pages}" branch --quiet -D picks

git -C "${pages}" bisect start > /dev/null
before="$(git -C "${pages}" rev-parse HEAD)"
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [ "$(git -C "${pages}" rev-parse HEAD)" = "${before}" ] && ok='true'
result 'a running bisect is left alone' "${ok}" "${out}"
git -C "${pages}" bisect reset > /dev/null 2>&1

## An inherited GIT_DIR names another repository.
remote_commit="$(land_remote_commit foreign-dir)"
before="$(git -C "${other}" rev-parse HEAD)"
export GIT_DIR="${other}/.git"
run_driver
unset -v GIT_DIR
ok='false'
[ "${rc}" -eq 0 ] && is_published "${remote_commit}" \
   && [ "$(git -C "${pages}" merge-base "${remote_commit}" HEAD)" = "${remote_commit}" ] \
   && [ "$(git -C "${other}" rev-parse HEAD)" = "${before}" ] && ok='true'
result 'an inherited GIT_DIR is ignored' "${ok}" "${out}"

## An inherited GIT_INDEX_FILE names another repository's index.
land_remote_commit foreign-index > /dev/null
cp -- "${other}/.git/index" "${work}/foreign.index"
export GIT_INDEX_FILE="${work}/foreign.index"
run_driver
unset -v GIT_INDEX_FILE
ok='false'
[ "${rc}" -eq 0 ] && cmp --silent -- "${other}/.git/index" "${work}/foreign.index" && ok='true'
result 'an inherited GIT_INDEX_FILE is ignored' "${ok}" "${out}"

## origin/master is never merged into another branch.
land_remote_commit side > /dev/null
git -C "${pages}" checkout --quiet -b elsewhere
before="$(git -C "${pages}" rev-parse HEAD)"
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [ "$(git -C "${pages}" rev-parse elsewhere)" = "${before}" ] && ok='true'
result 'another checked-out branch is left alone' "${ok}" "${out}"
git -C "${pages}" checkout --quiet master

## A conflict fails before the gate and leaves no half-done merge.
printf '%s\n' 'local' > "${pages}/workflow"
git -C "${pages}" commit --quiet --all -m 'conflicting local commit'
before="$(git -C "${pages}" rev-parse HEAD)"
land_remote_commit four > /dev/null
safe-rm --force -- "${gate_calls}"
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [ ! -e "${gate_calls}" ] && [ ! -e "${pages}/.git/MERGE_HEAD" ] \
   && [ "$(git -C "${pages}" rev-parse HEAD)" = "${before}" ] && ok='true'
result 'a merge conflict fails early and is aborted' "${ok}" "${out}"

## A merge somebody is resolving by hand survives a deploy run.
git -C "${pages}" fetch --quiet origin
git -C "${pages}" -c merge.verifySignatures=false merge --quiet origin/master > /dev/null 2>&1 || true
printf '%s\n' 'resolved by hand' > "${pages}/workflow"
git -C "${pages}" add -- workflow
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [ -e "${pages}/.git/MERGE_HEAD" ] \
   && [ "$(cat -- "${pages}/workflow")" = 'resolved by hand' ] && ok='true'
result 'a merge in progress is left alone' "${ok}" "${out}"

## A symlink could lead the generator's pruning out of the checkout.
git -C "${pages}" merge --abort
git -C "${pages}" -c merge.verifySignatures=false merge --quiet --strategy-option=theirs --no-edit origin/master
before="$(git -C "${pages}" rev-parse HEAD)"
ln --symbolic -- . "${other}/link"
git -C "${other}" add -- link
land_remote_commit five > /dev/null
run_driver
ok='false'
[ "${rc}" -ne 0 ] && [[ "${out}" == *'contains a symlink'* ]] \
   && [ "$(git -C "${pages}" rev-parse HEAD)" = "${before}" ] && ok='true'
result 'a remote symlink is refused' "${ok}" "${out}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
