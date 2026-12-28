#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards the split of the published site over two repos: test-results-deploy publishes the results
## repo and never writes to the homepage repo, and site-deploy gates the results repo as the combined
## site a visitor gets: the PUBLISHED homepage with the results commit at its mount path.
##
## Drives the REAL tools and generator against real bare origins; rsync, the gate and the Pages API
## are stubbed.
##
## CANARY: a homepage read from the worktree instead of the published tip shows the draft header; a
## gate run on the results checkout alone lacks the homepage's index.html.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./homepage-fixture.bsh
source "${script_dir}/homepage-fixture.bsh"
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

## Only this fixture's git config: no operator hooks or signing.
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL="${work}/gitconfig"
git config --global user.email 'test@example.com'
git config --global user.name 'Test'
git config --global init.defaultBranch master

homepage="${work}/org-ai-assisted.github.io"
make_homepage "${homepage}"
## A copy of the results in the homepage repo is hidden by the results repo's own pages.
mkdir -- "${homepage}/automated-test-results"
printf '%s\n' 'stale' > "${homepage}/automated-test-results/stale.html"
git -C "${homepage}" add -- automated-test-results
git -C "${homepage}" commit --quiet -m 'old results'
git -C "${homepage}" push --quiet origin master
homepage_tip="$(git -C "${homepage}" rev-parse HEAD)"
## Unpublished homepage work must reach neither the results pages nor the gate.
printf '%s\n' '<header>draft header</header>' '<footer>draft footer</footer>' > "${homepage}/index.html"
git -C "${homepage}" commit --quiet --all -m 'unpublished'
printf '%s\n' 'uncommitted' > "${homepage}/draft.html"
homepage_before="$(git -C "${homepage}" rev-parse HEAD; git -C "${homepage}" status --porcelain)"

origin="${work}/origin.git"
git init --quiet --bare "${origin}"
results="${work}/automated-test-results"
git init --quiet "${results}"
git -C "${results}" remote add origin "${origin}"
mkdir --parents -- "${results}/.github/workflows" "${results}/pruned-run"
printf '%s\n' 'one' > "${results}/.github/workflows/pages.yml"
printf '%s\n' 'old' > "${results}/pruned-run/index.html"
git -C "${results}" add -- .github pruned-run
git -C "${results}" commit --quiet -m 'init'
git -C "${results}" push --quiet origin master

bin="${work}/bin"
mkdir --parents -- "${bin}"
gate_tree="${work}/gate.tree"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${bin}/rsync"
## Gate stub: keeps the site name and a copy of the tree it was pointed at.
cat > "${bin}/gate" <<STUB
#!/bin/bash
mkdir --parents -- '${gate_tree}'
printf '%s\n' "\$1" > '${work}/gate.site'
printf '%s\n' "\${ORG_AI_ASSISTED_REPO}" > '${work}/gate.dir'
cp --recursive -- "\${ORG_AI_ASSISTED_REPO}/." '${gate_tree}/'
STUB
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
## run_driver EPOCH: a new epoch changes the generated overview, so there is something to commit.
run_driver() {
   rc=0
   safe-rm --recursive --force -- "${gate_tree}"
   out="$(PATH="${bin}:${PATH}" HOME="${work}" XDG_CACHE_HOME="${work}/cache" SOURCE_DATE_EPOCH="$1" \
      SITE_DEPLOY_WEBSITE_TESTS="${bin}/gate" \
      TEST_RESULTS_SITE_DEPLOY="${site_deploy}" \
      TEST_RESULTS_DEPLOY_TARGET='stub' TEST_RESULTS_REPO="${results}" \
      TEST_RESULTS_PAGES_OWNER_REPO='org-ai-assisted/automated-test-results' \
      TEST_RESULTS_CONFIRM_TIMEOUT=5 \
         "${deploy}" 2>&1)" || rc="$?"
}
run_site_deploy() {
   rc=0
   safe-rm --recursive --force -- "${gate_tree}"
   out="$(PATH="${bin}:${PATH}" HOME="${work}" XDG_CACHE_HOME="${work}/cache" SITE_DEPLOY_NO_CONFIRM=1 \
      SITE_DEPLOY_WEBSITE_TESTS="${bin}/gate" \
         "${site_deploy}" --repo "${results}" "$@" 2>&1)" || rc="$?"
}
is_published() {
   [ "$(git -C "${origin}" rev-parse master)" = "$(git -C "${results}" rev-parse HEAD)" ]
}

## A workflow edit in progress is not results data.
printf '%s\n' 'two' > "${results}/.github/workflows/pages.yml"
run_driver 1700000000
ok='false'
[ "${rc}" -eq 0 ] && is_published && ok='true'
result 'the results repo is committed and pushed' "${ok}" "${out}"
ok='false'
[ "$(git -C "${origin}" show master:.github/workflows/pages.yml)" = 'one' ] \
   && [ "$(cat -- "${results}/.github/workflows/pages.yml")" = 'two' ] && ok='true'
result 'a workflow edit in progress is neither committed nor pruned' "${ok}" "${out}"
git -C "${results}" commit --quiet --all -m 'workflow'
ok='false'
[ ! -e "${results}/pruned-run" ] && [ -z "$(git -C "${origin}" ls-tree -r master -- pruned-run)" ] && ok='true'
result 'a rolled-over run is removed from the published tree' "${ok}" "${out}"
ok='false'
page="$(git -C "${origin}" show master:index.html)"
[[ "${page}" == *'published header'* ]] && [[ "${page}" == *'published footer'* ]] \
   && [[ "${page}" != *'draft'* ]] && ok='true'
result 'the results pages carry the published header and footer' "${ok}" "${page}"
ok='false'
[ "$(git -C "${homepage}" rev-parse HEAD; git -C "${homepage}" status --porcelain)" = "${homepage_before}" ] \
   && [ "$(git -C "${homepage}.origin" rev-parse master)" = "${homepage_tip}" ] && ok='true'
result 'the homepage repo is untouched' "${ok}" "${out}"

ok='false'
[ "$(cat -- "${work}/gate.site")" = 'org-ai-assisted.github.io' ] \
   && [[ "$(cat -- "${gate_tree}/index.html")" == *'published header'* ]] \
   && [ ! -e "${gate_tree}/draft.html" ] \
   && cmp --silent -- "${gate_tree}/automated-test-results/index.html" "${results}/index.html" && ok='true'
result 'the gate sees the published homepage with the results mounted in it' "${ok}" "${out}"
ok='false'
[ ! -e "${gate_tree}/automated-test-results/stale.html" ] \
   && [ ! -e "${gate_tree}/automated-test-results/.github" ] && ok='true'
result 'the gate sees only the results that get published' "${ok}" "$(ls -A -- "${gate_tree}/automated-test-results")"
ok='false'
[ ! -e "$(cat -- "${work}/gate.dir")" ] && ok='true'
result 'the combined tree is removed after the gate' "${ok}" "$(cat -- "${work}/gate.dir")"

## Inherited git variables name another repository.
foreign_before="$(git -C "${homepage}" rev-parse HEAD)"
export GIT_DIR="${homepage}/.git" GIT_INDEX_FILE="${homepage}/.git/index"
run_driver 1700100000
unset -v GIT_DIR GIT_INDEX_FILE
ok='false'
[ "${rc}" -eq 0 ] && is_published && [ "$(git -C "${homepage}" rev-parse HEAD)" = "${foreign_before}" ] && ok='true'
result 'inherited GIT_DIR and GIT_INDEX_FILE are ignored' "${ok}" "${out}"

## A pre-push hook runs the gate with GIT_DIR set to the results repo.
rc=0
safe-rm --recursive --force -- "${gate_tree}"
out="$(cd -- "${results}" && GIT_DIR="${results}/.git" HOME="${work}" XDG_CACHE_HOME="${work}/cache" \
   SITE_DEPLOY_WEBSITE_TESTS="${bin}/gate" "${site_deploy}" --repo "${results}" --check-only 2>&1)" || rc="$?"
ok='false'
[ "${rc}" -eq 0 ] && [[ "$(cat -- "${gate_tree}/index.html")" == *'published header'* ]] && ok='true'
result 'the gate composes the site under an inherited GIT_DIR' "${ok}" "${out}"

## Someone else's unfinished git work is left alone.
head_before="$(git -C "${results}" rev-parse HEAD)"
git -C "${results}" checkout --quiet --detach
run_driver 1700150000
ok='false'
[ "${rc}" -ne 0 ] && [ "$(git -C "${results}" rev-parse HEAD)" = "${head_before}" ] \
   && [ -z "$(git -C "${results}" status --porcelain)" ] && ok='true'
result 'a detached HEAD is refused before anything changes' "${ok}" "${out}"
git -C "${results}" checkout --quiet master
printf '%s\n' "${head_before}" > "${results}/.git/MERGE_HEAD"
run_driver 1700150000
ok='false'
[ "${rc}" -ne 0 ] && [ -z "$(git -C "${results}" status --porcelain)" ] && ok='true'
result 'an unfinished merge is refused before anything changes' "${ok}" "${out}"
safe-rm --force -- "${results}/.git/MERGE_HEAD"

## A second writer: refused before the gate, not after it.
other="${work}/other"
git clone --quiet "${origin}" "${other}"
git -C "${other}" commit --quiet --allow-empty -m 'foreign'
git -C "${other}" push --quiet origin master
foreign_tip="$(git -C "${other}" rev-parse HEAD)"
run_driver 1700200000
ok='false'
[ "${rc}" -ne 0 ] && [ ! -e "${gate_tree}" ] && [[ "${out}" == *"${foreign_tip}"* ]] \
   && [ "$(git -C "${origin}" rev-parse master)" = "${foreign_tip}" ] && ok='true'
result 'a remote commit missing locally is refused before the gate' "${ok}" "${out}"
run_site_deploy --check-only
ok='false'
[ "${rc}" -eq 0 ] && [ -e "${gate_tree}" ] && ok='true'
result 'site-deploy --check-only still gates a diverged checkout' "${ok}" "${out}"

## Without the homepage there is no site to check.
mv -- "${homepage}" "${homepage}.away"
run_site_deploy --check-only
ok='false'
[ "${rc}" -ne 0 ] && [ ! -e "${gate_tree}" ] && ok='true'
result 'a missing homepage checkout is refused' "${ok}" "${out}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
