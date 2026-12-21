#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards test-results-deploy's unpushed-backlog RECOVERY: when the local Pages branch is AHEAD
## of the published tip, the driver must publish (via site-deploy) even on a run that regenerates
## NO new change -- otherwise a commit stranded by a prior failed push (the exact wedge seen: a
## dozen commits ahead, site frozen) is never sent. Drives the REAL driver + REAL generator (no
## copy) with `rsync` and `site-deploy` stubbed, SOURCE_DATE_EPOCH pinned so a re-generate is
## byte-identical (the no-change branch), and an EMPTY origin so the published tip is unknown.
## The plane is empty, so the generator does no image work -- Pillow is not needed.
##
## CANARY: the second run must report "no results changes" (it exercises the recovery branch, not
## the ordinary commit+publish path) AND still invoke site-deploy. The pre-fix driver skipped the
## publish when the remote tip could not be read -> stranded -> this fails on old code.
##
## CANARY 2: run 1 must leave the Pages worktree CLEAN. The driver commits via a PRIVATE index; a
## driver that never reconciles the shared .git/index leaves the whole generated tree reading as
## phantom uncommitted changes forever -> non-empty `git status` after run 1 -> fails on old code.
##
## CANARY 3: the shared-index refresh must be NON-FATAL. Run 3 runs with .git/index.lock held; a
## fatal `git reset` (exit 128) would abort under errexit AFTER the commit landed and strand it ->
## no publish -> fails on code that lets the refresh kill the run.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
## <root>/usr/share/test-results-site-tests -> <root> is three levels up.
repo_root="$(cd -- "${script_dir}/../../.." && pwd)"
deploy="${repo_root}/usr/bin/test-results-deploy"
[ -x "${deploy}" ] || deploy='/usr/bin/test-results-deploy'
if [ ! -x "${deploy}" ]; then
   printf '%s\n' "test-results-deploy not found" >&2
   exit 1
fi

pass=0
fail=0
check() {
   if [[ "$2" == *"$3"* ]]; then
      printf '%s\n' "PASS: $1"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: $1" "  expected substring: $3" "  actual: $2" >&2
      fail=$((fail + 1))
   fi
}

work="$(mktemp --directory)"
cleanup() {
   # shellcheck disable=SC2317  ## invoked via the EXIT trap
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## Pages repo + an EMPTY bare origin (nothing pushed -> ls-remote returns no master tip).
pages="${work}/pages"
mkdir --parents -- "${pages}/automated-test-results"
git -c init.defaultBranch=master -C "${pages}" init --quiet
git -C "${pages}" config user.email 'test@example.com'
git -C "${pages}" config user.name 'Test'
## Neutralize the global core.hooksPath (style gate / commit guards) for this throwaway repo.
mkdir --parents -- "${work}/nohooks"
git -C "${pages}" config core.hooksPath "${work}/nohooks"
printf '%s\n' 'placeholder' > "${pages}/README"
git -C "${pages}" add -- README
git -C "${pages}" commit --quiet -m 'init'
origin="${work}/origin.git"
git -c init.defaultBranch=master -C "${work}" init --quiet --bare origin.git
git -C "${pages}" remote add origin "${origin}"

## Stubs: rsync succeeds without transferring (the driver pre-creates the empty mirror dir);
## site-deploy records each call. The REAL generator then renders an empty overview into the
## Pages repo.
bin="${work}/bin"
mkdir --parents -- "${bin}"
site_marker="${work}/site-deploy.calls"
cat > "${bin}/rsync" <<'STUB'
#!/bin/bash
exit 0
STUB
chmod +x -- "${bin}/rsync"
## The REAL site-deploy stub lives OFF PATH, reached only via the sibling-resolution seam. A
## TRIPWIRE site-deploy sits ON PATH: the driver must sibling-resolve (via the seam here), never
## fall through to a PATH copy -- that was the live bug (a stale /usr/bin site-deploy, PATH-found
## under systemd, double-gated the push). If the tripwire fires, resolution regressed to PATH.
seam_dir="${work}/seam"
mkdir --parents -- "${seam_dir}"
path_tripwire="${work}/path-site-deploy.called"
cat > "${seam_dir}/site-deploy" <<STUB
#!/bin/bash
printf '%s\n' "called" >> "${site_marker}"
exit 0
STUB
chmod +x -- "${seam_dir}/site-deploy"
cat > "${bin}/site-deploy" <<STUB
#!/bin/bash
printf '%s\n' "PATH-RESOLVED" >> "${path_tripwire}"
exit 0
STUB
chmod +x -- "${bin}/site-deploy"

## github-api stub: confirm-published polls the github-pages DEPLOYMENT for the pushed sha (newest
## id, then its latest status). Report one deployment whose status is success so confirm passes
## fast -- this test is about the PUBLISH/recovery path, not the live Pages build.
cat > "${bin}/github-api" <<'STUB'
#!/bin/bash
case "$2" in
   *'/deployments?'*) printf '%s\n' '[{"id":1}]' ;;
   *'/deployments/'*'/statuses'*) printf '%s\n' '[{"state":"success"}]' ;;
   *) printf '%s\n' '[]' ;;
esac
exit 0
STUB
chmod +x -- "${bin}/github-api"

run_driver() {
   ## TEST_RESULTS_SITE_DEPLOY points the driver at the seam stub (off PATH); the driver
   ## sibling-resolves site-deploy and honors this override, never a stale PATH copy.
   PATH="${bin}:${PATH}" HOME="${work}" SOURCE_DATE_EPOCH=1700000000 \
   TEST_RESULTS_SITE_DEPLOY="${seam_dir}/site-deploy" \
   TEST_RESULTS_DEPLOY_TARGET='stub' TEST_RESULTS_PAGES_REPO="${pages}" \
   TEST_RESULTS_REMOTE='/var/www/results' \
   TEST_RESULTS_PAGES_OWNER_REPO='org-ai-assisted/org-ai-assisted.github.io' \
   TEST_RESULTS_CONFIRM_TIMEOUT=5 \
      "${deploy}" 2>&1 || true
}

## Run 1: generator writes automated-test-results/index.html -> a change -> commit + publish.
## HEAD now carries the generated commit; origin is still empty (site-deploy is a stub, no push).
out1="$(run_driver)"
## Capture status straight after run 1 (before run 2 regenerates): the private-index commit must
## have reconciled the shared index, so a clean repo reports nothing.
clean_after_run1="$(git -C "${pages}" status --porcelain)"
safe-rm --force -- "${site_marker}"

## Run 2: identical generate (pinned epoch) -> NO change -> the no-change branch. Origin is empty,
## so the published tip is unknown -> the driver must publish the stranded commit anyway.
out2="$(run_driver)"
site_calls="$(cat -- "${site_marker}" 2>/dev/null || true)"

## Run 3: a sibling holds the shared index lock while the driver runs. The post-commit index
## refresh takes .git/index.lock; git does not wait and exits 128. That refresh must be NON-FATAL
## -- a fatal one aborts under errexit AFTER the commit landed, stranding it (and it runs even on
## the no-change recovery branch, so it would also abort a pure recovery). Pre-create the lock and
## assert the driver still publishes. On pre-fix code the reset aborts before the publish.
touch -- "${pages}/.git/index.lock"
out3="$(run_driver)"
safe-rm --force -- "${pages}/.git/index.lock"

check "run 1 committed + published the generated site" "${out1}" "deployed"
check "run 2 hit the no-change branch (recovery, not commit path)" "${out2}" "no results changes"
check "run 2 PUBLISHED the unpushed backlog via site-deploy" "${site_calls}" "called"
check "run 3 PUBLISHED despite a locked shared index (index refresh is non-fatal)" "${out3}" "deployed"
if [ -e "${path_tripwire}" ]; then
   printf '%s\n' "FAIL: driver resolved site-deploy via PATH (stale-copy regression), not the sibling/seam" >&2
   fail=$((fail + 1))
else
   printf '%s\n' "PASS: driver did NOT fall through to a PATH site-deploy (sibling-resolved)"
   pass=$((pass + 1))
fi
if [ -z "${clean_after_run1}" ]; then
   printf '%s\n' "PASS: run 1 left the Pages worktree clean (shared index reconciled, no phantom dirt)"
   pass=$((pass + 1))
else
   printf '%s\n' "FAIL: run 1 left the Pages worktree DIRTY (stale shared index -- phantom uncommitted changes)" \
      "  git status --porcelain:" "${clean_after_run1}" >&2
   fail=$((fail + 1))
fi

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
