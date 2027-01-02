#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dm-tidy (usr/bin/dm-tidy) -- the OUTER orchestrator that runs
## the whole dm-tidy happy path (submodule 'ai' sync -> remaster+merge -> pin/mirror/
## push -> fsck) as one command and aggregates the phase verdicts into ONE exit code.
##
## WHAT IT GUARDS -- the aggregation + ordering + abort policy, which is the whole
## value (each phase's real logic has its OWN suite):
##   - the four phases run in the fixed order sync -> remaster -> parent-sync -> fsck;
##   - a per-repo BLOCKED verdict (sync exit 1, remaster exit 3) does NOT stop the
##     sweep -- later phases still run -- and dm-tidy exits 3 (NONZERO, so a caller
##     cannot mistake a needs-a-human run for a clean one: the CANARY the user asked
##     for; a naive orchestrator that returns the last phase's status, or always 0,
##     fails these);
##   - a STRUCTURAL failure (a phase exit that is neither ok nor the known blocked
##     code, or a failed parent-sync) ABORTS the remaining MUTATING phases -- never
##     push on a half-done tree -- and exits 1;
##   - fsck is read-only and runs even after an abort; a corrupt store makes exit 1;
##   - --dry-run drives each phase in its own dry mode (remaster --dry-run, NOT
##     --apply) and mutates nothing;
##   - it REFUSES (exit 2, touching nothing) off 'ai' or outside a derivative-maker
##     checkout, and resolves a submodule arg up to its parent superproject.
##
## Recording STUBS injected via the DM_TIDY_* overrides run the REAL dm-tidy
## orchestration with no real git mutation; each stub records its call + args and
## exits with a per-phase code read from the environment (<PHASE>_RC).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=./help_steps_test_lib.bsh
source "${test_dir}/help_steps_test_lib.bsh"

dist_ai_bin="$(cd -- "${test_dir}/../../bin" && pwd)"
## DM_TIDY_BIN is a test-only seam so the canary can point the suite at a
## deliberately-broken dm-tidy and confirm these assertions FAIL on it.
tool="${DM_TIDY_BIN:-${dist_ai_bin}/dm-tidy}"
if [ ! -x "${tool}" ]; then
   printf '%s\n' "FATAL: dm-tidy not found/executable at '${tool}'." >&2
   exit 1
fi

export GIT_AUTHOR_NAME="test" GIT_AUTHOR_EMAIL="test@example.invalid"
export GIT_COMMITTER_NAME="test" GIT_COMMITTER_EMAIL="test@example.invalid"

workspace="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${workspace}"; }
trap cleanup EXIT

## dm-tidy's phase 0 runs its DESTRUCTIVE remote ensure ONLY on the tree the ensure
## helper hardcodes, REMOTES_TARGET_TREE="${HOME}/derivative-maker". Point HOME into
## the throwaway workspace so that tree is a FIXTURE, never the operator's real
## ~/derivative-maker. HOME is a subdir (not the workspace root) so the EXIT cleanup
## can still safe-rm the workspace without targeting $HOME itself.
export HOME="${workspace}/home"
mkdir --parents -- "${HOME}"

## Fixture git ops run with hooks OFF (they are fixtures, not the tested behaviour).
gitq() { git -c core.hooksPath="${workspace}/nohooks" -c protocol.file.allow=always "$@"; }
mkdir --parents -- "${workspace}/nohooks"

## --- Recording stubs for the four orchestrated phases --------------------------
## Each appends "<LABEL> <args>" to TIDY_LOG and exits with ${<LABEL>_RC:-0}, so a
## case sets e.g. SYNC_RC=1 inline on the dm-tidy invocation to simulate a verdict.
TIDY_LOG="${workspace}/tidy.log"
export TIDY_LOG
## dm-tidy's own stderr (diagnostics/remedies), captured so cases can assert on them.
tidy_err="${workspace}/tidy.err"
## dm-tidy's own stdout (the summary table), captured so cases can assert on the
## per-phase verdict rows (e.g. the content-defect BLOCKED attribution).
tidy_out="${workspace}/tidy.out"
stubs="${workspace}/stubs"
mkdir --parents -- "${stubs}"

make_stub() {
   ## $1 label (also the stub filename, lowercased-ish is fine), $2 RC env var name.
   local path="${stubs}/$1" label="$1" rc_var="$2"
   {
      printf '%s\n' '#!/bin/bash'
      # shellcheck disable=SC2016
      printf '%s\n' "printf \"${label} %s"$'\\'"n\" \"\$*\" >> \"\${TIDY_LOG}\""
      # shellcheck disable=SC2016
      printf '%s\n' "exit \"\${${rc_var}:-0}\""
   } > "${path}"
   chmod +x -- "${path}"
}

make_stub REMOTES  REMOTES_RC
make_stub SYNC     SYNC_RC
make_stub REMASTER REMASTER_RC
make_stub GITSYNC  GITSYNC_RC
make_stub FSCK     FSCK_RC
## PREFETCH records one line PER ai-workflow repo it is handed (parent + each submodule),
## so a case can assert WHICH repos were warmed and that it ran before SYNC.
make_stub PREFETCH PREFETCH_RC

## REMOTES is the phase-0 ensure (dm-packaging-helper-script); stubbed so the suite
## never runs the real remote-add. It only RECORDS its call -- it does NOT add
## remotes -- so phase 0's VALIDATION runs against the fixture's real remotes below.
export DM_TIDY_REMOTES_ENSURE="${stubs}/REMOTES"
export DM_TIDY_SUBMODULE_SYNC="${stubs}/SYNC"
export DM_TIDY_REMASTER_ALL="${stubs}/REMASTER"
export DM_TIDY_GIT_SYNC="${stubs}/GITSYNC"
export DM_TIDY_FSCK="${stubs}/FSCK"
## Default the network prefetch OFF so the phase-orchestration cases stay offline and
## deterministic (no real 'git fetch --all' against the file:// fixture). The dedicated
## prefetch cases below re-enable it with the PREFETCH recording stub.
export DM_TIDY_PREFETCH=skip

## --- Fixture: derivative-maker-shaped superproject on 'ai' + one submodule ------
fork="${workspace}/fork.git"
## The superproject IS the helper's hardcoded tree (${HOME}/derivative-maker), so the
## phase-0 ensure runs here -- the right-tree path these cases exercise.
super="${HOME}/derivative-maker"

gitq init --quiet --bare -- "${fork}"
## Seed the fork with an 'ai' branch from a scratch repo.
scratch="${workspace}/scratch"
gitq init --quiet -- "${scratch}"
gitq -C "${scratch}" checkout --quiet -b ai
printf '%s\n' "v1" > "${scratch}/file"
gitq -C "${scratch}" add file
gitq -C "${scratch}" commit --quiet -m "sub v1"
gitq -C "${scratch}" remote add fork "file://${fork}"
gitq -C "${scratch}" push --quiet fork ai

gitq init --quiet -- "${super}"
gitq -C "${super}" checkout --quiet -b ai
mkdir --parents -- "${super}/build-steps.d" "${super}/help-steps"
printf '%s\n' "x" > "${super}/build-steps.d/keep"
printf '%s\n' "x" > "${super}/help-steps/keep"
gitq -C "${super}" add build-steps.d help-steps
gitq -C "${super}" commit --quiet -m "super base"
gitq -C "${super}" submodule --quiet add -b ai "file://${fork}" sub
gitq -C "${super}" commit --quiet -m "add sub"
gitq -C "${super}/sub" checkout --quiet ai

## Phase-0 validation requires the dm-tidy-critical remotes (org-ai-assisted,
## ArrayBolt3) on every ai-workflow repo. Add them (URLs are never contacted -- the
## validation is a local 'git remote get-url' presence check). A case below removes
## one to prove the phase-0 early-abort fires.
for repo in "${super}" "${super}/sub"; do
   gitq -C "${repo}" remote add org-ai-assisted "file://${fork}"
   gitq -C "${repo}" remote add ArrayBolt3 "file://${fork}"
done

## The exact 'top' dm-tidy resolves (so expected log lines match byte-for-byte).
super_top="$(gitq -C "${super}" rev-parse --show-toplevel)"
sub_resolved_top="$(gitq -C "${super}/sub" rev-parse --show-superproject-working-tree)"

log_lines() { cat -- "${TIDY_LOG}" 2>/dev/null || true; }
reset_log() { printf '%s' "" > "${TIDY_LOG}"; }

## Run dm-tidy, capturing its own exit code without tripping the test's errexit.
## Env assignments for the run are passed as leading NAME=VALUE args.
tidy_rc=0
run_tidy() {
   local env_pairs=()
   while [ "$#" -gt 0 ]; do
      case "$1" in
         *=*)
            env_pairs+=( "$1" )
            shift
            ;;
         *)
            break
            ;;
      esac
   done
   reset_log
   tidy_rc=0
   env "${env_pairs[@]}" "${tool}" "$@" >"${tidy_out}" 2>"${tidy_err}" || tidy_rc="$?"
}

## Assert the ordered list of phase LABELS actually invoked (ignores args).
labels_seen() { log_lines | awk '{print $1}' | paste -sd, -; }

## --- Case 1: all phases OK -> exit 0, order sync,remaster,gitsync,fsck ----------
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 0 ]; then
   pass "all-ok run exits 0"
else
   fail "all-ok run exited ${tidy_rc}; log:<<<$(log_lines)>>>"
fi
if [ "$(labels_seen)" = "REMOTES,SYNC,REMASTER,GITSYNC,FSCK" ]; then
   pass "phases run in order remotes -> sync -> remaster -> parent-sync -> fsck"
else
   fail "phase order wrong: $(labels_seen)"
fi
## The apply run must pass --apply to remaster and NOT --dry-run anywhere.
if grep --quiet -- "^REMASTER --apply ${super_top}\$" <<< "$(log_lines)"; then
   pass "apply run calls remaster with --apply on the resolved parent"
else
   fail "apply run remaster args wrong; log:<<<$(log_lines)>>>"
fi
if grep --quiet -- '--dry-run' <<< "$(log_lines)"; then
   fail "apply run leaked --dry-run into a phase; log:<<<$(log_lines)>>>"
else
   pass "apply run passes no --dry-run to any phase"
fi
## CANARY: the summary reports a per-phase wall-clock timing block + total, so a slow
## run is attributable to a phase instead of a hunch. On OLD dm-tidy (no timing) the
## block is absent -> this FAILS, as a canary must.
if grep --quiet -- 'phase timings' "${tidy_out}" \
   && grep --quiet --extended-regexp -- '^  remaster +[0-9]+s$' "${tidy_out}"; then
   pass "the summary reports a per-phase timing block (attributable runtime)"
else
   fail "per-phase timing block missing/malformed; out:<<<$(cat -- "${tidy_out}")>>>"
fi

## --- Case 1b (CANARY): the default ensure uses the IN-TREE helper, never a PATH copy -
## With no DM_TIDY_REMOTES_ENSURE override, dm-tidy must run the helper that ships INSIDE
## the checkout (an absolute in-tree path), NOT a 'dm-packaging-helper-script' earlier on
## PATH -- a PATH copy would rewrite remotes in its OWN checkout, the WRONG tree. Drop a
## recorder at the in-tree path AND a different decoy on PATH: the in-tree one must run, the
## decoy must not. On OLD dm-tidy the default was the bare PATH name, so the decoy runs and
## the in-tree recorder does not -- this FAILS, as a canary must.
intree_dir="${super}/packages/kicksecure/developer-meta-files/usr/bin"
mkdir --parents -- "${intree_dir}"
intree_log="${workspace}/intree.log"
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' "printf \"INTREE %s"$'\\'"n\" \"\$*\" >> \"${intree_log}\""
   printf '%s\n' 'exit 0'
} > "${intree_dir}/dm-packaging-helper-script"
chmod +x -- "${intree_dir}/dm-packaging-helper-script"
decoy_dir="${workspace}/decoybin"
mkdir --parents -- "${decoy_dir}"
decoy_log="${workspace}/decoy.log"
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' "printf \"DECOY %s"$'\\'"n\" \"\$*\" >> \"${decoy_log}\""
   printf '%s\n' 'exit 0'
} > "${decoy_dir}/dm-packaging-helper-script"
chmod +x -- "${decoy_dir}/dm-packaging-helper-script"
printf '%s' "" > "${intree_log}" ; printf '%s' "" > "${decoy_log}"
run_tidy DM_TIDY_REMOTES_ENSURE= PATH="${decoy_dir}:${PATH}" --dir "${super}"
if [ "${tidy_rc}" -eq 0 ] && [ -s "${intree_log}" ] && [ ! -s "${decoy_log}" ]; then
   pass "the default ensure runs the in-tree helper (absolute), never a PATH copy"
else
   fail "default ensure did not use the in-tree helper; rc=${tidy_rc} intree='$(cat -- "${intree_log}")' decoy='$(cat -- "${decoy_log}")'"
fi
## Restore the pristine fixture for the later cases.
safe-rm --recursive --force -- "${super}/packages"

## --- Review ranges (CANARY): unreviewed commits stay listed until they are reviewed ------
## 'refs/dm-tidy/reviewed' holds the last reviewed commit; only the 'rereview' skill advances
## it. The remaster stub publishes a commit, as a real remaster does.
reviewed_ref="refs/dm-tidy/reviewed"
review_local="refs/heads/ai"
review_tracking="refs/remotes/org-ai-assisted/ai"
review_old="$(gitq -C "${super}/sub" rev-parse HEAD)"
review_new="$(gitq -C "${super}/sub" commit-tree "HEAD^{tree}" -p HEAD -m "absorbed")"
review_expect="sub"$'\t'"${review_old}"$'\t'"${review_new}"
reviewed_drop() {
   gitq -C "${super}" update-ref -d "${reviewed_ref}"
   gitq -C "${super}/sub" update-ref -d "${reviewed_ref}"
}
## A failure adds its exit status to the output, so it never equals an expected list.
review_list() { "${tool}" --dir "${super}" --review-ranges 2>&1 || printf '%s\n' "exit $?"; }
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' "git -C '${super}/sub' rev-parse --verify '${reviewed_ref}' > '${workspace}/reviewed_before'"
   printf '%s\n' "git -C '${super}/sub' update-ref '${review_tracking}' '${review_new}'"
   # shellcheck disable=SC2016
   printf '%s\n' 'exit "${REMASTER_RC:-0}"'
} > "${stubs}/REMASTER_PUBLISHES"
chmod +x -- "${stubs}/REMASTER_PUBLISHES"

reviewed_drop
run_tidy --dry-run --dir "${super}"
if [ "${tidy_rc}" -eq 0 ] && [ -z "$(gitq -C "${super}/sub" for-each-ref "${reviewed_ref}")" ]; then
   pass "--dry-run creates no reviewed ref"
else
   fail "--dry-run wrote the reviewed ref; rc=${tidy_rc}"
fi

## The remaster fails after publishing, and the local 'ai' does not follow (blocked submodule).
run_tidy DM_TIDY_REMASTER_ALL="${stubs}/REMASTER_PUBLISHES" REMASTER_RC=1 --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(cat -- "${workspace}/reviewed_before")" = "${review_old}" ]; then
   pass "the old commit is recorded before the remaster mutates anything"
else
   fail "old commit not recorded first; rc=${tidy_rc} got:<<<$(cat -- "${workspace}/reviewed_before")>>>"
fi
if [ "$(review_list)" = "${review_expect}" ]; then
   pass "--review-ranges lists exactly the published commits, old and new sha, after an abort"
else
   fail "review ranges wrong; got:<<<$(review_list)>>> expected:<<<${review_expect}>>>"
fi

## Caught up by hand, then tidied again: still unreviewed.
gitq -C "${super}/sub" update-ref "${review_local}" "${review_new}"
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 0 ] && [ "$(review_list)" = "${review_expect}" ] \
   && grep --quiet -- '1 range(s) of unreviewed commits' "${tidy_out}"; then
   pass "a later run keeps and reports the unreviewed commits"
else
   fail "a later run lost the unreviewed commits; rc=${tidy_rc} got:<<<$(review_list)>>>"
fi
gitq -C "${super}/sub" update-ref "${reviewed_ref}" "${review_new}"
if [ -z "$(review_list)" ]; then
   pass "commits marked as reviewed are no longer listed"
else
   fail "reviewed commits still listed; got:<<<$(review_list)>>>"
fi

## Absorbed locally, but the push failed: the published 'ai' is behind.
gitq -C "${super}/sub" update-ref "${reviewed_ref}" "${review_old}"
gitq -C "${super}/sub" update-ref "${review_tracking}" "${review_old}"
if [ "$(review_list)" = "${review_expect}" ]; then
   pass "commits that are only on the local 'ai' are listed"
else
   fail "local-only commits not listed; got:<<<$(review_list)>>>"
fi

## A submodule that appears after the first run has no ref: unreviewed, never a new baseline.
gitq -C "${super}/sub" update-ref -d "${reviewed_ref}"
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 0 ] && [ "$(review_list)" = "sub"$'\t'"none"$'\t'"${review_new}" ]; then
   pass "a submodule without a reviewed ref is listed as unreviewed, also after a run"
else
   fail "new submodule counted as reviewed; rc=${tidy_rc} got:<<<$(review_list)>>>"
fi

## An unreadable commit is an error: never 'nothing to review', never a row without a sha.
gitq -C "${super}/sub" update-ref "${reviewed_ref}" "${review_old}"
review_side="$(gitq -C "${super}/sub" commit-tree "HEAD^{tree}" -p "${review_new}" -m "side")"
review_other="$(gitq -C "${super}/sub" commit-tree "HEAD^{tree}" -p "${review_new}" -m "other")"
review_object="$(gitq -C "${super}/sub" rev-parse --absolute-git-dir)/objects/${review_new:0:2}/${review_new:2}"
## $1 description, $2 published 'ai', $3 local 'ai'; the commit review_new is unreadable.
review_unreadable() {
   local got
   gitq -C "${super}/sub" update-ref "${review_tracking}" "$2"
   gitq -C "${super}/sub" update-ref "${review_local}" "$3"
   mv -- "${review_object}" "${workspace}/object.saved"
   got="$(review_list)"
   mv -- "${workspace}/object.saved" "${review_object}"
   if [[ "${got}" == *"exit 1" ]] && ! grep --quiet -- '^sub' <<< "${got}"; then
      pass "--review-ranges fails on an unreadable $1"
   else
      fail "unreadable $1 not reported; got:<<<${got}>>>"
   fi
}
review_unreadable "common parent of diverged tips" "${review_side}" "${review_other}"
review_unreadable "commit between the reviewed one and the tip" "${review_side}" "${review_side}"
review_unreadable "published tip" "${review_new}" "${review_old}"
review_unreadable "local tip" "${review_old}" "${review_new}"

## An empty ref file, as after a power loss, is not a missing ref.
gitq -C "${super}/sub" update-ref "${review_tracking}" "${review_old}"
gitq -C "${super}/sub" update-ref "${review_local}" "${review_new}"
review_ref_file="$(gitq -C "${super}/sub" rev-parse --absolute-git-dir)/${review_local}"
cp -- "${review_ref_file}" "${workspace}/ref.saved"
true > "${review_ref_file}"
review_got="$(review_list)"
cp -- "${workspace}/ref.saved" "${review_ref_file}"
if [[ "${review_got}" == *"exit 1" ]]; then
   pass "--review-ranges fails on an empty ref file"
else
   fail "empty ref file taken for a missing ref; got:<<<${review_got}>>>"
fi

## HEAD on a branch without commits is no commit, not a broken ref.
gitq -C "${super}/sub" symbolic-ref HEAD refs/heads/unborn
if [ "$(review_list)" = "${review_expect}" ]; then
   pass "HEAD on a branch without commits does not hide the local 'ai'"
else
   fail "HEAD without commits taken for a broken ref; got:<<<$(review_list)>>>"
fi
gitq -C "${super}/sub" symbolic-ref HEAD "${review_local}"

## The checked-out commit counts, also next to older 'ai' tips.
gitq -C "${super}/sub" checkout --quiet --detach "${review_new}"
gitq -C "${super}/sub" update-ref "${review_local}" "${review_old}"
if [ "$(review_list)" = "${review_expect}" ]; then
   pass "a detached HEAD ahead of the local 'ai' is listed"
else
   fail "detached HEAD next to a local 'ai' not listed; got:<<<$(review_list)>>>"
fi

## Without a local 'ai' the checked-out commit counts, also next to an older published 'ai'.
gitq -C "${super}/sub" checkout --quiet --detach "${review_new}"
gitq -C "${super}/sub" branch --quiet -D ai
if [ "$(review_list)" = "${review_expect}" ]; then
   pass "a detached HEAD ahead of the published 'ai' is listed"
else
   fail "detached HEAD not listed; got:<<<$(review_list)>>>"
fi
gitq -C "${super}/sub" update-ref -d "${review_tracking}"
if [ "$(review_list)" = "${review_expect}" ]; then
   pass "a moved pin of a submodule without an 'ai' is listed"
else
   fail "moved pin not listed; got:<<<$(review_list)>>>"
fi
## Restore the pristine fixture for the later cases.
gitq -C "${super}/sub" checkout --quiet -b ai "${review_old}"
reviewed_drop

## A '.gitmodules' path outside the checkout gets no ref.
review_outside="${HOME}/review-outside"
gitq init --quiet -- "${review_outside}"
gitq -C "${review_outside}" commit --quiet --allow-empty -m "outside"
cp -- "${super}/.gitmodules" "${workspace}/gitmodules.saved"
## An invalid '.git' must not stand for the parent, which git would ascend to.
gitq config --file "${super}/.gitmodules" submodule.broken.path broken
mkdir --parents -- "${super}/broken/.git"
review_got="$(review_list)"
if [[ "${review_got}" == *"exit 1" ]] && grep --quiet -- '^\.' <<< "${review_got}" \
   && ! grep --quiet -- '^broken' <<< "${review_got}"; then
   pass "a submodule with an invalid '.git' is an error, not listed as the parent"
else
   fail "invalid '.git' not reported, or listed as the parent; got:<<<${review_got}>>>"
fi
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ -z "$(gitq -C "${super}" for-each-ref "${reviewed_ref}")" ]; then
   pass "a first run with an unusable submodule stops without a baseline"
else
   fail "baseline written next to an unusable submodule; rc=${tidy_rc}"
fi
safe-rm --recursive --force -- "${super}/broken/.git"
ln --symbolic -- /nonexistent "${super}/broken/.git"
if [[ "$(review_list)" == *"exit 1" ]]; then
   pass "--review-ranges fails on a dangling '.git' link"
else
   fail "dangling '.git' link taken for an uninitialized submodule; got:<<<$(review_list)>>>"
fi
safe-rm --recursive --force -- "${super}/broken"
cp -- "${workspace}/gitmodules.saved" "${super}/.gitmodules"
gitq config --file "${super}/.gitmodules" submodule.outside.path ../review-outside
run_tidy --dir "${super}"
if [ -n "$(gitq -C "${super}" for-each-ref "${reviewed_ref}")" ] \
   && [ -z "$(gitq -C "${review_outside}" for-each-ref "${reviewed_ref}")" ]; then
   pass "no reviewed ref is written outside the checkout"
else
   fail "reviewed ref written outside the checkout; rc=${tidy_rc}"
fi
cp -- "${workspace}/gitmodules.saved" "${super}/.gitmodules"
safe-rm --recursive --force -- "${review_outside}"
reviewed_drop

## --- Case 1c-1f: tree-content (dm-check-unicode) classification -------------------
## dm-check-unicode exits 1 WITH output on a real defect -> per-repo BLOCKED (exit 3)
## with the sweep continuing over the other repos. Any OTHER non-zero (127/126/2) or
## exit 1 with NO output means the checker could not scan the tree -> structural ERROR
## (abort), never a phantom defect nor a mutation behind an unvalidated tree. Driven via
## the DM_TIDY_CHECK_UNICODE seam so the suite needs no real tree; each stub prints to
## stderr (NOT TIDY_LOG) so labels_seen stays about the orchestrated phases.
check_unicode_stub() {
   ## $1 stub filename, $2 exit code, $3.. body lines (printed verbatim before exit).
   local path="${stubs}/$1" code="$2" ; shift 2
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' "$@"
      printf '%s\n' "exit ${code}"
   } > "${path}"
   chmod +x -- "${path}"
}

## 1c (CANARY): a real defect (exit 1 + output) -> exit 3, and dm-tidy SKIPS every
## mutating phase (ensure + sync + remaster + parent-sync) so nothing is published; only
## the read-only fsck runs, and the full checker output is surfaced. On OLD dm-tidy the
## seam is ignored, the ensure + all mutating phases run -> exit 0 with them present: FAILS.
check_unicode_stub UNICODE_DEFECT 1 \
   "printf '%s\n' \"dm-check-unicode: ERROR: NOT whitelisted symlink: './sub/etc/qubes-rpc/foo.Connect' -> '/run/user/1000/x.socket'\" >&2"
run_tidy DM_TIDY_CHECK_UNICODE="${stubs}/UNICODE_DEFECT" --dir "${super}"
if [ "${tidy_rc}" -eq 3 ]; then
   pass "a tree-content defect makes dm-tidy exit 3 (BLOCKED, nonzero: not mistaken for clean)"
else
   fail "content defect did not exit 3; got ${tidy_rc}; err:<<<$(cat -- "${tidy_err}")>>>"
fi
if [ "$(labels_seen)" = "FSCK" ]; then
   pass "a content defect SKIPS every mutating phase (ensure/sync/remaster/parent-sync); only read-only fsck runs -- nothing published"
else
   fail "content-defect mutation-skip wrong; labels=$(labels_seen) (expected FSCK only)"
fi
if grep --quiet -- "'./sub/etc/qubes-rpc/foo.Connect'" "${tidy_err}" \
   && grep --quiet -- 'BLOCKED (tree content defect' "${tidy_out}" \
   && grep --quiet -- 'skipped (tree content defect BLOCKED' "${tidy_out}"; then
   pass "the full dm-check-unicode output is surfaced and the mutating phases record a content-defect skip"
else
   fail "content-defect report/skip missing; out:<<<$(cat -- "${tidy_out}")>>> err:<<<$(cat -- "${tidy_err}")>>>"
fi
## The exit-3 closer must NOT claim the rest was tidied (nothing was published).
if grep --quiet -- 'a tree content defect BLOCKED the tidy' "${tidy_err}" \
   && ! grep --quiet -- 'everything else is tidy' "${tidy_err}"; then
   pass "the content-defect closer does not falsely claim 'everything else is tidy'"
else
   fail "content-defect closer wrong; err:<<<$(cat -- "${tidy_err}")>>>"
fi

## 1d (CANARY): a CLEAN content check is actually INVOKED (writes a marker) and lets
## the ensure run normally -> exit 0. On OLD dm-tidy the seam is ignored, so the marker
## is never written: the marker assertion FAILS, proving the new code runs the check.
unicode_marker="${workspace}/unicode_ran.marker"
check_unicode_stub UNICODE_CLEAN 0 "printf 'ran' > \"${unicode_marker}\""
safe-rm --force -- "${unicode_marker}" 2>/dev/null || true
run_tidy DM_TIDY_CHECK_UNICODE="${stubs}/UNICODE_CLEAN" --dir "${super}"
if [ "${tidy_rc}" -eq 0 ] && [ -f "${unicode_marker}" ]; then
   pass "a clean tree-content check is invoked (marker written) and does not block (exit 0)"
else
   fail "clean content check wrong; rc=${tidy_rc} marker=$([ -f "${unicode_marker}" ] && printf '%s' yes || printf '%s' no)"
fi
if [ "$(labels_seen)" = "REMOTES,SYNC,REMASTER,GITSYNC,FSCK" ]; then
   pass "a clean content check lets the destructive ensure run normally"
else
   fail "clean content run labels wrong: $(labels_seen)"
fi

## 1e (CANARY): checker FAILURE -- a non-1 exit (here 2, with output) means the tree was
## NOT validated. It must NOT be classed a defect: structural ERROR (exit 1), mutating
## phases aborted (ensure never runs), only the read-only fsck after. OLD dm-tidy ignores
## the seam -> ensure runs, exit 0: FAILS.
check_unicode_stub UNICODE_BROKEN 2 \
   "printf '%s\n' 'dm-check-unicode: internal failure' >&2"
run_tidy DM_TIDY_CHECK_UNICODE="${stubs}/UNICODE_BROKEN" --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "FSCK" ]; then
   pass "a non-1 checker exit is a structural ERROR (exit 1), aborts the mutating sweep, fscks only"
else
   fail "broken checker (exit 2) mishandled; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi
if grep --quiet -- 'ERROR (dm-check-unicode exit 2' "${tidy_out}" \
   && grep --quiet -- 'refusing to tidy behind an unvalidated tree' "${tidy_err}"; then
   pass "a broken checker is reported as a checker/env failure, not a content verdict"
else
   fail "broken-checker report wrong; out:<<<$(cat -- "${tidy_out}")>>> err:<<<$(cat -- "${tidy_err}")>>>"
fi

## 1f (CANARY): exit 1 with NO output -- dm-check-unicode's own sanity test aborts before
## scanning. An empty report is NOT a content defect: structural ERROR (abort), never a
## phantom BLOCK that then mutates behind an unscanned tree. OLD dm-tidy: seam ignored ->
## exit 0, FAILS.
check_unicode_stub UNICODE_EMPTY 1 ':'
run_tidy DM_TIDY_CHECK_UNICODE="${stubs}/UNICODE_EMPTY" --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "FSCK" ]; then
   pass "exit 1 with no output is a structural ERROR (tree not scanned), aborts the sweep, fscks only"
else
   fail "empty-output exit 1 mishandled; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi

## 1g (CANARY): a missing/unexecutable checker (exit 127) is a checker failure, not a
## clean tree -- the exact codex finding. Point the seam at a non-existent path. OLD
## dm-tidy ignores the seam -> ensure runs, exit 0: FAILS.
run_tidy DM_TIDY_CHECK_UNICODE="${stubs}/does-not-exist" --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "FSCK" ]; then
   pass "a missing checker (exit 127) is a structural ERROR, never passed off as a clean tree"
else
   fail "missing checker mishandled; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi

## 1h (CANARY): a defect introduced by the SYNC is caught by the post-sync re-check, so
## nothing flagged is published. A stateful stub is CLEAN on the first call (phase-0
## pre-flight, so the ensure + sync run) and reports a DEFECT on the second (the post-sync
## re-validate), which must skip remaster + parent-sync. Expected: exit 3, labels
## REMOTES,SYNC,FSCK (ensure + sync ran; remaster/parent-sync skipped). OLD dm-tidy has no
## re-check: the stub is called once (clean), all phases run -> exit 0: FAILS.
unicode_cnt="${workspace}/unicode.cnt"
check_unicode_stub UNICODE_STALE 0 \
   "n=\$(cat \"${unicode_cnt}\" 2>/dev/null || printf 0); n=\$((n+1)); printf '%s' \"\$n\" > \"${unicode_cnt}\"" \
   "[ \"\$n\" -ge 2 ] && { printf '%s\n' \"dm-check-unicode: ERROR: NOT whitelisted symlink: './sub/x' -> '/run/x'\" >&2; exit 1; }"
safe-rm --force -- "${unicode_cnt}" 2>/dev/null || true
run_tidy DM_TIDY_CHECK_UNICODE="${stubs}/UNICODE_STALE" --dir "${super}"
if [ "${tidy_rc}" -eq 3 ] && [ "$(labels_seen)" = "REMOTES,SYNC,FSCK" ]; then
   pass "a sync-introduced defect is caught by the post-sync re-check: remaster + parent-sync skip (nothing published), exit 3"
else
   fail "post-sync re-check wrong; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi

## 1i (CANARY): a present-but-NON-EXECUTABLE default checker is NOT skipped as "no
## checker"; it is run, its exec failure (126) is a structural ERROR -- the tree is never
## published unvalidated. Put a non-executable dm-check-unicode in the fixture, leave
## DM_TIDY_CHECK_UNICODE unset. OLD dm-tidy's '! -x' skip-gate SKIPS it and runs every
## phase -> exit 0: FAILS. (Clean up the packages/ fixture afterwards.)
intree_chk="${super}/packages/kicksecure/developer-meta-files/usr/bin"
mkdir --parents -- "${intree_chk}"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${intree_chk}/dm-check-unicode"
chmod 0644 -- "${intree_chk}/dm-check-unicode"
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "FSCK" ]; then
   pass "a present-but-non-executable checker is run (exec failure) and ERRORs, never skipped as absent"
else
   fail "non-executable checker mishandled; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi
safe-rm --recursive --force -- "${super}/packages"

## 1j (CANARY): the post-sync re-check FAILS CLOSED if the checker is gone after sync.
## A default (unset-seam) checker present at pre-flight DELETES ITSELF on that first run,
## so the post-sync re-check finds it absent -- but the pre-flight proved the checkout is
## non-minimal, so the re-check must ERROR (not skip) rather than publish an unchecked
## tree. Expected: exit 1, labels REMOTES,SYNC,FSCK (ensure + sync ran; remaster +
## parent-sync aborted). OLD dm-tidy has no re-check: the self-deleting checker passes
## pre-flight, all phases run -> exit 0: FAILS.
mkdir --parents -- "${intree_chk}"
{
   printf '%s\n' '#!/bin/bash'
   ## '$0' is literal in the stub body: it expands when the STUB runs (deleting itself),
   ## not when this test writes it.
   # shellcheck disable=SC2016
   printf '%s\n' 'rm -f -- "$0"'
   printf '%s\n' 'exit 0'
} > "${intree_chk}/dm-check-unicode"
chmod +x -- "${intree_chk}/dm-check-unicode"
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "REMOTES,SYNC,FSCK" ]; then
   pass "the post-sync re-check fails CLOSED when the checker vanishes after sync (ERROR, nothing published)"
else
   fail "post-sync fail-closed wrong; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi
if grep --quiet -- 'absent at re-check' "${tidy_out}" \
   && grep --quiet -- 'refusing to publish an unvalidated tree' "${tidy_err}"; then
   pass "the vanished-checker re-check is reported as a checker failure, not a clean tree"
else
   fail "vanished-checker report wrong; out:<<<$(cat -- "${tidy_out}")>>> err:<<<$(cat -- "${tidy_err}")>>>"
fi
safe-rm --recursive --force -- "${super}/packages"

## --- Case 2 (CANARY): sync BLOCKED (exit 1) -> exit 3, sweep CONTINUES ----------
run_tidy SYNC_RC=1 --dir "${super}"
if [ "${tidy_rc}" -eq 3 ]; then
   pass "a BLOCKED submodule-sync makes dm-tidy exit 3 (nonzero: not mistaken for clean)"
else
   fail "blocked sync did not exit 3; got ${tidy_rc}"
fi
if [ "$(labels_seen)" = "REMOTES,SYNC,REMASTER,GITSYNC,FSCK" ]; then
   pass "a blocked sync does NOT stop the sweep (remaster/parent-sync/fsck still run)"
else
   fail "blocked sync stopped the sweep: $(labels_seen)"
fi

## --- Case 3 (CANARY): remaster BLOCKED (exit 3) -> exit 3, parent-sync still runs
run_tidy REMASTER_RC=3 --dir "${super}"
if [ "${tidy_rc}" -eq 3 ]; then
   pass "a BLOCKED remaster makes dm-tidy exit 3"
else
   fail "blocked remaster did not exit 3; got ${tidy_rc}"
fi
if [ "$(labels_seen)" = "REMOTES,SYNC,REMASTER,GITSYNC,FSCK" ]; then
   pass "a blocked remaster does not stop the parent-sync/fsck phases"
else
   fail "blocked remaster stopped the sweep: $(labels_seen)"
fi

## --- Case 4: remaster ERROR (exit 1) -> exit 1, parent-sync ABORTED (no push) ---
run_tidy REMASTER_RC=1 --dir "${super}"
if [ "${tidy_rc}" -eq 1 ]; then
   pass "a structural remaster error makes dm-tidy exit 1"
else
   fail "errored remaster did not exit 1; got ${tidy_rc}"
fi
if [ "$(labels_seen)" = "REMOTES,SYNC,REMASTER,FSCK" ]; then
   pass "a remaster error ABORTS parent-sync (never pushes on a half-done tree) but still fscks"
else
   fail "remaster error did not abort parent-sync correctly: $(labels_seen)"
fi

## --- Case 5: sync STRUCTURAL (exit 2) -> exit 1, remaster+parent-sync aborted ---
run_tidy SYNC_RC=2 --dir "${super}"
if [ "${tidy_rc}" -eq 1 ]; then
   pass "a structural sync error (exit 2) makes dm-tidy exit 1"
else
   fail "structural sync error did not exit 1; got ${tidy_rc}"
fi
if [ "$(labels_seen)" = "REMOTES,SYNC,FSCK" ]; then
   pass "a structural sync error aborts BOTH mutating phases, still fscks"
else
   fail "structural sync error did not abort correctly: $(labels_seen)"
fi

## --- Case 6: parent-sync fails (exit 1) -> exit 1 ------------------------------
run_tidy GITSYNC_RC=1 --dir "${super}"
if [ "${tidy_rc}" -eq 1 ]; then
   pass "a failed parent-sync makes dm-tidy exit 1"
else
   fail "failed parent-sync did not exit 1; got ${tidy_rc}"
fi

## --- Case 7: corrupt store (fsck nonzero) -> exit 1 ---------------------------
run_tidy FSCK_RC=1 --dir "${super}"
if [ "${tidy_rc}" -eq 1 ]; then
   pass "a nonzero fsck (corruption) makes dm-tidy exit 1"
else
   fail "corrupt-store fsck did not exit 1; got ${tidy_rc}"
fi

## --- Case 8: --dry-run drives each phase in its dry mode ------------------------
run_tidy --dir "${super}" --dry-run
if [ "${tidy_rc}" -eq 0 ]; then
   pass "dry-run all-ok exits 0"
else
   fail "dry-run exited ${tidy_rc}; log:<<<$(log_lines)>>>"
fi
got="$(log_lines)"
if grep --quiet -- "^SYNC --dir ${super_top} --dry-run\$" <<< "${got}" \
   && grep --quiet -- "^REMASTER --dry-run ${super_top}\$" <<< "${got}" \
   && grep --quiet -- "^GITSYNC --dir ${super_top} --dry-run\$" <<< "${got}"; then
   pass "dry-run passes the dry flag to sync/remaster/parent-sync (remaster --dry-run, not --apply)"
else
   fail "dry-run flags wrong; log:<<<${got}>>>"
fi
if grep --quiet -- "^REMOTES --dry-run --batch pkg_git_remotes_add\$" <<< "${got}"; then
   pass "dry-run passes --dry-run to the phase-0 remote ensure (reports, adds nothing)"
else
   fail "dry-run remote-ensure flag wrong; log:<<<${got}>>>"
fi
if grep --quiet -- '^REMASTER --apply' <<< "${got}"; then
   fail "dry-run still called remaster with --apply; log:<<<${got}>>>"
else
   pass "dry-run never calls remaster --apply"
fi

## --- Case 9: the REAL git fsck default path (no FSCK override) is clean ---------
run_tidy DM_TIDY_FSCK= --dir "${super}"
if [ "${tidy_rc}" -eq 0 ]; then
   pass "default 'git fsck --full --no-dangling' reports the fixture superproject clean (submodule gitlink not read as corruption)"
else
   fail "default fsck path did not report clean; got ${tidy_rc}; log:<<<$(log_lines)>>>"
fi

## --- Case 10: submodule arg resolves up to the parent superproject -------------
run_tidy --dir "${super}/sub"
if [ "${tidy_rc}" -eq 0 ]; then
   pass "a submodule arg is accepted (resolved to its parent)"
else
   fail "submodule arg run exited ${tidy_rc}; log:<<<$(log_lines)>>>"
fi
if grep --quiet -- "^SYNC --dir ${sub_resolved_top}\$" <<< "$(log_lines)"; then
   pass "a submodule arg resolves to the parent superproject before running the phases"
else
   fail "submodule arg did not resolve to the parent; log:<<<$(log_lines)>>>"
fi

## --- Case 11: refusals touch nothing (empty log, exit 2) -----------------------
refuse_touches_nothing() {
   local desc="$1" ; shift
   run_tidy "$@"
   if [ "${tidy_rc}" -ne 2 ]; then
      fail "${desc}: expected exit 2, got ${tidy_rc}"
      return
   fi
   if [ -n "$(log_lines)" ]; then
      fail "${desc}: refusal still ran a phase: <<<$(log_lines)>>>"
      return
   fi
   pass "${desc}: refused (exit 2) and ran no phase"
}

## 11a. parent on master (not 'ai').
gitq -C "${super}" checkout --quiet -b master
refuse_touches_nothing "superproject on master" --dir "${super}"
gitq -C "${super}" checkout --quiet ai

## 11b. a plain git repo: neither a derivative-maker checkout nor its submodule.
plain="${workspace}/plain"
gitq init --quiet -- "${plain}"
gitq -C "${plain}" checkout --quiet -b ai
printf '%s\n' "x" > "${plain}/f"
gitq -C "${plain}" add f
gitq -C "${plain}" commit --quiet -m base
refuse_touches_nothing "non-derivative-maker repo" --dir "${plain}"

## 11c. an empty --dir value is a usage error, not a silent cwd run.
refuse_touches_nothing "empty --dir value" --dir ""

## --- Prefetch A: warms parent + every ai-workflow submodule, BEFORE sync ------------
## The whole point of the prefetch phase: hoist the network to the front, over the parent
## AND each submodule carrying 'ai', so the later fetching phases transfer nothing. With
## the PREFETCH recording stub it must log one call per ai-workflow repo ({super},
## {super}/sub) and run AFTER remotes-validation but BEFORE submodule-sync. Runs here,
## while 'super' is still pristine (case 13 permanently adds a remote-less submodule).
## OLD dm-tidy has no prefetch phase -> the stub is never invoked -> this FAILS (canary).
run_tidy DM_TIDY_PREFETCH="${stubs}/PREFETCH" --dir "${super}"
prefetch_line="$(log_lines | grep -n -- '^PREFETCH ' | head -1 | cut -d: -f1 || true)"
sync_line="$(log_lines | grep -n -- '^SYNC ' | head -1 | cut -d: -f1 || true)"
if [ "${tidy_rc}" -eq 0 ] \
   && grep --quiet --fixed-strings --line-regexp -- "PREFETCH ${super_top}" "${TIDY_LOG}" \
   && grep --quiet --fixed-strings --line-regexp -- "PREFETCH ${super_top}/sub" "${TIDY_LOG}" \
   && [ -n "${prefetch_line}" ] && [ -n "${sync_line}" ] && [ "${prefetch_line}" -lt "${sync_line}" ]; then
   pass "prefetch warms the parent AND the ai-workflow submodule, before the sync phase"
else
   fail "prefetch coverage/order wrong; rc=${tidy_rc} prefetch@${prefetch_line} sync@${sync_line} log:<<<$(log_lines)>>>"
fi

## --- Prefetch B: a MISS is best-effort -- never blocks or aborts the sweep -----------
## Prefetch is a pure optimization: the owning sub-tool still fetches for real. A failing
## prefetch (stub exit 1) must leave exit 0 and the full downstream sweep intact.
run_tidy DM_TIDY_PREFETCH="${stubs}/PREFETCH" PREFETCH_RC=1 --dir "${super}"
if [ "${tidy_rc}" -eq 0 ] && [ "$(labels_seen | sed -- 's/PREFETCH,//g')" = "REMOTES,SYNC,REMASTER,GITSYNC,FSCK" ]; then
   pass "a failing prefetch is best-effort: exit 0, downstream phases still run"
else
   fail "prefetch miss not best-effort; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi

## --- Prefetch C: DM_TIDY_PREFETCH=skip disables it, sweep unchanged ------------------
run_tidy DM_TIDY_PREFETCH=skip --dir "${super}"
if [ "${tidy_rc}" -eq 0 ] \
   && ! grep --quiet -- '^PREFETCH ' "${TIDY_LOG}" \
   && grep --quiet -- 'skipped (DM_TIDY_PREFETCH=skip)' "${tidy_out}"; then
   pass "DM_TIDY_PREFETCH=skip disables prefetch (no fetch) and reports it; sweep unchanged"
else
   fail "prefetch skip wrong; rc=${tidy_rc} labels=$(labels_seen) out:<<<$(cat -- "${tidy_out}")>>>"
fi

## --- Prefetch E: --dry-run skips prefetch (a preview mutates nothing locally) ---------
## --prune would delete remote-tracking refs; a dry-run that claims "no changes" must not.
run_tidy DM_TIDY_PREFETCH="${stubs}/PREFETCH" --dir "${super}" --dry-run
if [ "${tidy_rc}" -eq 0 ] \
   && ! grep --quiet -- '^PREFETCH ' "${TIDY_LOG}" \
   && grep --quiet -- 'skipped (--dry-run' "${tidy_out}"; then
   pass "--dry-run skips prefetch (no fetch/prune, reported); preview mutates nothing"
else
   fail "dry-run prefetch not skipped; rc=${tidy_rc} out:<<<$(cat -- "${tidy_out}")>>>"
fi

## --- Prefetch D (CANARY): containment -- an ESCAPING .gitmodules path is NOT fetched ---
## phase_prefetch must realpath-contain submodule paths (like dm-submodule-ai-sync), or a crafted
## '.gitmodules' path='../victim' gets 'git fetch --prune'd -- a network + ref mutation on a repo
## OUTSIDE the superproject. Build a sibling 'victim' that passes phase 0 (has 'ai' + both expected
## remotes, so the sweep is not aborted), point an escaping path at it, and require that prefetch
## warms the CONTAINED repos but NOT the victim. OLD prefetch (no containment) warms it -> a
## PREFETCH line for the victim -> this FAILS, as a canary must. Runs while 'super' is pristine.
victim="${HOME}/victim"
gitq init --quiet -- "${victim}"
gitq -C "${victim}" checkout --quiet -b ai
printf '%s\n' "v" > "${victim}/f"
gitq -C "${victim}" add f
gitq -C "${victim}" commit --quiet -m "victim"
gitq -C "${victim}" remote add org-ai-assisted "file://${fork}"
gitq -C "${victim}" remote add ArrayBolt3 "file://${fork}"
victim_real="$( realpath --canonicalize-missing -- "${victim}" )"
cp -- "${super}/.gitmodules" "${workspace}/gm.bak"
printf '%s\n' '[submodule "evil"]' '	path = ../victim' '	url = file:///unused' >> "${super}/.gitmodules"
run_tidy DM_TIDY_PREFETCH="${stubs}/PREFETCH" --dir "${super}"
cp -- "${workspace}/gm.bak" "${super}/.gitmodules"
if [ "${tidy_rc}" -eq 0 ] \
   && grep --quiet --fixed-strings --line-regexp -- "PREFETCH ${super_top}" "${TIDY_LOG}" \
   && ! grep --quiet --fixed-strings --line-regexp -- "PREFETCH ${victim_real}" "${TIDY_LOG}" \
   && ! grep --quiet -- 'PREFETCH .*victim' "${TIDY_LOG}"; then
   pass "prefetch contains submodule paths: an escaping '../victim' is NOT fetched"
else
   fail "prefetch containment missing; rc=${tidy_rc} log:<<<$(log_lines)>>>"
fi

## --- Prefetch F (CANARY): the warm-up fetch keeps its safety flags -------------------
## Regression guard (prefetch_one is stubbed above, so assert on the tool SOURCE): the real
## warm-up fetch MUST pass --no-recurse-submodules (a repo-level submodule.recurse would else
## fetch a submodule's 'origin' off the allowlist, race the per-submodule prefetch on ref locks,
## and spawn git jobs past the RAM cap) AND pin an explicit tracking refspec (so a non-standard
## configured refspec cannot redirect the fetch onto a local branch). Drop either -> this FAILS.
if grep --quiet --extended-regexp -- 'fetch[^\n]*--no-recurse-submodules' "${tool}" \
   && grep --quiet --extended-regexp -- '[+]refs/heads/[*]:refs/remotes/' "${tool}"; then
   pass "prefetch warm-up fetch keeps --no-recurse-submodules + a pinned tracking refspec"
else
   fail "prefetch fetch missing --no-recurse-submodules and/or an explicit tracking refspec"
fi

## --- Case 12 (CANARY): phase 0 refuses early on a MISSING expected remote --------
## Remove a dm-tidy-critical remote from the submodule; phase 0's validation must
## ABORT before any mutating phase, so a missing remote cannot SILENTLY skip
## downstream work (e.g. the arraybolt3/trixie merge is gated on the ArrayBolt3
## remote). On OLD dm-tidy (no phase 0) the mutating phases would run -> this case
## fails, as a canary must. Only the read-only fsck still runs after the abort.
gitq -C "${super}/sub" remote remove ArrayBolt3
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 1 ]; then
   pass "a missing expected remote makes dm-tidy exit 1"
else
   fail "missing remote did not exit 1; got ${tidy_rc}; log:<<<$(log_lines)>>>"
fi
if [ "$(labels_seen)" = "REMOTES,FSCK" ]; then
   pass "a missing remote ABORTS sync/remaster/parent-sync at phase 0 (only read-only fsck runs)"
else
   fail "missing remote did not abort the mutating phases: $(labels_seen)"
fi
## 12b. the SAME early-abort fires under --dry-run: surface it before any run (the
## ensure is --dry-run so it adds nothing, leaving the remote genuinely missing).
run_tidy --dir "${super}" --dry-run
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "REMOTES,FSCK" ]; then
   pass "dry-run errors early on a missing expected remote (no sync/remaster/parent-sync)"
else
   fail "dry-run did not fail early on missing remote; rc=${tidy_rc} labels=$(labels_seen)"
fi
gitq -C "${super}/sub" remote add ArrayBolt3 "file://${fork}"

## --- Case 13 (CANARY): a submodule path WITH A SPACE is still validated ----------
## submodule_paths() must parse a whitespace-containing path (NUL-delimited config
## records), or that submodule is SILENTLY skipped from phase 0 -- the bug a lone
## 'sed' split on the first space has. Add one, omit a critical remote from it, and
## require the early abort. On the old sed-split code the spaced path garbles to a
## non-existent dir, is skipped, and dm-tidy wrongly proceeds -- so this case fails.
gitq -C "${super}" submodule --quiet add -b ai "file://${fork}" "my sub"
gitq -C "${super}" commit --quiet -m "add spaced submodule"
gitq -C "${super}/my sub" checkout --quiet ai
gitq -C "${super}/my sub" remote add org-ai-assisted "file://${fork}"
## deliberately NO ArrayBolt3 on "my sub"
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "REMOTES,FSCK" ]; then
   pass "a submodule path with a space is parsed + validated (its missing remote aborts phase 0)"
else
   fail "spaced submodule path was not validated; rc=${tidy_rc} labels=$(labels_seen)"
fi

## --- Case 14 (CANARY): phase 0's DESTRUCTIVE ensure is SKIPPED off the helper's tree
## The ensure (dm-packaging-helper-script pkg_git_remotes_add) takes no target dir and
## only ever rewrites remotes on its hardcoded ${HOME}/derivative-maker tree. So when
## 'top' is a DIFFERENT valid derivative-maker checkout, dm-tidy must NOT invoke it --
## else it silently mutates ${HOME}/derivative-maker (NOT 'top') and reports tidy, a
## destructive false green. Build a second superproject OUTSIDE the helper's tree and
## prove the ensure is skipped. On OLD dm-tidy (unconditional ensure) REMOTES IS
## invoked here, so these assertions FAIL -- as a canary must.
other="${workspace}/other"
gitq init --quiet -- "${other}"
gitq -C "${other}" checkout --quiet -b ai
mkdir --parents -- "${other}/build-steps.d" "${other}/help-steps"
printf '%s\n' "x" > "${other}/build-steps.d/keep"
printf '%s\n' "x" > "${other}/help-steps/keep"
gitq -C "${other}" add build-steps.d help-steps
gitq -C "${other}" commit --quiet -m "other base"
gitq -C "${other}" remote add org-ai-assisted "file://${fork}"
gitq -C "${other}" remote add ArrayBolt3 "file://${fork}"

run_tidy --dir "${other}"
if [ "${tidy_rc}" -eq 0 ]; then
   pass "off the helper's tree with all remotes present: dm-tidy exits 0"
else
   fail "off-tree all-present did not exit 0; got ${tidy_rc}; log:<<<$(log_lines)>>>"
fi
if grep --quiet -- '^REMOTES' <<< "$(log_lines)"; then
   fail "off-tree run INVOKED the destructive remote ensure (would mutate the wrong tree): <<<$(log_lines)>>>"
else
   pass "off-tree run does NOT invoke the remote ensure (no wrong-tree mutation, no false green)"
fi

## --- Case 15 (CANARY): off-tree + a missing remote -> ERROR, still no ensure --------
## Validation still runs on 'top', so a genuinely missing remote aborts (no false
## green) -- but the ensure stays skipped, so only the read-only fsck runs after the
## abort. OLD dm-tidy records REMOTES,FSCK here -> the labels check FAILS on it.
gitq -C "${other}" remote remove ArrayBolt3
run_tidy --dir "${other}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "FSCK" ]; then
   pass "off-tree missing remote: dm-tidy exits 1 and runs ONLY fsck (ensure skipped, no false green)"
else
   fail "off-tree missing remote wrong; rc=${tidy_rc} labels=$(labels_seen) log:<<<$(log_lines)>>>"
fi
## The remedy must NOT tell the user to run the ensure helper off-tree: that would
## rewrite remotes in the helper's OWN tree (the wrong one) and still not fix 'top'.
if grep --quiet -- 'not this checkout' "${tidy_err}" \
   && ! grep --quiet -- 'pkg_git_remotes_add' "${tidy_err}"; then
   pass "off-tree missing-remote remedy says add them here, NOT via the wrong-tree ensure helper"
else
   fail "off-tree remedy pointed at the ensure helper (wrong tree); err:<<<$(cat -- "${tidy_err}")>>>"
fi
gitq -C "${other}" remote add ArrayBolt3 "file://${fork}"

## --- Case 16 (CANARY): a MALFORMED .gitmodules ERRORS, never silent-skips -----------
## A .gitmodules parse failure must NOT be swallowed as "zero submodules" (which would
## validate nothing and report clean -- the silent-skip phase 0 exists to prevent).
## Corrupt the superproject's .gitmodules and require the early abort. On OLD dm-tidy
## the failure was 2>/dev/null-swallowed to an empty list, so it validated only the
## parent and PROCEEDED (exit 0) -- this case fails on it. 'super' IS the helper's tree,
## so the ensure runs first (REMOTES), then the parse error aborts before the rest.
printf '%s\n' "this is not valid config" "[unterminated" > "${super}/.gitmodules"
run_tidy --dir "${super}"
if [ "${tidy_rc}" -eq 1 ] && [ "$(labels_seen)" = "REMOTES,FSCK" ]; then
   pass "a malformed .gitmodules ERRORS (exit 1, only fsck after) instead of silently validating zero submodules"
else
   fail "malformed .gitmodules not caught; rc=${tidy_rc} labels=$(labels_seen) log:<<<$(log_lines)>>>"
fi

## --- Case 17 (CANARY): dm-tidy survives an UNSET HOME --------------------------------
## REMOTES_TARGET_TREE is evaluated at top level, BEFORE arg-parse, under set -o nounset.
## A bare ${HOME} there crashes 'HOME: unbound variable' (exit 127) in ANY HOME-less env
## -- a minimal cron/systemd unit, an 'env -u HOME' invocation -- before --help or any
## validation can run. The sentinel form ${HOME:+...} must instead yield empty, leaving
## the whole tool (including --help) functional with HOME unset. On OLD dm-tidy (bare
## ${HOME}) BOTH runs below exit 127 with the unbound-variable message -> they FAIL, as a
## canary must. These are the ONLY cases that run with HOME unset, so they are isolated
## from the fixtures (which the global HOME anchors).
nohome_help_rc=0
env -u HOME "${tool}" --help >/dev/null 2>"${tidy_err}" || nohome_help_rc="$?"
if [ "${nohome_help_rc}" -eq 0 ] && ! grep --quiet -- 'unbound variable' "${tidy_err}"; then
   pass "dm-tidy --help runs with HOME unset (no 'HOME: unbound variable' crash before arg-parse)"
else
   fail "dm-tidy --help crashed with HOME unset; rc=${nohome_help_rc} err:<<<$(cat -- "${tidy_err}")>>>"
fi
## The real HOME-less scenario (cron/systemd running the actual tidy) must also not
## dereference the unset var: an off-tree checkout with all remotes present reaches
## validation and exits 0 (empty-sentinel REMOTES_TARGET_TREE skips the ensure, like
## case 14). 'other' still has all its remotes here.
nohome_run_rc=0
env -u HOME "${tool}" --dir "${other}" >/dev/null 2>"${tidy_err}" || nohome_run_rc="$?"
if [ "${nohome_run_rc}" -eq 0 ] && ! grep --quiet -- 'unbound variable' "${tidy_err}"; then
   pass "dm-tidy --dir <off-tree> runs with HOME unset (empty sentinel, no unbound-var crash)"
else
   fail "HOME-unset off-tree run crashed; rc=${nohome_run_rc} err:<<<$(cat -- "${tidy_err}")>>>"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: dm-tidy ensures+validates remotes (only on the helper's own tree, never the wrong one), orders the phases, prefetches the network up front (best-effort, skippable), exits nonzero on block/error, aborts safely (incl. a missing remote), dry-runs clean, refuses off-ai, survives an unset HOME."
