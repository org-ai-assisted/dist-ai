#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Guards dm-packaging-helper-script's release-changelog generator:
##
## - pkg_git_packages_git_log_writer looks up each package's path in the OLD
##   and NEW release tags. The old-tag lookup is guarded (a miss -> new
##   package); the new-tag lookup MUST be guarded too. A package present in
##   the working tree but absent from the new release tag (added after the
##   tag, or removed by it) must be SKIPPED, not crash the whole batch under
##   errexit. Regression: dropping the new-tag guard re-aborts every release
##   run whose tree holds a package not in refs/tags/${new}.
##
## - generate_announcement must embed each project's changelog CONTENTS
##   (per project), not the literal changelog-file PATH, and the Whonix
##   announcement must draw from the Whonix changelog, not the Kicksecure
##   one. Regression: reverting either re-emits a bare path / the wrong file.
##
## Unit test of the REAL functions (awk-extracted from the current script
## text, so no drift) against throwaway git repos and the real helper-scripts
## binaries. No root, no network, no build.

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

## Required real dependencies (git, str_replace, overwrite, safe-rm) are
## assumed present and called directly; an absence fails loud at the call.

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

## Extract one function's body. Its closing brace is the only '}' at column 0.
extract_func() {
   local name="${1}" text
   text="$(awk -v fn="^${name}\\\\(\\\\) \\\\{" '
      $0 ~ fn   { f=1 }
      f         { print }
      f && /^\}/ { exit }
   ' "${subject}")"
   if [ -z "${text}" ]; then
      printf '%s\n' "FATAL: could not extract ${name} from '${subject}'." >&2
      exit 1
   fi
   printf '%s\n' "${text}"
}

writer_text="$(extract_func pkg_git_packages_git_log_writer)"
dry_run_text="$(extract_func dry_run_or_run)"
filter_text="$(extract_func commit_filter)"
announce_text="$(extract_func generate_announcement)"
vrt_text="$(extract_func verify_release_tags)"

## Assert the resolved subject carries each guard under test; otherwise a stale
## subject (old /usr/bin copy, pre-fix checkout) would fail with a misleading
## "crashed" assertion against code that genuinely lacks the fix.
if [[ "${writer_text}" != *'not in refs/tags/'* ]]; then
   printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') predates the new-tag guard; point DEVELOPER_META_FILES_DIR at a checkout that has it." >&2
   exit 1
fi
if [[ "${writer_text}" != *'wait "$!"'* ]]; then
   printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') predates the git-log-failure guard (wait \"\$!\"); point DEVELOPER_META_FILES_DIR at a checkout that has it." >&2
   exit 1
fi
if [[ "${vrt_text}" != *'git -C '* ]]; then
   printf '%s\n' "FATAL: resolved dm-packaging-helper-script ('${subject}') predates the dm-dir-qualified release-tag check; point DEVELOPER_META_FILES_DIR at a checkout that has it." >&2
   exit 1
fi

tmp_root="$(mktemp -d)"
## Scrub inherited git location vars: an inherited GIT_DIR (e.g. from a git
## hook) makes git operate on the hook's repo, not the fixture.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
   GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE
## Isolate from ambient git config: a global tag.gpgSign / core.hooksPath /
## commit template could make the fixture commits or tags fail, so the result
## would depend on the runner's environment. /dev/null = no user/system config;
## also clear the inline-config env (GIT_CONFIG_COUNT/PARAMETERS), which would
## otherwise override the /dev/null files. Exported so the inner-runner git
## invocations inherit the full isolation too.
unset GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${tmp_root}"
}
trap cleanup EXIT

git_c() {
   git -C "${1}" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "${@:2}"
}

## A parent repo (plays the derivative-maker root) holding a package at
## packages/kicksecure/${pkg}. ${2}=present_in_new controls whether the
## package path exists in the tag the writer reads as the NEW release.
make_parent() {
   local pkg="${1}" present_in_new="${2}" parent
   parent="$(mktemp -d -p "${tmp_root}")"
   git -C "${parent}" init -q -b master
   mkdir --parents -- "${parent}/packages/kicksecure"
   if [ "${present_in_new}" = 'true' ]; then
      ## testpkg exists at the tagged commit: old == new -> equal-version skip.
      mkdir -- "${parent}/packages/kicksecure/${pkg}"
      printf '%s\n' "x" > "${parent}/packages/kicksecure/${pkg}/f"
      git_c "${parent}" add -A
      git_c "${parent}" commit -q -m c1
      git_c "${parent}" tag oldtag
      git_c "${parent}" tag newtag
   else
      ## testpkg is present at oldtag and REMOVED at newtag (then restored in
      ## the worktree). This is the canonical "absent from new tag" case and,
      ## unlike an absent-from-both fixture, it forces the NEW-tag guard to be
      ## the one that fires: the old-tag lookup HITS, so a writer that guarded
      ## only the old lookup still hits the unguarded new rev-parse and crashes.
      mkdir -- "${parent}/packages/kicksecure/${pkg}"
      printf '%s\n' "x" > "${parent}/packages/kicksecure/${pkg}/f"
      git_c "${parent}" add -A
      git_c "${parent}" commit -q -m c1
      git_c "${parent}" tag oldtag
      git_c "${parent}" rm -q -r -- "packages/kicksecure/${pkg}"
      git_c "${parent}" commit -q -m c2-remove-testpkg
      git_c "${parent}" tag newtag
      ## Restore in the worktree so run_writer's `cd .../${pkg}` succeeds
      ## (git rm removed the now-empty parent dir, so --parents is needed).
      mkdir --parents -- "${parent}/packages/kicksecure/${pkg}"
      printf '%s\n' "x" > "${parent}/packages/kicksecure/${pkg}/f"
   fi
   printf '%s\n' "${parent}"
}

## Run the extracted writer for package ${pkg} inside ${parent}, via a
## dedicated inner SCRIPT (a child process). A plain subshell would inherit
## this test's errexit state, which the calling `if run_writer` context
## SUPPRESSES -- masking exactly the unguarded-rev-parse abort under test. A
## child process has its own active errexit, so the production failure is
## reproduced. (The inner script, not an inline -c, keeps R-192 happy.)
inner="$(dirname -- "${BASH_SOURCE[0]}")/pkg_git_log_writer_run_inner.sh"
run_writer() {
   local parent="${1}" pkg="${2}"
   WRITER_TEXT="${writer_text}" bash "${inner}" "${parent}" "${pkg}"
}

## --- Finding 1: new-tag miss is skipped, not crashed ------------------------
parent_absent="$(make_parent testpkg false)"
if run_writer "${parent_absent}" testpkg; then
   pass "package absent from new tag -> skipped (return 0)"
else
   fail "package absent from new tag -> non-zero (old code aborts the batch here)"
fi

## --- Finding 1 companion: the guarded lookups still drive the happy path ----
parent_present="$(make_parent testpkg true)"
if run_writer "${parent_present}" testpkg; then
   pass "package present, old == new -> equal-version skip (guarded rev-parse works)"
else
   fail "package present, old == new -> non-zero (guard broke the normal path)"
fi

## --- Finding 3: announcement embeds per-project changelog CONTENTS ----------
drafts="$(mktemp -d -p "${tmp_root}")"
printf '%s\n' 'KSENTINEL-changelog-line' > "${drafts}/kicksecure_giant_git_log.txt"
printf '%s\n' 'WSENTINEL-changelog-line' > "${drafts}/whonix_giant_git_log.txt"
## Oversized changelog (> MAX_ARG_STRLEN ~128 KiB): the fix streams it via
## redirection, so this must still be written; the old single-argv `overwrite`
## would E2BIG here. Sentinel stays on line 1, so the content check still holds.
head -c 140000 /dev/zero | tr '\0' A >> "${drafts}/kicksecure_giant_git_log.txt"
(
   # shellcheck disable=SC2034  # consumed by the extracted functions
   {
      announcements_drafts_dir="${drafts}"
      derivative_name_list=( kicksecure whonix )
      derivative_version_old_main='18.2.1.0-developers-only'
      derivative_version_new_main='18.2.1.7-developers-only'
      derivative_release_type='point'
      batch_meta_dry_run='false'
   }
   eval "${dry_run_text}"
   eval "${announce_text}"
   generate_announcement >/dev/null 2>&1
)
ks="${drafts}/Kicksecure.txt"
ws="${drafts}/Whonix.txt"
if [ -r "${ks}" ] && grep --quiet -- 'KSENTINEL-changelog-line' "${ks}" \
   && ! grep --quiet -- 'kicksecure_giant_git_log.txt' "${ks}"; then
   pass "Kicksecure announcement embeds changelog contents, not the file path"
else
   fail "Kicksecure announcement missing changelog contents or emits the literal path"
fi
if [ -r "${ws}" ] && grep --quiet -- 'WSENTINEL-changelog-line' "${ws}" \
   && ! grep --quiet -- 'KSENTINEL-changelog-line' "${ws}" \
   && ! grep --quiet -- 'whonix_giant_git_log.txt' "${ws}"; then
   pass "Whonix announcement draws from the Whonix changelog, not the Kicksecure one or the path"
else
   fail "Whonix announcement drew from the wrong changelog or emitted the literal path"
fi

## --- Single-pass commit loop emits correctly (guards the perf refactor) -----
## Cases A-C return before the commit loop; this drives it: a surviving commit,
## one with a multi-line body + an AI trailer that must be stripped and an AI
## author that earns credit, and a noise commit the filter must drop.
emit_inner="$(dirname -- "${BASH_SOURCE[0]}")/pkg_git_log_writer_emit_inner.sh"
emit_repo="$(mktemp -d -p "${tmp_root}")"
emit_out="$(mktemp -p "${tmp_root}")"
## Authors are set with explicit --author (overrides any ambient GIT_AUTHOR_*
## env) so credit mapping is deterministic: a human -> "(Thanks to X!)", the
## AI bot -> "(AI assisted)".
git -C "${emit_repo}" init -q -b master
git_c "${emit_repo}" commit -q --allow-empty -m base
git_c "${emit_repo}" tag emit_old
git_c "${emit_repo}" commit -q --allow-empty \
   --author='A Human <h@example.invalid>' -m 'real feature one'
printf '%s\n' 'feature two' '' 'a detail body line' '' \
   'Co-Authored-By: Claude <noreply@anthropic.com>' \
   | git_c "${emit_repo}" commit -q --allow-empty \
      --author='assisted-by-ai (Bot Account) <ai@example.invalid>' -F -
git_c "${emit_repo}" commit -q --allow-empty -m 'typo'
git_c "${emit_repo}" tag emit_new

## Run the emit inner in its own `if` so an unexpected abort is a clear FAIL
## with the output, not a silent errexit exit of the whole suite. (The inner
## has its own errexit, unaffected by this `if` -- see run_writer's note.)
if ! WRITER_TEXT="${writer_text}" DRY_RUN_TEXT="${dry_run_text}" FILTER_TEXT="${filter_text}" \
      bash "${emit_inner}" "${emit_repo}" emit_old emit_new "${emit_out}"; then
   fail "single-pass emit runner aborted unexpectedly"
else
   emit_ok=true
   grep --quiet --fixed-strings -- '* derivative-maker:'                       "${emit_out}" || emit_ok=false
   grep --quiet --fixed-strings -- '  * real feature one (Thanks to A Human!)' "${emit_out}" || emit_ok=false
   grep --quiet --fixed-strings -- '  * feature two (AI assisted)'             "${emit_out}" || emit_ok=false
   grep --quiet --fixed-strings -- '    a detail body line'                    "${emit_out}" || emit_ok=false
   ## AI trailer stripped and the noise commit filtered out.
   ! grep --quiet --fixed-strings -- 'Co-Authored-By' "${emit_out}" || emit_ok=false
   ! grep --quiet --fixed-strings -- 'typo'           "${emit_out}" || emit_ok=false
   if [ "${emit_ok}" = 'true' ]; then
      pass "single-pass loop: bullets, credit, multi-line body, trailer-strip, filter"
   else
      fail "single-pass loop emission wrong: $(tr '\n' '|' < "${emit_out}")"
   fi
fi

## --- Hardening: NUL record separator resists in-band delimiter injection, ---
## and the subject is git's %s (not the %B first line). A commit body carrying
## literal 0x1e/0x1f must NOT forge a second record/author; a message whose
## first line is blank (%s non-empty, %B first line empty) must still emit.
inj_repo="$(mktemp -d -p "${tmp_root}")"
inj_out="$(mktemp -p "${tmp_root}")"
git -C "${inj_repo}" init -q -b master
git_c "${inj_repo}" commit -q --allow-empty -m base
git_c "${inj_repo}" tag inj_old
printf '%s\n' "inject subject" "" "body-a"$'\x1e'"40cafe"$'\x1f'"FORGEDAUTHOR"$'\x1f'"forged subject" "body-b" \
   | git_c "${inj_repo}" commit -q --allow-empty --cleanup=verbatim \
      --author='Real Person <r@example.invalid>' -F -
printf '%s\n' "" "leading blank subject" \
   | git_c "${inj_repo}" commit -q --allow-empty --cleanup=verbatim \
      --author='assisted-by-ai (Bot Account) <a@example.invalid>' -F -
git_c "${inj_repo}" tag inj_new

if ! WRITER_TEXT="${writer_text}" DRY_RUN_TEXT="${dry_run_text}" FILTER_TEXT="${filter_text}" \
      bash "${emit_inner}" "${inj_repo}" inj_old inj_new "${inj_out}"; then
   fail "hardening emit runner aborted unexpectedly"
else
   inj_ok=true
   grep --quiet --fixed-strings -- '  * inject subject (Thanks to Real Person!)'  "${inj_out}" || inj_ok=false
   grep --quiet --fixed-strings -- '  * leading blank subject (AI assisted)'      "${inj_out}" || inj_ok=false
   ## No forged record: the 0x1e/0x1f bytes stay inert body text, so there is
   ## no extra top-level bullet and no credit to the forged author.
   [ "$(grep -c -- '^  \* ' "${inj_out}")" -eq 2 ] || inj_ok=false
   ! grep --quiet --fixed-strings -- '(Thanks to FORGEDAUTHOR' "${inj_out}" || inj_ok=false
   if [ "${inj_ok}" = 'true' ]; then
      pass "NUL records resist delimiter injection; subject uses %s (leading-blank emitted)"
   else
      fail "delimiter-injection/%s hardening wrong: $(tr '\n' '|' < "${inj_out}")"
   fi
fi

## --- Finding 2: a git log failure is propagated, not masked -----------------
## Process substitution runs git log asynchronously; without `wait "$!"` its
## non-zero exit is swallowed and is indistinguishable from an empty range, so
## the package silently vanishes from the changelog. Drive the writer as
## derivative-maker (range = the tag names directly) with a NEW ref that does
## not exist, so `git log old..<missing>` fails. Real `die` is sourced so the
## fix's die path runs; die exits explicitly, so a suppressing `|| rc` context
## cannot hide it.
## helper-scripts is a superproject sibling, wired via HELPER_SCRIPTS_PATH (unset ->
## the installed /usr/libexec tree, byte-identical) -- the same resolution the rest
## of the suite uses. log_run_die.sh sources its siblings (get_colors.sh) from the
## SAME base, so a readable log_run_die.sh whose sibling is absent would fail the
## in-subshell source below and be MISREAD as the git-log failure propagating.
## Resolve + smoke-source it HERE (outside the errexit-suppressing subshell), FATAL
## on any load failure, so a missing/broken lib can never masquerade as a pass.
log_run_die="${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/log_run_die.sh"
if [ ! -r "${log_run_die}" ]; then
   printf '%s\n' "FATAL: log_run_die.sh not found at '${log_run_die}' (set HELPER_SCRIPTS_PATH)." >&2
   exit 1
fi
# shellcheck disable=SC1090  # path is a runtime-resolved helper-scripts lib
if ! ( source "${log_run_die}" ) >/dev/null 2>&1; then
   printf '%s\n' "FATAL: '${log_run_die}' failed to source (missing sibling lib?); set HELPER_SCRIPTS_PATH to a complete helper-scripts tree." >&2
   exit 1
fi
logfail_repo="$(mktemp -d -p "${tmp_root}")"
git -C "${logfail_repo}" init -q -b master
git_c "${logfail_repo}" commit -q --allow-empty -m base
git_c "${logfail_repo}" tag logfail_old
logfail_rc=0
(
   cd -- "${logfail_repo}"
   # shellcheck disable=SC2034  # consumed by the eval'd functions
   {
      red=''
      bold=''
      reset=''
      cyan=''
      announcements_drafts_dir="$(mktemp -d -p "${tmp_root}")"
      derivative_maker_source_code_dir="${logfail_repo}"
      batch_current_package_reponame='derivative-maker'
      batch_current_package_changelog="$(mktemp -p "${tmp_root}")"
      batch_func_init_done='true'
      batch_meta_dry_run='false'
      derivative_version_old_main='logfail_old'
      derivative_version_new_main='no-such-release-tag'
   }
   # shellcheck disable=SC1090  # path is a runtime-resolved helper-scripts lib
   source "${log_run_die}"
   eval "${dry_run_text}"
   eval "${filter_text}"
   eval "${writer_text}"
   pkg_git_packages_git_log_writer
) >/dev/null 2>&1 || logfail_rc=$?
if [ "${logfail_rc}" -ne 0 ]; then
   pass "git log failure propagates (wait \$!), not masked as an empty range"
else
   fail "git log failure was masked -> the package would silently drop from the changelog"
fi

## --- Finding 3: a missing per-derivative changelog does not abort ------------
## generate_announcement cats BOTH kicksecure_ and whonix_giant_git_log.txt. A
## --no-batch run on a single package of one project (or zero commits for the
## other) leaves the other file absent -> cat fails under errexit and leaks the
## mktemp. The fix creates the file empty first. Run via a child inner with its
## OWN errexit, so this `if` cannot suppress the cat-abort under test.
announce_inner="$(dirname -- "${BASH_SOURCE[0]}")/pkg_git_log_writer_announce_inner.sh"
drafts_missing="$(mktemp -d -p "${tmp_root}")"
## Only the Kicksecure changelog exists; the Whonix one is intentionally absent.
printf '%s\n' 'KONLY-changelog-line' > "${drafts_missing}/kicksecure_giant_git_log.txt"
if DRY_RUN_TEXT="${dry_run_text}" ANNOUNCE_TEXT="${announce_text}" \
      bash "${announce_inner}" "${drafts_missing}"; then
   if [ -r "${drafts_missing}/Kicksecure.txt" ] && [ -r "${drafts_missing}/Whonix.txt" ]; then
      pass "generate_announcement tolerates a missing per-derivative changelog (creates it empty)"
   else
      fail "generate_announcement returned 0 but did not produce both announcement drafts"
   fi
else
   fail "generate_announcement aborted on a missing per-derivative changelog (old code: cat fails under errexit)"
fi

## --- Finding 4: release tags resolve in the dm repo, not the package cwd -----
## Under --repo the script cd's into a package dir before the tag sanity-check.
## An unqualified `git rev-parse` would look for the dm release tag in the
## package repo and spuriously FATAL. verify_release_tags must resolve against
## ${derivative_maker_source_code_dir}. Fixture: a dm repo carrying the tags and
## a SEPARATE package repo (own .git, no dm tags) as the cwd. verify_release_tags
## exits explicitly on failure, so a suppressing `|| rc` context cannot hide it.
vrt_dm="$(mktemp -d -p "${tmp_root}")"
git -C "${vrt_dm}" init -q -b master
git_c "${vrt_dm}" commit -q --allow-empty -m c1
git_c "${vrt_dm}" tag vrt_oldtag
git_c "${vrt_dm}" commit -q --allow-empty -m c2
git_c "${vrt_dm}" tag vrt_newtag
vrt_pkg="$(mktemp -d -p "${tmp_root}")"
git -C "${vrt_pkg}" init -q -b master
git_c "${vrt_pkg}" commit -q --allow-empty -m p1
vrt_rc=0
(
   cd -- "${vrt_pkg}"
   # shellcheck disable=SC2034  # consumed by the eval'd function
   {
      red=''
      bold=''
      reset=''
      derivative_maker_source_code_dir="${vrt_dm}"
      derivative_version_old_main='vrt_oldtag'
      derivative_version_new_main='vrt_newtag'
   }
   eval "${vrt_text}"
   verify_release_tags
) >/dev/null 2>&1 || vrt_rc=$?
if [ "${vrt_rc}" -eq 0 ]; then
   pass "release tags resolve in the dm repo even when cwd is a package dir"
else
   fail "release-tag check failed from a package cwd -> unqualified rev-parse (the --repo regression)"
fi

## --- commit_filter must not switch on xtrace for the rest of the run ----------
for message in 'windows' 'merge branch x' 'a regular commit message'; do
   if ( eval "${filter_text}"; commit_filter "${message}" || true; [[ "$-" != *x* ]] ) 2>/dev/null; then
      pass "commit_filter leaves xtrace off: ${message}"
   else
      fail "commit_filter switched on xtrace: ${message}"
   fi
done

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
