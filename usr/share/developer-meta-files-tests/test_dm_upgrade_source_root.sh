#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-safe-rm (rm -rf of our own mktemp work dir only)

## Behavioral regression test for developer-meta-files' source-tree-lib.bsh
## source-root resolution, as used by every tool that sources it
## (dm-upgrade/-install-from-local-repository, dm-interactive-chroot-raw, ...).
##
## Bug: a tool derives the derivative-maker root as '${MYDIR}/../../../../..' (five
## levels up from .../developer-meta-files/usr/bin). Installed at /usr/bin that
## resolves to '/', so the tool died sourcing '//help-steps/pre' with a confusing
## "No such file" instead of a clear diagnostic. source-tree-lib.bsh fixes this:
## validate the derived root and fall back to source_code_folder_dist / the
## invocation pwd / $HOME/derivative-maker, else fail with an actionable error.
##
## The invocation-pwd fallback captures ${PWD} at SOURCE time, so a tool must source
## the library BEFORE it cd's to its own MYDIR -- otherwise it records the install
## bin dir and loses a caller's checkout. This test drives EACH tool through that
## path, so a tool that re-introduces a cd-before-source regresses here.
##
## The REAL tools are driven via a SYMLINK at a shallow path: a tool does NOT
## canonicalize BASH_SOURCE, so its own-location derivation uses the symlink's
## directory and lands outside any checkout -- exactly the installed-layout
## condition -- with NO copy of the script (dist-ai rule: drive the real subject).
## The fixture 'help-steps/pre' is a resolution SINK (marks that it was sourced and
## stops), not a reimplementation of the real pre.
##
## Self-contained; no root, no network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

dm_checkout="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}"
dmf_bin="${DEVELOPER_META_FILES_DIR:+${DEVELOPER_META_FILES_DIR}/usr/bin}"
[ -n "${dmf_bin}" ] || dmf_bin="${dm_checkout}/packages/kicksecure/developer-meta-files/usr/bin"

## Primary subject drives the resolver-branch scenarios (A, B). All three tools that
## carry the fix share the identical source-tree-lib usage and are each driven
## through the invocation-pwd branch (scenario C) -- the exact path the fix repairs.
primary="${DM_UPGRADE_FROM_LOCAL_REPOSITORY:-${dmf_bin}/dm-upgrade-from-local-repository}"
touched_subjects=(
   "${dmf_bin}/dm-upgrade-from-local-repository"
   "${dmf_bin}/dm-install-from-local-repository"
   "${dmf_bin}/dm-interactive-chroot-raw"
)
if [ ! -r "${primary}" ]; then
   printf '%s\n' "FATAL: dm-upgrade-from-local-repository not found at '${primary}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
   exit 1
fi
primary="$( readlink --canonicalize -- "${primary}" )"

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

work="$(mktemp --directory --tmpdir dm-upgrade-srcroot.XXXXXX)"
cleanup() {
   rm -rf -- "${work}"
}
trap cleanup EXIT

## Fixture checkout whose help-steps/pre only proves it was reached, then stops the
## tool before it sources variables / runs main (which need root + a raw).
fixture="${work}/fixture-checkout"
mkdir -p -- "${fixture}/help-steps"
printf '%s\n' 'printf "%s\n" FIXTURE_PRE_SOURCED' 'exit 0' > "${fixture}/help-steps/pre"
touch -- "${fixture}/help-steps/variables"

## Build an INSTALLED-layout harness for a subject under 'root': a symlink five dirs
## below a non-checkout dir (so the five-levels-up derivation lands on a real,
## non-checkout dir, never '/' under a shallow TMPDIR), with the REAL
## source-tree-lib.bsh staged beside it (symlink, no copy) so the tool reaches the
## resolver instead of dying at its 'source' line. Echoes the link path.
make_installed_link() {
   local subject="$1" root="$2" base linkdir lib_src
   base="$( basename -- "${subject}" )"
   linkdir="${root}/a/b/install/usr/bin"
   mkdir -p -- "${linkdir}"
   ln -s -- "${subject}" "${linkdir}/${base}"
   lib_src="$( cd -- "$( dirname -- "${subject}" )/../libexec/developer-meta-files" && pwd )/source-tree-lib.bsh"
   mkdir -p -- "${root}/a/b/install/usr/libexec/developer-meta-files"
   ln -s -- "${lib_src}" "${root}/a/b/install/usr/libexec/developer-meta-files/source-tree-lib.bsh"
   printf '%s' "${linkdir}/${base}"
}

link="$( make_installed_link "${primary}" "${work}/primary" )"

## Scenario A: resolves via source_code_folder_dist -- the project's canonical
## source-tree variable (help-steps/variables honors a pre-set value) -- when
## installed outside a checkout.
rc=0
out="$( source_code_folder_dist="${fixture}" HOME="${work}/nohome" \
   bash "${link}" 2>&1 )" || rc=$?
if [ "${rc}" -eq 0 ] && grep --quiet --fixed-strings -- 'FIXTURE_PRE_SOURCED' <<< "${out}"; then
   pass "resolves the checkout via source_code_folder_dist when installed outside a checkout"
else
   fail "source_code_folder_dist fallback did not resolve (rc=${rc})"
fi

## Scenario B: nothing resolvable -> a clear, actionable error, and NOT the old
## '//help-steps/pre' confusion.
rc=0
out="$( env --unset=source_code_folder_dist HOME="${work}/nohome" \
   bash "${link}" 2>&1 )" || rc=$?
if [ "${rc}" -ne 0 ] && grep --quiet --fixed-strings -- 'cannot locate the derivative-maker checkout' <<< "${out}"; then
   pass "unresolvable install location fails with a clear, actionable error"
else
   fail "expected a clean 'cannot locate' error (rc=${rc})"
fi
if grep --quiet --extended-regexp -- '//help-steps/pre|/help-steps/pre: .*No such file' <<< "${out}"; then
   fail "regressed: still dies sourcing the mis-derived '//help-steps/pre'"
else
   pass "no longer dies sourcing a mis-derived '//help-steps/pre'"
fi

## Scenario C (the fix, per touched tool): run as the installed copy from INSIDE a
## checkout with no env override. source-tree-lib records ${PWD} at source time, so
## each tool must source the library BEFORE it cd's to its own MYDIR; otherwise it
## records the install bin dir and loses the caller's checkout.
idx=0
for subject in "${touched_subjects[@]}"; do
   idx=$(( idx + 1 ))
   name="$( basename -- "${subject}" )"
   if [ ! -r "${subject}" ]; then
      fail "touched subject not found: ${subject}"
      continue
   fi
   sub_link="$( make_installed_link "$( readlink --canonicalize -- "${subject}" )" "${work}/sub${idx}" )"
   rc=0
   out="$( cd -- "${fixture}" && env --unset=source_code_folder_dist \
      HOME="${work}/nohome" bash "${sub_link}" 2>&1 )" || rc=$?
   if [ "${rc}" -eq 0 ] && grep --quiet --fixed-strings -- 'FIXTURE_PRE_SOURCED' <<< "${out}"; then
      pass "${name}: resolves via the invocation pwd when run from a checkout (cd after the source capture)"
   else
      fail "${name}: invocation-pwd resolution failed; a cd before the source-time capture lost the checkout (rc=${rc})"
   fi
done

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
   exit 1
fi
printf '%s\n' "OK: source-tree-lib.bsh source-root resolution across touched tools (${pass_count} assertions)."
