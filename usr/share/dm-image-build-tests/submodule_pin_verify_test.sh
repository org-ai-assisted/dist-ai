#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent, matching the dm-image-build subject + the sibling *_test.sh

## Regression for dm-image-build's verify_submodules_at_pins: after the deliberately non-fatal
## 'git submodule update --init --recursive --force || true' sync, a submodule left OFF its
## recorded gitlink pin (the symptom of an unpublished/unreachable --ref submodule pin, since the
## parent fetch runs --no-recurse-submodules) must make the build HARD-FAIL -- not silently build
## STALE source. Drives the REAL function, sourced from the subject (main-guarded, so sourcing does
## not build), against hermetic git fixtures. git is REAL; no reimplementation.
##   - submodule checked out at the WRONG commit (gitlink mismatch, status '+') -> reject (rc != 0)
##   - submodule not initialized (status '-')                                   -> reject (rc != 0)
##   - submodule exactly at its pin (status ' ')                                -> accept (rc 0)
## CANARY: pre-fix dm-image-build has NO verify_submodules_at_pins (and no post-sync check), so a
## stale/uninitialized submodule reached the build silently -- sourcing the old subject leaves the
## function undefined and the two reject asserts have nothing to catch the mismatch.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

export GIT_AUTHOR_NAME=dm-image-build-tests GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=dm-image-build-tests GIT_COMMITTER_EMAIL=test@example.invalid

## Clear any repo-selecting git env the CALLER may export (a ci lane, a wrapping test): with
## GIT_DIR / GIT_WORK_TREE / GIT_INDEX_FILE / GIT_OBJECT_DIRECTORY set, this suite's own 'git -C'
## commands would operate on the CALLER's repo (committing its uncommitted change) instead of the
## hermetic fixtures. Unset them so every git call resolves against the fixture it cd's into.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_COMMON_DIR GIT_NAMESPACE

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Hermetic git config in a temp file (NOT /dev/null): submodule add uses a file:// URL, which
## needs protocol.file.allow=always, and the fixture commits need an identity + the operator's
## global hooks neutralized (the suite is not testing those hooks).
gitcfg="${work}/gitconfig"
export GIT_CONFIG_GLOBAL="${gitcfg}" GIT_CONFIG_SYSTEM=/dev/null
git config --global user.name dm-image-build-tests
git config --global user.email test@example.invalid
git config --global init.defaultBranch master
git config --global core.hooksPath /dev/null
git config --global protocol.file.allow always

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject=""
for candidate in "${DM_IMAGE_BUILD:-}" \
   "${test_dir}/../../bin/dm-image-build" \
   "/usr/bin/dm-image-build"; do
   [ -n "${candidate}" ] || continue
   if [ -r "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-image-build not found (set DM_IMAGE_BUILD)." >&2; exit 1; }

## Source the REAL subject. Its main guard ([ "${BASH_SOURCE[0]}" = "${0}" ]) keeps main() from
## running on source, so only the function definitions + defaults load.
# shellcheck disable=SC1090  ## dynamically-resolved subject path
source "${subject}"

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }

## make_super N: a submodule remote (commits A then B=tip) + a superproject pinning the submodule
## at B (its tip). Sets SUPER (superproject path) and SUB_A (the OLDER submodule commit, to
## detach onto for the mismatch case).
make_super() {
   local n="$1"
   local subseed="${work}/subseed-${n}" subbare="${work}/sub-${n}.git" super="${work}/super-${n}"
   git init --quiet "${subseed}"
   printf '%s\n' a > "${subseed}/f"
   git -C "${subseed}" add f
   git -C "${subseed}" commit --quiet -m subA
   SUB_A="$(git -C "${subseed}" rev-parse HEAD)"
   printf '%s\n' b > "${subseed}/f"
   git -C "${subseed}" add f
   git -C "${subseed}" commit --quiet -m subB
   git init --quiet --bare "${subbare}"
   git -C "${subseed}" push --quiet "${subbare}" HEAD:refs/heads/master
   git init --quiet "${super}"
   printf '%s\n' root > "${super}/top"
   git -C "${super}" add top
   git -C "${super}" commit --quiet -m super-root
   git -C "${super}" -c protocol.file.allow=always submodule add --quiet "file://${subbare}" sub
   git -C "${super}" commit --quiet -m add-sub
   SUPER="${super}"
}

## make_nested N: a NESTED tree top -> midsub -> leafsub, leafsub pinned at its tip (B). Sets
## NTOP (superproject) and NLEAF_A (the OLDER leaf commit, to detach onto for a stale case).
## 'git submodule status --recursive' lists leafsub with the superproject-root-relative path
## 'midsub/leafsub'; HEAD:midsub/leafsub does NOT resolve (that gitlink lives in midsub's tree,
## not the superproject's), which is exactly the nested-pin case the verify must not mishandle.
make_nested() {
   local n="$1"
   local leafseed="${work}/nleafseed-${n}" leafbare="${work}/nleaf-${n}.git"
   local midseed="${work}/nmidseed-${n}" midbare="${work}/nmid-${n}.git"
   local top="${work}/ntop-${n}"
   git init --quiet "${leafseed}"
   printf '%s\n' a > "${leafseed}/f"
   git -C "${leafseed}" add f
   git -C "${leafseed}" commit --quiet -m leafA
   NLEAF_A="$(git -C "${leafseed}" rev-parse HEAD)"
   printf '%s\n' b > "${leafseed}/f"
   git -C "${leafseed}" add f
   git -C "${leafseed}" commit --quiet -m leafB
   git init --quiet --bare "${leafbare}"
   git -C "${leafseed}" push --quiet "${leafbare}" HEAD:refs/heads/master
   git init --quiet "${midseed}"
   printf '%s\n' root > "${midseed}/top"
   git -C "${midseed}" add top
   git -C "${midseed}" commit --quiet -m mid-root
   git -C "${midseed}" -c protocol.file.allow=always submodule add --quiet "file://${leafbare}" leafsub
   git -C "${midseed}" commit --quiet -m add-leaf
   git init --quiet --bare "${midbare}"
   git -C "${midseed}" push --quiet "${midbare}" HEAD:refs/heads/master
   git init --quiet "${top}"
   printf '%s\n' root > "${top}/top"
   git -C "${top}" add top
   git -C "${top}" commit --quiet -m top-root
   git -C "${top}" -c protocol.file.allow=always submodule add --quiet "file://${midbare}" midsub
   git -C "${top}" -c protocol.file.allow=always submodule update --quiet --init --recursive
   git -C "${top}" commit --quiet -m add-mid
   NTOP="${top}"
}

## --- submodule at the WRONG commit (gitlink mismatch, status '+') -> reject --------------------
make_super 1
## Detach the submodule working tree to the OLDER commit while the parent gitlink still pins B.
git -C "${SUPER}/sub" checkout --quiet --detach "${SUB_A}"
vrc=0; ( cd -- "${SUPER}" && verify_submodules_at_pins ) >/dev/null 2>&1 || vrc=$?
rc=0; [ "${vrc}" -ne 0 ] || rc=1
check 'submodule off its pin (status +) -> verify rejects (nonzero)' "${rc}"

## --- submodule not initialized (status '-') -> reject -----------------------------------------
make_super 2
git -C "${SUPER}" submodule deinit --quiet --force sub
vrc=0; ( cd -- "${SUPER}" && verify_submodules_at_pins ) >/dev/null 2>&1 || vrc=$?
rc=0; [ "${vrc}" -ne 0 ] || rc=1
check 'uninitialized submodule (status -) -> verify rejects (nonzero)' "${rc}"

## --- submodule exactly at its pin (status ' ') -> accept --------------------------------------
make_super 3
rc=0; ( cd -- "${SUPER}" && verify_submodules_at_pins ) >/dev/null 2>&1 || rc=$?
check 'submodule at its pin (status space) -> verify accepts (rc 0)' "${rc}"

## --- submodule AT its pin but submodule.<name>.active=false -> status '-', content CORRECT -------
## '-' is overloaded: genuinely not-checked-out OR merely deactivated. A deactivated submodule still
## AT its pin is NOT a stale-source risk, so verify must ACCEPT it. Pre-fix code grepped '^-' and
## rejected -> a FALSE build abort; the fix confirms the checked-out HEAD against HEAD:<path> on '-'.
make_super 6
git -C "${SUPER}" config submodule.sub.active false
sm_prefix="$( ( cd -- "${SUPER}" && git submodule status --recursive ) | sed -n '1s/^\(.\).*/\1/p' )"
rc=0; [ "${sm_prefix}" = '-' ] || rc=1
check 'inactive-but-pinned: git submodule status prefixes - (non-vacuous)' "${rc}"
rc=0; ( cd -- "${SUPER}" && verify_submodules_at_pins ) >/dev/null 2>&1 || rc=$?
check 'inactive submodule still AT its pin -> verify accepts (no false abort)' "${rc}"

## --- NESTED inactive-but-pinned submodule -> accept (regression: HEAD:<nested> is empty) --------
## 'git submodule status --recursive' lists a NESTED submodule as '-<pin> midsub/leafsub'. The pin
## must be read from that status line, not re-derived via HEAD:midsub/leafsub (which resolves only a
## TOP-LEVEL gitlink and comes back empty), else a nested deactivated-but-correctly-pinned submodule
## is a FALSE build abort. Pre-fix code used HEAD:<path>, so this case red-aborts on it.
make_nested 10
git -C "${NTOP}/midsub" config submodule.leafsub.active false
sm_prefix="$( ( cd -- "${NTOP}" && git submodule status --recursive ) | sed -n 's|^\(.\).* midsub/leafsub.*|\1|p' )"
rc=0; [ "${sm_prefix}" = '-' ] || rc=1
check 'nested inactive-but-pinned: status prefixes - for midsub/leafsub (non-vacuous)' "${rc}"
rc=0; ( cd -- "${NTOP}" && verify_submodules_at_pins ) >/dev/null 2>&1 || rc=$?
check 'nested inactive submodule AT its pin -> verify accepts (no false abort)' "${rc}"

## --- NESTED inactive submodule at the WRONG commit -> reject (fix still catches real staleness) --
## git prints the RECORDED pin on the '-' line even when the working tree is stale, so comparing the
## checked-out HEAD to the line's pin still rejects a genuinely stale nested submodule.
make_nested 11
git -C "${NTOP}/midsub/leafsub" checkout --quiet --detach "${NLEAF_A}"
git -C "${NTOP}/midsub" config submodule.leafsub.active false
vrc=0; ( cd -- "${NTOP}" && verify_submodules_at_pins ) >/dev/null 2>&1 || vrc=$?
rc=0; [ "${vrc}" -ne 0 ] || rc=1
check 'nested inactive submodule at WRONG commit -> verify rejects (stale caught)' "${rc}"

## --- '-' submodule whose PATH contains ' (' -> parsed whole, not truncated (grok #3/#4) ---------
## A '-' status line carries NO ' (describe)' suffix (git appends that only to ' '/'+' lines), so the
## path must not be ' ('-stripped. A deactivated submodule at a paren-containing path, AT its pin,
## must be ACCEPTED. Pre-fix stripped the path to before ' (', looked up the wrong dir (have=''),
## and FALSELY aborted -> this case red-aborts on the pre-fix parser.
make_super 7
git -C "${SUPER}" -c protocol.file.allow=always submodule add --quiet "file://${work}/sub-7.git" 'odd (x)'
git -C "${SUPER}" commit --quiet -m add-paren-sub
git -C "${SUPER}" config 'submodule.odd (x).active' false
sm_prefix="$( ( cd -- "${SUPER}" && git submodule status --recursive ) | sed -n "s|^\(.\).* odd (x).*|\1|p" )"
rc=0; [ "${sm_prefix}" = '-' ] || rc=1
check "paren-path submodule: status prefixes - for 'odd (x)' (non-vacuous)" "${rc}"
rc=0; ( cd -- "${SUPER}" && verify_submodules_at_pins ) >/dev/null 2>&1 || rc=$?
check "inactive submodule at a ' ('-containing path, AT pin -> verify accepts (path not truncated)" "${rc}"

## --- the rejection message names the offending submodule, not a bare nonzero --------------------
make_super 4
git -C "${SUPER}/sub" checkout --quiet --detach "${SUB_A}"
errf="${work}/err-4"
( cd -- "${SUPER}" && verify_submodules_at_pins ) >/dev/null 2>"${errf}" || true
rc=0; grep --quiet 'NOT at their recorded gitlink pin' "${errf}" || rc=1
check 'rejection explains STALE/WRONG source refusal' "${rc}"
rc=0; grep --quiet -E '^\+.* sub' "${errf}" || rc=1
check 'rejection surfaces the offending submodule status line' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
