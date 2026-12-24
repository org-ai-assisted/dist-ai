#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match dm_consumer_load_test.sh sibling.

## Regression test for ci/dm-consumer-apt-packages.sh, which aggregates the
## dist-ai-tests.apt-packages across EVERY component under a monorepo repo-root
## and prints the deduped union (one package per line). A local dist-ai-tests-all
## --all run provisions this union up front; a drift here means a per-component
## tool silently goes uninstalled and its suite FATALs, reading as a real failure.
##
## WHY the edges matter:
## - dedup: a package two components both declare must appear ONCE (the loader
##   APPENDS to GITHUB_OUTPUT, so a reused buffer would leak stale
##   'apt_packages=' lines -- this test's no-stray-token assertion is the canary).
## - empty/absent section: a component with no dist-ai-tests section contributes
##   nothing (soft-skip), never an empty token.
## - sorted, one-per-line: a stable set the caller apt-installs as an array.
##
## Source-tree test: set DIST_AI_REPO, or run it from a checkout. No source tree
## is FATAL (exit 1), not a skip. Needs the apt 'yq', as the loader does. No root,
## no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

repo="${DIST_AI_REPO:-}"
if [ -z "${repo}" ]; then
   candidate="${script_dir}/../../.."
   if [ -f "${candidate}/ci/dm-consumer-apt-packages.sh" ] && [ -d "${candidate}/debian" ]; then
      repo="$(cd -- "${candidate}" && pwd)"
   fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/ci/dm-consumer-apt-packages.sh" ]; then
   printf '%s\n' 'FATAL: dm-consumer-apt-packages-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
   exit 1
fi

aggregator="${repo}/ci/dm-consumer-apt-packages.sh"

if ! type -P yq >/dev/null; then
   printf '%s\n' \
      'FAIL: dm-consumer-apt-packages-test: yq not on PATH (apt yq); the aggregator cannot run' >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/dm-consumer-apt-packages-test.XXXXXX")"

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
   ## Preserve the REAL exit status across the trap (a `return 0` would mask a fallthrough
   ## failure): safe-rm is absent on a bare CI runner, so a cleanup failure must not clobber
   ## a passing run under errexit. Capture rc, tolerate the cleanup, restore rc.
   local rc=$?
   safe-rm --recursive --force -- "${work_dir}" || true
   return "${rc}"
}

trap cleanup_work_dir EXIT

failures=0

fail() {
   printf '%s\n' "FAIL: $1" >&2
   failures=$(( failures + 1 ))
}

## Write a component's .github/dm-consumer.yml under the fake repo-root.
write_component() {
   local name="$1" yml_body="$2" dir
   dir="${root}/packages/${name}/.github"
   mkdir -p -- "${dir}"
   printf '%s' "${yml_body}" > "${dir}/dm-consumer.yml"
}

root="${work_dir}/monorepo"
mkdir -p -- "${root}"

## Two components with an OVERLAPPING tool (cbmc) -> dedup; one with only a
## non-consumer section -> contributes nothing.
write_component 'alpha' $'dist-ai-tests:\n  apt-packages: "gcc make cbmc"\n'
write_component 'bravo' $'dist-ai-tests:\n  apt-packages: "cbmc clang"\n'
write_component 'charlie' $'coverity:\n  build-command: "make"\n'

out_file="${work_dir}/out"
agg_rc=0
bash -- "${aggregator}" "${root}" >"${out_file}" 2>/dev/null || agg_rc=$?

if [ "${agg_rc}" -ne 0 ]; then
   fail "aggregator exited '${agg_rc}' on a valid repo-root"
fi

## ---- exact deduped, sorted union -------------------------------------------
expected=$'cbmc\nclang\ngcc\nmake'
got="$(cat -- "${out_file}")"
if [ "${got}" != "${expected}" ]; then
   fail "union mismatch -- expected $(printf '%q' "${expected}"), got $(printf '%q' "${got}")"
fi

## ---- dedup: cbmc appears exactly once --------------------------------------
cbmc_count="$(grep --count --line-regexp -- 'cbmc' "${out_file}" || true)"
if [ "${cbmc_count}" != '1' ]; then
   fail "cbmc (declared by two components) not deduped (count '${cbmc_count}')"
fi

## ---- canary: no stray 'apt_packages=' token leaked from the loader buffer --
if grep --quiet -- 'apt_packages' "${out_file}"; then
   fail "stray 'apt_packages=' token leaked into the union (loader-buffer accumulation bug)"
fi

## ---- the non-consumer component contributed nothing ------------------------
if grep --quiet --line-regexp -- 'make' "${out_file}" && \
   grep --quiet -- 'build-command' "${out_file}"; then
   fail "a non-dist-ai-tests section leaked into the union"
fi

## ---- validation: path-like / non-package-name tokens are DROPPED -----------
## apt-packages is spliced into a root `apt-get install`, and apt treats an argument containing
## '/' or ending '.deb' as a LOCAL package FILE (running its maintainer scripts as root). The
## aggregator must emit only Debian package names. Canary: before validation these flowed
## straight through to the installed command.
valid_root="${work_dir}/validate"
root="${valid_root}"
write_component 'evil' \
   $'dist-ai-tests:\n  apt-packages: "gcc /home/user/evil.deb ./rel.deb bare.deb remove- g++ BadName cbmc"\n'
valid_out="$(bash -- "${aggregator}" "${valid_root}" 2>/dev/null)"
## Exact match: only the Debian package names survive. Dropped: path-like (/... , ./...), a
## BARE '.deb' token with no slash (apt still treats it as a local file), a trailing-'-' REMOVE
## modifier, and an uppercase name. A trailing-'+' name (g++) is KEPT -- the canary that the
## tightened rule does not over-reject.
valid_expected=$'cbmc\ng++\ngcc'
if [ "${valid_out}" != "${valid_expected}" ]; then
   fail "validation union mismatch -- expected $(printf '%q' "${valid_expected}"), got $(printf '%q' "${valid_out}")"
fi

## ---- empty repo-root: a VALID empty union exits 0, not grep's no-match 1 ----
## The caller treats a non-zero exit as "extractor failed" and warns; an empty set
## must therefore be success, or every declaration-free tree reads as a failure.
empty_root="${work_dir}/empty"
mkdir -p -- "${empty_root}"
empty_rc=0
empty_out="$(bash -- "${aggregator}" "${empty_root}" 2>/dev/null)" || empty_rc=$?
if [ "${empty_rc}" -ne 0 ]; then
   fail "empty repo-root must exit 0 (got '${empty_rc}')"
fi
if [ -n "${empty_out}" ]; then
   fail "empty repo-root must print nothing (got '${empty_out}')"
fi

## ---- a per-component loader failure must NOT be swallowed -------------------
## An unparseable dm-consumer.yml drops that component's packages. The aggregator must exit
## NON-ZERO (so the caller can tell an extractor failure from a legitimately-empty union)
## while STILL emitting the union of the components that DID parse (partial provisioning).
## Canary: the old bare `continue` swallowed the failure and exited 0.
broken_root="${work_dir}/broken"
root="${broken_root}"
mkdir -p -- "${broken_root}"
write_component 'ok1' $'dist-ai-tests:\n  apt-packages: "gcc"\n'
write_component 'broken' $'dist-ai-tests: ["unterminated flow sequence\n'
broken_rc=0
broken_out="$(bash -- "${aggregator}" "${broken_root}" 2>/dev/null)" || broken_rc=$?
if [ "${broken_rc}" -eq 0 ]; then
   fail "a malformed component's loader failure was swallowed (aggregator exited 0)"
fi
if ! grep --quiet --line-regexp -- 'gcc' <<< "${broken_out}"; then
   fail "the parseable component's package (gcc) missing from the partial union"
fi

## ---- find discovery failure must be FATAL, not a silent partial -------------
## A traversal-permission failure makes find exit non-zero; the aggregator must FATAL, not
## pass a partial (or empty) list as success -- the old `< <(find ...)` process substitution
## hid find's exit. Deterministic only as non-root (root bypasses directory permissions).
if [ "$(id -u)" -ne 0 ]; then
   noperm_root="${work_dir}/noperm"
   mkdir -p -- "${noperm_root}/packages/x/.github"
   printf '%s' $'dist-ai-tests:\n  apt-packages: "gcc"\n' \
      > "${noperm_root}/packages/x/.github/dm-consumer.yml"
   chmod 000 -- "${noperm_root}/packages/x"
   noperm_rc=0
   bash -- "${aggregator}" "${noperm_root}" >/dev/null 2>&1 || noperm_rc=$?
   chmod 755 -- "${noperm_root}/packages/x"
   if [ "${noperm_rc}" -eq 0 ]; then
      fail "find discovery permission-failure was not propagated (aggregator exited 0)"
   fi
fi

## ---- multiple repo-roots: the union spans ALL roots -------------------------
## A full run scans the monorepo PLUS sibling repos that live outside it (e.g.
## secure-terminal); their deps must join the union or the sibling suite FATALs on a
## declared-but-never-installed tool (the real secure-terminal qt6/ncurses/vim cluster).
root="${work_dir}/multi-a"
mkdir -p -- "${root}"
write_component 'alpha' $'dist-ai-tests:\n  apt-packages: "gcc"\n'
root="${work_dir}/multi-b"
mkdir -p -- "${root}"
write_component 'bravo' $'dist-ai-tests:\n  apt-packages: "clang make"\n'
multi_rc=0
multi_out="$(bash -- "${aggregator}" "${work_dir}/multi-a" "${work_dir}/multi-b" 2>/dev/null)" || multi_rc=$?
if [ "${multi_rc}" -ne 0 ]; then
   fail "multi-root aggregation exited '${multi_rc}'"
fi
if [ "${multi_out}" != $'clang\ngcc\nmake' ]; then
   fail "multi-root union must span both roots -- got $(printf '%q' "${multi_out}")"
fi

## ---- the absolute-path guard REFUSES a non-absolute root (NON-vacuously + isolated) --
## find reads a leading-'-' start as an expression (a dir named '-delete' -> find '.'
## -delete), so the aggregator must reject a non-absolute root before find runs. Run from
## a scratch cwd holding BOTH a './-delete' dir and a canary, so:
##  - '-delete' does NOT fall through the aggregator's [ ! -d ] fallback (the dir exists),
##    leaving ONLY the absolute-path guard before find -- the canary proves no destructive
##    find ran against the cwd (and isolates it from the caller's real cwd).
##  - an ORDINARY EXISTING relative dir ('reldir') is still refused: were the guard gone,
##    find would traverse it and exit 0, so this FAILS the test on a guard regression (the
##    old bare '-delete' assertion passed via the -d fallback either way -- it was vacuous).
guard_cwd="${work_dir}/guard-cwd"
mkdir -p -- "${guard_cwd}/-delete" "${guard_cwd}/reldir"
printf '%s' 'survive' > "${guard_cwd}/canary"
rel_rc=0
( cd -- "${guard_cwd}" && bash -- "${aggregator}" -delete ) >/dev/null 2>&1 || rel_rc=$?
if [ "${rel_rc}" -eq 0 ]; then
   fail "a '-'-leading relative root was accepted (destructive-find footgun)"
fi
if [ ! -e "${guard_cwd}/canary" ]; then
   fail "a '-delete' root reached a destructive find (canary gone -- absolute-path guard missing)"
fi
relexist_rc=0
( cd -- "${guard_cwd}" && bash -- "${aggregator}" reldir ) >/dev/null 2>&1 || relexist_rc=$?
if [ "${relexist_rc}" -eq 0 ]; then
   fail "an EXISTING relative root was accepted (absolute-path guard missing/regressed)"
fi

## ---- a SYMLINKED repo-root is traversed (deps not silently dropped) ---------------
root="${work_dir}/symreal"
mkdir -p -- "${root}"
write_component 'zeta' $'dist-ai-tests:\n  apt-packages: "symdep"\n'
ln -s -- "${work_dir}/symreal" "${work_dir}/symlink"
sym_rc=0
sym_out="$(bash -- "${aggregator}" "${work_dir}/symlink" 2>/dev/null)" || sym_rc=$?
if [ "${sym_rc}" -ne 0 ]; then
   fail "a symlinked repo-root exited non-zero (got '${sym_rc}')"
fi
if [ "${sym_out}" != 'symdep' ]; then
   fail "a symlinked repo-root was not traversed (got $(printf '%q' "${sym_out}"))"
fi

## ---- sandbox-apt-packages: the sweep-only key joins the union ---------------
## A kicksecure-only e2e Depend lives in dist-ai-tests.sandbox-apt-packages, which the
## debian:trixie-slim core CI (dist-ai-tests-ci-config.sh) never reads -- only this
## full-run aggregator does. It must union BOTH keys, or the e2e's dep goes
## uninstalled and the suite FATALs. Canary: the old aggregator read only apt-packages,
## so 'sboxdep' would be absent from the union.
root="${work_dir}/sbox"
mkdir -p -- "${root}"
write_component 'delta' $'dist-ai-tests:\n  apt-packages: "aptdep"\n  sandbox-apt-packages: "sboxdep"\n'
sbox_rc=0
sbox_out="$(bash -- "${aggregator}" "${root}" 2>/dev/null)" || sbox_rc=$?
if [ "${sbox_rc}" -ne 0 ]; then
   fail "sandbox-apt-packages aggregation exited '${sbox_rc}'"
fi
if [ "${sbox_out}" != $'aptdep\nsboxdep' ]; then
   fail "sandbox-apt-packages not unioned with apt-packages -- got $(printf '%q' "${sbox_out}")"
fi
if grep --quiet -- 'sandbox_apt_packages' <<< "${sbox_out}"; then
   fail "stray 'sandbox_apt_packages=' token leaked into the union"
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "dm-consumer-apt-packages-test: ${failures} failure(s)" >&2
   exit 1
fi
printf '%s\n' 'dm-consumer-apt-packages-test: all assertions passed'
