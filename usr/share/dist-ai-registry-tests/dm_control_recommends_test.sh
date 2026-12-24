#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the ci/ siblings.

## Regression test for ci/dm-control-recommends.sh, which prints the normalized
## package atoms of a debian/control's Recommends field (one per line, deduped).
## The orchestrator folds these into its best-effort apt install so a full-coverage
## --all run on the OVH VM gets dist-ai's e2e/image test tooling (tor, imagemagick,
## privleap, ...), which lives in Recommends (kept out of Depends so the production
## .deb stays offline/x86-installable) and is thus skipped by install-runtime-deps.
##
## WHY the edges matter:
## - version '(>= x)', arch '[arch]' and build-profile '<profile>' qualifiers must be
##   STRIPPED, or the atom never matches an apt package name.
## - an alternative 'a | b' must yield BOTH atoms (best-effort installs whichever is
##   available), never the literal 'a | b'.
## - a control with NO Recommends is a VALID empty set -> exit 0 (not an error), or a
##   package that happens to declare none would FATAL the whole provisioning step.
## - a missing control file is FATAL (exit 1), never a silent empty set.
##
## Source-tree test: set DIST_AI_REPO, or run it from a checkout. Needs the apt
## 'dctrl-tools' (grep-dctrl), as the subject does. No root, no network.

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
   if [ -f "${candidate}/ci/dm-control-recommends.sh" ] && [ -d "${candidate}/debian" ]; then
      repo="$(cd -- "${candidate}" && pwd)"
   fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/ci/dm-control-recommends.sh" ]; then
   printf '%s\n' 'FATAL: dm-control-recommends-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
   exit 1
fi

subject="${repo}/ci/dm-control-recommends.sh"

if ! type -P grep-dctrl >/dev/null; then
   printf '%s\n' \
      'FAIL: dm-control-recommends-test: grep-dctrl not on PATH (apt dctrl-tools); the subject cannot run' >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/dm-control-recommends-test.XXXXXX")"

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
   ## Preserve the REAL exit status across the trap: safe-rm is absent on a bare CI runner,
   ## so as the trap's LAST command its 127 would clobber a PASSING run under errexit. Capture
   ## rc, tolerate the cleanup (never a safe-rm||rm fallback), restore rc.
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

## ---- qualifiers stripped, alternative split, dedup + sort --------------------
## pkg-dup appears twice (dedup); pkg-ver carries a version; pkg-arch an arch qual;
## pkg-prof a build-profile; alt-a | alt-b is an alternative (BOTH atoms expected).
mixed="${work_dir}/mixed.control"
cat >"${mixed}" <<'CTRL'
Source: demo
Section: misc

Package: demo
Architecture: all
Depends: always-dep
Recommends: pkg-dup,
 pkg-ver (>= 1.2.3),
 pkg-arch [amd64 arm64],
 pkg-prof <!nocheck>,
 alt-a | alt-b,
 pkg-dup
Description: fixture
CTRL

expected=$'alt-a\nalt-b\npkg-arch\npkg-dup\npkg-prof\npkg-ver'
got="$( bash -- "${subject}" "${mixed}" )"
if [ "${got}" != "${expected}" ]; then
   fail "mixed Recommends mismatch -- expected $(printf '%q' "${expected}"), got $(printf '%q' "${got}")"
fi

## ---- Depends must NOT leak into the output ----------------------------------
if grep --quiet --line-regexp -- 'always-dep' <<< "${got}"; then
   fail "a Depends package (always-dep) leaked into the Recommends atoms"
fi

## ---- folded continuation lines + multiarch ':any' qualifier -----------------------------
## grep-dctrl does NOT unfold; the extractor must. A version/arch qualifier wrapped onto a
## space-led next line must still strip to the bare package, and a ':any' multiarch qualifier
## must be removed -- else apt gets a garbage atom ('imagemagick(>=', 'libfoo:any') and the
## real package is never installed.
folded="${work_dir}/folded.control"
cat >"${folded}" <<'CTRL'
Package: demo
Architecture: all
Recommends: imagemagick (>=
 6.9.0),
 qemu-system-arm [amd64
 arm64],
 libfoo:any,
 plain-pkg
Description: folded qualifiers + :any
CTRL
expected_folded=$'imagemagick\nlibfoo\nplain-pkg\nqemu-system-arm'
got_folded="$( bash -- "${subject}" "${folded}" )"
if [ "${got_folded}" != "${expected_folded}" ]; then
   fail "folded/:any mismatch -- expected $(printf '%q' "${expected_folded}"), got $(printf '%q' "${got_folded}")"
fi

## ---- multiple binary stanzas must NOT merge across the blank-line gap -------------------
## The unfold joins only space/tab-led continuations; a blank line between stanzas must stay a
## boundary, or two packages (rb + rc) would glue into one garbage atom.
multi="${work_dir}/multi.control"
cat >"${multi}" <<'CTRL'
Package: bin-one
Architecture: all
Recommends: ra, rb

Package: bin-two
Architecture: all
Recommends: rc, rd
CTRL
expected_multi=$'ra\nrb\nrc\nrd'
got_multi="$( bash -- "${subject}" "${multi}" )"
if [ "${got_multi}" != "${expected_multi}" ]; then
   fail "multi-stanza mismatch -- expected $(printf '%q' "${expected_multi}"), got $(printf '%q' "${got_multi}")"
fi

## ---- no Recommends: a VALID empty set, exit 0 (not an error) ----------------
none="${work_dir}/none.control"
cat >"${none}" <<'CTRL'
Package: demo
Architecture: all
Depends: only-a-depends
Description: no recommends here
CTRL
none_rc=0
none_out="$( bash -- "${subject}" "${none}" )" || none_rc=$?
if [ "${none_rc}" -ne 0 ]; then
   fail "a control with no Recommends must exit 0 (got '${none_rc}')"
fi
if [ -n "${none_out}" ]; then
   fail "a control with no Recommends must print nothing (got '${none_out}')"
fi

## ---- a missing control file is FATAL, not a silent empty set ----------------
missing_rc=0
bash -- "${subject}" "${work_dir}/does-not-exist.control" >/dev/null 2>&1 || missing_rc=$?
if [ "${missing_rc}" -eq 0 ]; then
   fail "a missing control file must exit non-zero (got 0)"
fi

## ---- canary: a real control's Recommends is non-empty (assertions not vacuous)
real_rc=0
real_out="$( bash -- "${subject}" "${repo}/debian/control" )" || real_rc=$?
if [ "${real_rc}" -ne 0 ]; then
   fail "the real dist-ai control must parse (exit '${real_rc}')"
elif ! grep --quiet --line-regexp -- 'imagemagick' <<< "${real_out}"; then
   fail "the real dist-ai control Recommends is missing a known atom (imagemagick)"
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "dm-control-recommends-test: ${failures} failure(s)" >&2
   exit 1
fi
printf '%s\n' 'dm-control-recommends-test: all assertions passed'
