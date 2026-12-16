#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Drift guard for the ClusterFuzzLite Python base image digest.
##
## Every .clusterfuzzlite/Dockerfile that builds FROM base-builder-python MUST
## pin the SAME digest: the pin tracks :latest, which OSS-Fuzz keeps matched to
## clusterfuzzlite-run-fuzzers:v1's ABI (glibc 2.31), so a package left on an
## older digest can emit binaries that do not load in the shared run container.
## The "kept IN SYNC" was a prose comment only -- and had ALREADY drifted
## (helper-scripts lagged privleap/sdwdate). This is the gate that comment implied.
##
## No second list: the set is discovered by find (every base-builder-python
## Dockerfile), so a new Python CFLite package is covered automatically. kloak's
## C base (base-builder, not -python) is naturally excluded by the grep.
##
## Structural only (greps Dockerfiles). No root, no network, no build.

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

## Collect the base-builder-python FROM digest of every CFLite Dockerfile in the
## checkout. The subject is probed directly (the FROM lines), not inferred from an
## env var, so this is not a blanket env-skip.
declare -A digest_to_files=()
digest_count=0
if [ -d "${dm_checkout}" ]; then
   while IFS= read -r -d '' dockerfile; do
      from_line="$(grep --max-count=1 --extended-regexp \
         '^FROM gcr\.io/oss-fuzz-base/base-builder-python@sha256:' \
         -- "${dockerfile}" || true)"
      [ -n "${from_line}" ] || continue
      digest="${from_line##*@sha256:}"
      digest_count=$(( digest_count + 1 ))
      if [ -z "${digest_to_files["${digest}"]:-}" ]; then
         digest_to_files["${digest}"]="${dockerfile}"
      else
         digest_to_files["${digest}"]+=$'\n'"${dockerfile}"
      fi
   done < <(find "${dm_checkout}" \
      -path '*/.git' -prune -o \
      -type f -path '*/.clusterfuzzlite/Dockerfile' -print0)
fi

## Equality is only meaningful across 2+ Dockerfiles. Fewer than two means the
## subject (the package submodules carrying .clusterfuzzlite/Dockerfile) is absent
## -- a standalone dmf/dist-ai component checkout, not the full derivative-maker
## superproject -- so there is nothing to compare.
if [ "${digest_count}" -lt 2 ]; then
   printf '%s\n' "SKIP: fewer than two base-builder-python CFLite Dockerfiles found under '${dm_checkout}' (subject absent)."
   ## style-ok: allow-skip: base-builder-python CFLite Dockerfiles live in the derivative-maker package submodules, absent in a standalone dmf/dist-ai component checkout
   exit 77
fi

if [ "${#digest_to_files[@]}" -eq 1 ]; then
   pass "all ${digest_count} base-builder-python CFLite Dockerfiles share one digest"
else
   fail "base-builder-python CFLite digest drift across ${digest_count} Dockerfiles:"
   for digest in "${!digest_to_files[@]}"; do
      printf '%s\n' "  sha256:${digest}" >&2
      printf '%s\n' "${digest_to_files["${digest}"]}" | sed 's/^/      /' >&2
   done
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
   exit 1
fi
printf '%s\n' "OK: CFLite base-builder-python digest is consistent (${pass_count} assertions)."
