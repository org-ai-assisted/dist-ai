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
## C base (base-builder, not -python) is naturally excluded by the match.
##
## INVARIANT enforced (chosen to avoid reinventing a Dockerfile parser): EVERY
## base-builder-python FROM instruction, in EVERY stage of EVERY such Dockerfile,
## must carry an identical LITERAL @sha256:<64-hex> pin. This is stricter than
## "the final stage's digest" and needs no stage/ARG/build-order resolution --
## the ABI pin has to be the same wherever it appears anyway. A base-builder-python
## FROM that is unpinned (:latest / bare tag) or uses a non-literal pin
## (ARG-substituted @sha256:${VAR}) is a loud FAIL, never a silent skip: this
## guard cannot verify a pin it cannot read, and saying so beats a parser that lies.
##
## Structural only (greps Dockerfiles). No root, no network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Subject = the derivative-maker SUPERPROJECT (its package submodules carry the
## .clusterfuzzlite/Dockerfiles). dist-ai-tests-all wires DERIVATIVE_MAKER_DIR for
## the developer-meta-files component; the ${HOME} fallback is a dev convenience
## for a hand-run. The orchestrator ALWAYS sets it in CI, so the guard runs there
## (an earlier version read only this var with a ${HOME} fallback and, unwired,
## silently skipped every CI run).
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

## Discover every CFLite Dockerfile. A find error must fail loud, not vanish into
## an empty set that reads as "no subject".
declare -a dockerfiles=()
if [ -d "${dm_checkout}" ]; then
   while IFS= read -r -d '' dockerfile; do
      dockerfiles+=( "${dockerfile}" )
   done < <(find -L "${dm_checkout}" \
      -path '*/.git' -prune -o \
      -type f -path '*/.clusterfuzzlite/Dockerfile' -print0)
fi

declare -A digest_to_files=()
file_count=0
for dockerfile in "${dockerfiles[@]}"; do
   ## Every FROM referencing the python base image, ANY stage. Case-insensitive
   ## FROM keyword, tolerant of leading whitespace and a --platform= flag. We do
   ## NOT resolve stage aliases or ARG substitution (that is a parser); the pin
   ## itself is validated literally below.
   if from_lines="$(grep --ignore-case --extended-regexp \
         '^[[:space:]]*FROM[[:space:]].*base-builder-python' -- "${dockerfile}")"; then
      grep_rc=0
   else
      grep_rc=$?
   fi
   ## rc 1 = no base-builder-python FROM (e.g. kloak's C base); rc >=2 = read error.
   if [ "${grep_rc}" -ge 2 ]; then
      fail "unreadable Dockerfile (grep exit ${grep_rc}): ${dockerfile}"
      continue
   fi
   if [ "${grep_rc}" -ne 0 ]; then
      continue
   fi
   file_count=$(( file_count + 1 ))
   while IFS= read -r from_line; do
      [ -n "${from_line}" ] || continue
      ## Require a LITERAL @sha256:<64 lowercase hex> on this FROM line. A trailing
      ## "AS <stage>", trailing whitespace or CR is excluded; an unpinned tag,
      ## empty pin, or ARG-substituted ${VAR} matches nothing -> loud FAIL.
      if [[ "${from_line}" =~ @sha256:([0-9a-f]{64}) ]]; then
         digest="${BASH_REMATCH[1]}"
      else
         fail "base-builder-python FROM lacks a literal @sha256:<64hex> pin (unpinned/non-literal): ${dockerfile}: ${from_line}"
         continue
      fi
      existing="${digest_to_files["${digest}"]:-}"
      if [ -z "${existing}" ]; then
         digest_to_files["${digest}"]="${dockerfile}"
      elif [[ $'\n'"${existing}"$'\n' != *$'\n'"${dockerfile}"$'\n'* ]]; then
         digest_to_files["${digest}"]="${existing}"$'\n'"${dockerfile}"
      fi
   done <<< "${from_lines}"
done

## Zero CFLite Dockerfiles found means the subject is absent -- a standalone
## dmf/dist-ai component checkout, not the full derivative-maker superproject.
if [ "${file_count}" -eq 0 ]; then
   printf '%s\n' "SKIP: no base-builder-python CFLite Dockerfile found under '${dm_checkout}' (subject absent)."
   ## style-ok: allow-skip: base-builder-python CFLite Dockerfiles live in the derivative-maker package submodules, absent in a standalone dmf/dist-ai component checkout
   exit 77
fi

if [ "${test_failures}" -eq 0 ] && [ "${#digest_to_files[@]}" -eq 1 ]; then
   pass "all ${file_count} base-builder-python CFLite Dockerfile(s) pin one digest"
elif [ "${#digest_to_files[@]}" -gt 1 ]; then
   fail "base-builder-python CFLite digest drift across ${file_count} Dockerfile(s):"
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
