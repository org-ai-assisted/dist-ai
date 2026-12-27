#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Drift guard for the ClusterFuzzLite Python base image digest.
##
## Every .clusterfuzzlite/Dockerfile that builds FROM base-builder-python MUST
## pin the SAME digest, so every package builds on the same base.
##
## Every OSS-Fuzz base image (C and Python) MUST also carry the ubuntu-20-04 tag
## next to its digest: that is clusterfuzzlite-run-fuzzers:v1's ABI (glibc 2.31),
## while :latest is Ubuntu 24.04, whose binaries do not load there. An untagged
## digest pin makes Dependabot follow :latest across that boundary. The digest
## itself is not resolved here (no network), only the tag.
## The "kept IN SYNC" was a prose comment only -- and had ALREADY drifted
## (helper-scripts lagged privleap/sdwdate). This is the gate that comment implied.
##
## No second list: the set is discovered by find (every .clusterfuzzlite/Dockerfile),
## so a new Python CFLite package is covered automatically.
##
## INVARIANT (chosen to avoid reinventing a Dockerfile parser): EVERY FROM that
## names the full image gcr.io/oss-fuzz-base/base-builder-python, in EVERY stage
## of EVERY such Dockerfile, must carry an identical LITERAL @sha256:<64-hex> pin.
## Stricter than "the final stage's digest" and needs no stage/ARG/build-order
## resolution -- the ABI pin must be the same wherever it appears anyway.
##   - The full registry path is matched (not the bare "base-builder-python"
##     substring), so a stage ALIAS or stage reference whose name merely contains
##     the string (FROM scratch AS base-builder-python; FROM some-stage) is NOT
##     mistaken for the base image. kloak's C base (base-builder, no -python) is
##     likewise excluded.
##   - FAIL-CLOSED, never a silent skip: a file that references the image but
##     whose base is unpinned (:latest), non-literal (ARG ${VAR} / line-continued
##     FROM), or malformed (not exactly 64 hex) is a loud FAIL. This guard cannot
##     verify a pin it cannot read literally, and saying so beats a parser that lies.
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
## for a hand-run. The orchestrator sets it in the monorepo (--repo-root) run, so
## the guard gates there; a standalone dmf/dist-ai component checkout has no
## package submodules (subject absent) and correctly skips.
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

## The full image path and a trailing boundary (so base-builder-python-<x> cannot
## be mistaken for it). ERE, used case-insensitively.
image_re='gcr\.io/oss-fuzz-base/base-builder-python([:@[:space:]]|$)'
from_re="^[[:space:]]*FROM[[:space:]].*${image_re}"
## Any non-comment line, so an image named through ARG is checked too.
any_base_re='^[^#]*gcr\.io/oss-fuzz-base/'
tagged_base_re='gcr\.io/oss-fuzz-base/[a-z0-9-]+:ubuntu-20-04@sha256:[0-9a-f]{64}([^0-9a-f]|$)'

## Discover every CFLite Dockerfile. -H dereferences only the root argument (a
## symlinked checkout), NOT internal symlinks -- so a checkout-controlled symlink
## cannot make the scan escape into the host filesystem. A find error must fail
## loud, not vanish into an empty set: a command substitution propagates find's
## exit status (a process substitution would not), so a traversal/permission error
## is caught.
declare -a dockerfiles=()
if [ -d "${dm_checkout}" ]; then
   if find_output="$(find -H "${dm_checkout}" \
         -path '*/.git' -prune -o \
         -type f -path '*/.clusterfuzzlite/Dockerfile' -print)"; then
      while IFS= read -r dockerfile; do
         [ -n "${dockerfile}" ] || continue
         dockerfiles+=( "${dockerfile}" )
      done <<< "${find_output}"
   else
      fail "find failed scanning '${dm_checkout}' (traversal/permission error); scan incomplete"
   fi
fi

declare -A digest_to_files=()
file_count=0
for dockerfile in "${dockerfiles[@]}"; do
   if from_lines="$(grep --ignore-case --extended-regexp "${from_re}" -- "${dockerfile}")"; then
      grep_rc=0
   else
      grep_rc=$?
   fi
   if [ "${grep_rc}" -ge 2 ]; then
      fail "unreadable Dockerfile (grep exit ${grep_rc}): ${dockerfile}"
      continue
   fi
   while IFS= read -r base_line; do
      [ -n "${base_line}" ] || continue
      if ! [[ "${base_line}" =~ ${tagged_base_re} ]]; then
         fail "OSS-Fuzz base image lacks the ':ubuntu-20-04@sha256:' pin (run image ABI): ${dockerfile}: ${base_line}"
      fi
   done <<< "$(grep --ignore-case --extended-regexp "${any_base_re}" -- "${dockerfile}" || true)"
   ## Does the file reference the base image ANYWHERE (incl. an ARG line or a
   ## line-continued FROM that the single-line FROM match above cannot see)?
   if grep --ignore-case --extended-regexp --quiet "${image_re}" -- "${dockerfile}"; then
      mentions=1
   else
      mentions=0
   fi
   if [ "${grep_rc}" -ne 0 ]; then
      ## No literal FROM-image line. If the image is referenced anyway, its base is
      ## not verifiably pinned on a FROM line -> fail closed; else it is not our
      ## subject (e.g. kloak's C base) -> skip the file.
      if [ "${mentions}" -eq 1 ]; then
         file_count=$(( file_count + 1 ))
         fail "references base-builder-python but no literal '@sha256:<64hex>' FROM pin (ARG/continuation/indirection is out of scope -- failing closed): ${dockerfile}"
      fi
      continue
   fi
   file_count=$(( file_count + 1 ))
   while IFS= read -r from_line; do
      [ -n "${from_line}" ] || continue
      ## Capture ONLY a literal @sha256:<exactly 64 lowercase hex>. The trailing
      ## boundary rejects a 65th hex char or appended garbage; "AS <stage>",
      ## trailing whitespace and CR are naturally excluded.
      if [[ "${from_line}" =~ @sha256:([0-9a-f]{64})([^0-9a-f]|$) ]]; then
         digest="${BASH_REMATCH[1]}"
         existing="${digest_to_files["${digest}"]:-}"
         if [ -z "${existing}" ]; then
            digest_to_files["${digest}"]="${dockerfile}"
         elif [[ $'\n'"${existing}"$'\n' != *$'\n'"${dockerfile}"$'\n'* ]]; then
            digest_to_files["${digest}"]="${existing}"$'\n'"${dockerfile}"
         fi
      else
         fail "base-builder-python FROM lacks a literal '@sha256:<64hex>' pin (unpinned/non-literal/malformed): ${dockerfile}: ${from_line}"
      fi
   done <<< "${from_lines}"
done

## Fail loud on any read/pin failure BEFORE considering a skip, so an unreadable
## Dockerfile (or incomplete scan) can never be wiped into a green SKIP.
if [ "${test_failures}" -eq 0 ] && [ "${file_count}" -eq 0 ]; then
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
