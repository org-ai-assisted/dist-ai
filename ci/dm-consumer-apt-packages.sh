#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match ci/dm-consumer-load.sh sibling.

## Aggregate the dist-ai-tests.apt-packages across EVERY component under a
## monorepo repo-root and print the deduped union (one package per line).
##
## In CI each consumer repo installs only ITS OWN dm-consumer.yml
## apt-packages (the reusable workflow reads one .github/dm-consumer.yml).
## A local/VM full run of dist-ai-tests-all --all exercises every component
## from one checkout, so it must provision the UNION up front -- otherwise a
## suite whose per-component tool (cbmc, clang, tesseract, avifenc, ...) was
## never installed FATALs, reading as a real failure when it is only an
## unprovisioned host.
##
## Reuses the canonical per-component reader ci/dm-consumer-load.sh (the same
## extractor the reusable workflow calls), so the local union cannot drift
## from what CI installs.
##
## Usage:
##   dm-consumer-apt-packages.sh <repo-root>
##
## yq (kislyuk python-yq) must be on PATH -- dm-consumer-load.sh needs it.

set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ "$#" -ne 1 ]; then
   printf '%s\n' "usage: dm-consumer-apt-packages.sh <repo-root>" >&2
   exit 64
fi

repo_root="$1"
if [ ! -d "${repo_root}" ]; then
   printf '%s\n' "FATAL: repo-root not a directory: ${repo_root}" >&2
   exit 1
fi

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
loader="${here}/dm-consumer-load.sh"
if [ ! -x "${loader}" ]; then
   printf '%s\n' "FATAL: dm-consumer-load.sh not found next to this tool: ${loader}" >&2
   exit 1
fi

work="$(mktemp --directory)"
## shellcheck disable=SC2317  -- invoked via the EXIT trap, not inline.
cleanup() {
   # shellcheck disable=SC2317
   safe-rm -rf -- "${work}"
}
trap cleanup EXIT

all_pkgs="${work}/all"
printf '%s' '' >"${all_pkgs}"

## Each component declares its section in <component>/.github/dm-consumer.yml.
## Run the loader in the component dir (its cwd convention), with a throwaway
## GITHUB_OUTPUT, and harvest the emitted 'apt_packages=' line. apt-packages is
## OPTIONAL (empty required-csv), so a component without the section soft-skips.
while IFS= read -r -d '' cfg; do
   comp_dir="$(dirname -- "$(dirname -- "${cfg}")")"
   out="${work}/out"
   ## Truncate: the loader APPENDS (>>) to GITHUB_OUTPUT, so a reused file would
   ## accumulate every component's line and leak stale 'apt_packages=' tokens.
   printf '%s' '' >"${out}"
   if ! ( cd -- "${comp_dir}" && GITHUB_OUTPUT="${out}" "${loader}" dist-ai-tests '' 'apt-packages' ); then
      printf '%s\n' "WARN: dm-consumer-load failed for ${comp_dir}; skipping its apt-packages" >&2
      continue
   fi
   ## 'apt_packages=gcc make ...' -> the words after the first '='.
   line="$(grep -- '^apt_packages=' "${out}" || true)"
   printf '%s\n' "${line#apt_packages=}" | tr ' ' '\n' >>"${all_pkgs}"
done < <(find "${repo_root}" -type f -path '*/.github/dm-consumer.yml' -print0)

## Deduped, sorted, blank lines dropped -- a stable union the caller apt-installs.
## awk 'NF' (not grep -v '^$') so an EMPTY union exits 0, not grep's no-match 1: an empty
## set is VALID (a repo-root with no declarations) and must not read to the caller as a
## failure it then masks -- the caller distinguishes empty-success from extractor-failure.
sort -u -- "${all_pkgs}" | awk 'NF'
