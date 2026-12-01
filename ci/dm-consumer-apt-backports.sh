#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match ci/dm-consumer-load.sh sibling.

## Aggregate the dist-ai-tests.apt-backports opt-in across EVERY component under a
## monorepo repo-root and print 'true' if ANY component opts in, else 'false'.
##
## A local/VM full run of dist-ai-tests-all --all provisions the UNION of every
## component's apt-packages from ONE checkout. A backports-only test dep (e.g.
## debsbom, packaged solely in trixie-backports) is in that union but apt cannot
## locate it unless trixie-backports is enabled first -- so the best-effort install
## silently drops it and its suite FATALs: local/VM-red while CI is green. CI honours
## the per-component apt-backports flag (dist-ai-tests-ci-config.sh); this is its
## union counterpart, so the local/VM launcher enables backports exactly where CI does.
##
## Reuses the canonical per-component reader ci/dm-consumer-load.sh (the same extractor
## CI calls), so the local decision cannot drift from CI's.
##
## Usage:
##   dm-consumer-apt-backports.sh <repo-root>
##
## yq (kislyuk python-yq) must be on PATH -- dm-consumer-load.sh needs it.

set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ "$#" -lt 1 ]; then
   printf '%s\n' "usage: dm-consumer-apt-backports.sh <repo-root> [<repo-root> ...]" >&2
   exit 64
fi

## One or more repo-roots: the monorepo plus any sibling repos (secure-terminal, ...)
## whose suites a full run drives -- a sibling's apt-backports opt-in counts too.
for repo_root in "$@"; do
   ## Absolute path required. A relative root beginning with '-' (e.g. a dir named
   ## '-delete') is read by find as an EXPRESSION, not a path -- find then defaults its
   ## start to '.' and could run a destructive action against the cwd. Every real caller
   ## passes an absolute checkout path, so reject anything else up front.
   case "${repo_root}" in
      /*) ;;
      *)
         printf '%s\n' "FATAL: repo-root must be an absolute path: ${repo_root}" >&2
         exit 1
         ;;
   esac
   if [ ! -d "${repo_root}" ]; then
      printf '%s\n' "FATAL: repo-root not a directory: ${repo_root}" >&2
      exit 1
   fi
done

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
loader="${here}/dm-consumer-load.sh"
if [ ! -x "${loader}" ]; then
   printf '%s\n' "FATAL: dm-consumer-load.sh not found next to this tool: ${loader}" >&2
   exit 1
fi

work="$(mktemp --directory)"
## Preserve the REAL exit status, then clean up. safe-rm is a REQUIRED dependency (R-220),
## so its failure is FATAL + surfaced, never swallowed -- a leaked ${work} with no signal is
## exactly the masked environment bug this avoids. (bash preserves $? across an EXIT trap, so
## the explicit capture is belt-and-suspenders, but the FATAL-on-failure is the real fix.)
# shellcheck disable=SC2317  ## invoked via the EXIT trap, not inline.
cleanup() {
   local rc=$?
   if ! safe-rm --recursive --force -- "${work}"; then
      printf '%s\n' 'FATAL: safe-rm cleanup failed (safe-rm is a required dependency)' >&2
      rc=1
   fi
   exit "${rc}"
}
trap cleanup EXIT

## Discover every component's dm-consumer.yml. Capture find's status via a FILE, not a
## process substitution whose exit is invisible: a traversal/permission failure makes
## find emit a PARTIAL list then exit non-zero, which must not pass as success.
cfg_list="${work}/cfgs"
printf '%s' '' >"${cfg_list}"
for repo_root in "$@"; do
   ## Trailing slash: find does NOT descend into a symlinked START path unless it ends in
   ## '/'. A sibling checkout can be a symlink; without this its dm-consumer.yml would be
   ## silently skipped -- the exact silent-omission this aggregator exists to prevent.
   if ! find "${repo_root%/}/" -type f -path '*/.github/dm-consumer.yml' -print0 >>"${cfg_list}"; then
      printf '%s\n' "FATAL: dm-consumer.yml discovery failed under ${repo_root} (partial tree)" >&2
      exit 1
   fi
done

## Run the loader in each component dir and harvest the emitted 'apt_backports=' line.
## The section + key are OPTIONAL, so a component without them soft-skips (empty).
any='false'
loader_failed=0
failed_components=()
while IFS= read -r -d '' cfg; do
   comp_dir="$(dirname -- "$(dirname -- "${cfg}")")"
   out="${work}/out"
   ## Truncate: the loader APPENDS (>>) to GITHUB_OUTPUT, so a reused file would
   ## accumulate every component's line and leak a stale 'apt_backports=' token.
   printf '%s' '' >"${out}"
   if ! ( cd -- "${comp_dir}" && GITHUB_OUTPUT="${out}" "${loader}" dist-ai-tests '' 'apt-backports' ); then
      printf '%s\n' "WARN: dm-consumer-load failed for ${comp_dir}" >&2
      loader_failed=1
      failed_components+=( "${comp_dir}" )
      continue
   fi
   line="$(grep -- '^apt_backports=' "${out}" || true)"
   if [ "${line#apt_backports=}" = 'true' ]; then
      any='true'
   fi
done <"${cfg_list}"

## Emit the (possibly partial) decision FIRST, so the caller can act on whatever WAS
## extractable. Enabling backports is harmless (NotAutomatic: no package is pulled from
## it implicitly), so 'true' from any parsed component is authoritative.
printf '%s\n' "${any}"

## THEN fail non-zero if ANY component's loader failed, so the caller can warn: a dropped
## component might have been the one opting in, leaving its backports-only tool to FATAL.
if [ "${loader_failed}" -ne 0 ]; then
   printf '%s\n' "FATAL: dm-consumer-load failed for: ${failed_components[*]}; backports decision may be INCOMPLETE" >&2
   exit 1
fi
