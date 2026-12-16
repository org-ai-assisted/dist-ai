#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match ci/dm-consumer-load.sh sibling.

## Aggregate the dist-ai-tests.apt-packages AND dist-ai-tests.sandbox-apt-packages
## across EVERY component under a monorepo repo-root and print the deduped union
## (one package per line). sandbox-apt-packages holds kicksecure-only e2e Depends that
## the debian:trixie-slim reusable core CI (which reads ONLY apt-packages) cannot
## locate; the full-run sweep runs on a kicksecure guest and installs both.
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

if [ "$#" -lt 1 ]; then
   printf '%s\n' "usage: dm-consumer-apt-packages.sh <repo-root> [<repo-root> ...]" >&2
   exit 64
fi

## One or more repo-roots: the monorepo plus any sibling repos that are not monorepo
## packages but whose suites a full run drives (e.g. secure-terminal, terminal-poc-corpus).
## Their dm-consumer.yml deps must join the union too, or the sibling suite FATALs on a
## tool that was declared-but-never-installed because its repo was outside the scan.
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

all_pkgs="${work}/all"
printf '%s' '' >"${all_pkgs}"

## Discover every component's dm-consumer.yml under EACH repo-root. Capture find's status
## via a FILE, not a `< <(find ...)` process substitution whose exit is invisible: a
## traversal/permission failure makes find emit a PARTIAL list then exit non-zero, which
## must not pass as success. Append (>>) across roots -- the NUL-delimited lists concatenate.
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

## Run the loader in each component dir (its cwd convention) and harvest the emitted
## 'apt_packages=' line. The section is OPTIONAL, so a component without it soft-skips.
loader_failed=0
failed_components=()
while IFS= read -r -d '' cfg; do
   comp_dir="$(dirname -- "$(dirname -- "${cfg}")")"
   out="${work}/out"
   ## Truncate: the loader APPENDS (>>) to GITHUB_OUTPUT, so a reused file would
   ## accumulate every component's line and leak stale 'apt_packages=' tokens.
   printf '%s' '' >"${out}"
   if ! ( cd -- "${comp_dir}" && GITHUB_OUTPUT="${out}" "${loader}" dist-ai-tests '' 'apt-packages,sandbox-apt-packages' ); then
      printf '%s\n' "WARN: dm-consumer-load failed for ${comp_dir}" >&2
      loader_failed=1
      failed_components+=( "${comp_dir}" )
      continue
   fi
   ## Union BOTH keys. apt-packages is the debian-portable set the reusable core CI
   ## (dist-ai-tests-ci-config.sh) ALSO reads + strictly apt-installs on debian:trixie-slim.
   ## sandbox-apt-packages is sweep-ONLY (kicksecure guest, best-effort): a kicksecure-only
   ## e2e Depend (e.g. dist-system-metadata) that trixie cannot locate goes there, so the
   ## full-run sweep provisions it while the debian core CI never tries to.
   ## 'apt_packages=gcc make ...' -> the words after the first '='.
   for _key in apt_packages sandbox_apt_packages; do
      line="$(grep -- "^${_key}=" "${out}" || true)"
      printf '%s\n' "${line#*=}" | tr ' ' '\n' >>"${all_pkgs}"
   done
done <"${cfg_list}"

## Emit the (possibly partial) deduped, sorted union FIRST, so the caller can still provision
## whatever WAS extractable. Validate each token to the Debian source-package-name charset
## (>=2 chars, a lowercase letter or digit, then only [a-z0-9+.-], ending in a letter/digit or
## '+') and DROP anything else to stderr: a declared value is spliced into an `apt-get install`
## that runs as root, and apt treats an argument containing '/' or ENDING '.deb' as a LOCAL
## PACKAGE FILE, a TRAILING '-' as a REMOVE modifier, and a trailing '+' as a (benign) install
## modifier. Rejecting '/', a '.deb' suffix and a trailing '-'/'.' blocks a smuggled unsigned
## local .deb (maintainer scripts as root) and an unintended removal; a trailing '+' is kept
## (real names end in it, e.g. g++). awk (not grep -v '^$') so an EMPTY union still exits 0
## rather than grep's no-match 1: an empty set is VALID (a repo-root with no declarations).
sort -u -- "${all_pkgs}" | awk '
   /^[a-z0-9][a-z0-9+.-]*[a-z0-9+]$/ && !/[.]deb$/ { print; next }
   NF { printf "WARN: dropping invalid apt-package name (not a Debian package name): %s\n", $0 > "/dev/stderr" }
'

## THEN fail non-zero if ANY component's loader failed. Swallowing it (a bare `continue`)
## drops that component's packages while still exiting 0, so the caller cannot tell an
## extractor failure from a legitimately-empty union -- the dropped tool later FATALs in its
## suite, misread as a real test failure. Propagate the signal; the caller warns + installs
## the partial union.
if [ "${loader_failed}" -ne 0 ]; then
   printf '%s\n' "FATAL: dm-consumer-load failed for: ${failed_components[*]}; union INCOMPLETE" >&2
   exit 1
fi
