#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.

## Regression test for dist-installer-cli should_download() cache handling.
##
## should_download() decides whether download_files() runs. It must skip only
## when the download flag AND every file the integrity check needs are present.
## A cache left by an older installer can hold the flag and the image but not the
## current verification files (e.g. the image '.asc'); if should_download skipped
## on the flag alone, download_files would never fetch the missing file and
## check_integrity would die (exit 104) on it -- on EVERY rerun, '--redownload'
## the only escape. This proves should_download re-downloads a stale cache.
##
## SUBJECT: the shipped self-contained dist-installer-cli-standalone, SOURCED by
## should_download_legacy_cache_probe.sh (its 'was_executed' guard stops main).
## Each case runs the probe, which lays out a cache state under a tmpdir and
## prints should_download's decision (0 = download, 1 = skip). No root, no network.
##
## Canary: the pre-fix 'elif test_file -f flag' (flag alone) reports the legacy
## cache as complete -> should_download returns 1 (skip) for case A -> FAIL.
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL (exit 1), never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
   repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
standalone="${repo}/usr/share/usability-misc/dist-installer-cli-standalone"
if [ ! -r "${standalone}" ]; then
   printf '%s\n' "FATAL: standalone not readable at '${standalone}'" >&2
   printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
   exit 1
fi

tests_dir="$( dirname -- "$( readlink --canonicalize -- "$0" )" )"
probe="${tests_dir}/should_download_legacy_cache_probe.sh"
if [ ! -r "${probe}" ]; then
   printf '%s\n' "FATAL: probe helper not found at '${probe}'" >&2
   exit 1
fi

work="$( mktemp --directory )"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

pass_count=0
fail_count=0
ok() {
   printf '%s\n' "PASS: ${1}"
   pass_count=$(( pass_count + 1 ))
}
notok() {
   printf '%s\n' "FAIL: ${1}" >&2
   fail_count=$(( fail_count + 1 ))
}

## Run should_download against a freshly laid-out cache state in a child bash.
## $1: space-separated file extensions to create beside the image (the image
##     itself is always created; 'flag' creates the download flag). An empty set
##     means a bare directory (no flag).
## Echoes 'download' (rc 0) or 'skip' (rc 1); any other rc is a hard error.
run_should_download() {
   local extensions="${1}"
   local casedir
   casedir="$( mktemp --directory --tmpdir="${work}" )"
   env STANDALONE="${standalone}" CASEDIR="${casedir}" \
      /usr/bin/bash -- "${probe}" "${extensions}"
}

## A. Legacy cache: flag + image only, no current verification files. Must
##    re-download (the regression returned "skip" here).
decision="$( run_should_download "flag" )"
if [ "${decision}" = "download" ]; then
   ok "should_download re-downloads a legacy cache (flag + image, missing .asc/.sha512sums)"
else
   notok "should_download skipped a legacy cache lacking the verification files (got '${decision}'); every rerun would die in check_integrity"
fi

## B. Complete cache: flag + image + all four verification files present. Must
##    skip (no needless re-download).
decision="$( run_should_download "flag asc sha512sums sha512sums.asc" )"
if [ "${decision}" = "skip" ]; then
   ok "should_download skips a complete cache (flag + image + .asc + .sha512sums + .sha512sums.asc)"
else
   notok "should_download re-downloaded a complete, verified cache (got '${decision}')"
fi

## C. Fresh: no flag. Must download.
decision="$( run_should_download "" )"
if [ "${decision}" = "download" ]; then
   ok "should_download downloads when no flag is present"
else
   notok "should_download skipped with no download flag (got '${decision}')"
fi

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli should_download cache handling: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
