#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sources SUBJECT (the real self-contained
## dist-installer-cli-standalone), whose strict preamble is inert when sourced.
## errexit is enabled below, as the installer runs get_version under it.
## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.
##
## Env: STANDALONE (standalone path). PATH must resolve 'curl' to the stub.
## Args: guest hypervisor testers onion
## Prints the detected version; exits non-zero when detection fails.

## Option globals are read by the sourced standalone's functions.
# shellcheck disable=SC2034

# shellcheck disable=SC1090,SC2154  # STANDALONE: injected by the test
source "${STANDALONE}" >/dev/null 2>&1

set -o errexit
set -o nounset
set -o pipefail
shopt -s inherit_errexit

## No-op sink: message output is not under test.
log() { :; }

guest="${1}"
hypervisor="${2}"
testers="${3}"
onion="${4}"
mirror=""
transfer_utility="curl"
use_curl="1"
use_rsync=""
guest_version=""
dry_run_skip_commands=0
curl_transfer_proxy=()
transfer_max_time_small_file="180"
transfer_size_small_file="2K"

get_download_links
get_version "${url_version}"
printf '%s\n' "${guest_version}"
