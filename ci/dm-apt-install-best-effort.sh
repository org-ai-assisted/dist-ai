#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the ci/ siblings.

## Install the AVAILABLE subset of a package list, skipping + reporting the rest.
##
## A dm-consumer apt union aggregated across EVERY component can name a package not
## present in THIS host's apt suites (only in a suite the host lacks, or pending
## publication -- e.g. an external dep a component declares). `apt-get install` is ATOMIC:
## a single unlocatable package aborts the WHOLE batch, so a bare `apt-get install <union>`
## installs NOTHING when any one is missing, silently defeating the provisioning and making
## EVERY component's tool absent. Pre-filter to the locatable packages, install those in one
## batch, and REPORT the skipped ones by name so the gap is visible, not silent.
##
## Runs as root (apt). Best-effort on availability: a skipped package is a WARNING (its
## suite FATALs honestly at test time); a genuine install FAILURE of a locatable set still
## propagates (non-zero) so a real apt problem is not masked.

set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ "$#" -eq 0 ]; then
   printf '%s\n' "usage: dm-apt-install-best-effort.sh <pkg>..." >&2
   exit 64
fi

## Refresh once so a newly-published package resolves.
apt-get-noninteractive update || printf '%s\n' "WARN: apt-get update failed; availability may be stale" >&2

available=()
skipped=()
for pkg in "$@"; do
   ## `apt-cache show` exits non-zero for a package absent from the index -- the locatable
   ## test, without taking the dpkg lock or mutating anything.
   if apt-cache show -- "${pkg}" >/dev/null 2>&1; then
      available+=( "${pkg}" )
   else
      skipped+=( "${pkg}" )
   fi
done

if [ "${#skipped[@]}" -gt 0 ]; then
   printf '%s\n' "WARN: skipping unavailable packages (their suites will FATAL): ${skipped[*]}" >&2
fi

if [ "${#available[@]}" -eq 0 ]; then
   printf '%s\n' "no available packages to install" >&2
   exit 0
fi

apt-get-noninteractive install --yes --no-install-recommends -- "${available[@]}"
