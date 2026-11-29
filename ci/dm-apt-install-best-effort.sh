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
   ## `apt-get install --simulate` is the INSTALLABILITY test (no lock, no mutation): it
   ## fails both for a package absent from the index AND for a purely-virtual name with
   ## multiple providers -- which `apt-cache show` would accept, only for the real batch
   ## install to then abort on "you should explicitly select". A single-provider virtual
   ## name still simulates clean (apt auto-selects), so it is correctly kept.
   if apt-get-noninteractive install --simulate --yes --no-install-recommends -- "${pkg}" >/dev/null 2>&1; then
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

## The filtered set is each INDIVIDUALLY installable, but two members can still CONFLICT in
## ONE batch -- two providers of a virtual package, or a Recommends alternative 'a | b' whose
## atoms are BOTH available. `apt-get install` is atomic, so one such conflict would abort the
## WHOLE batch and install nothing, defeating all provisioning. Try the fast single batch; on
## failure fall back to one-at-a-time so a conflicting pair installs what it can (first wins,
## the conflicting rest skipped) instead of taking everything down. A package that still cannot
## install (a genuine apt problem, not just a conflict) is reported and propagates non-zero, so
## a real failure is not masked (its suite then FATALs honestly).
if apt-get-noninteractive install --yes --no-install-recommends -- "${available[@]}"; then
   exit 0
fi

printf '%s\n' "WARN: batch install failed (a conflict among installable packages?); retrying one-by-one" >&2
install_rc=0
for pkg in "${available[@]}"; do
   if ! apt-get-noninteractive install --yes --no-install-recommends -- "${pkg}"; then
      printf '%s\n' "WARN: could not install (conflict/held/broken): ${pkg}" >&2
      install_rc=1
   fi
done
exit "${install_rc}"
