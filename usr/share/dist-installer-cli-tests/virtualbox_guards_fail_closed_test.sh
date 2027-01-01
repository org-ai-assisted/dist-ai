#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.

## The virtualbox-host toolchain drift guards must FAIL, not skip, when the
## kicksecure-meta-packages checkout is missing: a skip there reads as an
## environment quirk while the guards gate nothing.
##
## Exit: 0 pass | 1 fail.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

tests_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

work="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## A readable installer, so that the control file is the only thing missing. Never
## executed: the guards stop before using it.
mkdir --parents -- "${work}/usr/bin"
touch -- "${work}/usr/bin/dist-installer-cli"
export USABILITY_MISC_REPO="${work}"

pass=0
fail=0
for guard in \
   virtualbox_host_toolchain_consistency_test.sh \
   virtualbox_recommends_coverage_test.sh; do
   rc=0
   output="$(KICKSECURE_META_PACKAGES_REPO=/nonexistent bash -- "${tests_dir}/${guard}" 2>&1)" || rc=$?
   ## The message pins the cause: any other failure of the guard also exits 1.
   if [ "${rc}" -eq 1 ] && [[ "${output}" == *"/nonexistent/debian/control' not readable"* ]]; then
      printf '%s\n' "PASS: ${guard} fails without kicksecure-meta-packages"
      pass=$(( pass + 1 ))
   else
      printf '%s\n' "FAIL: ${guard} without kicksecure-meta-packages: exit ${rc}, want 1 naming the control file: ${output}" >&2
      fail=$(( fail + 1 ))
   fi
done

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   exit 1
fi
