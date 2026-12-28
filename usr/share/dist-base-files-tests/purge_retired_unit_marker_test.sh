#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the dist-base-files-tests siblings.

## dist-base-files.postinst purge_dist_skel_first_boot_unit must not record completion while the
## retired unit's enable symlink still exists, and a later run must remove it. After a failed unlink
## 'deb-systemd-helper purge' exits 0 and has dropped its record of the link, so a repeated 'purge'
## leaves the link alone. The postinst is not source-able, so the function is extracted and its
## two path prefixes are pointed at a temp tree.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v DIST_BASE_FILES_REPO ] || DIST_BASE_FILES_REPO=""
if [ -n "${DIST_BASE_FILES_REPO}" ]; then
   postinst="${DIST_BASE_FILES_REPO}/debian/dist-base-files.postinst"
else
   postinst="/var/lib/dpkg/info/dist-base-files.postinst"
fi
[ -r "${postinst}" ] || { printf '%s\n' "FATAL: dist-base-files.postinst not readable at ${postinst}" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked via the EXIT trap, not a straight-line call
cleanup() { command safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

function_file="${work}/function.bsh"
sed --quiet '/^purge_dist_skel_first_boot_unit() {$/,/^}$/p' -- "${postinst}" \
   | sed "s#/var/lib/dist-base-files#${work}/state#g; s#/etc/systemd/system#${work}/units#g" > "${function_file}"
# shellcheck disable=SC1090  # extracted at runtime from the subject postinst
source "${function_file}"
if ! declare -F purge_dist_skel_first_boot_unit >/dev/null; then
   printf '%s\n' "FATAL: purge_dist_skel_first_boot_unit not found in ${postinst}" >&2
   exit 1
fi

link="${work}/units/multi-user.target.wants/dist-skel-first-boot.service"
marker="${work}/state/do_once/purge_dist_skel_first_boot_unit_version_1"
mkdir --parents -- "${link%/*}"
ln --symbolic -- /nonexistent/dist-skel-first-boot.service "${link}"

## The real 'purge' in the failure case: exit 0, link kept, on every call.
# shellcheck disable=SC2317  # called by the extracted function
deb-systemd-helper() { true; }

link_removable="no"
# shellcheck disable=SC2317  # called by the extracted function
safe-rm() {
   [ "${link_removable}" = "yes" ] || return 1
   command safe-rm "$@"
}

fail=0
purge_dist_skel_first_boot_unit
if [ -e "${marker}" ]; then
   printf '%s\n' "FAIL: marker written although the unit link still exists"
   fail=1
else
   printf '%s\n' "PASS: no marker while the unit link still exists"
fi

link_removable="yes"
purge_dist_skel_first_boot_unit
if [ -e "${marker}" ] && [ ! -L "${link}" ]; then
   printf '%s\n' "PASS: retry removes the link and writes the marker"
else
   printf '%s\n' "FAIL: retry did not remove the link and write the marker"
   fail=1
fi

exit "${fail}"
