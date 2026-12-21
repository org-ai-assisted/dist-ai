#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the genmkfile-tests siblings.

## make_install_exclude_list: a caller-supplied, whitespace/newline-separated list of rsync
## --exclude patterns that 'genmkfile install' must honor, so a shipped file can be kept OUT of an
## install over a live system. Motivating case: installing a component checkout over the host must
## NOT overwrite /etc/machine-id (clobbering a Qubes-assigned id strands journald logs) nor
## var/lib/dbus/machine-id.
##
## Pinned here:
##   - installsim emits a '--exclude=<pattern>' for each anchored pattern
##   - a real install EXCLUDES the anchored file from the rsync (destination copy untouched)
##   - AND does not chmod the excluded destination file (the mode-fix loop must skip it too) --
##     the sharp edge: excluding from rsync but not the chmod loop would still loosen a 0444 file
##   - CONTROL: without the knob the same file IS copied (proves the file is really shipped, so
##     the preservation above is due to the exclude, not an absent source)
##
## Hermetic: DESTDIR is a temp directory; no root, nothing outside the workdir touched.
## Exit: 0 pass | 1 fail | 77 skip when genmkfile is not present.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TMP ] || TMP=/tmp

_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
genmkfile_bin="${genmkfile_bin_path}"
printf '%s\n' "INFO: genmkfile under test: ${genmkfile_bin}"

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-install-exclude.XXXXXX")"
checks=0
failures=0

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
   return 0
}
trap cleanup_handler EXIT

pass() {
   checks=$(( checks + 1 ))
   printf '%s\n' "PASS  $1"
}
fail() {
   checks=$(( checks + 1 ))
   failures=$(( failures + 1 ))
   printf '%s\n' "FAIL  $1" >&2
}

## --- throwaway package shipping the files to exclude -------------------------
pkg_dir="${work_dir}/pkg"
mkdir --parents -- \
   "${pkg_dir}/debian" \
   "${pkg_dir}/etc" \
   "${pkg_dir}/usr/share/gmf-exclude-pkg" \
   "${pkg_dir}/var/lib/dbus"

cat > "${pkg_dir}/debian/control" <<'CONTROL'
Source: gmf-exclude-pkg
Section: misc
Priority: optional
Maintainer: test <test@localhost>
Build-Depends: debhelper-compat (= 13)

Package: gmf-exclude-pkg
Architecture: all
Description: throwaway fixture for the install-exclude test
 Not a real package.
CONTROL

cat > "${pkg_dir}/debian/changelog" <<'CHANGELOG'
gmf-exclude-pkg (1.0-1) unstable; urgency=medium

  * Fixture.

 -- test <test@localhost>  Thu, 01 Jan 1970 00:00:00 +0000
CHANGELOG

printf '%s\n' 'PACKAGE-MACHINE-ID'  > "${pkg_dir}/etc/machine-id"
printf '%s\n' 'shipped-etc-config'  > "${pkg_dir}/etc/othercfg"
printf '%s\n' 'shipped-data'        > "${pkg_dir}/usr/share/gmf-exclude-pkg/data-file"
printf '%s\n' 'PACKAGE-DBUS-ID'     > "${pkg_dir}/var/lib/dbus/machine-id"

exclude_list='/etc/machine-id /var/lib/dbus/machine-id'

## Seed a destination with a sentinel machine-id (mode 0444) the install must leave untouched.
seed_dest() {
   local dest="$1"
   mkdir --parents -- "${dest}/etc" "${dest}/var/lib/dbus"
   printf '%s\n' 'PRESERVED-ETC'  > "${dest}/etc/machine-id"
   printf '%s\n' 'PRESERVED-DBUS' > "${dest}/var/lib/dbus/machine-id"
   chmod 0444 -- "${dest}/etc/machine-id" "${dest}/var/lib/dbus/machine-id"
}

content_of() { cat -- "$1" 2>/dev/null || printf '%s' '<absent>'; }
mode_of()    { stat -c %a -- "$1" 2>/dev/null || printf '%s' '<absent>'; }

check_eq() {
   local desc="$1" want="$2" got="$3"
   if [ "${got}" = "${want}" ]; then
      pass "${desc}: ${got}"
   else
      fail "${desc}: want [${want}], got [${got}]"
   fi
}

## --- installsim emits the --exclude flags ------------------------------------
sim_dest="${work_dir}/dest-sim"
mkdir --parents -- "${sim_dest}"
sim_log="${work_dir}/installsim.log"
(
   cd -- "${pkg_dir}" \
   && env DESTDIR="${sim_dest}" make_install_exclude_list="${exclude_list}" \
         "${genmkfile_bin}" installsim
) > "${sim_log}" 2>&1 || true
if grep --quiet -- '--exclude=/etc/machine-id' "${sim_log}"; then
   pass 'installsim emits --exclude=/etc/machine-id'
else
   fail "installsim did not emit --exclude=/etc/machine-id -- see $(tail -3 -- "${sim_log}")"
fi
if grep --quiet -- '--exclude=/var/lib/dbus/machine-id' "${sim_log}"; then
   pass 'installsim emits --exclude=/var/lib/dbus/machine-id'
else
   fail 'installsim did not emit --exclude=/var/lib/dbus/machine-id'
fi

## --- real install WITH the knob: excluded files preserved, rest installed ----
dest="${work_dir}/dest-excluded"
seed_dest "${dest}"
(
   cd -- "${pkg_dir}" \
   && env CI= DESTDIR="${dest}" make_install_exclude_list="${exclude_list}" \
         "${genmkfile_bin}" install
) > "${work_dir}/install-excluded.log" 2>&1 || true

check_eq 'excluded /etc/machine-id content untouched'          'PRESERVED-ETC'  "$(content_of "${dest}/etc/machine-id")"
check_eq 'excluded /etc/machine-id mode untouched (chmod loop skipped it)' '444' "$(mode_of "${dest}/etc/machine-id")"
check_eq 'excluded /var/lib/dbus/machine-id content untouched' 'PRESERVED-DBUS' "$(content_of "${dest}/var/lib/dbus/machine-id")"
check_eq 'excluded /var/lib/dbus/machine-id mode untouched'    '444'            "$(mode_of "${dest}/var/lib/dbus/machine-id")"
## The rest of the tree still installs (the exclude is surgical; canary that install ran).
check_eq 'non-excluded etc/othercfg installed'                 'shipped-etc-config' "$(content_of "${dest}/etc/othercfg")"
check_eq 'non-excluded data-file installed'                    'shipped-data'       "$(content_of "${dest}/usr/share/gmf-exclude-pkg/data-file")"

## --- CONTROL: WITHOUT the knob the same file IS copied -----------------------
## Proves the file is really shipped, so the preservation above is the exclude at work, not an
## absent source. (RED here would mean the fixture never shipped the file -> the test is vacuous.)
dest_ctl="${work_dir}/dest-control"
seed_dest "${dest_ctl}"
(
   cd -- "${pkg_dir}" \
   && env CI= DESTDIR="${dest_ctl}" "${genmkfile_bin}" install
) > "${work_dir}/install-control.log" 2>&1 || true
check_eq 'control: without the knob /etc/machine-id IS overwritten' 'PACKAGE-MACHINE-ID' \
   "$(content_of "${dest_ctl}/etc/machine-id")"

printf '%s\n' "" "${checks} check(s), ${failures} failure(s)"
if [ "${failures}" -ne 0 ]; then
   exit 1
fi
printf '%s\n' 'OK: genmkfile install honors make_install_exclude_list'
exit 0
