#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## Pins dm-calamares-install's privleap_action_installed to privleapd's ACTUAL config loading:
## privleapd loads only TOP-LEVEL *.conf per conf.d and FOLLOWS symlinks (config_file.is_file()).
## REGRESSION (agy): the old `grep --recursive` diverged BOTH ways -- it SKIPPED a symlinked .conf
## privleapd loads (false negative -> preflight aborts a valid install) and MATCHED *.conf.disabled /
## nested files privleapd ignores (false positive -> preflight passes, leaprun fails ~7-30 min in).
## PRIVLEAP_CONF_BASE points the search at a fixture tree (no writes to system dirs, no root).
##
## Drives the REAL function (sourced define-only). No VM, no root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject=""
for candidate in "${DM_CALAMARES_INSTALL:-}" \
   "${test_dir}/../../bin/dm-calamares-install" \
   "/usr/bin/dm-calamares-install"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-calamares-install not found" >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

# shellcheck disable=SC1090
source "${subject}"

pass=0; fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }
## $2 is the function's rc; the action must be ABSENT, i.e. a NON-zero rc is the pass.
check_absent() { local st=1; [ "$2" -ne 0 ] && st=0; check "$1" "${st}"; }

## Fixture conf.d tree + the real-config source the symlink points at (OUTSIDE conf.d, like a package
## shipping the canonical file under /usr/share and symlinking it into conf.d).
confd="${work}/root/usr/lib/privleap/conf.d"
src="${work}/share"
mkdir --parents -- "${confd}" "${src}"
export PRIVLEAP_CONF_BASE="${work}/root"

## A plain top-level *.conf -- the straightforward installed case.
printf '%s\n' '[action:plainaction]' > "${confd}/plainaction.conf"
## A SYMLINKED .conf -- privleapd follows it (is_file() True); grep --recursive would SKIP it.
printf '%s\n' '[action:linkedaction]' > "${src}/linkedaction.conf"
ln --symbolic -- "${src}/linkedaction.conf" "${confd}/linkedaction.conf"
## A *.conf.disabled -- privleapd IGNORES it (not *.conf); grep --recursive would MATCH its content.
printf '%s\n' '[action:disabledaction]' > "${confd}/disabledaction.conf.disabled"
## A nested .conf under a subdir -- privleapd does NOT recurse; grep --recursive would descend.
mkdir --parents -- "${confd}/nested"
printf '%s\n' '[action:nestedaction]' > "${confd}/nested/nestedaction.conf"

rc=0; privleap_action_installed 'plainaction' || rc=$?
check "privleap: a plain top-level .conf action is found (rc 0)" "${rc}"

rc=0; privleap_action_installed 'linkedaction' || rc=$?
check "privleap: a SYMLINKED .conf action is found (privleapd follows symlinks; grep -r would miss)" "${rc}"

rc=0; privleap_action_installed 'disabledaction' || rc=$?
check_absent "privleap: a .conf.disabled action is NOT found (privleapd ignores it; grep -r false-matched)" "${rc}"

rc=0; privleap_action_installed 'nestedaction' || rc=$?
check_absent "privleap: a nested-subdir .conf action is NOT found (privleapd does not recurse)" "${rc}"

rc=0; privleap_action_installed 'absentaction' || rc=$?
check_absent "privleap: a genuinely absent action is NOT found (rc non-zero)" "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
