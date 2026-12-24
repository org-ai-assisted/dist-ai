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

## An exported-but-empty TMP must not resolve to '/' (mktemp would land under /).
[ -n "${TMP:-}" ] || TMP=/tmp

## Never let an ambient make_install_exclude_list leak into a leg that must run with the knob OFF
## (the control / rejection legs), which would mask a regression. Each leg sets the env it needs.
unset make_install_exclude_list

_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
printf '%s\n' "INFO: genmkfile under test: ${genmkfile_bin_path}"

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

mkdir --parents -- "${pkg_dir}/etc/excldir"
printf '%s\n' 'PACKAGE-MACHINE-ID'  > "${pkg_dir}/etc/machine-id"
printf '%s\n' 'shipped-etc-config'  > "${pkg_dir}/etc/othercfg"
printf '%s\n' 'shipped-data'        > "${pkg_dir}/usr/share/gmf-exclude-pkg/data-file"
printf '%s\n' 'PACKAGE-DBUS-ID'     > "${pkg_dir}/var/lib/dbus/machine-id"
## A file UNDER a shipped directory, for the anchored-directory (subtree) exclude case.
printf '%s\n' 'PACKAGE-UNDER'       > "${pkg_dir}/etc/excldir/under"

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

## Nothing-installed predicate for the rejection legs: the WHOLE DESTDIR must be empty, not just
## /etc + /usr. A rejected pattern fails at INGESTION (before any rsync), so genmkfile never
## writes DESTDIR; asserting only /etc + /usr would miss a regression that still copied
## var/lib/dbus/machine-id -- the security-sensitive file this suite exists to keep an
## install-over-host from clobbering -- or any other subtree. The reject legs use a FRESH, empty
## throwaway DESTDIR (not a seeded/live tree), so "empty" is the correct expectation.
## FAIL CLOSED: a find error (unreadable dir, missing path, '-'-leading name) is treated as
## NOT empty, so a leak the test could not inspect fails the assertion loudly instead of a
## discarded exit status reading as "empty" -- the silent-green shape this predicate guards.
dest_is_empty() {
   local listing
   listing="$(find "$1" -mindepth 1 -print -quit)" || return 1
   [ -z "${listing}" ]
}

check_eq() {
   local desc="$1" want="$2" got="$3"
   if [ "${got}" = "${want}" ]; then
      pass "${desc}: ${got}"
   else
      fail "${desc}: want [${want}], got [${got}]"
   fi
}

## Run 'genmkfile install' into DESTDIR with an explicit exclude list (empty = knob off); echo
## nothing, return genmkfile's exit code so a crash cannot read as a clean pass.
## genmkfile_invoke keeps the call '='-path-safe (see genmkfile-locate.bash).
run_install() {
   local dest="$1" excl="$2" rc=0 log
   log="${work_dir}/install-${dest##*/}.log"
   if [ -n "${excl}" ]; then
      ( cd -- "${pkg_dir}" && genmkfile_invoke CI='' DESTDIR="${dest}" make_install_exclude_list="${excl}" \
           -- install ) > "${log}" 2>&1 || rc=$?
   else
      ( cd -- "${pkg_dir}" && genmkfile_invoke CI='' DESTDIR="${dest}" \
           -- install ) > "${log}" 2>&1 || rc=$?
   fi
   return "${rc}"
}

## --- installsim emits the --exclude flags ------------------------------------
sim_dest="${work_dir}/dest-sim"
mkdir --parents -- "${sim_dest}"
sim_log="${work_dir}/installsim.log"
(
   cd -- "${pkg_dir}" \
   && genmkfile_invoke DESTDIR="${sim_dest}" make_install_exclude_list="${exclude_list}" \
         -- installsim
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

## --- real install WITH the knob: excluded files preserved + rest installed, exit 0 ----
dest="${work_dir}/dest-excluded"
seed_dest "${dest}"
rc=0; run_install "${dest}" "${exclude_list}" || rc=$?
check_eq 'install with the knob exits 0'                        '0'              "${rc}"
check_eq 'excluded /etc/machine-id content untouched'          'PRESERVED-ETC'  "$(content_of "${dest}/etc/machine-id")"
check_eq 'excluded /etc/machine-id mode untouched (chmod loop skipped it)' '444' "$(mode_of "${dest}/etc/machine-id")"
check_eq 'excluded /var/lib/dbus/machine-id content untouched' 'PRESERVED-DBUS' "$(content_of "${dest}/var/lib/dbus/machine-id")"
check_eq 'excluded /var/lib/dbus/machine-id mode untouched'    '444'            "$(mode_of "${dest}/var/lib/dbus/machine-id")"
## The rest of the tree still installs (the exclude is surgical; canary that install ran).
check_eq 'non-excluded etc/othercfg installed'                 'shipped-etc-config' "$(content_of "${dest}/etc/othercfg")"
check_eq 'non-excluded data-file installed'                    'shipped-data'       "$(content_of "${dest}/usr/share/gmf-exclude-pkg/data-file")"

## --- CONTROL: WITHOUT the knob BOTH machine-id files ARE copied ---------------
## Proves each file is really shipped, so the preservation above is the exclude at work, not an
## absent source. BOTH etc AND dbus are asserted overwritten -- a vacuous "preserved" pass would
## otherwise hide a fixture that never shipped one of them. (Ambient make_install_exclude_list was
## unset at the top, so this leg genuinely runs with the knob off.)
dest_ctl="${work_dir}/dest-control"
seed_dest "${dest_ctl}"
rc=0; run_install "${dest_ctl}" "" || rc=$?
check_eq 'control install exits 0'                             '0' "${rc}"
check_eq 'control: without the knob /etc/machine-id IS overwritten'          'PACKAGE-MACHINE-ID' \
   "$(content_of "${dest_ctl}/etc/machine-id")"
check_eq 'control: without the knob /var/lib/dbus/machine-id IS overwritten' 'PACKAGE-DBUS-ID' \
   "$(content_of "${dest_ctl}/var/lib/dbus/machine-id")"

## --- an anchored DIRECTORY excludes its whole subtree (rsync-faithful) --------
## rsync does not descend into an excluded directory, so the mode-fix loop must skip the excluded
## directory ITSELF and everything under it -- otherwise it re-modes a host path inside, or the
## excluded dir node itself. Canary for the subtree matcher: an exact-only match would still touch
## etc/excldir/under, and a matcher that skips the subtree but re-modes the dir node would loosen
## etc/excldir itself (e.g. a pre-existing 0700 -> 0755).
dest_dir="${work_dir}/dest-direxcl"
mkdir --parents -- "${dest_dir}/etc/excldir"
printf '%s\n' 'PRESERVED-UNDER' > "${dest_dir}/etc/excldir/under"
chmod 0444 -- "${dest_dir}/etc/excldir/under"
## Seed the excluded dir NODE at a restrictive mode BEFORE the install; a faithful matcher leaves
## it untouched (the dir is excluded), so it must stay 0700. 5-digit 00700 CLEARS any setgid bit
## the dir inherited from a setgid TMP (GNU chmod's 4-digit 0700 would preserve it -> stat %a 2700
## != 700, a spurious failure); the inner privleap perms cases use the same 5-digit idiom.
chmod 00700 -- "${dest_dir}/etc/excldir"
rc=0; run_install "${dest_dir}" '/etc/excldir' || rc=$?
check_eq 'anchored-dir install exits 0'                        '0' "${rc}"
check_eq 'excluded /etc/excldir/under content untouched (subtree)' 'PRESERVED-UNDER' \
   "$(content_of "${dest_dir}/etc/excldir/under")"
check_eq 'excluded /etc/excldir/under mode untouched (subtree)'    '444' \
   "$(mode_of "${dest_dir}/etc/excldir/under")"
check_eq 'excluded /etc/excldir OWN dir mode untouched (dir node, not just its subtree)' '700' \
   "$(mode_of "${dest_dir}/etc/excldir")"
check_eq 'non-excluded etc/othercfg still installed alongside the excluded dir' 'shipped-etc-config' \
   "$(content_of "${dest_dir}/etc/othercfg")"

## --- a case-folded ambient shell must NOT make the matcher case-INSENSITIVE -----
## rsync is case-SENSITIVE, so the mode-fix loop (which reuses genmkfile_install_path_excluded)
## must be too: a pattern '/etc/OTHERCFG' must NOT match a shipped '/etc/othercfg'. bash 'case'
## folds case for a QUOTED pattern under 'shopt -s nocasematch', so a build whose environment
## carries BASHOPTS=nocasematch would -- absent an explicit guard in the matcher -- treat
## /etc/othercfg as excluded and SKIP its chmod, leaving the pre-existing mode instead of fixing
## it, and uninstall would orphan it: the exact rsync divergence the matcher exists to prevent.
## rsync itself stays case-sensitive (its --exclude uses the pattern verbatim), so the content
## lands either way; the regression shows ONLY in the mode. Canary: pre-guard genmkfile leaves
## /etc/othercfg at 600, the guarded matcher mode-fixes it to 644.
dest_nocase="${work_dir}/dest-nocase"
mkdir --parents -- "${dest_nocase}/etc"
## rsync here carries no --perms, so it leaves an EXISTING dest file's mode alone -- a 0600 seed
## isolates whether the chmod loop ran. 5-digit clears any setgid bit inherited from a setgid TMP
## (same idiom as the anchored-dir leg).
printf '%s\n' 'host-othercfg' > "${dest_nocase}/etc/othercfg"
chmod 00600 -- "${dest_nocase}/etc/othercfg"
rc=0
nocase_log="${work_dir}/install-dest-nocase.log"
## BASHOPTS is readonly in bash, so it must reach the child through the environment -- a native
## assignment prefix cannot set it. genmkfile_invoke passes it via env and survives the exec, so
## the child genmkfile still starts with nocasematch on, '='-path-safe (see genmkfile-locate.bash).
(
   cd -- "${pkg_dir}" \
   && genmkfile_invoke CI= BASHOPTS=nocasematch DESTDIR="${dest_nocase}" make_install_exclude_list='/etc/OTHERCFG' \
         -- install
) > "${nocase_log}" 2>&1 || rc=$?
check_eq 'nocasematch build: install exits 0' '0' "${rc}"
check_eq 'nocasematch build: /etc/othercfg content installed (rsync is case-sensitive regardless)' \
   'shipped-etc-config' "$(content_of "${dest_nocase}/etc/othercfg")"
check_eq 'nocasematch build: /etc/othercfg mode-fixed to 644 (matcher stayed case-sensitive, /etc/OTHERCFG != /etc/othercfg)' \
   '644' "$(mode_of "${dest_nocase}/etc/othercfg")"

## --- unsupported patterns are REJECTED at INGESTION, before any file is copied --
## A glob or a bare/relative pattern cannot be matched identically to rsync by the literal
## per-path matcher, so the install must fail at VALIDATION -- not mid-copy, which would already
## have overwritten host files. Assert BOTH a non-zero exit AND that nothing was installed (the
## rejection fired before rsync ran). Canary: pre-validation genmkfile accepted these and ran.
reject_case() {
   local label="$1" pattern="$2"
   local dest="${work_dir}/dest-reject-${label}" rc=0
   mkdir --parents -- "${dest}"
   run_install "${dest}" "${pattern}" || rc=$?
   if [ "${rc}" -ne 0 ] && dest_is_empty "${dest}"; then
      pass "pattern '${pattern}' rejected at ingestion, nothing installed (exit ${rc})"
   else
      fail "pattern '${pattern}' not cleanly rejected (exit ${rc}; see ${work_dir}/install-${dest##*/}.log)"
   fi
}
reject_case 'anchored-glob'  '/etc/*.conf'
reject_case 'bare-relative'  'machine-id'
## Non-canonical ('//', '/./', '/../'): matches nothing canonical -> would fail OPEN (host file
## not excluded, then clobbered). Must be rejected, not silently accepted.
reject_case 'non-canonical'  '/etc//machine-id'

## --- regression: the nothing-installed check must cover /var, not only /etc + /usr -----------
## reject_case's predicate (dest_is_empty) must flag a rejected-but-/var-touching install, not
## only /etc + /usr. Drive it over a tree seeded with ONLY a /var leak and assert it reports
## non-empty. Canary: revert dest_is_empty to the '[ ! -e etc ] && [ ! -e usr ]' form and this
## red-fails -- it would call a /var-only leak "empty", the exact silent-green gap this closes.
var_leak_dest="${work_dir}/dest-var-leak"
mkdir --parents -- "${var_leak_dest}/var/lib/dbus"
printf '%s\n' 'LEAKED-DBUS-ID' > "${var_leak_dest}/var/lib/dbus/machine-id"
if dest_is_empty "${var_leak_dest}"; then
   fail 'nothing-installed check missed a /var-only leak (would mask a regressed rejection)'
else
   pass 'nothing-installed check catches a /var-only leak (covers /var, not just /etc + /usr)'
fi

printf '%s\n' "" "${checks} check(s), ${failures} failure(s)"
if [ "${failures}" -ne 0 ]; then
   exit 1
fi
printf '%s\n' 'OK: genmkfile install honors make_install_exclude_list'
exit 0
