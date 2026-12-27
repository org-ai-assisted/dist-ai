#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for the Kicksecure lane's acquire step. Canary targets:
##   - a FAILED iso-download must FAIL the lane, publish verdict FAIL, and NEVER
##     reach the installer (errexit is disabled inside a function called as
##     `... || rc=$?`, so the lane must check the download rc explicitly -- a
##     reverted fix falls through to the install and emits a false PASS).
##   - the lane must pin the RESOLVED version via --version, not re-resolve.
## A sudo passthrough stub lets the (reverted) fall-through actually reach the
## installer recorder, so the "installer not invoked" assertion is a real canary.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

subject="${DM_RELEASE_RUN_BIN:-}"
if [ -z "${subject}" ]; then
   if [ -f "${test_dir}/../../bin/dm-release-run" ]; then
      subject="${test_dir}/../../bin/dm-release-run"
   else
      subject='/usr/bin/dm-release-run'
   fi
fi
[ -r "${subject}" ] || { printf '%s\n' "FATAL: dm-release-run not found at ${subject}" >&2; exit 1; }
# shellcheck disable=SC1090
source "${subject}"

failures=0
work="$(mktemp --directory --tmpdir dm-release-run-lane.XXXXXX)"
export DM_STAGE_DIR="${work}"

lane_test_cleanup() {
   [ -n "${work}" ] || return 0
   safe-rm --recursive --force -- "${work}"
}
trap lane_test_cleanup EXIT

stubbin="${work}/bin"
mkdir --parents -- "${stubbin}"
iso_argv="${work}/iso-download.argv"
install_argv="${work}/calamares.argv"

## iso-download stub: record argv, then FAIL (stands in for a verification failure).
iso_stub="${stubbin}/iso-download-stub"
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' "printf '%s\\n' \"\$*\" >> '${iso_argv}'"
   printf '%s\n' 'exit 1'
} > "${iso_stub}"

## dm-calamares-install recorder: record argv, succeed. The fixed lane must NEVER
## reach this after a failed download.
install_stub="${stubbin}/dm-calamares-install"
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' "printf '%s\\n' \"\$*\" >> '${install_argv}'"
   printf '%s\n' 'exit 0'
} > "${install_stub}"

## sudo passthrough: drop "-u <user>" and a leading "--", run the rest as this
## user, so the lane's sudo steps work without root (and a reverted fall-through
## actually reaches the installer recorder).
sudo_stub="${stubbin}/sudo"
## The single-quoted lines are the stub's literal source; they must NOT expand here.
# shellcheck disable=SC2016
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' 'args=()'
   printf '%s\n' 'while [ "$#" -gt 0 ]; do'
   printf '%s\n' '  if [ "$1" = "-u" ]; then shift 2; continue; fi'
   printf '%s\n' '  if [ "$1" = "--" ]; then shift; break; fi'
   printf '%s\n' '  args+=("$1"); shift'
   printf '%s\n' 'done'
   printf '%s\n' 'exec "${args[@]}" "$@"'
} > "${sudo_stub}"

chmod 0770 -- "${iso_stub}" "${install_stub}" "${sudo_stub}"

## Globals the lane reads (normally set by main()); consumed inside the sourced
## dm-release-run functions. export marks them used (shellcheck cannot see the
## cross-file use).
export PATH="${stubbin}:${PATH}"
export ISO_DOWNLOAD="${iso_stub}"
export DM_CALAMARES_INSTALL="${install_stub}"
export interface='lxqt'
export desktop='LXQt'
export channel='developers'
export run_checks='false'
export firmware='efi-secureboot'
export RESULTS_ROOT="${work}/results"
export RESULTS_OWNER
RESULTS_OWNER="$(id --user --name)"

rc=0
rt_lane_kicksecure "persist-inst-kicksecure" 18.2.3.5 >/dev/null 2>&1 || rc=$?

check() {
   local label cond
   label="$1"
   cond="$2"
   if [ "${cond}" = 'true' ]; then
      printf '%s\n' "ok: ${label}"
   else
      printf '%s\n' "FAIL: ${label}" >&2
      failures=$((failures + 1))
   fi
}

## A: the download failure propagates, the installer is never reached, and the
## published verdict is a FAIL (not a false PASS).
check "lane returns nonzero on download failure" "$([ "${rc}" -ne 0 ] && printf '%s' "true" || printf '%s' "false")"
check "installer was NOT invoked after a failed download" "$([ ! -s "${install_argv}" ] && printf '%s' "true" || printf '%s' "false")"
json="$(find "${RESULTS_ROOT}" -name result.json -print -quit 2>/dev/null || true)"
check "a result.json was published" "$([ -n "${json}" ] && [ -f "${json}" ] && printf '%s' "true" || printf '%s' "false")"
if [ -n "${json}" ]; then
   check "published verdict is FAIL" "$(grep --quiet '"verdict": "FAIL"' -- "${json}" && printf '%s' "true" || printf '%s' "false")"
fi

## B: the lane pinned the resolved version (did not re-resolve).
check "iso-download was invoked with --version 18.2.3.5" \
   "$(grep --quiet -- '--version 18.2.3.5' "${iso_argv}" && printf '%s' "true" || printf '%s' "false")"

## C: a SUCCEEDING download that then hits a failed account-owned mktemp (pass_file) must abort
## the lane INCONCLUSIVE (SETUP_RC) BEFORE the installer -- errexit is off in the lane, so an
## unchecked mktemp would run dm-calamares-install with a broken --passphrase-file "".
## Canary: pre-fix code falls through to the installer (install_argv non-empty).
iso_ok_stub="${stubbin}/iso-download-ok"
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' "printf '%s\\n' '${work}/fake.iso'"
   printf '%s\n' 'exit 0'
} > "${iso_ok_stub}"
mktemp_fail_stub="${stubbin}/mktemp"
{
   printf '%s\n' '#!/bin/bash'
   printf '%s\n' 'exit 1'
} > "${mktemp_fail_stub}"
chmod 0770 -- "${iso_ok_stub}" "${mktemp_fail_stub}"
export ISO_DOWNLOAD="${iso_ok_stub}"
printf '%s' "" > "${install_argv}"
rc_c=0
rt_lane_kicksecure "persist-inst-kicksecure" 18.2.3.5 >/dev/null 2>&1 || rc_c=$?
check "mktemp-fail: lane aborts SETUP_RC(2)" "$([ "${rc_c}" = '2' ] && printf '%s' "true" || printf '%s' "false")"
check "mktemp-fail: installer NOT invoked" "$([ ! -s "${install_argv}" ] && printf '%s' "true" || printf '%s' "false")"
safe-rm --force -- "${mktemp_fail_stub}"

## D: when a LATER account mktemp fails (shot_dir) after an earlier one already succeeded
## (pass_file), the lane must clean up the already-allocated temp file, not leak it on the early
## return. Canary: pre-fix the early return left the pass_file (the disposable passphrase) behind.
export MKTEMP_PASS_KNOWN="${work}/pass.known"
safe-rm --force -- "${MKTEMP_PASS_KNOWN}" 2>/dev/null || true
mktemp_sel_stub="${stubbin}/mktemp"
cat > "${mktemp_sel_stub}" <<'EOF'
#!/bin/bash
## Fail the shot-dir allocation; hand back a known path (created) for any earlier allocation.
for a in "$@"; do
   case "$a" in
      *dm-release-run-shots*) exit 1 ;;
   esac
done
: > "${MKTEMP_PASS_KNOWN}"
printf '%s\n' "${MKTEMP_PASS_KNOWN}"
EOF
chmod 0770 -- "${mktemp_sel_stub}"
printf '%s' "" > "${install_argv}"
rc_d=0
rt_lane_kicksecure "persist-inst-kicksecure" 18.2.3.5 >/dev/null 2>&1 || rc_d=$?
check "leak-guard: lane aborts SETUP_RC(2) when shot_dir mktemp fails" "$([ "${rc_d}" = '2' ] && printf '%s' "true" || printf '%s' "false")"
check "leak-guard: the already-allocated pass_file is cleaned up (no leak)" "$([ ! -e "${MKTEMP_PASS_KNOWN}" ] && printf '%s' "true" || printf '%s' "false")"
check "leak-guard: installer NOT invoked" "$([ ! -s "${install_argv}" ] && printf '%s' "true" || printf '%s' "false")"
safe-rm --force -- "${mktemp_sel_stub}"

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "" "${failures} lane assertion(s) failed" >&2
   exit 1
fi
printf '%s\n' "" "all lane assertions passed"
