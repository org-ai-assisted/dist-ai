#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test: the read-only diagnostics must NOT mutate persistent state.
##
## print-policy / print-state / print-policy-applied-state / print-diagnostics load policy
## and state into memory only, to RESOLVE and print. They must record nothing. load_state()
## persists a newly-seen policy path's original mode into the existing_mode statoverride db
## ONLY on the apply path ('enable', which passes 'persist'). A read-only diagnostic that
## records a transient policy path leaves a stale override behind, and a later 'enable' would
## then force that (possibly reused) path back to the recorded mode -- the bug this guards.
##
## Drives the REAL script via 'print-policy' on a config entry for a throwaway temp file and
## asserts the temp path is absent from the existing_mode db BOTH before AND after the run,
## while still appearing in print-policy's output (so the path was actually processed, not
## skipped). RED on the pre-fix script (print-policy records the path); GREEN on the fix.
##
## Requires root: writes a temp config under /etc/permission-hardener.d/, reads the
## existing_mode statoverride db, and needs helper-scripts installed (sourced by the script).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

ph_bin="${PERMISSION_HARDENER_BIN:-${SECURITY_MISC_REPO:-}/usr/bin/permission-hardener#security-misc-shared}"

if [ ! -f "${ph_bin}" ]; then
  printf '%s\n' "FAIL: permission-hardener not found at '${ph_bin}'." >&2
  exit 1
fi

existing_mode_admindir='/var/lib/permission-hardener-v2/existing_mode'

test_dir="$(mktemp -d -t ph-ro-test.XXXXXX)"
standin="${test_dir}/standin-binary"
touch -- "${standin}"
chmod 0644 -- "${standin}"

config_dir="/etc/permission-hardener.d"
config_file="${config_dir}/zz-ai-print-policy-readonly-regression-test.conf"
mkdir -p -- "${config_dir}"

## invoked indirectly via 'trap ... EXIT'
# shellcheck disable=SC2317
cleanup() {
  ## Defensive: pre-fix print-policy records the standin; drop it so a failing run leaves no
  ## stale root-owned override pointing at the deleted temp path.
  dpkg-statoverride --admindir "${existing_mode_admindir}" --remove "${standin}" \
    >/dev/null 2>&1 || true
  safe-rm --force -- "${config_file}"
  safe-rm --recursive --force -- "${test_dir}"
}
trap cleanup EXIT

printf '%s\n' "${standin} 4755 root root" > "${config_file}"

## A dpkg-statoverride --list row is '<user> <group> <mode> <path>'; the path is everything
## after the third field and MAY contain spaces (TMPDIR might), so strip the three leading
## columns and compare the remainder to the full standin path. ENVIRON (not awk -v) avoids
## backslash unescaping of the path.
recorded() {
  dpkg-statoverride --admindir "${existing_mode_admindir}" --list 2>/dev/null \
    | standin="${standin}" awk '{ sub(/^[^ ]+ +[^ ]+ +[^ ]+ +/, ""); if ($0 == ENVIRON["standin"]) { found = 1 } } END { exit !found }'
}

test_status=0

if recorded; then
  printf '%s\n' "FAIL: standin '${standin}' already in existing_mode db before the run." >&2
  exit 1
fi

ph_rc=0
policy_output="$( "${ph_bin}" print-policy 2>/dev/null )" || ph_rc="$?"
if [ "${ph_rc}" -ne 0 ]; then
  printf '%s\n' "FAIL: print-policy exited ${ph_rc}." >&2
  test_status=1
fi

if grep --quiet --fixed-strings -- "${standin}"$'\t' <<< "${policy_output}"; then
  printf '%s\n' "PASS: print-policy resolved and printed the standin entry."
else
  printf '%s\n' "FAIL: standin '${standin}' missing from print-policy output (not processed)." >&2
  test_status=1
fi

if recorded; then
  printf '%s\n' "FAIL: print-policy persisted '${standin}' into the existing_mode db (not read-only)." >&2
  test_status=1
else
  printf '%s\n' "PASS: print-policy left the existing_mode db unchanged (read-only)."
fi

if [ "${test_status}" -ne 0 ]; then
  printf '%s\n' "----- print-policy output -----" >&2
  printf '%s\n' "${policy_output}" >&2
fi
exit "${test_status}"
