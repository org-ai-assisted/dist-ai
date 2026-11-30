#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for libvirt-dist user-setup's shared-folder wait timeout guard.
##
## wait_for_shared_dir bounds its poll loop with LIBVIRT_DIST_SHARED_WAIT (default
## 60). A value the `[ waited -ge timeout ]` test cannot evaluate -- a non-digit
## ("60s" typo) or 10+ digits that overflow bash's 64-bit `[` -- errors with status 2
## every pass; inside the if-condition errexit swallows it and the loop never exits,
## a silent hang until systemd SIGTERMs the unit. The guard must reject both loudly.
## This drives user-setup with each bad value and the share ABSENT and asserts a
## prompt exit 1, not a hang.
##
## No virsh stubs: the guard runs before any virsh call, so user-setup exits first.
##
## Self-contained (sources no helper-scripts): detects tools with command -v.
## style-ok: no-has

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${LIBVIRT_DIST_REPO:-}" ] && [ -d "${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist" ]; then
   libexec_source="${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist"
elif [ -d /usr/libexec/libvirt-dist ]; then
   libexec_source='/usr/libexec/libvirt-dist'
else
   printf '%s\n' "SKIP: libvirt-dist libexec not found (set LIBVIRT_DIST_REPO or install libvirt-dist)" >&2
   exit 77  ## style-ok: allow-skip: libvirt/qemu stack is an opt-in apt set, absent in the core lane
fi

for cmd in bash timeout grep safe-rm; do
   if ! command -v "${cmd}" >/dev/null 2>&1; then
      printf '%s\n' "FATAL: '${cmd}' missing; a hard requirement of this test." >&2
      exit 1
   fi
done

work_dir="$(mktemp --directory)"
cleanup() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

sandbox_home="${work_dir}/home"
shared_dir="${work_dir}/shared"
## Share deliberately absent, so a working guard must reach its timeout branch.
mkdir --parents -- "${sandbox_home}"

## Bound each run well above a correct guard's instant exit but below any real wait:
## the fixed guard rejects the value and exits 1 at once; the unfixed loop spins
## forever and is killed by this timeout (exit 124/137).
failures=0
for bad in '60s' '99999999999999999999'; do
   status=0
   env -u XDG_CONFIG_HOME -u XDG_STATE_HOME \
      HOME="${sandbox_home}" \
      LIBVIRT_DIST_SHARED_DIR="${shared_dir}" \
      LIBVIRT_DIST_SHARED_WAIT="${bad}" \
      timeout --kill-after=2 5 bash "${libexec_source}/user-setup" \
      > "${work_dir}/run.log" 2>&1 || status="$?"
   if [ "${status}" -ne 1 ]; then
      printf '%s\n' "FAIL: LIBVIRT_DIST_SHARED_WAIT='${bad}' -> exit ${status}, expected 1 (124/137 = hung and killed)." >&2
      sed 's/^/    /' -- "${work_dir}/run.log" >&2
      failures=$(( failures + 1 ))
   elif ! grep --fixed-strings "LIBVIRT_DIST_SHARED_WAIT" -- "${work_dir}/run.log" >/dev/null 2>&1; then
      printf '%s\n' "FAIL: LIBVIRT_DIST_SHARED_WAIT='${bad}' produced no rejection message." >&2
      failures=$(( failures + 1 ))
   fi
done

if [ "${failures}" -ne 0 ]; then
   exit 1
fi

printf '%s\n' "OK: non-integer and overflow LIBVIRT_DIST_SHARED_WAIT are rejected promptly, not hung."
