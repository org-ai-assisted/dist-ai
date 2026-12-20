#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## Pins dm-calamares-install's KVM Secure-Boot varstore cleanup contract:
##   - kvm_enroll_sb_varstore claims the per-domain varstore PATH (sets kvm_sb_vars_created) BEFORE the
##     virt-fw-vars build, so a build that writes a PARTIAL .fd then fails is still removed by the exit
##     trap (kvm_on_exit) on a non-kept failure. The flag gates trap removal.
##   - A failure that NEVER enters kvm_enroll_sb_varstore leaves the flag false, so a prior (kept) run's
##     retained varstore at a DIFFERENT domain's path is untouched.
## Sources the REAL script define-only (BASH_SOURCE guard); no VM, no root, no virsh/virt-fw-vars.
## [CANARY: pre-fix the flag was set only AFTER a successful build, so a failed partial build left the
##  flag false and the trap PRESERVED the partial .fd -- CASE 1 asserts rc!=0 + the partial is removed.]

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
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-calamares-install not found (set DM_CALAMARES_INSTALL)." >&2; exit 1; }

work="$(mktemp --directory --tmpdir dmci-sbvars-test.XXXXXX)"
cleanup() {
   # shellcheck disable=SC2317  ## runs via the EXIT trap
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## HOME drives the real cache path kvm_enroll_sb_varstore / kvm_on_exit both derive
## (${HOME}/.cache/dm-calamares-install); a throwaway HOME keeps the test off the real one.
export HOME="${work}/home"
mkdir --parents -- "${HOME}"
cache="${HOME}/.cache/dm-calamares-install"

unset GUESTCTL VBOX_EXEC_LOCAL DM_CALAMARES_INSTALL_TARGET
# shellcheck source=../../bin/dm-calamares-install
source "${subject}"

pass=0
fail=0
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 ))
      printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 ))
      printf '%s\n' "FAIL: ${label}"
   fi
}

## Globals the two functions read. vm_started=false makes kvm_on_exit skip ALL virsh teardown and fall
## straight through to the cache-artifact cleanup, so no libvirt stub is needed.
me='dm-calamares-install'
vm_started='false'
keep_failed='false'
kvm_disk_created='false'
disk=''
shot_dir=''
check_log=''
shot=''
die_reason=''
mok_enroll='true'
OVMF_VARS_SB="${work}/ovmf_vars_sb.fd"
printf '%s' 'template' > "${OVMF_VARS_SB}"

## Stub virt-fw-vars: write a PARTIAL varstore to the -o target, then FAIL (exit 1) -- models a builder
## that dies mid-write. The subject's `|| { ... die }` then aborts kvm_enroll_sb_varstore.
VIRT_FW_VARS="${work}/virt-fw-vars-stub"
cat > "${VIRT_FW_VARS}" <<'STUB'
#!/bin/bash
out=''
while [ "$#" -gt 0 ]; do
   case "$1" in
      -o) out="$2"; shift 2 ;;
      *) shift ;;
   esac
done
[ -z "${out}" ] || printf '%s' 'PARTIAL-VARSTORE' > "${out}"
exit 1
STUB
chmod +x "${VIRT_FW_VARS}"

## Stub the MOK extractor (reads the cert off the installed disk via privleap as root) -- out of scope
## here; just drop a dummy DER so kvm_enroll_sb_varstore reaches the virt-fw-vars build.
kvm_extract_mok() { printf '%s' 'DUMMY-DER' > "$1"; }

## The real KVM lane installs an EXIT trap whose handler calls kvm_on_exit with the exit status. Mirror
## just that with a NAMED handler (R-051: no inline trap command) so die -> exit -> kvm_on_exit runs.
sb_exit_trap() {
   # shellcheck disable=SC2317  ## runs via the EXIT trap inside the case subshell
   kvm_on_exit "$?"
}

## CASE 1 (bug canary) -- a partial-then-failing build. The flag is now set BEFORE the build, so the
## exit trap removes the partial .fd. RED pre-fix: flag set only after the (failed) build stayed false,
## so the trap preserved the partial. Run in a subshell with the REAL trap so die -> exit -> kvm_on_exit.
vm='sbtest-partial'
expected="${cache}/${vm}-sb-vars.fd"
rc=0
( trap sb_exit_trap EXIT; kvm_enroll_sb_varstore ) >"${work}/o1" 2>"${work}/e1" || rc=$?
assert "partial varstore build fails (nonzero exit)" test "${rc}" -ne 0
assert "the partial .fd is removed by the exit trap (flag claimed before the build)" \
   test ! -e "${expected}"

## CASE 2 (gating -- non-vacuous) -- the trap removes the varstore IFF kvm_sb_vars_created is true. Drive
## kvm_on_exit at the EXACT path it targets (${cache}/${vm}-sb-vars.fd) with the flag the ONLY variable,
## both ways: flag=false (a failure that never created one) MUST keep the file; flag=true (this run
## created it, non-kept failure) MUST remove it. Seeding a DIFFERENT path would pass either way (vacuous).
mkdir --parents -- "${cache}"
vm='sbtest-gate'
gated="${cache}/${vm}-sb-vars.fd"
printf '%s' 'PRE-EXISTING' > "${gated}"
kvm_sb_vars_created='false'
( kvm_on_exit 1 ) >"${work}/o2a" 2>"${work}/e2a" || true
assert "flag=false: trap keeps a varstore this run did not create" test -e "${gated}"
printf '%s' 'THIS-RUN' > "${gated}"
kvm_sb_vars_created='true'
( kvm_on_exit 1 ) >"${work}/o2b" 2>"${work}/e2b" || true
assert "flag=true: trap removes a varstore this run created (non-kept failure)" test ! -e "${gated}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
exit 0
