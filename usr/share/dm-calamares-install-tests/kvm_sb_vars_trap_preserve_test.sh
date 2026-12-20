#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-calamares-install-tests siblings

## The top-level fixtures below (me/disk/vm_started/kvm_disk_created/keep_failed/kvm_sb_vars_created)
## are read only by the sourced kvm_on_exit, which shellcheck cannot follow -- it flags each as unused.
# shellcheck disable=SC2034

## Pins dm-calamares-install's kvm_on_exit SB-varstore cleanup. On a non-kept FAILURE the exit trap
## removes the per-domain varstore ONLY when THIS run built it (kvm_sb_vars_created=true). A run that
## fails BEFORE kvm_enroll_sb_varstore (flag still false -- e.g. the early leaprun/action preflight
## die) must PRESERVE a prior kept run's retained varstore at the same cache path.
## RED before the fix: the safe-rm was unguarded, so EVERY non-kept failure deleted the varstore,
## including one this run never created.
##
## Drives the REAL kvm_on_exit (sourced define-only) with vm_started=false, so no virsh/GUESTCTL/
## snapshot path is reached -- only the cache-cleanup tail. No VM, no root.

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

## kvm_on_exit reads the varstore cache path as "${HOME}/.cache/dm-calamares-install/${vm}-sb-vars.fd".
## Point HOME at the work dir so the test owns that path; vm_started=false skips every VM-teardown
## branch, leaving only the cache-cleanup tail under test.
## Fixtures consumed by the sourced kvm_on_exit (shellcheck cannot see through `source`).
export HOME="${work}"
vm='testvm'
me='kvm_sb_vars_trap_preserve_test'
disk="${work}/${vm}.qcow2"
vm_started='false'
kvm_disk_created='false'
keep_failed='false'
kvm_sb_vars_created='false'
cache_dir="${HOME}/.cache/dm-calamares-install"
vars="${cache_dir}/${vm}-sb-vars.fd"
install --directory --mode 0700 -- "${cache_dir}"

seed_vars() { printf '%s\n' 'VARSTORE' > "${vars}"; }

## Case 1 (the bug): failure BEFORE varstore creation must PRESERVE a prior run's varstore.
seed_vars
keep_failed='false'; kvm_sb_vars_created='false'
kvm_on_exit 5 >/dev/null 2>&1 || true
got=0; [ -e "${vars}" ] || got=1
check "sb-vars: a non-kept failure before varstore creation preserves a prior varstore" "${got}"

## Case 2: failure AFTER this run created the varstore removes it (no stale varstore left behind).
seed_vars
keep_failed='false'; kvm_sb_vars_created='true'
kvm_on_exit 5 >/dev/null 2>&1 || true
got=0; [ ! -e "${vars}" ] || got=1
check "sb-vars: a non-kept failure after THIS run created the varstore removes it" "${got}"

## Case 3 (inverse -- keeps the assertion honest): a SUCCESS never removes the varstore.
seed_vars
keep_failed='false'; kvm_sb_vars_created='true'
kvm_on_exit 0 >/dev/null 2>&1 || true
got=0; [ -e "${vars}" ] || got=1
check "sb-vars: a successful run keeps the varstore" "${got}"

## Case 4 (inverse): --keep-failed preserves even a this-run-created varstore for inspection.
seed_vars
keep_failed='true'; kvm_sb_vars_created='true'
kvm_on_exit 5 >/dev/null 2>&1 || true
got=0; [ -e "${vars}" ] || got=1
check "sb-vars: --keep-failed preserves the varstore for inspection" "${got}"

printf '%s\n' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
