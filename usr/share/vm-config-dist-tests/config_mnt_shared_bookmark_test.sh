#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the vm-config-dist-tests siblings.

## vm-config-dist's config-mnt-shared-bookmark maintains the GTK file-manager
## bookmark for the per-account shared folder /mnt/shared/<account>. This guard RUNS
## the REAL script under a single branch-forcing stub (systemd-detect-virt) and a
## throwaway XDG_CONFIG_HOME, asserting on the ACTUAL bookmarks file it produces --
## not a text grep of the source.
##
## Covers:
##  - REMOVAL of the sole bookmark line must NOT error: `grep --invert-match | sponge`
##    under pipefail saw grep exit 1 (no lines left) as a failed removal and exited 1
##    with a spurious ERROR on every login. CANARY: scenario R2 FAILS on the old code.
##  - A mounted KVM share: its root is not listable, so the bare file:///mnt/shared
##    must be replaced by the per-account bookmark (scenario M).
##  - VirtualBox (V) has no per-account directories, and an unmounted share (U) has
##    only the setup instructions: both need the bare bookmark.
##  - The exact (^..$) match must NOT let the bare string also strip the
##    per-account line (prefix collision): scenario K.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v VM_CONFIG_DIST_REPO ] || VM_CONFIG_DIST_REPO=""

rel="usr/libexec/vm-config-dist/config-mnt-shared-bookmark"
if [ -n "${VM_CONFIG_DIST_REPO}" ]; then
   subject="${VM_CONFIG_DIST_REPO}/${rel}"
else
   subject="/${rel}"
fi

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: config-mnt-shared-bookmark not found at '${subject}'" >&2
   printf '%s\n' "set VM_CONFIG_DIST_REPO to a checkout, or install the package" >&2
   exit 1
fi

## The script's runtime deps (append-once, sponge, grep, id) are assumed present --
## called directly; a missing one fails loud when the script runs it.

work_dir="$(mktemp --directory -- "${TMP}/cmsb-test.XXXXXX")"
test_cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap test_cleanup_handler EXIT

stub_dir="${work_dir}/bin"
mkdir --parents -- "${stub_dir}"

## With a '.', which must not act as a wildcard.
account='test.account'
shared_dir="${work_dir}/shared"
per_account="file://${shared_dir}/${account}"
other_dir="file://${shared_dir}/testXaccount"
legacy="file://${shared_dir}"
mkdir --parents -- "${shared_dir}/${account}"
printf '%s\n' '#!/bin/bash' "printf '%s\\n' '${account}'" >"${stub_dir}/id"
chmod +x "${stub_dir}/id"

pass_count=0
fail_count=0
out=''
rc=0
bm=''

## Run the REAL script with systemd-detect-virt forced to ${1} and a throwaway
## XDG_CONFIG_HOME seeded with ${2} as the bookmarks file content. ${3} is the exit
## code of mountpoint, by default 0: the share is mounted. Sets out/rc/bm.
run_bookmark() {
   local virt="$1" preseed="$2" mountpoint_rc="${3:-0}" case_dir
   case_dir="$(mktemp --directory -- "${work_dir}/case.XXXXXX")"
   mkdir --parents -- "${case_dir}/gtk-3.0"
   bm="${case_dir}/gtk-3.0/bookmarks"
   printf '%s' "${preseed}" >"${bm}"
   ## SC2016: the stub body is literal shell; ${virt} is interpolated deliberately.
   # shellcheck disable=SC2016
   printf '%s\n' '#!/bin/bash' "printf '%s\\n' '${virt}'" >"${stub_dir}/systemd-detect-virt"
   printf '%s\n' '#!/bin/bash' "exit ${mountpoint_rc}" >"${stub_dir}/mountpoint"
   chmod +x "${stub_dir}/systemd-detect-virt" "${stub_dir}/mountpoint"
   rc=0
   out="$(XDG_CONFIG_HOME="${case_dir}" VM_CONFIG_DIST_SHARED_DIR="${shared_dir}" PATH="${stub_dir}:${PATH}" bash "${subject}" 2>&1)" || rc="$?"
}

pass() { printf '%s\n' "PASS: $*"; pass_count=$(( pass_count + 1 )); }
fail() { printf '%s\n' "FAIL: $*" >&2; fail_count=$(( fail_count + 1 )); }

assert_rc0() { if [ "${rc}" -eq 0 ]; then pass "$1 (rc 0)"; else fail "$1 (rc ${rc})"; fi; }
assert_line_present() {
   if grep --quiet --line-regexp --fixed-strings -- "$2" "${bm}"; then pass "$1"; else fail "$1 (missing '$2')"; fi
}
assert_line_absent() {
   if grep --quiet --line-regexp --fixed-strings -- "$2" "${bm}"; then fail "$1 (stale '$2' present)"; else pass "$1"; fi
}
assert_no_error() {
   if grep --quiet --fixed-strings -- 'ERROR: Could not remove' <<< "${out}"; then fail "$1 (spurious removal ERROR)"; else pass "$1"; fi
}

## --- A: kvm, empty file -> per-account bookmark added ---
run_bookmark kvm ''
assert_rc0 "A: add on kvm"
assert_line_present "A: per-account bookmark added" "${per_account}"

## --- R2: non-VM, the per-account bookmark is the ONLY line -> removed cleanly,
##        NO spurious error, exit 0 (the pipefail regression). ---
run_bookmark none "${per_account}
"
assert_rc0 "R2: removal of the sole bookmark line does not error"
assert_no_error "R2: no spurious removal ERROR"
assert_line_absent "R2: per-account bookmark removed" "${per_account}"

## --- M: kvm, legacy bare bookmark present -> migrated away, per-account added ---
run_bookmark kvm "${legacy}
"
assert_rc0 "M: migration run on kvm"
assert_line_absent "M: stale bare /mnt/shared bookmark removed" "${legacy}"
assert_line_present "M: per-account bookmark present after migration" "${per_account}"

## --- K: kvm, only the per-account bookmark present -> the legacy exact-match
##        migration must NOT strip it (prefix-collision guard). ---
run_bookmark kvm "${per_account}
"
assert_rc0 "K: idempotent re-run on kvm"
assert_line_present "K: per-account bookmark survives the legacy migration" "${per_account}"

## --- V: VirtualBox -> the bare bookmark replaces a per-account one ---
run_bookmark oracle "${per_account}
${other_dir}
"
assert_rc0 "V: run on VirtualBox"
assert_line_present "V: root bookmark present" "${legacy}"
assert_line_absent "V: per-account bookmark removed" "${per_account}"
assert_line_present "V: bookmark of a similar name kept" "${other_dir}"

## --- U: kvm without a mounted share -> the bare bookmark stays ---
run_bookmark kvm "${legacy}
" 1
assert_rc0 "U: run on kvm without a share"
assert_line_present "U: root bookmark kept" "${legacy}"
assert_line_absent "U: no per-account bookmark" "${per_account}"

## --- Q: QEMU without KVM mounts the same share ---
run_bookmark qemu ''
assert_rc0 "Q: run on qemu"
assert_line_present "Q: per-account bookmark added" "${per_account}"

## --- N: the share is mounted, but has no directory of this account ---
rmdir -- "${shared_dir}/${account}"
run_bookmark kvm "${per_account}
"
assert_rc0 "N: run without an account directory"
assert_line_absent "N: no bookmark to a missing directory" "${per_account}"
assert_line_absent "N: no bookmark to the unlistable root" "${legacy}"

true >"${shared_dir}/${account}"
run_bookmark kvm ''
assert_rc0 "N: run with a regular file"
assert_line_absent "N: no bookmark to a regular file" "${per_account}"
assert_line_absent "N: no root bookmark beside a regular file" "${legacy}"

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail, 0 skip"
if [ "${fail_count}" -ne 0 ]; then
   printf '%s\n' "--- last run output ---" "${out}" "FAILED"
   exit 1
fi
printf '%s\n' "OK"
