#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the vm-config-dist-tests siblings.

## vm-config-dist's mount-shared, kvm branch: after the mount it gives EACH guest
## account its own isolated per-account subdir /mnt/shared/<account> (chown to that
## account, chmod 0700) so the accounts cannot read each other and no shared group
## is needed. A FAILED chown/chmod there must be reported LOUDLY -- a silently
## swallowed failure leaves that account's subdir unowned, so the account cannot
## reach its share, a regression invisible in the journal. (On virtiofs under
## qemu:///session the chown of a non-"user" account's subdir legitimately fails;
## that failure MUST surface as a warning, not vanish.)
##
## This guard RUNS the real mount-shared kvm branch under stubs and asserts on the
## ACTUAL behavior -- the warnings bash emits when a per-account chown/chmod fails --
## NOT a text grep of the source (a grep cannot tell a comment from a live command
## and green-lights an insecure refactor; the vbox sibling test documents the same
## reasoning). The mount stub fails virtiofs and succeeds 9p, so the mounted-transport
## branch runs; the chown/chmod stubs fail ONLY a per-account subdir call
## (/mnt/shared/<account>) when toggled, never the bare-mountpoint setup
## (/mnt/shared root:root 0755), so each failure is isolated.
##
## CANARY: reverting the per-account chown/chmod to a silent `|| true` (no warning)
## FAILS scenarios B/C/D below. Leaving the per-account mkdir UNGUARDED (errexit
## aborts the whole service on the first account's failure) FAILS scenario E.
## Dropping the per-account fixup entirely (no /mnt/shared/<account> chown) FAILS
## the "per-account branch ran" assertion.
##
## Runs headless as a normal user: `id -u` and every privileged command are
## stubbed, so nothing touches the real /mnt/shared.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v VM_CONFIG_DIST_REPO ] || VM_CONFIG_DIST_REPO=""

rel="usr/libexec/vm-config-dist/mount-shared"
if [ -n "${VM_CONFIG_DIST_REPO}" ]; then
   subject="${VM_CONFIG_DIST_REPO}/${rel}"
else
   subject="/${rel}"
fi

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: mount-shared not found at '${subject}'" >&2
   printf '%s\n' "set VM_CONFIG_DIST_REPO to a checkout, or install the package" >&2
   exit 1
fi

## mount-shared sources this at a hardcoded absolute path; a hard dependency of the
## vm-config-dist runtime, so its absence is an ENVIRONMENT bug, not a skip.
as_root_lib="/usr/libexec/helper-scripts/as_root.sh"
if [ ! -r "${as_root_lib}" ]; then
   printf '%s\n' "FATAL: ${as_root_lib} not found (helper-scripts dependency)" >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/mount-shared-perm-warn-test.XXXXXX")"
test_cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap test_cleanup_handler EXIT

stub_dir="${work_dir}/bin"
mkdir --parents -- "${stub_dir}"
chown_calls="${work_dir}/chown.calls"

## SC2016: stub bodies are LITERAL shell written to files; $ must not expand here.
## The record file + fail toggles reach the stubs via the environment, never
## interpolated into the body.
# shellcheck disable=SC2016
create_stubs() {
   ## `id -u` reads 0 so mount-shared's as_root() does not re-exec; else real id.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'if [ "${1:-}" = "-u" ]; then printf "%s\n" 0; exit 0; fi'
      printf '%s\n' 'exec /usr/bin/id "$@"'
   } >"${stub_dir}/id"

   ## Every account exists (is-user succeeds) so the per-account loop processes it;
   ## groups report present (kvm branch needs no group, but keep it generic).
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'case "${2:-}" in'
      printf '%s\n' '   is-group) exit 0 ;;'
      printf '%s\n' '   is-user) exit 0 ;;'
      printf '%s\n' '   get-entry) printf "%s\n" 990; exit 0 ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/accountctl"

   ## Not mounted -> the setup + mount path runs.
   printf '%s\n' '#!/bin/bash' 'exit 1' >"${stub_dir}/mountpoint"

   ## virtiofs mount fails, 9p mount succeeds -> the mounted-transport branch runs.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'args="$*"'
      printf '%s\n' 'case "${args}" in'
      printf '%s\n' '   *"-t virtiofs"*) printf "%s\n" "mount: virtiofs unsupported (stub)" >&2; exit 1 ;;'
      printf '%s\n' '   *"-t 9p"*) exit 0 ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/mount"

   ## Record every chown; fail ONLY a per-account subdir call (/mnt/shared/<account>)
   ## when toggled, so the bare-mountpoint setup chown (/mnt/shared root:root) always
   ## succeeds.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'printf "%s\n" "$*" >> "${CHOWN_CALLS}"'
      printf '%s\n' 'case "$*" in'
      printf '%s\n' '   */mnt/shared/*) if [ "${STUB_CHOWN_FAIL:-0}" = 1 ]; then printf "%s\n" "chown: stub Operation not permitted" >&2; exit 1; fi ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/chown"

   ## Fail ONLY a per-account subdir chmod (/mnt/shared/<account>) when toggled; the
   ## bare-mountpoint setup chmod (/mnt/shared) succeeds.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'case "$*" in'
      printf '%s\n' '   */mnt/shared/*) if [ "${STUB_CHMOD_FAIL:-0}" = 1 ]; then printf "%s\n" "chmod: stub Operation not permitted" >&2; exit 1; fi ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/chmod"

   ## Fail ONLY a per-account subdir mkdir (/mnt/shared/<account>) when toggled; the
   ## bare-mountpoint setup mkdir (/mnt/shared) succeeds. A failed per-account mkdir
   ## must WARN and continue to the next account, never abort the service.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'case "$*" in'
      printf '%s\n' '   */mnt/shared/*) if [ "${STUB_MKDIR_FAIL:-0}" = 1 ]; then printf "%s\n" "mkdir: stub cannot create directory" >&2; exit 1; fi ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/mkdir"

   ## Privileged no-op: never touch the real filesystem.
   printf '%s\n' '#!/bin/bash' 'exit 0' >"${stub_dir}/cp"

   chmod +x "${stub_dir}"/*
}

create_stubs

pass_count=0
fail_count=0

assert_contains() {
   local desc="$1" haystack="$2" needle="$3"
   if grep --quiet --fixed-strings -- "${needle}" <<< "${haystack}"; then
      printf '%s\n' "PASS: ${desc}"
      pass_count=$(( pass_count + 1 ))
   else
      printf '%s\n' "FAIL: ${desc}"
      fail_count=$(( fail_count + 1 ))
   fi
}

refute_contains() {
   local desc="$1" haystack="$2" needle="$3"
   if grep --quiet --fixed-strings -- "${needle}" <<< "${haystack}"; then
      printf '%s\n' "FAIL: ${desc}"
      fail_count=$(( fail_count + 1 ))
   else
      printf '%s\n' "PASS: ${desc}"
      pass_count=$(( pass_count + 1 ))
   fi
}

own_warn='WARNING: could not set ownership on /mnt/shared/'
mode_warn='WARNING: could not set mode 0700 on /mnt/shared/'

## Run the REAL kvm branch with the given per-account-fixup-failure toggles; echo
## its combined output. A fresh chown record per run.
run_case() {
   local chown_fail="$1" chmod_fail="$2" mkdir_fail="${3:-0}"
   printf '%s' '' >"${chown_calls}"
   STUB_CHOWN_FAIL="${chown_fail}" STUB_CHMOD_FAIL="${chmod_fail}" \
      STUB_MKDIR_FAIL="${mkdir_fail}" \
      CHOWN_CALLS="${chown_calls}" PATH="${stub_dir}:${PATH}" \
      bash "${subject}" kvm 2>&1 || true
}

## --- A: both succeed -> per-account fixup ran, NO warnings ---
out_a="$(run_case 0 0)"
assert_contains "per-account branch ran (chown of /mnt/shared/user attempted)" \
   "$(cat -- "${chown_calls}")" "/mnt/shared/user"
refute_contains "A: no ownership warning when chown succeeds" "${out_a}" "${own_warn}"
refute_contains "A: no mode warning when chmod succeeds" "${out_a}" "${mode_warn}"

## --- B: chown fails -> ownership warning, no mode warning ---
out_b="$(run_case 1 0)"
assert_contains "B: ownership warning on failed per-account chown" "${out_b}" "${own_warn}"
refute_contains "B: no mode warning when only chown fails" "${out_b}" "${mode_warn}"

## --- C: chmod fails -> mode warning, no ownership warning ---
out_c="$(run_case 0 1)"
refute_contains "C: no ownership warning when only chmod fails" "${out_c}" "${own_warn}"
assert_contains "C: mode warning on failed per-account chmod" "${out_c}" "${mode_warn}"

## --- D: both fail -> both warnings ---
out_d="$(run_case 1 1)"
assert_contains "D: ownership warning when both fail" "${out_d}" "${own_warn}"
assert_contains "D: mode warning when both fail" "${out_d}" "${mode_warn}"

## --- E: per-account mkdir fails -> a warning for EACH account AND the loop
##        CONTINUES, rather than errexit aborting the service on the first account.
##        CANARY: an UNGUARDED mkdir aborts the script on the first account under
##        errexit, so NEITHER per-account warning is emitted.
out_e="$(run_case 0 0 1)"
assert_contains "E: mkdir warning for 'user' on failed per-account mkdir" \
   "${out_e}" "could not create /mnt/shared/user"
assert_contains "E: mkdir warning for 'sysmaint' (loop continued past the first failure)" \
   "${out_e}" "could not create /mnt/shared/sysmaint"

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail, 0 skip"
if [ "${fail_count}" -ne 0 ]; then
   printf '%s\n' "--- last run (D) output ---"
   printf '%s\n' "${out_d}"
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
