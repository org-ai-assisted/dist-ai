#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the vm-config-dist-tests siblings.

## vm-config-dist's mount-shared, kvm branch, 9p (accessmode=mapped) transport:
## after the mount it re-applies the kvmsf group + 3770 to the mounted root so both
## "user" and "sysmaint" reach the share. A FAILED chown/chmod there must be
## reported LOUDLY -- a silently swallowed failure leaves the share mounted but with
## group access NOT applied, so kvmsf members (incl. sysmaint) cannot enter, a
## regression invisible in the journal. (The pre-fix code was `chown ... || true` /
## `chmod ... || true`, which hid exactly this.)
##
## This guard RUNS the real mount-shared kvm branch under stubs and asserts on the
## ACTUAL behavior -- the warnings bash emits when the fixup chown/chmod fail -- NOT
## a text grep of the source (a grep cannot tell a comment from a live command and
## green-lights an insecure refactor; the vbox sibling test documents the same
## reasoning). The mount stub fails virtiofs and succeeds 9p, forcing the 9p branch;
## the chown/chmod stubs fail ONLY the fixup call (root:kvmsf / 3770), never the
## bare-mountpoint setup (root:root / 0755), so each failure is isolated.
##
## CANARY: reverting the fixup to a silent `|| true` (no warning) FAILS scenarios
## B/C/D below. Dropping the fixup entirely (no root:kvmsf chown) FAILS the "9p
## branch ran" assertion.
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

[ -v TMP ] || TMP=/tmp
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

work_dir="$(mktemp --directory -- "${TMP}/mount-shared-9p-warn-test.XXXXXX")"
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

   ## Group exists (skip addgroup); users not members (skip adduser).
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'case "${2:-}" in'
      printf '%s\n' '   is-group) exit 0 ;;'
      printf '%s\n' '   is-user) exit 1 ;;'
      printf '%s\n' '   get-entry) printf "%s\n" 990; exit 0 ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/accountctl"

   ## Not mounted -> the setup + mount path runs.
   printf '%s\n' '#!/bin/bash' 'exit 1' >"${stub_dir}/mountpoint"

   ## virtiofs mount fails, 9p mount succeeds -> forces the 9p branch + its fixup.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'args="$*"'
      printf '%s\n' 'case "${args}" in'
      printf '%s\n' '   *"-t virtiofs"*) printf "%s\n" "mount: virtiofs unsupported (stub)" >&2; exit 1 ;;'
      printf '%s\n' '   *"-t 9p"*) exit 0 ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/mount"

   ## Record every chown; fail ONLY the fixup call (root:kvmsf) when toggled, so the
   ## bare-mountpoint setup chown (root:root) always succeeds.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'printf "%s\n" "$*" >> "${CHOWN_CALLS}"'
      printf '%s\n' 'case "$*" in'
      printf '%s\n' '   *kvmsf*) if [ "${STUB_CHOWN_FAIL:-0}" = 1 ]; then printf "%s\n" "chown: stub Operation not permitted" >&2; exit 1; fi ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/chown"

   ## Fail ONLY the fixup chmod (3770) when toggled; the setup chmod (0755) succeeds.
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'case "$*" in'
      printf '%s\n' '   *3770*) if [ "${STUB_CHMOD_FAIL:-0}" = 1 ]; then printf "%s\n" "chmod: stub Operation not permitted" >&2; exit 1; fi ;;'
      printf '%s\n' 'esac'
      printf '%s\n' 'exit 0'
   } >"${stub_dir}/chmod"

   ## Privileged no-ops: never touch the real filesystem.
   printf '%s\n' '#!/bin/bash' 'exit 0' >"${stub_dir}/cp"
   printf '%s\n' '#!/bin/bash' 'exit 0' >"${stub_dir}/mkdir"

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

group_warn='WARNING: could not set group ownership on /mnt/shared'
mode_warn='WARNING: could not set mode 3770 on /mnt/shared'

## Run the REAL kvm branch with the given fixup-failure toggles; echo its combined
## output. A fresh chown record per run.
run_case() {
   local chown_fail="$1" chmod_fail="$2"
   printf '%s' '' >"${chown_calls}"
   STUB_CHOWN_FAIL="${chown_fail}" STUB_CHMOD_FAIL="${chmod_fail}" \
      CHOWN_CALLS="${chown_calls}" PATH="${stub_dir}:${PATH}" \
      bash "${subject}" kvm 2>&1 || true
}

## --- A: both succeed -> 9p fixup ran, NO warnings ---
out_a="$(run_case 0 0)"
assert_contains "9p branch ran (fixup chown root:kvmsf attempted)" \
   "$(cat -- "${chown_calls}")" "root:kvmsf"
refute_contains "A: no group-ownership warning when chown succeeds" "${out_a}" "${group_warn}"
refute_contains "A: no mode-3770 warning when chmod succeeds" "${out_a}" "${mode_warn}"

## --- B: chown fails -> group-ownership warning, no mode warning ---
out_b="$(run_case 1 0)"
assert_contains "B: group-ownership warning on failed fixup chown" "${out_b}" "${group_warn}"
refute_contains "B: no mode warning when only chown fails" "${out_b}" "${mode_warn}"

## --- C: chmod fails -> mode-3770 warning, no group warning ---
out_c="$(run_case 0 1)"
refute_contains "C: no group warning when only chmod fails" "${out_c}" "${group_warn}"
assert_contains "C: mode-3770 warning on failed fixup chmod" "${out_c}" "${mode_warn}"

## --- D: both fail -> both warnings ---
out_d="$(run_case 1 1)"
assert_contains "D: group-ownership warning when both fail" "${out_d}" "${group_warn}"
assert_contains "D: mode-3770 warning when both fail" "${out_d}" "${mode_warn}"

printf '%s\n' "" "${pass_count} pass, ${fail_count} fail, 0 skip"
if [ "${fail_count}" -ne 0 ]; then
   printf '%s\n' "--- last run (D) output ---"
   printf '%s\n' "${out_d}"
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
