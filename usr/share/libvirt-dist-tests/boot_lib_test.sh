#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Fast-path unit test for dist-ai-tests-common/boot-lib.bash: the PURE helpers the
## heavy boot lanes (boot_shared_mount_test.sh, transfer_matrix_test.sh) rely on --
## transport device-arg assembly, sha256, payload-distinctness, and the
## observer-complete sentinel decision. No VM, no root, runs in milliseconds, so a
## one-line change to the boot-lib logic is seen WITHOUT a multi-minute boot. Each
## assertion carries a CANARY (the inverse input must fail) so the test cannot pass
## by being insensitive.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Resolve the subject (checkout sibling, else installed). A missing boot-lib.bash
## is a packaging bug in this own-component run, not an optional target -> FATAL.
boot_lib="$(dirname -- "$(readlink --canonicalize -- "$0")")/../dist-ai-tests-common/boot-lib.bash"
if [ ! -r "${boot_lib}" ]; then
  boot_lib='/usr/share/dist-ai-tests-common/boot-lib.bash'
fi
if [ ! -r "${boot_lib}" ]; then
  printf '%s\n' "FATAL: boot-lib.bash not found (looked beside the test and in /usr/share)" >&2
  exit 1
fi
# shellcheck source=../dist-ai-tests-common/boot-lib.bash
source "${boot_lib}"

test_failures=0
pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}

sha_dir=''
cleanup() {
  [ -z "${sha_dir}" ] || safe-rm --recursive --force -- "${sha_dir}"
}
trap cleanup EXIT

## --- bl_qemu_transport_args: 9p -----------------------------------------------
nine_p="$(bl_qemu_transport_args 9p /run/share-probe 0640 0750)"
if grep --quiet --fixed-strings 'security_model=mapped' <<< "${nine_p}" \
  && grep --quiet --fixed-strings 'mount_tag=shared' <<< "${nine_p}" \
  && grep --quiet --fixed-strings 'virtio-9p-pci,fsdev=fsdev0' <<< "${nine_p}" \
  && grep --quiet --fixed-strings 'path=/run/share-probe' <<< "${nine_p}" \
  && grep --quiet --fixed-strings 'fmode=0640' <<< "${nine_p}" \
  && grep --quiet --fixed-strings 'dmode=0750' <<< "${nine_p}"; then
  pass "9p transport args carry mapped security_model, mount_tag=shared, fmode/dmode, virtio-9p-pci"
else
  fail "9p transport args missing an expected token: ${nine_p//$'\n'/ }"
fi
## CANARY: 9p must NOT emit virtiofs-only tokens (proves the arms are distinct).
if grep --quiet --fixed-strings 'vhost-user-fs' <<< "${nine_p}" \
  || grep --quiet --fixed-strings 'memory-backend-memfd' <<< "${nine_p}"; then
  fail "canary: 9p transport args leaked a virtiofs token"
else
  pass "canary: 9p transport args carry no virtiofs token"
fi

## --- bl_qemu_transport_args: virtiofs -----------------------------------------
vfs="$(bl_qemu_transport_args virtiofs /run/vfs.sock 1536)"
if grep --quiet --fixed-strings 'vhost-user-fs-pci,chardev=virtiofs0,tag=shared' <<< "${vfs}" \
  && grep --quiet --fixed-strings 'socket,id=virtiofs0,path=/run/vfs.sock' <<< "${vfs}" \
  && grep --quiet --fixed-strings 'memory-backend-memfd,id=virtiofsmem,size=1536M,share=on' <<< "${vfs}" \
  && grep --quiet --fixed-strings 'node,memdev=virtiofsmem' <<< "${vfs}"; then
  pass "virtiofs transport args carry vhost-user-fs device, memfd shared backend, and numa node"
else
  fail "virtiofs transport args missing an expected token: ${vfs//$'\n'/ }"
fi
## CANARY: the memfd backend MUST be share=on (a private memfd silently gives the
## guest an empty share -- vhost-user-fs cannot map it).
if grep --quiet --fixed-strings 'share=on' <<< "${vfs}"; then
  pass "canary: virtiofs memfd backend is share=on"
else
  fail "canary: virtiofs memfd backend is not share=on (guest would see an empty share)"
fi

## --- bl_qemu_transport_args: unknown transport --------------------------------
if bl_qemu_transport_args bogus x y >/dev/null 2>&1; then
  fail "bl_qemu_transport_args accepted an unknown transport (should return non-zero)"
else
  pass "bl_qemu_transport_args rejects an unknown transport"
fi

## --- bl_sha256 ----------------------------------------------------------------
sha_dir="$(mktemp --directory)"
printf '%s' 'alpha-payload' > "${sha_dir}/a"
printf '%s' 'beta-payload' > "${sha_dir}/b"
sha_a="$(bl_sha256 "${sha_dir}/a")"
sha_a_ref="$(sha256sum -- "${sha_dir}/a" | cut -d' ' -f1)"
sha_b="$(bl_sha256 "${sha_dir}/b")"
if [ "${sha_a}" = "${sha_a_ref}" ] && [ -n "${sha_a}" ]; then
  pass "bl_sha256 matches sha256sum for a known file"
else
  fail "bl_sha256='${sha_a}' != sha256sum='${sha_a_ref}'"
fi
## CANARY: distinct content must yield distinct digests.
if [ "${sha_a}" != "${sha_b}" ]; then
  pass "canary: bl_sha256 distinguishes different content"
else
  fail "canary: bl_sha256 gave the same digest for different content"
fi

## --- bl_all_distinct ----------------------------------------------------------
if bl_all_distinct aaa bbb ccc; then
  pass "bl_all_distinct accepts an all-distinct set"
else
  fail "bl_all_distinct rejected an all-distinct set"
fi
## CANARY: a duplicate anywhere must be caught.
if bl_all_distinct aaa bbb aaa; then
  fail "canary: bl_all_distinct missed a duplicate (a payload-reuse bug would pass)"
else
  pass "canary: bl_all_distinct catches a duplicate"
fi

## --- bl_sentinel_present ------------------------------------------------------
sent="${sha_dir}/result.txt"
{
  printf '%s\n' 'CELL-9p-user-h2g: ok'
  printf '%s\n' 'OBSERVER-COMPLETE'
} > "${sent}"
if bl_sentinel_present "${sent}" 'OBSERVER-COMPLETE'; then
  pass "bl_sentinel_present finds the sentinel on its own line"
else
  fail "bl_sentinel_present did not find a present sentinel"
fi
## CANARY 1: absent sentinel must return non-zero (the hard-FAIL path).
printf '%s\n' 'CELL-9p-user-h2g: ok' > "${sent}"
if bl_sentinel_present "${sent}" 'OBSERVER-COMPLETE'; then
  fail "canary: bl_sentinel_present reported a missing sentinel as present (false green)"
else
  pass "canary: bl_sentinel_present rejects a missing sentinel"
fi
## CANARY 2: the token only as a SUBSTRING of a longer line must NOT match (a
## truncated observer that printed 'OBSERVER-COMPLETE-PENDING' is not complete).
printf '%s\n' 'OBSERVER-COMPLETE-PENDING' > "${sent}"
if bl_sentinel_present "${sent}" 'OBSERVER-COMPLETE'; then
  fail "canary: bl_sentinel_present matched a substring (line-regexp not enforced)"
else
  pass "canary: bl_sentinel_present requires a whole-line match"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
  exit 1
fi
printf '%s\n' "OK: boot-lib pure helpers (${pass_count} assertions)."
