#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## grub-boot-select.bsh unit tests (no VM, no privleap, no network):
##   * select_installed_sysmaint_offline hands the request (disk + mode + REQUIRED format, plus
##     an OPTIONAL passphrase) to the vbox-grub-set-next-boot-mode privleap action, then cleans
##     up. Stubs leaprun (capturing the request it would act on) and asserts the request is
##     correct and the request files are removed afterwards -- for an encrypted install
##     (passphrase) and an unencrypted image (no passphrase). The disk format is REQUIRED
##     (image-mount's --format is mandatory). installed_disk_path + disk_format_for live in
##     vbox-vm-lib.bsh now and are tested in vbox_vm_lib_test.sh.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
share_dir="${script_dir}/../dm-smbios-reader-boot-tests"
[ -r "${share_dir}/grub-boot-select.bsh" ] \
   || { printf '%s\n' "FATAL: not found: ${share_dir}/grub-boot-select.bsh" >&2; exit 1; }

tmp="$(mktemp --directory)"

## getent is stubbed below to emit ${fake_home} (== ${tmp}/home) as passwd field 6, which
## grub-boot-select.bsh resolves with `cut -d: -f6` -- a real passwd home is colon- AND newline-free
## by format. ${tmp} comes from TMPDIR, so fail CLOSED unless it is a plain path (only
## [A-Za-z0-9._/-]): a ':' or newline would truncate the record and resolve req_dir to a dir OUTSIDE
## the temp tree, which the test would then create + safe-rm files in. The function stubs already
## removed the PATH-split and heredoc-quote surfaces; this allowlist closes the remaining passwd-record
## surface, fail-closed on every unsafe byte at once. A normal TMPDIR never yields one.
case "${tmp}" in
   *[!A-Za-z0-9._/-]*)
      printf '%s\n' "FATAL: mktemp path unsafe for the getent passwd stub (byte outside [A-Za-z0-9._/-]): ${tmp}" >&2
      safe-rm --recursive --force -- "${tmp}" 2>/dev/null || true
      exit 1
      ;;
esac

## Isolate the request slot from the caller's REAL ~/.cache: the stub getent/leaprun functions below
## point the fragment at this throwaway home, so the test never reads, writes, or deletes anything
## under the real user cache, nor runs the real privleap action.
fake_home="${tmp}/home"
install -d -m 0700 -- "${fake_home}/.cache"
req="${fake_home}/.cache/vbox-grub-set-next-boot-mode"
capture="${tmp}/captured"

# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() {
   ## Capture rc + tolerate a cleanup failure + restore rc: a non-zero safe-rm as the trap's LAST
   ## command would clobber a passing run under errexit (never a safe-rm||rm fallback).
   local rc=$?
   safe-rm --recursive --force -- "${tmp}" || true
   return "${rc}"
}
trap cleanup EXIT

## Caller globals the fragment consumes, plus a die that exits (mirrors the real caller).
FAIL_RC=5
die() { printf '%s\n' "${2:-}" >&2; exit "$1"; }

# shellcheck source=../dm-smbios-reader-boot-tests/grub-boot-select.bsh
source "${share_dir}/grub-boot-select.bsh"

## Stub getent + leaprun as FUNCTIONS (shadow the externals in-process; inherited by the ( ) subshell
## cases too). getent answers 'passwd <uid>' with field 6 = our throwaway home; leaprun captures the
## request the privleap action WOULD read (incl. whether the optional passphrase is present).
getent() { printf '%s\n' "testuser:x:${2:-0}:${2:-0}:Test:${fake_home}:/bin/bash"; }
leaprun() {
   local pp fmt ab
   if [ -f "${req}/passphrase" ]; then pp="$(cat -- "${req}/passphrase")"; else pp='<absent>'; fi
   if [ -f "${req}/format" ]; then fmt="$(cat -- "${req}/format")"; else fmt='<absent>'; fi
   if [ -f "${req}/allowed_backing" ]; then ab="$(cat -- "${req}/allowed_backing")"; else ab='<absent>'; fi
   printf '%s\n' \
      "action=$1" \
      "disk=$(cat -- "${req}/disk" 2>/dev/null)" \
      "mode=$(cat -- "${req}/mode" 2>/dev/null)" \
      "passphrase=${pp}" \
      "format=${fmt}" \
      "allowed_backing=${ab}" \
      > "${capture}"
}

failures=0
check() {
   if [ "$2" = 'true' ]; then printf '%s\n' "ok: $1"; else printf '%s\n' "FAIL: $1" >&2; failures=$((failures + 1)); fi
}
field() { sed -n "s/^$1=//p" "${capture}"; }

## 1. Encrypted install: disk + passphrase file + vdi format.
pass_file="${tmp}/pass"
printf '%s' 'hunter2' > "${pass_file}"
chmod 0600 -- "${pass_file}"
select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/x/x.vdi' "${pass_file}" vdi
check "delegates to the vbox-grub-set-next-boot-mode action" "$([ "$(field action)" = 'vbox-grub-set-next-boot-mode' ] && printf '%s' true || printf '%s' false)"
check "request disk is the caller's disk path" "$([ "$(field disk)" = '/home/eph/VirtualBox VMs/x/x.vdi' ] && printf '%s' true || printf '%s' false)"
check "request mode is persistent-sysmaint" "$([ "$(field mode)" = 'persistent-sysmaint' ] && printf '%s' true || printf '%s' false)"
check "request passphrase copied from the passphrase file" "$([ "$(field passphrase)" = 'hunter2' ] && printf '%s' true || printf '%s' false)"
check "format vdi written to the request (required)" "$([ "$(field format)" = 'vdi' ] && printf '%s' true || printf '%s' false)"
check "request files removed afterwards (no leftover disk)" "$([ ! -e "${req}/disk" ] && printf '%s' true || printf '%s' false)"
check "request files removed afterwards (no leftover passphrase)" "$([ ! -e "${req}/passphrase" ] && printf '%s' true || printf '%s' false)"
check "request files removed afterwards (no leftover format)" "$([ ! -e "${req}/format" ] && printf '%s' true || printf '%s' false)"

## 2. Unencrypted image (no passphrase), explicit vmdk format (a Whonix OVA disk).
select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk
check "no passphrase -> passphrase file absent in the request" "$([ "$(field passphrase)" = '<absent>' ] && printf '%s' true || printf '%s' false)"
check "format vmdk written to the request" "$([ "$(field format)" = 'vmdk' ] && printf '%s' true || printf '%s' false)"
check "disk is the unencrypted .vmdk path" "$([ "$(field disk)" = '/home/eph/VirtualBox VMs/ws/ws.vmdk' ] && printf '%s' true || printf '%s' false)"

## 2b. The generic select_installed_mode_offline writes the GIVEN mode (the USER-reset path
## that stops a stale SYSMAINT one-shot leaking into a USER boot on an encrypted disk).
select_installed_mode_offline user '/home/eph/VirtualBox VMs/x/x.vdi' "${pass_file}" vdi
check "generic selector writes the requested mode (user)" "$([ "$(field mode)" = 'user' ] && printf '%s' true || printf '%s' false)"

## 2c. A missing format is REFUSED (format is required; no vdi default any more).
rc=0
( select_installed_mode_offline user '/home/eph/VirtualBox VMs/x/x.vdi' "${pass_file}" ) >/dev/null 2>&1 || rc=$?
check "missing format refused (rc!=0, got ${rc})" "$([ "${rc}" != '0' ] && printf '%s' true || printf '%s' false)"

## 3. A stale passphrase from a prior request must NOT leak into a later one: plant a
## passphrase, then run WITHOUT one -> it must be cleared (passphrase absent).
printf '%s' 'stale' > "${req}/passphrase"
select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk
check "stale passphrase cleared before a no-passphrase request" "$([ "$(field passphrase)" = '<absent>' ] && printf '%s' true || printf '%s' false)"
## No allowed_backing arg (the vbox lane) -> the request file is absent, as before.
check "no allowed_backing arg -> request file absent" "$([ "$(field allowed_backing)" = '<absent>' ] && printf '%s' true || printf '%s' false)"

## 4. The OPTIONAL 5th arg (allowed_backing, the dm-whonix-pair KVM overlay reset) is staged
## into the request for the privleap action to uid-check, and cleared afterwards.
select_installed_sysmaint_offline '/pool/overlay.qcow2' '' qcow2 '/pool/Whonix-Gateway.qcow2'
check "allowed_backing staged into the request" "$([ "$(field allowed_backing)" = '/pool/Whonix-Gateway.qcow2' ] && printf '%s' true || printf '%s' false)"
check "allowed_backing request file removed afterwards" "$([ ! -e "${req}/allowed_backing" ] && printf '%s' true || printf '%s' false)"
## A stale allowed_backing must NOT leak into a later request that omits it.
printf '%s' '/pool/stale.qcow2' > "${req}/allowed_backing"
select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk
check "stale allowed_backing cleared before a request without one" "$([ "$(field allowed_backing)" = '<absent>' ] && printf '%s' true || printf '%s' false)"

## 4b. A req_dir left at a TIGHTER mode (0500) must not defeat the stale-request cleanup: mkdir
## --parents does not re-chmod an existing dir, so without the forced chmod the 0600 request files
## cannot be unlinked and a stale allowed_backing would leak (its PRESENCE admits a backed overlay).
## Plant one under a 0500 req_dir, then run WITHOUT a backing arg; it must be cleared. Canary-RED on
## code that does not force the dir writable (old code: the stale backing survives, or the write
## aborts under the unwritable dir), GREEN once the dir is chmod'd 0700 up front.
## ONLY meaningful as non-root: root bypasses directory write permission, so a 0500 req_dir is
## writable to it and the missing-chmod case would pass vacuously (it could not FAIL). Run the
## regression only when it can actually discriminate; announce the non-run under root (not silent).
if [ "$(id -u)" -ne 0 ]; then
   printf '%s' '/pool/stale-locked.qcow2' > "${req}/allowed_backing"
   chmod 0500 -- "${req}"
   rc=0
   ## Subshell so the old code's postcondition die (exit) is caught as a non-zero rc, not a test abort.
   ( select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk ) >/dev/null 2>&1 || rc=$?
   chmod 0700 -- "${req}"
   check "0500 req_dir forced writable: request succeeds and the stale allowed_backing is cleared" \
      "$([ "${rc}" = '0' ] && [ "$(field allowed_backing)" = '<absent>' ] && printf '%s' true || printf '%s' false)"
else
   printf '%s\n' "note: 4b 0500-req_dir regression not run as root (root bypasses directory write permission, so it cannot discriminate)"
fi

## 4c. A SYMLINK req_dir is REFUSED before install -d can follow it: install -d would chmod the link
## TARGET to 0700 and the cleanup would then unlink the target's files, so a stale/planted symlink
## could redirect the whole request. Point the slot at a victim dir; the request must die and leave
## the target untouched. Canary-RED on code that follows the symlink (install -d without the -L guard).
safe-rm --recursive --force -- "${req}" 2>/dev/null || true
victim="${tmp}/victim"
mkdir -p -- "${victim}"
printf '%s' 'SECRET' > "${victim}/passphrase"
chmod 0555 -- "${victim}"
ln -s "${victim}" "${req}"
rc=0
( select_installed_sysmaint_offline '/home/eph/x.vmdk' '' vmdk ) >/dev/null 2>&1 || rc=$?
chmod 0755 -- "${victim}"
safe-rm --force -- "${req}" 2>/dev/null || true
check "symlink req_dir refused (non-zero rc)" \
   "$([ "${rc}" != '0' ] && printf '%s' true || printf '%s' false)"
check "symlink target left untouched (victim passphrase intact)" \
   "$([ -f "${victim}/passphrase" ] && printf '%s' true || printf '%s' false)"

## 5. The getent-stub passwd-record guard must fail CLOSED on a ':' in TMPDIR. getent emits
## ${fake_home} as passwd field 6, which grub-boot-select.bsh resolves with `cut -d: -f6`, so a colon
## in the temp path truncates req_dir to a dir OUTSIDE the temp tree -- which a guardless run then
## creates + deletes request files in. Re-invoke this suite under a colon TMPDIR (recursion-gated via
## GUARD_CANARY_CHILD) and assert it exits 1 at the guard with a planted EXTERNAL file intact.
## Canary-RED without the allowlist guard (the external disk file is clobbered; no exit 1 there).
if [ -z "${GUARD_CANARY_CHILD:-}" ]; then
   canary_base="$(mktemp --directory)"
   ## Everything stays INSIDE ${canary_base} (private, 0700) -- never a sibling outside it, which a
   ## concurrent process could pre-create as a symlink for install -d to follow. The child's colon
   ## TMPDIR is ${canary_base}/d:x; cut -d: -f6 truncates the stub home to ${canary_base}/d (colon-free
   ## prefix), so a guardless child would create + safe-rm request files under ${canary_base}/d/.cache
   ## -- plant a victim disk there. Both dirs are children of the private base.
   install -d -m 0700 -- "${canary_base}/d/.cache/vbox-grub-set-next-boot-mode" "${canary_base}/d:x"
   printf '%s' 'KEEP' > "${canary_base}/d/.cache/vbox-grub-set-next-boot-mode/disk"
   crc=0
   GUARD_CANARY_CHILD=1 TMPDIR="${canary_base}/d:x" bash "${BASH_SOURCE[0]}" >/dev/null 2>&1 || crc=$?
   check "colon-TMPDIR fails closed at the passwd-stub guard (exit 1, got ${crc})" \
      "$([ "${crc}" = '1' ] && printf '%s' true || printf '%s' false)"
   check "colon-TMPDIR leaves the truncated-home file intact" \
      "$([ -f "${canary_base}/d/.cache/vbox-grub-set-next-boot-mode/disk" ] && printf '%s' true || printf '%s' false)"
   safe-rm --recursive --force -- "${canary_base}" 2>/dev/null || true
fi

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "${failures} grub-boot-select.bsh assertion(s) failed" >&2
   exit 1
fi
printf '%s\n' 'all grub-boot-select.bsh assertions passed'
