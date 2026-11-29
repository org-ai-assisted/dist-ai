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

## Fail CLOSED unless ${tmp} is a plain path (only [A-Za-z0-9._/-]). ANY other byte means mktemp/TMPDIR
## is pathological and the stub isolation below cannot be trusted: a ':' splits ${tmp} out of PATH (the
## REAL getent/leaprun then run, touching the real ~/.cache and the real privleap action), a quote
## breaks out of the single-quoted ${fake_home} in the getent heredoc, and a NEWLINE splits the fake
## passwd record so cut resolves a DIFFERENT home (an attacker-planted dir). A normal TMPDIR never
## yields any of these; an allowlist refuses them all at once rather than chase one byte at a time.
case "${tmp}" in
   *[!A-Za-z0-9._/-]*)
      printf '%s\n' "FATAL: mktemp path unsafe for stub isolation (byte outside [A-Za-z0-9._/-]): ${tmp}" >&2
      safe-rm --recursive --force -- "${tmp}" 2>/dev/null || true
      exit 1
      ;;
esac

## Isolate the request slot from the caller's REAL ~/.cache: the fragment derives req_dir from the
## passwd home (getent passwd <uid> | cut -d: -f6), so stub getent on PATH to a throwaway home. The
## test then never reads, writes, or deletes anything under the real user cache -- it owns its slot
## outright, so the shared-slot refusal/concurrency dance (and any recursive rm of a real dir that
## could hold unrelated user files) is gone. The stub is in effect only inside the select_* calls,
## which all run under PATH="${tmp}:${PATH}".
fake_home="${tmp}/home"
install -d -m 0700 -- "${fake_home}/.cache"
req="${fake_home}/.cache/vbox-grub-set-next-boot-mode"
cat > "${tmp}/getent" <<STUB
#!/bin/bash
## Answer only 'passwd <uid>'; field 6 (home) is our throwaway dir.
printf 'testuser:x:%s:%s:Test:%s:/bin/bash\n' "\${2:-0}" "\${2:-0}" '${fake_home}'
STUB
chmod +x "${tmp}/getent"

# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${tmp}"; }
trap cleanup EXIT

## Caller globals the fragment consumes, plus a die that exits (mirrors the real caller).
FAIL_RC=5
die() { printf '%s\n' "${2:-}" >&2; exit "$1"; }

# shellcheck source=../dm-smbios-reader-boot-tests/grub-boot-select.bsh
source "${share_dir}/grub-boot-select.bsh"

## Stub leaprun on PATH: capture the request the privleap action WOULD read (including
## whether the optional passphrase file is present), then succeed.
capture="${tmp}/captured"
cat > "${tmp}/leaprun" <<STUB
#!/bin/bash
{ printf 'action=%s\n' "\$1"
  printf 'disk=%s\n' "\$(cat -- '${req}/disk' 2>/dev/null)"
  printf 'mode=%s\n' "\$(cat -- '${req}/mode' 2>/dev/null)"
  if [ -f '${req}/passphrase' ]; then printf 'passphrase=%s\n' "\$(cat -- '${req}/passphrase')"; else printf 'passphrase=<absent>\n'; fi
  if [ -f '${req}/format' ]; then printf 'format=%s\n' "\$(cat -- '${req}/format')"; else printf 'format=<absent>\n'; fi
  if [ -f '${req}/allowed_backing' ]; then printf 'allowed_backing=%s\n' "\$(cat -- '${req}/allowed_backing')"; else printf 'allowed_backing=<absent>\n'; fi
} > '${capture}'
exit 0
STUB
chmod +x "${tmp}/leaprun"

failures=0
check() {
   if [ "$2" = 'true' ]; then printf '%s\n' "ok: $1"; else printf '%s\n' "FAIL: $1" >&2; failures=$((failures + 1)); fi
}
field() { sed -n "s/^$1=//p" "${capture}"; }

## 1. Encrypted install: disk + passphrase file + vdi format.
pass_file="${tmp}/pass"
printf '%s' 'hunter2' > "${pass_file}"
chmod 0600 -- "${pass_file}"
PATH="${tmp}:${PATH}" select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/x/x.vdi' "${pass_file}" vdi
check "delegates to the vbox-grub-set-next-boot-mode action" "$([ "$(field action)" = 'vbox-grub-set-next-boot-mode' ] && printf '%s' true || printf '%s' false)"
check "request disk is the caller's disk path" "$([ "$(field disk)" = '/home/eph/VirtualBox VMs/x/x.vdi' ] && printf '%s' true || printf '%s' false)"
check "request mode is persistent-sysmaint" "$([ "$(field mode)" = 'persistent-sysmaint' ] && printf '%s' true || printf '%s' false)"
check "request passphrase copied from the passphrase file" "$([ "$(field passphrase)" = 'hunter2' ] && printf '%s' true || printf '%s' false)"
check "format vdi written to the request (required)" "$([ "$(field format)" = 'vdi' ] && printf '%s' true || printf '%s' false)"
check "request files removed afterwards (no leftover disk)" "$([ ! -e "${req}/disk" ] && printf '%s' true || printf '%s' false)"
check "request files removed afterwards (no leftover passphrase)" "$([ ! -e "${req}/passphrase" ] && printf '%s' true || printf '%s' false)"
check "request files removed afterwards (no leftover format)" "$([ ! -e "${req}/format" ] && printf '%s' true || printf '%s' false)"

## 2. Unencrypted image (no passphrase), explicit vmdk format (a Whonix OVA disk).
PATH="${tmp}:${PATH}" select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk
check "no passphrase -> passphrase file absent in the request" "$([ "$(field passphrase)" = '<absent>' ] && printf '%s' true || printf '%s' false)"
check "format vmdk written to the request" "$([ "$(field format)" = 'vmdk' ] && printf '%s' true || printf '%s' false)"
check "disk is the unencrypted .vmdk path" "$([ "$(field disk)" = '/home/eph/VirtualBox VMs/ws/ws.vmdk' ] && printf '%s' true || printf '%s' false)"

## 2b. The generic select_installed_mode_offline writes the GIVEN mode (the USER-reset path
## that stops a stale SYSMAINT one-shot leaking into a USER boot on an encrypted disk).
PATH="${tmp}:${PATH}" select_installed_mode_offline user '/home/eph/VirtualBox VMs/x/x.vdi' "${pass_file}" vdi
check "generic selector writes the requested mode (user)" "$([ "$(field mode)" = 'user' ] && printf '%s' true || printf '%s' false)"

## 2c. A missing format is REFUSED (format is required; no vdi default any more).
rc=0
( PATH="${tmp}:${PATH}" select_installed_mode_offline user '/home/eph/VirtualBox VMs/x/x.vdi' "${pass_file}" ) >/dev/null 2>&1 || rc=$?
check "missing format refused (rc!=0, got ${rc})" "$([ "${rc}" != '0' ] && printf '%s' true || printf '%s' false)"

## 3. A stale passphrase from a prior request must NOT leak into a later one: plant a
## passphrase, then run WITHOUT one -> it must be cleared (passphrase absent).
printf '%s' 'stale' > "${req}/passphrase"
PATH="${tmp}:${PATH}" select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk
check "stale passphrase cleared before a no-passphrase request" "$([ "$(field passphrase)" = '<absent>' ] && printf '%s' true || printf '%s' false)"
## No allowed_backing arg (the vbox lane) -> the request file is absent, as before.
check "no allowed_backing arg -> request file absent" "$([ "$(field allowed_backing)" = '<absent>' ] && printf '%s' true || printf '%s' false)"

## 4. The OPTIONAL 5th arg (allowed_backing, the dm-whonix-pair KVM overlay reset) is staged
## into the request for the privleap action to uid-check, and cleared afterwards.
PATH="${tmp}:${PATH}" select_installed_sysmaint_offline '/pool/overlay.qcow2' '' qcow2 '/pool/Whonix-Gateway.qcow2'
check "allowed_backing staged into the request" "$([ "$(field allowed_backing)" = '/pool/Whonix-Gateway.qcow2' ] && printf '%s' true || printf '%s' false)"
check "allowed_backing request file removed afterwards" "$([ ! -e "${req}/allowed_backing" ] && printf '%s' true || printf '%s' false)"
## A stale allowed_backing must NOT leak into a later request that omits it.
printf '%s' '/pool/stale.qcow2' > "${req}/allowed_backing"
PATH="${tmp}:${PATH}" select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk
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
   ( PATH="${tmp}:${PATH}" select_installed_sysmaint_offline '/home/eph/VirtualBox VMs/ws/ws.vmdk' '' vmdk ) >/dev/null 2>&1 || rc=$?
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
( PATH="${tmp}:${PATH}" select_installed_sysmaint_offline '/home/eph/x.vmdk' '' vmdk ) >/dev/null 2>&1 || rc=$?
chmod 0755 -- "${victim}"
safe-rm --force -- "${req}" 2>/dev/null || true
check "symlink req_dir refused (non-zero rc)" \
   "$([ "${rc}" != '0' ] && printf '%s' true || printf '%s' false)"
check "symlink target left untouched (victim passphrase intact)" \
   "$([ -f "${victim}/passphrase" ] && printf '%s' true || printf '%s' false)"

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "${failures} grub-boot-select.bsh assertion(s) failed" >&2
   exit 1
fi
printf '%s\n' 'all grub-boot-select.bsh assertions passed'
