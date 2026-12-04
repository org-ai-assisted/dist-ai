#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins dm-calamares-install's --target virtualbox|kvm contract (the KVM-backend foundation):
##   - --target defaults to virtualbox (the full, unchanged lane).
##   - --target kvm|virtualbox parse; an unknown target is REJECTED (SETUP_RC).
##   - resolve_backend binds the guest primitives: virtualbox keeps the vbox-* default untouched;
##     kvm flips the unset default to kvm-ctl-local / kvm-exec-local; an explicit env override wins.
##   - virsh_session targets the per-user session (qemu:///session).
##   - the kvm BOOT/INSTALL path is honestly gated WIP: `--target kvm` dies SETUP_RC "under
##     construction" BEFORE the dm-vm-lock re-exec (no VM lock, no VBox/VM work).
## Sources the REAL script define-only (BASH_SOURCE guard); no VM, no root.
## [CANARY: pre-foundation there is no --target, so `--target kvm` is an unexpected-argument error,
##  not a clean "under construction" gate -- this suite's gate asserts the NEW message.]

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

## Source the subject define-only: its EOF guard (BASH_SOURCE == $0) skips main, so parse_args /
## resolve_backend / virsh_session are callable without running an install. Guest primitives
## unset so the captured *_ENV are empty (mimics a plain invocation with no env override);
## DM_CALAMARES_INSTALL_TARGET unset too so an inherited value cannot skew the default-target
## assertion (the subject reads it into `target` at source time).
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

## A 0600, non-empty passphrase file so parse_args passes its required-arg validation and RETURNS
## (an empty/unreadable file would die SETUP_RC and exit this shell). Reused by the WIP-gate run.
pf="$(mktemp -t dmci-target.XXXXXX)"
cleanup() {
   # shellcheck disable=SC2317  ## runs via the EXIT trap
   safe-rm --force -- "${pf}"
}
trap cleanup EXIT
printf '%s' 'correct horse battery staple' > "${pf}"
chmod 0600 "${pf}"

## default target is virtualbox -> the existing lane is unchanged.
assert "default target is virtualbox" test "${target}" = 'virtualbox'

## --target kvm | virtualbox parse (full valid required args so parse_args returns, not dies).
target='virtualbox'
parse_args --vm v --iso i --passphrase-file "${pf}" --target kvm
assert "--target kvm sets target=kvm" test "${target}" = 'kvm'
target='kvm'
parse_args --vm v --iso i --passphrase-file "${pf}" --target virtualbox
assert "--target virtualbox sets target=virtualbox" test "${target}" = 'virtualbox'

## an unknown target is REJECTED (SETUP_RC=2); die exits, so run in a subshell + capture rc.
tgt_rc=0
( parse_args --target bogus ) >/dev/null 2>&1 || tgt_rc=$?
assert "--target bogus rejected (SETUP_RC)" test "${tgt_rc}" -eq 2

## resolve_backend: virtualbox keeps the vbox default untouched.
target='virtualbox'
GUESTCTL='vbox-ctl-local'
VBOX_EXEC_LOCAL='vbox-exec-local'
resolve_backend
assert "virtualbox keeps GUESTCTL=vbox-ctl-local" test "${GUESTCTL}" = 'vbox-ctl-local'
assert "virtualbox keeps VBOX_EXEC_LOCAL=vbox-exec-local" test "${VBOX_EXEC_LOCAL}" = 'vbox-exec-local'

## resolve_backend: kvm flips the UNSET default to the kvm primitives.
target='kvm'
GUESTCTL='vbox-ctl-local'
VBOX_EXEC_LOCAL='vbox-exec-local'
## *_ENV mirror an EXPLICIT env override; empty here means no override, so the flip applies.
GUESTCTL_ENV=''
VBOX_EXEC_LOCAL_ENV=''
resolve_backend
assert "kvm flips GUESTCTL to kvm-ctl-local" test "${GUESTCTL}" = 'kvm-ctl-local'
assert "kvm flips VBOX_EXEC_LOCAL to kvm-exec-local" test "${VBOX_EXEC_LOCAL}" = 'kvm-exec-local'

## resolve_backend: an explicit env override (captured in *_ENV) wins over the kvm default.
target='kvm'
GUESTCTL='my-ctl-stub'
VBOX_EXEC_LOCAL='my-exec-stub'
GUESTCTL_ENV='my-ctl-stub'
VBOX_EXEC_LOCAL_ENV='my-exec-stub'
resolve_backend
assert "kvm resolve respects a GUESTCTL env override" test "${GUESTCTL}" = 'my-ctl-stub'
assert "kvm resolve respects a VBOX_EXEC_LOCAL env override" test "${VBOX_EXEC_LOCAL}" = 'my-exec-stub'

## resolve_backend validates the EFFECTIVE target fail-closed: the DM_CALAMARES_INSTALL_TARGET env
## default bypasses the --target CLI check, so an env typo (e.g. 'kvn') must be REJECTED here, never
## silently fall into the destructive VBox lane. die exits, so run in a subshell + capture rc.
rb_rc=0
( target='kvn'; resolve_backend ) >/dev/null 2>&1 || rb_rc=$?
assert "resolve_backend rejects an unknown (env typo) target (SETUP_RC)" test "${rb_rc}" -eq 2

## virsh_session targets the per-user session; assert it carries --connect qemu:///session.
vs_out="$(VIRSH='echo' LIBVIRT_DEFAULT_URI='qemu:///session' virsh_session domstate dom0)"
assert "virsh_session uses --connect qemu:///session" \
   grep --quiet --fixed-strings -- '--connect qemu:///session domstate dom0' <<< "${vs_out}"

## The kvm BOOT/INSTALL path is honestly gated WIP: a REAL `--target kvm` run dies SETUP_RC "under
## construction" BEFORE the dm-vm-lock re-exec. The required args let parse_args pass so main()
## reaches the gate; the 0600 passphrase file above keeps parse_args from failing first.
gate_out=''
gate_rc=0
gate_out="$( "${subject}" --vm dmci-target-probe --iso /nonexistent.iso --passphrase-file "${pf}" \
   --target kvm </dev/null 2>&1 )" || gate_rc=$?
assert "--target kvm dies SETUP_RC (WIP boot gate)" test "${gate_rc}" -eq 2
assert "--target kvm reports 'under construction'" \
   grep --quiet --fixed-strings -- 'under construction' <<< "${gate_out}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
exit 0
