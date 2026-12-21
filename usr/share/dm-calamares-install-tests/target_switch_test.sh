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
##   - --target kvm drives the REAL libvirt install lane (shared main() path, parity with
##     virtualbox): it is accepted + dispatched into the SAME dm-vm-lock re-exec, NOT a blanket
##     "under construction" refusal. (The live KVM lane and its efi-secureboot known-blocker are
##     covered by the dedicated kvm_* suites + OVH validation, not here.)
## Sources the REAL script define-only (BASH_SOURCE guard); no VM, no root.
## [CANARY: before the lane was wired, `--target kvm` died SETUP_RC "under construction" BEFORE the
##  dm-vm-lock re-exec; this suite now asserts kvm reaches that shared re-exec exactly as virtualbox.]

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
## assertion (the subject reads it into `target` at source time). DM_VM_LOCK_HELD unset is a SAFETY
## scrub, not cosmetic: main() SKIPS the `exec dm-vm-lock` re-exec when DM_VM_LOCK_HELD is non-empty
## (dm-calamares-install:2689), so an inherited value (this suite run under any dm-vm-lock-wrapped
## job) would bypass the lock stub below and run the REAL leaf straight into live KVM/VBox VM work.
## BASH_ENV unset too: each subject run is a fresh non-interactive bash that SOURCES $BASH_ENV at
## startup, so a BASH_ENV that re-exports DM_VM_LOCK_HELD would re-arm the bypass inside the subject
## after this scrub -- clearing it keeps the subject's env hermetic.
unset GUESTCTL VBOX_EXEC_LOCAL DM_CALAMARES_INSTALL_TARGET DM_VM_LOCK_HELD BASH_ENV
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

## Register cleanup right after the passphrase file and BEFORE any lock-dir mktemp (or the stub
## write / chmod, which can fail under a restrictive umask), so a failure of either allocation
## below never leaks the passphrase file or a partially-created lock dir. The lock-dir vars start
## empty so cleanup is safe if a mktemp dies before assigning them (safe-rm --force on "" is a no-op).
lock_stub_dir=""
lock_empty_dir=""
cleanup() {
   # shellcheck disable=SC2317  ## runs via the EXIT trap
   safe-rm --force -- "${pf}"
   # shellcheck disable=SC2317  ## runs via the EXIT trap
   safe-rm --recursive --force -- "${lock_stub_dir}" "${lock_empty_dir}"
}
trap cleanup EXIT

## Lock isolation for the REAL `--target` runs below (the subject re-execs itself under
## `dm-vm-lock acquire ... -- "$0" "$@"`). TWO independent safety layers so this no-VM / define-only
## suite can NEVER take the real host mutex or run live VM ops, regardless of a provisioned
## /run/dm-vm-lock (the sibling idiom: dm-whonix-pair-tests/target_switch_test.sh,
## dm-vm-lock-tests/wiring_test.sh):
##   1. A dm-vm-lock STUB first on PATH: the subject's `exec dm-vm-lock ...` hits the stub, which
##      prints a sentinel and exits WITHOUT running the wrapped leaf -- no lock, no VM work.
##   2. DM_VM_LOCK_DIR -> a guaranteed-EMPTY dir (no vm.lock): a backstop so that even if the stub
##      were bypassed, the real dm-vm-lock dies (lock file missing, exit 69) instead of acquiring
##      the host mutex and re-execing into live virsh/VBoxManage work.
## (DM_VM_LOCK_HELD is the third vector, scrubbed above.)
lock_stub_dir="$(mktemp -d -t dmci-lock-stub.XXXXXX)"
lock_empty_dir="$(mktemp -d -t dmci-lock-empty.XXXXXX)"
export DM_VM_LOCK_DIR="${lock_empty_dir}"
cat > "${lock_stub_dir}/dm-vm-lock" <<'LOCK'
#!/bin/bash
printf '%s\n' 'LOCK-REEXEC-REACHED'
LOCK
chmod +x -- "${lock_stub_dir}/dm-vm-lock"
export PATH="${lock_stub_dir}:${PATH}"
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

## SAFETY interlock for the REAL runs below: if DM_VM_LOCK_HELD is non-empty here, main() skips the
## re-exec and the runs dispatch into live VM work. This MUST hard-abort BEFORE those runs -- assert()
## only tallies a FAIL and keeps going, which would still execute the destructive probes. The scrub
## above clears it, so this fires only on a regression (scrub removed / re-armed), fail-closed.
if [ -n "${DM_VM_LOCK_HELD:-}" ]; then
   printf '%s\n' "FATAL: DM_VM_LOCK_HELD set ('${DM_VM_LOCK_HELD}') -- would bypass the dm-vm-lock re-exec into live VM work; refusing to run the REAL --target probes." >&2
   exit 1
fi

## A REAL `--target kvm` run is dispatched into the shared install lane (parity with virtualbox):
## both reach the `exec dm-vm-lock acquire ... -- "$0" "$@"` re-exec BEFORE any backend-specific VM
## work. The dm-vm-lock STUB on PATH (set up above) intercepts that exec, prints the sentinel and
## exits -- proving kvm is wired into the real lane (not refused by a pre-lane gate) with NO real
## lock and NO VM work, on ANY host regardless of a provisioned /run/dm-vm-lock. The required args
## let parse_args pass so main() reaches the re-exec; the 0600 passphrase file above keeps parse_args
## from failing.
## CANARY: the sentinel is printed ONLY if the leaf genuinely re-execs into the (stubbed) lock
## wrapper. If the isolation regressed -- stub dropped from PATH, or DM_VM_LOCK_HELD left inherited so
## main() skips the re-exec and runs the leaf's live VM lane -- the sentinel is absent and these
## assertions go RED, so the destructive state cannot ship green.
kvm_out=''; kvm_rc=0
kvm_out="$( "${subject}" --vm dmci-target-probe --iso /nonexistent.iso --passphrase-file "${pf}" \
   --target kvm </dev/null 2>&1 )" || kvm_rc=$?
vbox_out=''; vbox_rc=0
vbox_out="$( "${subject}" --vm dmci-target-probe --iso /nonexistent.iso --passphrase-file "${pf}" \
   --target virtualbox </dev/null 2>&1 )" || vbox_rc=$?
assert "--target kvm reaches the shared dm-vm-lock re-exec (wired into the real lane, not gated)" \
   grep --quiet --fixed-strings -- 'LOCK-REEXEC-REACHED' <<< "${kvm_out}"
assert "--target virtualbox reaches the same dm-vm-lock re-exec" \
   grep --quiet --fixed-strings -- 'LOCK-REEXEC-REACHED' <<< "${vbox_out}"
assert "--target kvm reaches that shared re-exec at the SAME rc as virtualbox (parity)" \
   test "${kvm_rc}" -eq "${vbox_rc}"
assert "--target kvm is no longer refused 'under construction'" \
   test "${kvm_out}" = "${kvm_out/under construction/}"

## --launch-env is interpolated into the guest shell UNESCAPED by BOTH lanes (kvm_launch_installer
## types it into the guest terminal; the VBox path via gc_launch_gui), so an unsafe value is a guest
## shell injection. main() validates it ONCE before any lane dispatch AND before the dm-vm-lock
## re-exec. CANARY (RED before the hoist): the check used to live only in the VBox path, AFTER the
## `--target kvm` dispatch, so an unsafe --launch-env on the KVM lane sailed PAST it to the re-exec.
badenv_out=''; badenv_rc=0
badenv_out="$( "${subject}" --vm dmci-target-probe --iso /nonexistent.iso --passphrase-file "${pf}" \
   --target kvm --launch-env 'FOO=a;rm -rf x' </dev/null 2>&1 )" || badenv_rc=$?
assert "unsafe --launch-env on --target kvm is rejected (SETUP_RC)" test "${badenv_rc}" -eq 2
assert "unsafe --launch-env rejection names the launch-env contract" \
   grep --quiet --fixed-strings -- 'launch-env must be NAME=VALUE' <<< "${badenv_out}"
assert "unsafe --launch-env on kvm dies BEFORE the dm-vm-lock re-exec (validated pre-dispatch)" \
   test "${badenv_out}" = "${badenv_out/LOCK-REEXEC-REACHED/}"
## The valid path is not broken: a shell-safe --launch-env passes validation and reaches the re-exec.
okenv_out=''
okenv_out="$( "${subject}" --vm dmci-target-probe --iso /nonexistent.iso --passphrase-file "${pf}" \
   --target kvm --launch-env 'DEVOVERLAY=true' </dev/null 2>&1 )" || true
assert "a shell-safe --launch-env passes validation and reaches dm-vm-lock" \
   grep --quiet --fixed-strings -- 'LOCK-REEXEC-REACHED' <<< "${okenv_out}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
exit 0
