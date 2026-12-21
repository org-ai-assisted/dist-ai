#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins dm-whonix-pair's --target virtualbox|kvm contract (the KVM-backend foundation):
##   - --target defaults to virtualbox (the full, unchanged lane).
##   - --target kvm|virtualbox parse; an unknown target is REJECTED (SETUP_RC).
##   - resolve_backend binds the guest primitives: virtualbox keeps the vbox-* default untouched;
##     kvm flips the unset default to kvm-ctl-local / kvm-exec-local; an explicit env override wins.
##   - vm_state's kvm arm maps libvirt domstate onto the vbox vocabulary ('shut off'->poweroff,
##     'shut off'->poweroff, 'crashed'/running passthrough) via a virsh stub.
##   - virsh_session targets the per-user session (qemu:///session).
##   - gating: BOTH kvm lanes (leak + functional) pass the top target dispatch and reach the
##     dm-vm-lock re-exec with NO under-construction gate (the functional boot backends are ported).
##     The live detection / boots sit AFTER the re-exec, so this define-only suite cannot reach
##     them; they are covered by code review + the kvm_backend unit suite, not a no-VM unit test.
## Sources the REAL script define-only (EOF guard); no VM, no root.

## style-ok: R-003 -- 3-space indent to match the existing dm-whonix-pair-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/dm-whonix-pair"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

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

## default target is virtualbox -> the existing lane is unchanged.
assert "default target is virtualbox" test "${target}" = 'virtualbox'

## --target kvm | virtualbox parse.
target='virtualbox'
parse_args --target kvm
assert "--target kvm sets target=kvm" test "${target}" = 'kvm'
parse_args --target virtualbox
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
resolve_backend
assert "kvm flips GUESTCTL to kvm-ctl-local" test "${GUESTCTL}" = 'kvm-ctl-local'
assert "kvm flips VBOX_EXEC_LOCAL to kvm-exec-local" test "${VBOX_EXEC_LOCAL}" = 'kvm-exec-local'

## resolve_backend: an explicit env override (captured in *_ENV) wins over the kvm default.
target='kvm'
GUESTCTL='my-ctl-stub'
VBOX_EXEC_LOCAL='my-exec-stub'
## *_ENV mirror an explicit env override; read by resolve_backend in the sourced subject.
# shellcheck disable=SC2034
GUESTCTL_ENV='my-ctl-stub'
# shellcheck disable=SC2034
VBOX_EXEC_LOCAL_ENV='my-exec-stub'
resolve_backend
assert "kvm resolve respects a GUESTCTL env override" test "${GUESTCTL}" = 'my-ctl-stub'
assert "kvm resolve respects a VBOX_EXEC_LOCAL env override" test "${VBOX_EXEC_LOCAL}" = 'my-exec-stub'

## resolve_backend (kvm): default LIBGUESTFS_PATH to the fixed appliance so a NON-login invocation
## (systemd --user / qemu:///session / across the dm-vm-lock re-exec) does not lose the login-shell
## profile.d export and fall back to a supermin build that dies SETUP reading 0700 /boot. GATED on the
## appliance dir EXISTING, exactly like the profile.d drop-in: LIBGUESTFS_PATH REPLACES libguestfs's
## compiled-in search path, so an ABSENT dir must NOT be set. LIBGUESTFS_APPLIANCE is overridden to a
## real temp dir here; a prior kvm resolve_backend above already set LIBGUESTFS_PATH, so unset first.
lg_dir="$(mktemp -d -t dmwp-appliance.XXXXXX)"
target='kvm'
LIBGUESTFS_APPLIANCE="${lg_dir}"
unset LIBGUESTFS_PATH
resolve_backend
assert "kvm defaults LIBGUESTFS_PATH to the appliance when the dir EXISTS" \
   test "${LIBGUESTFS_PATH:-}" = "${lg_dir}"
## it must be EXPORTED, or the value never reaches the virt-customize/virt-cat child.
assert "kvm exports LIBGUESTFS_PATH (reaches the libguestfs child)" \
   grep --quiet --fixed-strings -- 'declare -x LIBGUESTFS_PATH=' <<< "$(declare -p LIBGUESTFS_PATH 2>/dev/null)"

## appliance dir ABSENT: must NOT set LIBGUESTFS_PATH -- pointing it at a missing dir REPLACES
## libguestfs's compiled-in appliance search path, turning a would-be-working bake into a
## "cannot find supermin on LIBGUESTFS_PATH" SETUP death (grok ai-review). Canary-RED on an
## unconditional export.
target='kvm'
LIBGUESTFS_APPLIANCE="${lg_dir}/absent"
unset LIBGUESTFS_PATH
resolve_backend
assert "kvm does NOT set LIBGUESTFS_PATH when the appliance dir is ABSENT (fallback preserved)" \
   test -z "${LIBGUESTFS_PATH:-}"

## an explicit LIBGUESTFS_PATH wins over the default (override-respecting, like GUESTCTL above).
target='kvm'
LIBGUESTFS_APPLIANCE="${lg_dir}"
LIBGUESTFS_PATH='/custom/appliance'
resolve_backend
assert "kvm preserves an explicit LIBGUESTFS_PATH" test "${LIBGUESTFS_PATH:-}" = '/custom/appliance'

## the virtualbox lane never touches LIBGUESTFS_PATH (it returns before the kvm-only defaults).
target='virtualbox'
unset LIBGUESTFS_PATH
resolve_backend
assert "virtualbox leaves LIBGUESTFS_PATH unset" test -z "${LIBGUESTFS_PATH:-}"
safe-rm --recursive --force -- "${lg_dir}"

## env-default target typo: DM_WHONIX_PAIR_TARGET bypasses parse_args, so resolve_backend -- the
## one gate main() runs before any VM work -- must fail-closed on an unknown EFFECTIVE target
## rather than silently take the destructive virtualbox path. Fleet-wide parity. Canary-RED on
## code where resolve_backend did not validate (it returned 0 and fell through to virtualbox).
target='bogus'
rb_rc=0
( resolve_backend ) >/dev/null 2>&1 || rb_rc=$?
assert "resolve_backend rejects an unknown effective target (SETUP_RC)" test "${rb_rc}" -eq 2
target='virtualbox'

## vm_state's kvm arm maps libvirt domstate onto the vbox vocabulary via a virsh stub.
stub_dir="$(mktemp -d -t dmwp-target.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup_stub() {
   ## Capture rc + tolerate a cleanup failure + restore rc: a non-zero safe-rm as the trap's LAST
   ## command would clobber a passing run under errexit (never a safe-rm||rm fallback).
   local rc=$?
   safe-rm --recursive --force -- "${stub_dir}" || true
   ## The dm-vm-lock stub + empty-backstop dirs are created later; remove them here too so an early
   ## exit between their mktemp and the end (e.g. the DM_VM_LOCK_HELD interlock's `exit 1`) never
   ## leaks them. ${var:-} + the -n guard: they are unset if we exit before that mktemp.
   if [ -n "${lock_stub_dir:-}" ]; then safe-rm --recursive --force -- "${lock_stub_dir}" || true; fi
   if [ -n "${lock_empty_dir:-}" ]; then safe-rm --recursive --force -- "${lock_empty_dir}" || true; fi
   return "${rc}"
}
## Neutralize any INHERITED lock_stub_dir/lock_empty_dir before arming the trap: bash seeds shell
## vars from the environment, and cleanup_stub safe-rm's them -- an inherited value would let an
## early exit (before their mktemp below) recursively delete a caller-controlled path.
lock_stub_dir=''
lock_empty_dir=''
trap cleanup_stub EXIT
cat > "${stub_dir}/virsh" <<'STUB'
#!/bin/bash
## minimal `virsh` stub: for `domstate` emit $STUB_DOMSTATE (mimics virsh's state wording).
printf '%s\n' "${STUB_DOMSTATE:-shut off}"
STUB
chmod +x "${stub_dir}/virsh"
## read by vm_state/virsh_session in the sourced subject.
# shellcheck disable=SC2034
VIRSH="${stub_dir}/virsh"
target='kvm'
export STUB_DOMSTATE

STUB_DOMSTATE='shut off'
assert "vm_state kvm maps 'shut off' -> poweroff" test "$(vm_state somedom)" = 'poweroff'
STUB_DOMSTATE='running'
assert "vm_state kvm passes 'running' through" test "$(vm_state somedom)" = 'running'
STUB_DOMSTATE='crashed'
## 'crashed' passes through VERBATIM, NOT folded into 'aborted': a crashed libvirt domain keeps QEMU
## alive holding its disk (the opposite of vbox 'aborted'), so it must never read as a safe off state.
assert "vm_state kvm passes 'crashed' through (not folded into 'aborted')" test "$(vm_state somedom)" = 'crashed'

## virsh_session targets the per-user session; assert it carries --connect qemu:///session.
vs_out="$(VIRSH='echo' LIBVIRT_DEFAULT_URI='qemu:///session' virsh_session domstate dom0)"
assert "virsh_session uses --connect qemu:///session" \
   grep --quiet --fixed-strings -- '--connect qemu:///session domstate dom0' <<< "${vs_out}"

## Both kvm lanes are now LIVE: leak AND functional pass the top target dispatch and reach the
## dm-vm-lock re-exec with NO under-construction gate (the functional boot backends are ported).
## A dm-vm-lock stub on PATH intercepts the exec and proves the gate was passed, with no real VM
## work. This define-only/no-VM suite cannot go past the re-exec; the boots are covered by review.
not_grep() { ! grep --quiet --fixed-strings -- "$1" <<< "$2"; }
lock_stub_dir="$(mktemp -d -t dmwp-lock.XXXXXX)"
lock_empty_dir="$(mktemp -d -t dmwp-lock-empty.XXXXXX)"
cat > "${lock_stub_dir}/dm-vm-lock" <<'LOCK'
#!/bin/bash
printf '%s\n' 'LOCK-REEXEC-REACHED'
LOCK
chmod +x "${lock_stub_dir}/dm-vm-lock"
## TWO independent safety layers so this no-VM suite can NEVER take the real host mutex or run live
## VM ops (mirrors dm-calamares-install-tests/target_switch_test.sh):
##   1. the dm-vm-lock STUB prepended to PATH on each run below intercepts the subject's re-exec.
##   2. DM_VM_LOCK_DIR -> a guaranteed-EMPTY dir so that even if the PATH stub is unusable (e.g. a
##      ':' in $TMPDIR splits ${lock_stub_dir} out of PATH), the real dm-vm-lock dies (lock file
##      missing, exit 69) instead of acquiring the host mutex and re-execing into live VM work.
export DM_VM_LOCK_DIR="${lock_empty_dir}"
## main() SKIPS the `exec dm-vm-lock` re-exec when DM_VM_LOCK_HELD is non-empty (dm-whonix-pair:2807),
## so an inherited value (run under a dm-vm-lock-wrapped job) would bypass BOTH layers and run the
## REAL leak lane into live VM work. Scrub it (and BASH_ENV, which a fresh subject bash would source
## and could re-arm the bypass with) so the interception is guaranteed, not contingent on the env.
unset DM_VM_LOCK_HELD BASH_ENV
## Hard interlock: if still set, main() would dispatch into live VM work -- abort BEFORE the runs.
## assert() only tallies (does not exit), so a non-aborting check here would not actually prevent it.
if [ -n "${DM_VM_LOCK_HELD:-}" ]; then
   printf '%s\n' "FATAL: DM_VM_LOCK_HELD set ('${DM_VM_LOCK_HELD}') -- would bypass the dm-vm-lock re-exec into live VM work; refusing." >&2
   exit 1
fi
for gate_mode in leak functional; do
   gate_out=''
   gate_out="$( PATH="${lock_stub_dir}:${PATH}" "${tool}" --target kvm --mode "${gate_mode}" 2>&1 )" || true
   assert "--target kvm --mode ${gate_mode} reaches the vm-lock re-exec (no WIP gate)" \
      grep --quiet --fixed-strings -- 'LOCK-REEXEC-REACHED' <<< "${gate_out}"
   assert "--target kvm --mode ${gate_mode} does NOT report 'under construction'" \
      not_grep 'under construction' "${gate_out}"
done
## lock_stub_dir + lock_empty_dir are removed by the cleanup_stub EXIT trap (covers early exits too).

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
