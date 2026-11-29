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
##     crashed->aborted, running passthrough) via a virsh stub.
##   - virsh_session targets the per-user session (qemu:///session).
##   - the kvm BOOT path is honestly gated WIP: `--target kvm` dies SETUP_RC before any VM work.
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

## vm_state's kvm arm maps libvirt domstate onto the vbox vocabulary via a virsh stub.
stub_dir="$(mktemp -d -t dmwp-target.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup_stub() { safe-rm --recursive --force -- "${stub_dir}"; }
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
assert "vm_state kvm maps 'crashed' -> aborted" test "$(vm_state somedom)" = 'aborted'

## virsh_session targets the per-user session; assert it carries --connect qemu:///session.
vs_out="$(VIRSH='echo' LIBVIRT_URI='qemu:///session' virsh_session domstate dom0)"
assert "virsh_session uses --connect qemu:///session" \
   grep --quiet --fixed-strings -- '--connect qemu:///session domstate dom0' <<< "${vs_out}"

## the kvm BOOT path is honestly gated WIP: `--target kvm` dies SETUP_RC before any VM work
## (the gate precedes the dm-vm-lock re-exec), with a clear "under construction" message.
gate_out=''
gate_rc=0
gate_out="$( "${tool}" --target kvm 2>&1 )" || gate_rc=$?
assert "--target kvm dies SETUP_RC (WIP boot gate)" test "${gate_rc}" -eq 2
assert "--target kvm reports 'under construction'" \
   grep --quiet --fixed-strings -- 'under construction' <<< "${gate_out}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
