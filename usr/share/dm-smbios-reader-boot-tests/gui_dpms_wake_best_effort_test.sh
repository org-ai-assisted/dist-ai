#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins gui_dpms_wake (gui-drive.bsh) as BEST-EFFORT on BOTH backends: a failing display wake
## (console not ready, the VM gone mid-poll) must NOT abort an errexit caller mid evidence-capture.
## The vbox branch once propagated the VBoxManage failure, so dm-calamares-install exited before
## gui_wait_for could `die` with the real GUI-timeout reason; the kvm branch was already best-effort.
## Each probe runs the REAL function BARE under active errexit in a child bash (an in-process
## `fn || rc=$?` would run the body with errexit OFF -- LHS-of-|| -- and mask the very abort tested).

## style-ok: R-003 -- 3-space indent to match the dm-smbios-reader-boot-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/gui-drive.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FAIL: gui-drive.bsh not found at ${lib}" >&2; exit 1; }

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

work="$(mktemp --directory --tmpdir dmrt-guidpms.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## A recording binary that always FAILS -- stands in for both VBoxManage (vbox) and the guest ctl
## (kvm) so each backend's wake command returns non-zero.
fail_bin="${work}/fail-bin"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${fail_bin}"
chmod +x "${fail_bin}"

## Run gui_dpms_wake BARE under active errexit in a child bash; a done-marker proves the caller
## reached past it (no abort). ${1} = the `target` the wake dispatches on.
probe_reaches() {  # probe_reaches <target>
   local done_marker="${work}/probe.done"
   safe-rm --force -- "${done_marker}" 2>/dev/null || true
   ## QUOTED heredoc: paths (lib/fail-bin/marker, from $0's dir + TMPDIR) reach the child as ENV data,
   ## never interpolated into the script body -- a checkout/TMPDIR path with a shell metachar can't inject.
   cat > "${work}/probe.sh" <<'EOF'
set -o errexit -o nounset -o pipefail -o errtrace
shopt -s inherit_errexit
export LC_ALL=C
me=guidpms-test
FAIL_RC=5
vm=testvm
die() { printf '%s\n' "die: $*" >&2; exit "${FAIL_RC}"; }
source "${PROBE_LIB}"
target="${PROBE_TARGET}" VBOXMANAGE="${PROBE_FAILBIN}" GUESTCTL="${PROBE_FAILBIN}" gui_dpms_wake
printf '%s' reached > "${PROBE_DONE}"
EOF
   PROBE_LIB="${lib}" PROBE_TARGET="${1}" PROBE_FAILBIN="${fail_bin}" PROBE_DONE="${done_marker}" \
      bash "${work}/probe.sh" >/dev/null 2>&1 || true
   [ -f "${done_marker}" ]
}

assert "vbox gui_dpms_wake is best-effort: a failing VBoxManage does not abort the errexit caller" \
   probe_reaches virtualbox
assert "kvm gui_dpms_wake is best-effort: a failing guest-ctl chord does not abort the errexit caller" \
   probe_reaches kvm

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
