#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A guest that does not come back after a power-cycle must have its evidence kept while it still
## runs: boot_installed only returns nonzero, and the run may go on or even pass (non-blocking suite).
## Drives the REAL boot_installed; the VM steps around the capture are stubs. No VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
work="$(mktemp --directory --tmpdir upgrade-evidence.XXXXXX)"
# shellcheck disable=SC2317  # invoked via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

cat > "${work}/vboxmanage" <<'EOS'
#!/bin/bash
[ "$1" != 'showvminfo' ] || printf '%s\n' 'VBox log text'
EOS
chmod 0755 -- "${work}/vboxmanage"
# shellcheck source=../dm-smbios-reader-boot-tests/vbox-session.bsh
source "${here}/../dm-smbios-reader-boot-tests/vbox-session.bsh"
# shellcheck disable=SC2034  # read by the sourced library
{
  me='test'
  vm='testvm'
  VBOXMANAGE="${work}/vboxmanage"
  GUESTCTL='false'
  VM_FAILURE_DIR="${work}/failures"
}
# shellcheck disable=SC2317  # called by boot_installed
clean_poweroff() { return 0; }
# shellcheck disable=SC2317
installed_disk_path() { printf '%s\n' '/disk.vdi'; }
# shellcheck disable=SC2317
disk_format_for() { printf '%s\n' 'vdi'; }
# shellcheck disable=SC2317
select_installed_mode_offline() { return 0; }
# shellcheck disable=SC2317
wait_guestcontrol_ready() { return "${ready_rc}"; }

failures=0
ready_rc=0
boot_installed user 2>/dev/null || { printf '%s\n' 'FAIL: a good boot returned nonzero'; failures=1; }
[ ! -e "${work}/failures" ] || { printf '%s\n' 'FAIL: evidence kept for a good boot'; failures=1; }
ready_rc=1
if boot_installed user 2>/dev/null; then
  printf '%s\n' 'FAIL: a hung boot returned 0'
  failures=1
fi
grep --quiet --recursive --include=VBox.log -- 'VBox log text' "${work}/failures" \
  || { printf '%s\n' 'FAIL: no evidence kept for a hung boot'; failures=1; }
[ "${failures}" -eq 0 ] || exit 1
printf '%s\n' 'PASS: evidence of a hung boot is kept'
