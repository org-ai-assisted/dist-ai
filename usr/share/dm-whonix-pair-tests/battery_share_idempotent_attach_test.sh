#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## boot_workstation_sysmaint (vbox arm) attaches the battery share named 'shared'. A 'shared'
## mapping can survive into the restored clean-live (a pair provisioned/upgraded with an apt-repo
## 'shared' attached bakes it into the snapshot restore_fresh restores) or linger from a crashed
## run, so the attach MUST be idempotent: remove-then-add, matching dm-shared-apt-repo. A plain
## `sharedfolder add` dies VBOX_E_OBJECT_IN_USE on a pre-existing 'shared'. Locks that a
## `sharedfolder remove ... --name shared` precedes the `sharedfolder add ... --name shared`.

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

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

record="${work}/vbm.calls"
printf '%s' '' > "${record}"

## VBoxManage stub: record every sharedfolder subcommand (ordered), succeed silently otherwise.
cat > "${work}/VBoxManage" <<STUB
#!/bin/bash
if [ "\$1" = "sharedfolder" ]; then
  printf '%s\n' "\$*" >> "${record}"
fi
exit 0
STUB
chmod +x -- "${work}/VBoxManage"

export VBOXMANAGE="${work}/VBoxManage"
export SNAPSHOT="clean-live"
export PATH="${work}:${PATH}"
# shellcheck source=../../bin/dm-whonix-pair
source "${tool}"

## Isolate the attach: shadow every other boot_workstation_sysmaint dependency so the ONLY
## VBoxManage sharedfolder calls recorded are the battery attach's remove+add.
target="virtualbox"
ws="ws-vm"
share_dir="${work}/share"
restore_fresh() { printf '%s' ""; }
## Defensive seam: current boot_workstation_sysmaint does NOT resolve a disk, but a regression that
## reintroduces the per-run offline select would call installed_disk_path first -- shadow it so that
## call is isolated to the stubs (not the real VBoxManage) and the select.called sensor below fires.
## Unreachable until such a regression (SC2317), BY DESIGN -- that is exactly what it guards.
# shellcheck disable=SC2317
installed_disk_path() { printf '%s\n' "${work}/disk.vmdk"; }
## boot_workstation_sysmaint no longer per-run offline-selects (the leak clean-live is baked to boot
## sysmaint by default): record ANY call so the assertion below catches a regression that reintroduces
## the offline mount of the restored differencing child, which qemu-nbd cannot read.
# shellcheck disable=SC2317
select_installed_sysmaint_offline() { printf '%s\n' 'CALLED' > "${work}/select.called"; }
wait_guestcontrol_ready() { return 0; }
story_snap() { printf '%s' ""; }

pass=0
fail=0
check() {
  if [ "$2" -eq 0 ]; then
    pass=$(( pass + 1 ))
    printf '%s\n' "PASS: ${1}"
  else
    fail=$(( fail + 1 ))
    printf '%s\n' "FAIL: ${1}"
  fi
}

boot_workstation_sysmaint >/dev/null 2>&1

## The stub records the full subcommand line ('sharedfolder remove ws-vm --name shared'). Guard
## each grep with '|| true' so a no-match (the bug) yields an empty line number under errexit
## instead of aborting the test silently.
remove_line="$(grep -n -- 'sharedfolder remove ws-vm --name shared' "${record}" | head -1 | cut -d: -f1 || true)"
add_line="$(grep -n -- 'sharedfolder add ws-vm --name shared' "${record}" | head -1 | cut -d: -f1 || true)"

check "battery attach issues 'sharedfolder remove --name shared'" \
  "$([ -n "${remove_line}" ] && printf '%s' 0 || printf '%s' 1)"
check "battery attach issues 'sharedfolder add --name shared'" \
  "$([ -n "${add_line}" ] && printf '%s' 0 || printf '%s' 1)"
check "remove precedes add (idempotent re-attach, no VBOX_E_OBJECT_IN_USE)" \
  "$([ -n "${remove_line}" ] && [ -n "${add_line}" ] && [ "${remove_line}" -lt "${add_line}" ] && printf '%s' 0 || printf '%s' 1)"

## The clean-live snapshot boots sysmaint by default, so the per-run offline select (an image-mount
## of the restored differencing child that qemu-nbd cannot read) MUST be gone.
check "boot_workstation_sysmaint does NOT per-run offline-select (unreadable diff-child mount eliminated)" \
  "$([ ! -f "${work}/select.called" ] && printf '%s' 0 || printf '%s' 1)"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
