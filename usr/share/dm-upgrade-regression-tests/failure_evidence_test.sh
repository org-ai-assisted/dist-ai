#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A guest that does not come back after a power-cycle must have its evidence kept while it still
## runs: boot_installed only returns nonzero, and the run may go on or even pass (non-blocking suite).
## Drives the REAL boot_installed and on_exit; the VM steps around the capture are stubs. No VM, no root.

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
[ "$1" != 'showvminfo' ] || printf '%s\n' 'VBox log text' 'VMState="poweroff"'
EOS
chmod 0755 -- "${work}/vboxmanage"
# shellcheck source=../../bin/dm-upgrade-regression
source "${here}/../../bin/dm-upgrade-regression"
# shellcheck disable=SC2034  # read by the sourced tool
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

## The tool's own on_exit. $1: status of the run, $2: exit code expected for a final 0,
## $3: run_finished (false = the run was killed).
exit_check() {
  local got=0
  safe-rm --recursive --force -- "${work}/failures"
  # shellcheck disable=SC2034  # read by on_exit
  ( failure_evidence_dir=''; vm_started='true'; status="$1"; run_finished="${3:-true}"; true; on_exit ) 2>/dev/null || got=$?
  [ "${got}" -eq "$2" ] || { printf '%s\n' "FAIL: status $1: exit ${got}, expected $2"; failures=1; }
}
exit_check pass 0
[ ! -e "${work}/failures" ] || { printf '%s\n' 'FAIL: evidence kept for a passing run'; failures=1; }
exit_check degraded 0
[ -d "${work}/failures" ] || { printf '%s\n' 'FAIL: no evidence for a degraded run that exits 0'; failures=1; }
exit_check unknown 143 false
[ -d "${work}/failures" ] || { printf '%s\n' 'FAIL: no evidence for a killed run'; failures=1; }

## A TERM during the capture must neither skip the power-off nor leave it 120s to shut down.
cat > "${work}/slow-shot" <<'EOS'
#!/bin/bash
true > "${SHOT_RUNS}"
exec sleep 3
EOS
chmod 0755 -- "${work}/slow-shot"
export SHOT_RUNS="${work}/shot-runs"
# shellcheck disable=SC2034,SC2030,SC2031  # read by on_exit
(
  clean_poweroff() { printf '%s\n' "${CLEAN_POWEROFF_ACPI_S:-120}" > "${work}/powered-off"; }
  GUESTCTL="${work}/slow-shot"; failure_evidence_dir=''; vm_started='true'; status='degraded'; run_finished='true'
  on_exit
) 2>/dev/null &
teardown=$!
for _ in $(seq 50); do
  [ ! -e "${SHOT_RUNS}" ] || break
  sleep 0.1
done
kill -TERM "${teardown}"
wait "${teardown}" || true
[ "$(cat -- "${work}/powered-off" 2>/dev/null)" = 5 ] \
  || { printf '%s\n' 'FAIL: a TERM during the teardown: no prompt power-off'; failures=1; }

## dm-vm-lock's deadline during the memory dump: its TERM must end the dump, so that the power-off
## still fits before the KILL.
cat > "${work}/slow-dump" <<'EOS'
#!/bin/bash
[ "$1" != 'debugvm' ] || exec sleep 20
EOS
cat > "${work}/deadline-run" <<'EOS'
#!/bin/bash
work="$1"
source "$2"
clean_poweroff() { true > "${work}/powered-off-in-time"; }
me='test'; vm='testvm'; GUESTCTL='false'; VBOXMANAGE="${work}/slow-dump"; VM_FAILURE_DIR="${work}/failures"
failure_evidence_dir=''; vm_started='true'; status='degraded'; run_finished='true'
on_exit
EOS
chmod 0755 -- "${work}/slow-dump"
timeout --signal=TERM --kill-after=5 2 bash "${work}/deadline-run" "${work}" "${here}/../../bin/dm-upgrade-regression" \
  >/dev/null 2>&1 || true
[ -e "${work}/powered-off-in-time" ] \
  || { printf '%s\n' 'FAIL: a deadline during the memory dump: killed before the power-off'; failures=1; }

## Format strings in the memory are no messages: they must neither crowd out a real one nor count as
## the kernel's version line.
mkdir -- "${work}/formats"
{ seq --format='BUG: format string %g %%d' 1500; printf '%s\n' 'Linux version 6.12.0 test' 'Kernel panic - not syncing: real'; } \
  | gzip > "${work}/formats/guest-memory.txt.gz"
summary="$(vm_failure_summary "${work}/formats")"
[[ "${summary}" == *'Kernel panic - not syncing: real'* ]] \
  || { printf '%s\n' 'FAIL: format strings hid a real panic'; failures=1; }
printf '%s\n' 'BUG: expected Linux version %d (got 0)' | gzip > "${work}/formats/guest-memory.txt.gz"
summary="$(vm_failure_summary "${work}/formats")"
[[ "${summary}" == *'Guest kernel: UNKNOWN'* ]] \
  || { printf '%s\n' 'FAIL: a format string counted as a readable kernel'; failures=1; }

## A memory text that cannot be read to its end must not look like a clean kernel.
mkdir -- "${work}/cut"
{ printf '%s\n' 'Linux version 6.12.0 test'; seq 200000; printf '%s\n' 'Kernel panic - not syncing: end'; } \
  | gzip > "${work}/cut/guest-memory.txt.gz"
truncate --size=100000 -- "${work}/cut/guest-memory.txt.gz"
summary="$(vm_failure_summary "${work}/cut")"
[[ "${summary}" == *'Guest kernel: UNKNOWN'* ]] \
  || { printf '%s\n' 'FAIL: an incomplete memory text was not reported as UNKNOWN'; failures=1; }

## A VM that another login session runs reads as powered off here.
# shellcheck disable=SC2317
vm_runs_elsewhere() { [ "${elsewhere}" = 'yes' ]; }
elsewhere='no'
( require_vm_idle ) || { printf '%s\n' 'FAIL: an idle VM was refused'; failures=1; }
elsewhere='yes'
if ( require_vm_idle ) 2>/dev/null; then
  printf '%s\n' 'FAIL: a VM run by another login session was accepted'
  failures=1
fi
[ "${failures}" -eq 0 ] || exit 1
printf '%s\n' 'PASS: evidence of a hung, degraded or killed run is kept'
