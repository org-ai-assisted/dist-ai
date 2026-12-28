#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## vbox-boot-repeat must count a hung boot, keep its evidence, go on, and exit 1 -- and must not touch
## a VM that is already running. Drives the real tool; only the VM tools are stubs. No VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/vbox-boot-repeat"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: vbox-boot-repeat not found at ${tool}" >&2; exit 1; }

work="$(mktemp --directory --tmpdir vbox-boot-repeat.XXXXXX)"
# shellcheck disable=SC2317  # invoked via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

export STATE="${work}/state"
export RECORD="${work}/record"
export VM_FAILURE_DIR="${work}/failures"
export VBOX_CAPTURE_LIMIT_S=2
export VBOX_BOOT_REPEAT_SETTLE=0
export DM_VM_LOCK_HELD=work
VM_UUID="$(cat /proc/sys/kernel/random/uuid)"
export VM_UUID

cat > "${work}/guestctl" <<'EOS'
#!/bin/bash
printf '%s\n' 'PNG' > "$3"
EOS
cat > "${work}/VBoxHeadless" <<'EOS'
#!/bin/bash
## Waits without a child process that would outlive it.
read -r -t 60 <> <(:) || true
EOS
## Boot number HANG_AT never logs VBoxService.
cat > "${work}/vboxmanage" <<'EOS'
#!/bin/bash
printf '%s\n' "$*" >> "${RECORD}"
case "$*" in
  *--machinereadable)
    printf '%s\n' "VMState=\"$(cat -- "${STATE}")\"" "UUID=\"${VM_UUID}\""
    ;;
  'snapshot '*' restore live')
    printf '%s\n' 'saved' > "${STATE}"
    ;;
  'startvm '*)
    [ "${STUB_FAIL:-}" != 'start' ] || exit 1
    printf '%s\n' 'running' > "${STATE}"
    ;;
  'controlvm '*' poweroff')
    printf '%s\n' 'poweroff' > "${STATE}"
    ;;
  *' --log 0')
    [ "${STUB_FAIL:-}" != 'log' ] || exit 1
    if [ "${STUB_FAIL:-}" = 'two-lines' ]; then
      printf '%s\n' '00:00:01 VMMDev: Guest Log: BIOS: Booting' '00:00:02 Host note: VBoxService did not respond'
      exit 0
    fi
    [ "${STUB_FAIL:-}" != 'log-hangs' ] || exec sleep 60
    if [ "${STUB_FAIL:-}" = 'log-once' ] && [ "$(tail --lines=2 -- "${RECORD}" | grep --count -- ' --log 0$')" = 2 ]; then
      exit 1
    fi
    if [ "${STUB_FAIL:-}" = 'late' ] && [ ! -e "${STATE}.late" ]; then
      ## The first look takes longer than the limit and finds nothing.
      true > "${STATE}.late"
      sleep 1.5
      exit 0
    fi
    [ "$(grep --count '^startvm ' -- "${RECORD}")" = "${HANG_AT}" ] \
      || printf '%s\n' '00:00:16.7 VMMDev: Guest Log: 00:00:00.0 main     VBoxService 7.2.12'
    ;;
esac
EOS
chmod 0755 -- "${work}/guestctl" "${work}/vboxmanage" "${work}/VBoxHeadless"
export GUESTCTL="${work}/guestctl"
export VBOXMANAGE="${work}/vboxmanage"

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
## $1: VM state at the start, $2: boot that hangs (0 = none), $3: snapshot. Sets rc.
repeat() {
  printf '%s\n' "$1" > "${STATE}"
  true > "${RECORD}"
  rc=0
  HANG_AT="$2" "${tool}" --vm testvm --snapshot "${3:-start}" --boots 3 --limit 1 > "${work}/out" 2>&1 || rc=$?
}
evidence_dirs() { find "${work}/failures" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc --lines; }

repeat poweroff 0
assert "no hang: exit 0" test "${rc}" -eq 0
assert "no hang: no evidence kept" test "$(evidence_dirs)" -eq 0

repeat poweroff 2
assert "a hang: exit 1" test "${rc}" -eq 1
assert "a hang: counted, and the loop went on" grep --quiet --fixed-strings -- '1 of 3 boots hung' "${work}/out"
assert "a hang: evidence kept once" test "$(evidence_dirs)" -eq 1
assert "every boot starts from the snapshot" test "$(grep --count --line-regexp 'snapshot testvm restore start' "${RECORD}")" -eq 3
assert "the VM ends powered off" test "$(cat -- "${STATE}")" = poweroff

repeat poweroff 0 live
assert "a snapshot of a running VM: exit 2" test "${rc}" -eq 2
assert "a snapshot of a running VM: not resumed" test -z "$(grep '^startvm' "${RECORD}" || true)"

STUB_FAIL=start repeat poweroff 0
assert "a failed start: exit 2" test "${rc}" -eq 2
assert "a failed start: a VM someone else started is not powered off" test -z "$(grep '^controlvm' "${RECORD}" || true)"

STUB_FAIL=log repeat poweroff 0
assert "unreadable VBox.log: exit 2, not a hang" test "${rc}" -eq 2
assert "unreadable VBox.log: the VM ends powered off" test "$(cat -- "${STATE}")" = poweroff

STUB_FAIL=log-hangs repeat poweroff 0
assert "a VBoxManage that hangs: exit 2, not a hung boot" test "${rc}" -eq 2

STUB_FAIL=two-lines repeat poweroff 0
assert "a guest log line and VBoxService on different lines: hung" test "${rc}" -eq 1

STUB_FAIL=late repeat poweroff 0
assert "a guest that comes up right at the limit is not a hang" test "${rc}" -eq 0

STUB_FAIL=log-once repeat poweroff 0
assert "a boot seen as up stays up" test "${rc}" -eq 0

printf '%s\n' poweroff > "${STATE}"
true > "${RECORD}"
HANG_AT=1 "${tool}" --vm testvm --snapshot start --boots 1 --limit 60 > "${work}/out" 2>&1 &
killed_run=$!
for _ in $(seq 50); do
  ! grep --quiet '^startvm' "${RECORD}" || break
  sleep 0.1
done
sleep 0.5
kill -TERM "${killed_run}"
rc=0
wait "${killed_run}" || rc=$?
assert "a killed run: exit 143" test "${rc}" -eq 143
assert "a killed run: the VM ends powered off" test "$(cat -- "${STATE}")" = poweroff

## Another login session runs the VM, while VBoxManage here says "poweroff".
## A narrow COLUMNS must not cut the UUID off the process list.
"${work}/VBoxHeadless" --comment a-virtual-machine-with-a-name-that-fills-the-first-eighty-columns --startvm "${VM_UUID}" &
other_session=$!
COLUMNS=80 repeat poweroff 0
kill "${other_session}"
assert "running in another session: exit 2" test "${rc}" -eq 2
assert "running in another session: snapshot not restored" test -z "$(grep '^snapshot' "${RECORD}" || true)"

repeat running 0
assert "a running VM: exit 2" test "${rc}" -eq 2
assert "a running VM: not touched" test -z "$(grep --extended-regexp '^(snapshot|startvm|controlvm)' "${RECORD}" || true)"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
