#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A failed run must save the screen, VBox.log and memory text of a VM that is still up BEFORE
## on_exit powers it off: afterwards nothing is left to tell why a boot hung.
## Drives the REAL on_exit; only the VM tools are stubs that record their calls. No VM, no root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${here}/../dist-ai-tests-common/proc-lib.bash"
tool="${here}/../../bin/dm-whonix-pair"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: dm-whonix-pair not found at ${tool}" >&2; exit 1; }

work="$(mktemp --directory --tmpdir dm-whonix-pair-failure.XXXXXX)"
# shellcheck disable=SC2317  # invoked via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

export RECORD="${work}/record"
export VM_FAILURE_DIR="${work}/failures"
export VBOX_CAPTURE_LIMIT_S=2

cat > "${work}/guestctl" <<'EOF'
#!/bin/bash
## args: <vm> shot <path>
printf '%s\n' "shot $1" >> "${RECORD}"
[ "${STUB_MODE:-}" != 'fail' ] || exit 1
[ "${STUB_MODE:-}" != 'hang' ] || exec sleep 60
printf '%s\n' "PNG-for-$1" > "$3"
EOF
cat > "${work}/vboxmanage" <<'EOF'
#!/bin/bash
case "$*" in
   *--machinereadable*)
      if [ "${STUB_MODE:-}" != 'never-off' ] && [ -e "${RECORD}.off-$2" ]; then
         printf '%s\n' 'VMState="poweroff"'
      else
         printf '%s\n' 'VMState="running"'
      fi
      exit 0
      ;;
   'controlvm '*' poweroff')
      printf '%s\n' "poweroff $2" >> "${RECORD}"
      true > "${RECORD}.off-$2"
      exit 0
      ;;
   'showvminfo '*' --log 0')
      printf '%s\n' "log $2" >> "${RECORD}"
      ;;
   'debugvm '*)
      printf '%s\n' "$3 $2" >> "${RECORD}"
      ;;
   *)
      exit 0
      ;;
esac
[ "${STUB_MODE:-}" != 'fail' ] || exit 1
[ "${STUB_MODE:-}" != 'hang' ] || exec sleep 60
if [ "$3" = 'dumpvmcore' ] && [ "${STUB_MODE:-}" = 'empty-memory' ]; then
   true > "${4#--filename=}"
elif [ "$3" = 'dumpvmcore' ]; then
   printf '\0\1%s\0' 'Linux version 6.12 test' "${STUB_KERNEL_TEXT:-nothing special}" > "${4#--filename=}"
fi
printf '%s\n' "output of $*"
EOF
## Exits through the real on_exit. args: <tool> <mode> <shot-dir> <ws-started> <rc|wait|after-false>
cat > "${work}/driver" <<'EOF'
#!/bin/bash
set -o errexit
set -o nounset
set -o pipefail
source "$1"
mode="$2"
shot_dir="$3"
target='virtualbox'
gw='GW'
ws='WS'
gw_started='true'
ws_started="$4"
nictrace_pcap="${6:-}"
trap on_exit EXIT
printf '%s\n' 'ready' >> "${RECORD}"
while [ "$5" = 'wait' ]; do
   sleep 0.2
done
## A signal during the substitution hands the EXIT trap the status 1 of the test before it.
if [ "$5" = 'after-false' ]; then
   [ -n '' ] || ignored="$(sleep 60)"
fi
run_finished='true'
exit "$5"
EOF
chmod 0755 -- "${work}/guestctl" "${work}/vboxmanage" "${work}/driver"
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

## Exit a real run with RC through the real on_exit, Gateway up. Prints the resulting exit code.
run_exit() {
   local want_rc="$1" run_mode="$2" stub_mode="${3:-}" got=0
   safe-rm --recursive --force -- "${work}/failures" "${work}/shots" "${RECORD}" "${RECORD}.off-GW"
   mkdir --parents -- "${work}/shots"
   true > "${RECORD}"
   STUB_MODE="${stub_mode}" "${work}/driver" "${tool}" "${run_mode}" "${work}/shots" false "${want_rc}" \
      >/dev/null 2>&1 || got=$?
   printf '%s\n' "${got}"
}
line_of() { grep --line-number --max-count=1 --line-regexp --fixed-strings -- "$1" "${RECORD}" | cut --delimiter=: --fields=1 || true; }
before() {
   local a b
   a="$(line_of "$1")"
   b="$(line_of "$2")"
   [ -n "${a}" ] && [ -n "${b}" ] && [ "${a}" -lt "${b}" ]
}
kept() { compgen -G "${work}/failures/*-gateway.*/$1" >/dev/null; }

rc="$(run_exit 2 functional)"
assert "exit code kept" test "${rc}" -eq 2
for step in 'shot GW' 'log GW' 'dumpvmcore GW'; do
   assert "'${step}' runs before the power-off" before "${step}" 'poweroff GW'
done
for name in screen.png VBox.log guest-memory.txt.gz; do
   assert "${name} kept" kept "${name}"
done
assert "the guest's kernel log is in the kept memory text" \
   grep --quiet --fixed-strings -- 'Linux version 6.12 test' \
   <(zcat -- "${work}"/failures/*-gateway.*/guest-memory.txt.gz)
assert "the raw memory dump is not kept" test -z "$(compgen -G "${work}/failures/*/guest.core" || true)"
assert "evidence directory is private" \
   test "$(stat --format=%a -- "${work}"/failures/*-gateway.*)" = 700
assert "functional lane publishes the frame" test -s "${work}/shots/97-gateway-at-failure.png"
assert "a VM that was not started is not captured" test -z "$(line_of 'shot WS')"

## The first look at the evidence, written next to it.
summary_has() { grep --quiet --fixed-strings -- "$1" "${work}"/failures/*-gateway.*/summary.txt; }
assert "summary: guest services never came up" summary_has 'no sign of VBoxService'
assert "summary: missing Guest Additions named as a cause" summary_has 'may lack Guest Additions'
assert "summary: no kernel problem claimed" summary_has 'no known problem message found'
STUB_KERNEL_TEXT='WARNING: CPU: 1 PID: 304 at kernel/rcu/tree_exp.h:772 rcu_exp_handler+0x5c/0xf0' run_exit 2 functional >/dev/null
assert "summary: kernel warning shown" summary_has 'WARNING: CPU: 1 PID: 304'
assert "summary: vboxguest bug named" summary_has 'issues/940'
STUB_KERNEL_TEXT='BUG: soft lockup - CPU#1 stuck for 26s! [modprobe:300]' run_exit 2 functional >/dev/null
assert "summary: other kernel bug shown" summary_has 'BUG: soft lockup - CPU#1'
assert "summary: other kernel bug not called the vboxguest bug" test -z "$(summary_has 'issues/940' && printf '%s' found)"
STUB_KERNEL_TEXT='WARNING: CPU: %d PID: %d at %s:%d %pS' run_exit 2 functional >/dev/null
assert "summary: a bare message text of the kernel image is not a problem" summary_has 'no known problem message found'
for text in 'BUG: Internal error: Unexpected alteration of l3 expression' 'BUG: chain length is 0' \
   'BUG: string_is_utf8() called with NULL str but non-zero len.' 'BUG: timeout < 0' 'Oops: md debug already started'; do
   STUB_KERNEL_TEXT="${text}" run_exit 2 functional >/dev/null
   assert "summary: text of a program is not a kernel problem: ${text}" summary_has 'no known problem message found'
done
STUB_KERNEL_TEXT="$(seq --format='BUG: Internal error: %g' 1500; printf '%s\n' 'Kernel panic - not syncing: real')" \
   run_exit 2 functional >/dev/null
assert "summary: many texts of a program do not hide a kernel panic" summary_has 'Kernel panic - not syncing: real'
run_exit 2 functional fail >/dev/null
assert "summary: unreadable memory is reported as UNKNOWN" summary_has 'Guest kernel: UNKNOWN'
run_exit 2 functional empty-memory >/dev/null
assert "summary: empty memory is reported as UNKNOWN" summary_has 'Guest kernel: UNKNOWN'
STUB_KERNEL_TEXT='CAPTURE-CUT-OFF: the rest of the memory was not read' run_exit 2 functional >/dev/null
assert "summary: a cut-off capture is reported as UNKNOWN" summary_has 'Guest kernel: UNKNOWN'

rc="$(run_exit 5 leak)"
assert "leak lane: evidence kept" kept screen.png
assert "leak lane: frame NOT published" test ! -e "${work}/shots/97-gateway-at-failure.png"

rc="$(run_exit 2 functional fail)"
assert "failing capture: exit code kept" test "${rc}" -eq 2
assert "failing capture: VM still powered off" test -n "$(line_of 'poweroff GW')"

rc="$(run_exit 2 functional hang)"
assert "hanging capture: exit code kept" test "${rc}" -eq 2
assert "hanging capture: VM still powered off" test -n "$(line_of 'poweroff GW')"

## dm-vm-lock ends an overdue run with TERM, then KILL 30s later. With BOTH VMs up and every capture
## command hanging, the power-offs must come before that KILL -- also when the TERM arrives while
## on_exit is already saving the evidence of a failed run.
for how in wait after-false 2; do
   safe-rm --recursive --force -- "${work}/failures" "${RECORD}" "${RECORD}.off-GW" "${RECORD}.off-WS"
   true > "${RECORD}"
   term_at='ready'
   [ "${how}" != 2 ] || term_at='shot GW'
   STUB_MODE=hang proc_term_when_logged "${term_at}" "${RECORD}" \
      env --unset=VBOX_CAPTURE_LIMIT_S "${work}/driver" "${tool}" functional '' true "${how}" >/dev/null 2>&1 || true
   assert "TERM (${how}): capture was attempted" test -n "$(line_of 'shot GW')"
   assert "TERM (${how}): Gateway powered off before the KILL" test -n "$(line_of 'poweroff GW')"
   assert "TERM (${how}): Workstation powered off before the KILL" test -n "$(line_of 'poweroff WS')"
done

## bash reports status 0 to the EXIT trap of a killed script: that must not read as a clean pass,
## which would skip the evidence and DELETE the Gateway capture of a leak run.
safe-rm --recursive --force -- "${work}/failures" "${RECORD}" "${RECORD}.off-GW" "${RECORD}.off-WS"
true > "${RECORD}"
printf '%s\n' 'packets' > "${work}/gw.pcap"
LEAK_ARTIFACT_DIR="${work}/artifacts" TCPDUMP=true proc_term_when_logged ready "${RECORD}" \
   "${work}/driver" "${tool}" leak '' true wait "${work}/gw.pcap" >/dev/null 2>&1 || true
assert "killed run: evidence kept" kept screen.png
assert "killed leak run: Gateway capture preserved" \
   test -n "$(find "${work}/artifacts" -name '*.pcap' 2>/dev/null)"

## A TERM that lands while on_exit waits for the power-off kills that wait, not the rest of on_exit.
safe-rm --recursive --force -- "${work}/failures" "${work}/artifacts" "${RECORD}.off-GW" "${RECORD}.off-WS"
true > "${RECORD}"
printf '%s\n' 'packets' > "${work}/gw.pcap"
STUB_MODE=never-off LEAK_ARTIFACT_DIR="${work}/artifacts" TCPDUMP=true proc_term_when_logged 'poweroff GW' "${RECORD}" \
   "${work}/driver" "${tool}" leak '' true 5 "${work}/gw.pcap" >/dev/null 2>&1 || true
assert "TERM during the power-off wait: Gateway capture preserved" \
   test -n "$(find "${work}/artifacts" -name '*.pcap' 2>/dev/null)"

rc=0
env --unset=HOME --unset=VM_FAILURE_DIR XDG_DATA_HOME="${work}" "${tool}" --help >/dev/null || rc=$?
assert "starts without HOME" test "${rc}" -eq 0

safe-rm --force -- "${RECORD}.off-WS"
rc="$(run_exit 0 functional)"
assert "passing run: exit code kept" test "${rc}" -eq 0
assert "passing run: nothing captured" test ! -e "${work}/failures"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
