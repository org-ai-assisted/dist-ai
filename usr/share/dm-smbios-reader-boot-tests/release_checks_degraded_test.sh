#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins release-checks.bsh check 10 (the degraded-boot check): a CLEAN boot (`is-system-running`
## == running) PASSES; a DEGRADED boot FAILS and its `systemctl --failed` dump names the culprit.
## The single most dangerous silent-pass is a degraded-but-painted desktop reading green (e.g. a
## kloak.service restart-loop, or a systemd ordering cycle), so this check must trip on it.
## Canary-RED: pre-fix there is NO check 10 -- release_check_cmd 10 is empty -> this test FATALs on
## the old release-checks.bsh. It only passes once check 10 exists.
## PRECISE SB-gated tolerance (pins the design decision): a degraded boot whose ONLY failed unit is
## systemd-modules-load.service PASSES -- but ONLY under efi-secureboot, where the unsigned tirdad
## module cannot load (systemcheck --ci, check 8, tolerates the SAME case module-specifically).
## check 10 mirrors that EXACT gate: SecureBoot MUST be enabled (mokutil --sb-state), exactly ONE
## unit failed, and it is systemd-modules-load. It is NOT a blunt mask: a NON-SB modules-load
## failure (no signing excuse), modules-load PLUS another unit, a failed/empty enumeration, kloak,
## or an ordering cycle all FAIL.
## Drives the REAL RELEASE_CHECK_CMD[10] string (via the real release_check_cmd getter), with a
## stubbed systemctl on PATH -- no guest, no root, no systemd.

## style-ok: R-003 -- 3-space indent to match the dm-smbios-reader-boot-tests siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/release-checks.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FATAL: release-checks.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck source=./release-checks.bsh
source "${lib}"

cmd10="$(release_check_cmd 10)"
[ -n "${cmd10}" ] || { printf '%s\n' "FATAL: RELEASE_CHECK_CMD[10] is empty (no degraded-boot check)" >&2; exit 1; }

## Check 10 is a USER-session check that runs LAST in the user group, before the sysmaint step.
[ "${RELEASE_CHECK_SESSION[10]}" = user ] || { printf '%s\n' "FATAL: check 10 must be a user-session check" >&2; exit 1; }
case " ${RELEASE_CHECK_ORDER[*]} " in
   *" 8 10 "*) ;;
   *)
      printf '%s\n' "FATAL: check 10 must run immediately after check 8 in RELEASE_CHECK_ORDER (${RELEASE_CHECK_ORDER[*]})" >&2
      exit 1
      ;;
esac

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

work="$(mktemp --directory --tmpdir dmrt-degraded.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

stub_dir="${work}/bin"
install -d -- "${stub_dir}"
## systemctl stub: `is-system-running --wait` echoes SYS_STATE and exits 0 iff running; both the
## `--failed` evidence dump and the `list-units --state=failed` tolerance query echo FAILED_UNITS
## (each line begins with the failed unit name, as real systemctl --plain --no-legend prints).
cat > "${stub_dir}/systemctl" <<'EOF'
#!/bin/bash
if [ "$1" = is-system-running ]; then
  printf '%s\n' "${SYS_STATE}"
  [ "${SYS_STATE}" = running ] && exit 0 || exit 1
fi
case "$*" in
  *--failed* | *list-units*--state=failed* | *--state=failed*)
    [ -n "${FAILED_UNITS:-}" ] && printf '%s\n' "${FAILED_UNITS}"
    exit 0 ;;
esac
exit 0
EOF
chmod +x "${stub_dir}/systemctl"
## mokutil stub: `--sb-state` echoes "SecureBoot enabled/disabled" from SB_STATE (default enabled),
## as real mokutil prints. Gates check 10's degraded tolerance to the efi-secureboot case only.
cat > "${stub_dir}/mokutil" <<'EOF'
#!/bin/bash
if [ "$1" = --sb-state ]; then
  printf 'SecureBoot %s\n' "${SB_STATE:-enabled}"
fi
exit 0
EOF
chmod +x "${stub_dir}/mokutil"
export PATH="${stub_dir}:${PATH}"

## Run the REAL check 10 string in a subshell; capture its output + rc. SYS_STATE / FAILED_UNITS
## (exported) drive the stub.
run_check10() {
   local out rc=0
   out="$( eval "${cmd10}" 2>&1 )" || rc=$?
   LAST_OUT="${out}"
   return "${rc}"
}

## Default: SecureBoot ENABLED, so the tirdad tolerance is in force unless a case overrides SB_STATE.
export SB_STATE=enabled

export SYS_STATE=running FAILED_UNITS=""
r=0; run_check10 || r=$?
assert "check 10 PASSES a clean boot (is-system-running == running)" test "${r}" -eq 0
assert "PASS run echoes the state for evidence" grep -q "is-system-running: running" <<< "${LAST_OUT}"

export SYS_STATE=degraded FAILED_UNITS="kloak.service                loaded failed failed Anti keystroke deanonymization"
r=0; run_check10 || r=$?
assert "check 10 FAILS a degraded boot (kloak.service restart-loop)" test "${r}" -ne 0
assert "FAIL run dumps the failed unit (kloak.service) for diagnosis" grep -q "kloak.service" <<< "${LAST_OUT}"

## SB/tirdad parity: under efi-secureboot a degraded boot whose ONLY failed unit is
## systemd-modules-load.service is the expected healthy state (unsigned tirdad) -> PASS, == systemcheck --ci.
export SYS_STATE=degraded SB_STATE=enabled FAILED_UNITS="systemd-modules-load.service loaded failed failed Load Kernel Modules"
r=0; run_check10 || r=$?
assert "check 10 PASSES a degraded SB boot whose ONLY failed unit is systemd-modules-load.service (tirdad tolerance, == systemcheck --ci)" \
   test "${r}" -eq 0

## The tolerance is SB-GATED: the SAME single modules-load failure on a NON-SecureBoot boot has no
## signing excuse (a real module-load defect) and MUST FAIL. On the KVM lane (no SB) this is the live case.
export SYS_STATE=degraded SB_STATE=disabled FAILED_UNITS="systemd-modules-load.service loaded failed failed Load Kernel Modules"
r=0; run_check10 || r=$?
assert "check 10 FAILS the SAME modules-load-only failure when SecureBoot is DISABLED (no tirdad excuse without SB)" \
   test "${r}" -ne 0

## PRECISE, not a blunt mask: modules-load PLUS another failed unit still FAILS even under SB.
export SYS_STATE=degraded SB_STATE=enabled FAILED_UNITS=$'systemd-modules-load.service loaded failed failed Load Kernel Modules\nkloak.service                loaded failed failed Anti keystroke deanonymization'
r=0; run_check10 || r=$?
assert "check 10 FAILS when systemd-modules-load.service fails ALONGSIDE another unit (kloak) -- tolerance is single-unit, not blanket" \
   test "${r}" -ne 0

## A failed / empty failed-unit enumeration (e.g. D-Bus down) must NEVER read as a PASS: the captured
## list is empty -> count 0 != 1 -> not tolerated -> FAIL, even on a degraded SB boot.
export SYS_STATE=degraded SB_STATE=enabled FAILED_UNITS=""
r=0; run_check10 || r=$?
assert "check 10 FAILS a degraded boot whose failed-unit enumeration is empty (failed query is not a PASS)" \
   test "${r}" -ne 0

export SYS_STATE=degraded SB_STATE=enabled FAILED_UNITS="some-ordering-cycle.target     loaded failed failed Ordering cycle"
r=0; run_check10 || r=$?
assert "check 10 FAILS a degraded boot from a systemd ordering cycle" test "${r}" -ne 0

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
