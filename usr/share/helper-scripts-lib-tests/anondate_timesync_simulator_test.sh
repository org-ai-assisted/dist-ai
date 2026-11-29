#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 - 3-space indent matches the helper-scripts-lib-tests siblings.

## End-to-end time-sync simulator for the anondate clock-correction chain.
##
## Drives the REAL anondate-set -> anondate-get -> minimum-time-check end to end
## across the time-sync scenario matrix. The chain's decision depends only on the
## ordering of (current clock, Tor consensus middle range, build-date floor), so
## each scenario is simulated headless and non-root by placing the stubbed
## consensus + floor relative to the REAL current time -- no VM, no faketime, no
## clock change. The only stubs are the external world the chain consults:
##   - anondate (the Tor-consensus oracle: middle range, valid-after/until, the
##     in-valid-range verdict),
##   - minimum-unixtime-show (the build-date floor source),
##   - date --set (the one root action: recorded, never applied; every other
##     date use delegates to the real binary so time arithmetic stays correct),
##   - whoami (routes to the non-root sdwdate state path),
##   - tor_bootstrap_check.bsh (no network).
## anondate-set, anondate-get and minimum-time-check are the REAL checkout scripts.
##
## Proves the drop's defenses end to end: forward-only correction (a clock behind
## a live consensus or behind the build-date floor is moved forward), backward
## refusal (a stale/replayed consensus never moves the clock back), steady-state
## no-op (a healthy in-range clock is left untouched -- the case the in-range
## exit-4 regression broke), and the cold build-date floor rescue with no network.
## The attacker-influenceable Tor-log certificate lifetime is never an input: the
## chain has no code path that reads it (guarded separately by
## anondate_cert_path_removed_test.sh).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TMP ] || TMP=/tmp
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   repo="${HELPER_SCRIPTS_REPO}"
else
   repo=""
fi
anondate_set_subject="${repo}/usr/sbin/anondate-set"
anondate_get_subject="${repo}/usr/sbin/anondate-get"
minimum_time_check_subject="${repo}/usr/bin/minimum-time-check"
if [ -z "${repo}" ]; then
   anondate_set_subject='/usr/sbin/anondate-set'
   anondate_get_subject='/usr/sbin/anondate-get'
   minimum_time_check_subject='/usr/bin/minimum-time-check'
fi

for s in "${anondate_set_subject}" "${anondate_get_subject}" "${minimum_time_check_subject}"; do
   if [ ! -r "${s}" ]; then
      printf '%s\n' "FATAL: subject not readable at '${s}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
      exit 1
   fi
done
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

## The real helper-scripts libs the subjects source (was_executed, has,
## check_is_not_empty_and_only_one_line). tor_bootstrap_check.bsh is stubbed (no
## network); the rest must be the REAL ones.
real_hs="${repo}/usr/libexec/helper-scripts"
[ -n "${repo}" ] || real_hs="/usr/libexec/helper-scripts"
for b in check_runtime.bsh strings.bsh has.bsh; do
   if [ ! -r "${real_hs}/${b}" ]; then
      printf '%s\n' "FATAL: real ${b} not readable at '${real_hs}'." >&2
      exit 1
   fi
done

work_dir="$(mktemp --directory -- "${TMP}/anondate-timesync-sim.XXXXXX")"
test_cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
}
trap test_cleanup_handler EXIT

test_failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; test_failures=$((test_failures + 1)); }

bin_dir="${work_dir}/bin"
hs_dir="${work_dir}/hs"
state_dir="${work_dir}/state"
set_record_file="${work_dir}/clock-set-record.txt"
mkdir -- "${bin_dir}"
mkdir -p -- "${hs_dir}/usr/libexec/helper-scripts"
mkdir -- "${state_dir}"

## anondate: the Tor-consensus oracle. Answers from the per-scenario STUB_* env.
cat >"${bin_dir}/anondate" <<'STUB'
#!/bin/bash
case "$1" in
   --show-middle-range)
      if [ "${STUB_HAS_CONSENSUS}" = "1" ]; then
         printf '%s\n' "${STUB_MIDDLE}"
      else
         exit 1
      fi
      ;;
   --show-valid-after) printf '%s\n' "${STUB_VALID_AFTER}" ;;
   --show-valid-until) printf '%s\n' "${STUB_VALID_UNTIL}" ;;
   --current-time-in-valid-range) exit "${STUB_IN_RANGE}" ;;
   ## A cert-lifetime query must never reach here post-drop: fail loud so a
   ## regression reintroducing Tor-log cert trust is caught, not masked by exit 0.
   --*cert*) printf '%s\n' "anondate stub: unexpected cert query: $1" >&2; exit 99 ;;
   *) exit 0 ;;
esac
STUB

## minimum-unixtime-show: the build-date floor. stdout=unixtime, stderr=human.
cat >"${bin_dir}/minimum-unixtime-show" <<'STUB'
#!/bin/bash
printf '%s\n' "${STUB_FLOOR_UNIXTIME}"
printf '%s\n' "${STUB_FLOOR_HUMAN}" >&2
STUB

## date: intercept the clock SET (a root action) -- record it, never apply it.
## Every other date use delegates to the real binary so arithmetic is faithful.
cat >"${bin_dir}/date" <<'STUB'
#!/bin/bash
args=("$@")
i=0
while [ "${i}" -lt "${#args[@]}" ]; do
   if [ "${args[${i}]}" = "--set" ]; then
      printf '%s\n' "${args[$((i + 1))]:-}" >> "${SET_RECORD_FILE}"
      printf '%s\n' "simulated clock set: ${args[$((i + 1))]:-}"
      exit 0
   fi
   i=$((i + 1))
done
exec /usr/bin/date "${args[@]}"
STUB

## whoami: route anondate-set/anondate-get to the non-root sdwdate state path
## (the ANONDATE_STATE_FOLDER override then redirects writes to the temp dir).
cat >"${bin_dir}/whoami" <<'STUB'
#!/bin/bash
printf 'sdwdate\n'
STUB

chmod +x -- "${bin_dir}/anondate" "${bin_dir}/minimum-unixtime-show" \
   "${bin_dir}/date" "${bin_dir}/whoami"

## Mirror the real libexec via SYMLINKS (a symlink resolves to the source, so it
## cannot drift -- unlike a copy the convention forbids): anondate-set/-get source
## strings.bsh, which transitively pulls in wc-test.sh and check_runtime.bsh, all
## from HELPER_SCRIPTS_PATH, so a hand-picked subset silently breaks when a new
## dependency is added. Only tor_bootstrap_check.bsh is a real stub (so
## anondate-get sees 0% without a live Tor); every other lib stays the real file.
for real_file in "${real_hs}"/*; do
   base="$(basename -- "${real_file}")"
   if [ "${base}" = "tor_bootstrap_check.bsh" ]; then
      continue
   fi
   ln -s -- "${real_file}" "${hs_dir}/usr/libexec/helper-scripts/${base}"
done
cat >"${hs_dir}/usr/libexec/helper-scripts/tor_bootstrap_check.bsh" <<'STUB'
check_tor_bootstrap_helper() { tor_bootstrap_percent=0; }
STUB

## The subject scripts resolve on PATH from the checkout; the stubs shadow them.
sim_path="${bin_dir}:${repo}/usr/sbin:${repo}/usr/bin:${PATH}"
if [ -z "${repo}" ]; then
   sim_path="${bin_dir}:${PATH}"
fi

now="$(/usr/bin/date --utc "+%s")"
human_at() {
   ## human-readable UTC time at now + "$1" seconds
   /usr/bin/date --utc --date="@$((now + $1))" "+%Y-%m-%d %H:%M:%S"
}

## run_scenario <name> <has_consensus 0|1> <valid_after_off> <in_range_exit> \
##              <floor_off> <expect_exit> <expect_set none|middle|floor>
## Offsets are seconds relative to the REAL current time. <in_range_exit> is the
## exit code anondate's --current-time-in-valid-range returns: 0 = clock IN the
## consensus window, non-zero = outside it. The consensus is valid three hours;
## middle range = valid_after + 1h30m, valid_until = valid_after + 3h (anondate's
## own arithmetic, mirrored here to build the oracle's answers).
HOUR=3600
run_scenario() {
   local name="$1" has_consensus="$2" va_off="$3" in_range="$4" \
      floor_off="$5" expect_exit="$6" expect_set="$7"

   STUB_HAS_CONSENSUS="${has_consensus}"
   STUB_IN_RANGE="${in_range}"
   STUB_VALID_AFTER="$(human_at "${va_off}")"
   STUB_VALID_UNTIL="$(human_at "$((va_off + 3 * HOUR))")"
   STUB_MIDDLE="$(human_at "$((va_off + HOUR + HOUR / 2))")"
   STUB_FLOOR_UNIXTIME="$((now + floor_off))"
   STUB_FLOOR_HUMAN="$(human_at "${floor_off}")"
   export STUB_HAS_CONSENSUS STUB_IN_RANGE STUB_VALID_AFTER STUB_VALID_UNTIL \
      STUB_MIDDLE STUB_FLOOR_UNIXTIME STUB_FLOOR_HUMAN SET_RECORD_FILE="${set_record_file}"

   printf '%s' '' >"${set_record_file}"

   local rc=0
   PATH="${sim_path}" HELPER_SCRIPTS_PATH="${hs_dir}" \
      ANONDATE_STATE_FOLDER="${state_dir}" \
      bash "${anondate_set_subject}" >/dev/null 2>&1 || rc=$?

   local recorded
   recorded="$(cat "${set_record_file}")"

   ## expected recorded clock-set value
   local want_set=""
   case "${expect_set}" in
      none)
         want_set=""
         ;;
      middle)
         want_set="${STUB_MIDDLE}"
         ;;
      floor)
         want_set="${STUB_FLOOR_HUMAN}"
         ;;
   esac

   if [ "${rc}" != "${expect_exit}" ]; then
      fail "${name}: anondate-set exit ${rc}, expected ${expect_exit} (set-record '${recorded}')"
      return 0
   fi
   if [ "${recorded}" != "${want_set}" ]; then
      fail "${name}: clock set to '${recorded}', expected '${want_set}'"
      return 0
   fi
   if [ -z "${want_set}" ]; then
      pass "${name}: clock untouched (exit ${rc}), ok"
   else
      pass "${name}: clock moved forward to '${recorded}' (exit ${rc}), ok"
   fi
}

DAY="$((24 * HOUR))"

## A. Cold image, clock behind a live consensus: consensus sits ~12h ahead of the
## slow clock (outside the window), middle above the floor -> corrected FORWARD to
## the consensus middle range.
run_scenario "A cold-behind + live consensus" 1 "$((12 * HOUR))" 1 "$((-100 * DAY))" 0 middle

## B1. Stale/replayed consensus (Tor still on an old consensus), clock correct:
## middle is ~12h in the past but above the floor -> anondate-set REFUSES to move
## the clock backward.
run_scenario "B1 stale consensus above floor" 1 "$((-12 * HOUR))" 1 "$((-100 * DAY))" 3 none

## B2. Stale consensus whose middle is even below the build-date floor -> the floor
## is emitted, still in the past -> no backward move.
run_scenario "B2 stale consensus below floor" 1 "$((-200 * DAY))" 1 "$((-100 * DAY))" 3 none

## C. Clock inside the consensus window but BELOW the build-date floor (clock set
## before the software was built) -> raised FORWARD to the floor.
run_scenario "C in-range but below floor" 1 "$((-HOUR))" 0 "$((2 * HOUR))" 0 floor

## D. Healthy steady state: clock in range and above the floor -> left UNTOUCHED
## (the case the in-range exit-4 regression broke).
run_scenario "D in-range healthy steady state" 1 "$((-HOUR))" 0 "$((-100 * DAY))" 3 none

## E1. No consensus (cold, Tor not up), clock already past the floor -> no change.
run_scenario "E1 no consensus, clock ok" 0 0 0 "$((-100 * DAY))" 3 none

## E2. No consensus AND clock behind the build-date floor -> the floor rescues it
## FORWARD with no network.
run_scenario "E2 no consensus, cold floor rescue" 0 0 0 "$((2 * HOUR))" 0 floor

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: anondate clock chain corrects forward only, floors to the build date, and never moves backward."
