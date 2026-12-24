#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 - 3-space indent matches the helper-scripts-lib-tests siblings.

## Validates anondate's Tor-consensus time arithmetic, driving the REAL anondate
## with the two consensus readers stubbed. anondate reads the consensus
## valid-after / valid-until from
## "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/tor_consensus_valid-{after,until}.py"
## (overridable base, so a checkout / this test can substitute them without a live
## Tor); it derives everything else by arithmetic:
##   - middle range   = valid_after + 1h30m
##   - valid_until     MUST equal valid_after + 3h (a sanity guard; otherwise error)
##   - in valid range  iff valid_after <= now <= valid_after + 2h30m
## This is also the regression canary for the overridable reader path: a revert to
## the hardcoded /usr/libexec readers would ignore the stubs, query the real Tor,
## and fail here.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   repo="${HELPER_SCRIPTS_REPO}"
else
   repo=""
fi
anondate_subject="${repo}/usr/sbin/anondate"
[ -n "${repo}" ] || anondate_subject='/usr/sbin/anondate'

if [ ! -r "${anondate_subject}" ]; then
   printf '%s\n' "FATAL: subject not readable at '${anondate_subject}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
   exit 1
fi
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

real_hs="${repo}/usr/libexec/helper-scripts"
[ -n "${repo}" ] || real_hs="/usr/libexec/helper-scripts"
for b in check_runtime.bsh strings.bsh; do
   if [ ! -r "${real_hs}/${b}" ]; then
      printf '%s\n' "FATAL: real ${b} not readable at '${real_hs}'." >&2
      exit 1
   fi
done

work_dir="$(mktemp --directory -- "${TMP}/anondate-consensus-math.XXXXXX")"
test_cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
}
trap test_cleanup_handler EXIT

test_failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; test_failures=$((test_failures + 1)); }

bin_dir="${work_dir}/bin"
hs_dir="${work_dir}/hs"
mkdir -- "${bin_dir}"
mkdir -p -- "${hs_dir}/usr/libexec/helper-scripts"

## whoami=sdwdate so anondate's root_check passes non-root.
cat >"${bin_dir}/whoami" <<'STUB'
#!/bin/bash
printf 'sdwdate\n'
STUB
chmod +x -- "${bin_dir}/whoami"

## Mirror the real libexec via SYMLINKS (a symlink resolves to the source, so it
## cannot drift -- unlike a copy the convention forbids): anondate sources
## strings.bsh, which transitively pulls in wc-test.sh and check_runtime.bsh, all
## from HELPER_SCRIPTS_PATH, so a hand-picked subset silently breaks when a new
## dependency is added. Only the two consensus readers are real stubs (they query
## live Tor via stem otherwise); every other lib stays the real file.
for real_file in "${real_hs}"/*; do
   base="$(basename -- "${real_file}")"
   if [ "${base}" = "tor_consensus_valid-after.py" ] \
      || [ "${base}" = "tor_consensus_valid-until.py" ]; then
      continue
   fi
   ln -s -- "${real_file}" "${hs_dir}/usr/libexec/helper-scripts/${base}"
done

## The two consensus readers: emit the per-scenario STUB_* times.
cat >"${hs_dir}/usr/libexec/helper-scripts/tor_consensus_valid-after.py" <<'STUB'
#!/bin/bash
printf '%s\n' "${STUB_VALID_AFTER}"
STUB
cat >"${hs_dir}/usr/libexec/helper-scripts/tor_consensus_valid-until.py" <<'STUB'
#!/bin/bash
printf '%s\n' "${STUB_VALID_UNTIL}"
STUB
chmod +x -- \
   "${hs_dir}/usr/libexec/helper-scripts/tor_consensus_valid-after.py" \
   "${hs_dir}/usr/libexec/helper-scripts/tor_consensus_valid-until.py"

HOUR=3600
now="$(/usr/bin/date --utc "+%s")"
human_at() {
   /usr/bin/date --utc --date="@$((now + $1))" "+%Y-%m-%d %H:%M:%S"
}

## run anondate with a chosen valid_after offset and valid_until offset (both
## relative to now); sets globals res_rc and res_out.
res_rc=0
res_out=""
run_anondate() {
   local va_off="$1" vu_off="$2" option="$3"
   STUB_VALID_AFTER="$(human_at "${va_off}")"
   STUB_VALID_UNTIL="$(human_at "${vu_off}")"
   export STUB_VALID_AFTER STUB_VALID_UNTIL
   res_rc=0
   res_out="$(PATH="${bin_dir}:${PATH}" HELPER_SCRIPTS_PATH="${hs_dir}" \
      bash "${anondate_subject}" "${option}" 2>/dev/null)" || res_rc=$?
}

## 1. --show-valid-after echoes the reader verbatim.
run_anondate "$((-HOUR))" "$((2 * HOUR))" --show-valid-after
want="$(human_at "$((-HOUR))")"
if [ "${res_rc}" = "0" ] && [ "${res_out}" = "${want}" ]; then
   pass "--show-valid-after echoes the consensus valid-after"
else
   fail "--show-valid-after: got rc '${res_rc}' out '${res_out}', expected '${want}'"
fi

## 2. --show-valid-until echoes the reader verbatim.
run_anondate "$((-HOUR))" "$((2 * HOUR))" --show-valid-until
want="$(human_at "$((2 * HOUR))")"
if [ "${res_rc}" = "0" ] && [ "${res_out}" = "${want}" ]; then
   pass "--show-valid-until echoes the consensus valid-until"
else
   fail "--show-valid-until: got rc '${res_rc}' out '${res_out}', expected '${want}'"
fi

## 3. --show-middle-range = valid_after + 1h30m.
run_anondate "$((-HOUR))" "$((2 * HOUR))" --show-middle-range
want="$(human_at "$((-HOUR + HOUR + HOUR / 2))")"
if [ "${res_rc}" = "0" ] && [ "${res_out}" = "${want}" ]; then
   pass "--show-middle-range is valid_after + 1h30m"
else
   fail "--show-middle-range: got rc '${res_rc}' out '${res_out}', expected '${want}' (valid_after + 1h30m)"
fi

## 4. in range: now is inside [valid_after, valid_after + 2h30m].
## valid_after = now - 1h (window [-1h, +1h30m]) -> now is inside -> exit 0.
run_anondate "$((-HOUR))" "$((2 * HOUR))" --current-time-in-valid-range
if [ "${res_rc}" = "0" ]; then
   pass "--current-time-in-valid-range: in-window clock accepted (exit 0)"
else
   fail "--current-time-in-valid-range: in-window clock got exit '${res_rc}', expected 0"
fi

## 5. clock AFTER the window: valid_after = now - 3h (window [-3h, -30m]) ->
## now is past valid_until-30m -> not in range -> non-zero.
run_anondate "$((-3 * HOUR))" "$((0 * HOUR))" --current-time-in-valid-range
if [ "${res_rc}" != "0" ]; then
   pass "--current-time-in-valid-range: clock past the window rejected (exit ${res_rc})"
else
   fail "--current-time-in-valid-range: clock past the window was accepted (exit 0)"
fi

## 6. clock BEFORE the window: valid_after = now + 1h (window [+1h, +3h30m]) ->
## now is before valid_after -> not in range -> non-zero.
run_anondate "$((HOUR))" "$((4 * HOUR))" --current-time-in-valid-range
if [ "${res_rc}" != "0" ]; then
   pass "--current-time-in-valid-range: clock before the window rejected (exit ${res_rc})"
else
   fail "--current-time-in-valid-range: clock before the window was accepted (exit 0)"
fi

## 7. 3h sanity guard: valid_until != valid_after + 3h -> error (exit 1), the
## consensus is rejected rather than trusted with an inconsistent span.
run_anondate "$((-HOUR))" "$((5 * HOUR))" --current-time-in-valid-range
if [ "${res_rc}" = "1" ]; then
   pass "--current-time-in-valid-range: inconsistent valid_until (not +3h) errors (exit 1)"
else
   fail "--current-time-in-valid-range: inconsistent valid_until got exit '${res_rc}', expected 1"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: anondate derives the consensus middle range and validity window by arithmetic from the overridable readers."
