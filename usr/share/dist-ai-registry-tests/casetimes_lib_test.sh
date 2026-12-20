#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling registry tests.

## Regression: casetimes_slowest (dist-ai-tests-common/casetimes-lib.bash) rolls up the
## per-case timing sinks dist-ai-tests-all harvests at the end of a run. It must sort
## slowest-first across ALL suites' sinks, convert microseconds to ms, label each row
## '<suite> :: <case>', cap at the limit, and emit NOTHING when no sink exists. This is
## the only unit coverage of the roll-up -- the orchestrator that calls it is not
## source-able.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
## usr/share/dist-ai-registry-tests -> repo root is three levels up (installed: '/').
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
lib="${repo}/usr/share/dist-ai-tests-common/casetimes-lib.bash"
[ -r "${lib}" ] || { printf '%s\n' "FATAL: casetimes-lib.bash not found: ${lib}" >&2; exit 1; }
# shellcheck source=../dist-ai-tests-common/casetimes-lib.bash
. "${lib}"
if ! declare -F casetimes_slowest >/dev/null; then
   printf '%s\n' "FATAL: sourcing casetimes-lib.bash did not define casetimes_slowest" >&2
   exit 1
fi

failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; failures=$(( failures + 1 )); }

tab=$'\t'
work="$( mktemp --directory )"
cleanup() { safe-rm --recursive --force -- "${work}" || true; }
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi
trap cleanup EXIT

## Two suites' sinks, deliberately interleaved us values so the merge must sort ACROSS
## files, not just within one.
printf '%s\n' "1500000${tab}case A" >"${work}/dist-ai-tests-all.alpha.casetimes"
printf '%s\n' "500000${tab}case B" >>"${work}/dist-ai-tests-all.alpha.casetimes"
printf '%s\n' "3000000${tab}case C" >"${work}/dist-ai-tests-all.beta.casetimes"
printf '%s\n' "250000${tab}case D" >>"${work}/dist-ai-tests-all.beta.casetimes"

## 1. Empty dir -> no output, exit 0.
empty="$( mktemp --directory )"
out="$( casetimes_slowest "${empty}" 20 )"
safe-rm --recursive --force -- "${empty}" || true
if [ -z "${out}" ]; then
   pass "no .casetimes sink -> empty output"
else
   fail "expected empty output for a sink-less dir, got: '${out}'"
fi

## 2. Slowest-first ACROSS suites: case C (3000ms, beta) must be the first row.
mapfile -t rows < <( casetimes_slowest "${work}" 20 )
if [ "${#rows[@]}" -eq 4 ]; then
   pass "all 4 cases rolled up"
else
   fail "expected 4 rows, got ${#rows[@]}: ${rows[*]-}"
fi
case "${rows[0]-}" in
   *3000ms*'beta :: case C'*)
      pass "slowest row first (3000ms beta :: case C)"
      ;;
   *)
      fail "top row is not the slowest: '${rows[0]-}'"
      ;;
esac
case "${rows[3]-}" in
   *250ms*'beta :: case D'*)
      pass "fastest row last (250ms beta :: case D)"
      ;;
   *)
      fail "bottom row is not the fastest: '${rows[3]-}'"
      ;;
esac

## 3. us->ms is integer division by 1000 (1500000us -> 1500ms).
case "${rows[1]-}" in
   *1500ms*'alpha :: case A'*)
      pass "microseconds converted to ms (1500000us -> 1500ms)"
      ;;
   *)
      fail "ms conversion wrong: '${rows[1]-}'"
      ;;
esac

## 4. The limit caps the rows (top 2 only).
mapfile -t capped < <( casetimes_slowest "${work}" 2 )
if [ "${#capped[@]}" -eq 2 ] \
   && [[ "${capped[0]-}" == *'beta :: case C'* ]] \
   && [[ "${capped[1]-}" == *'alpha :: case A'* ]]; then
   pass "limit caps to the 2 slowest"
else
   fail "limit 2 did not cap correctly: ${capped[*]-}"
fi

## 5. A truncated '\t<label>' row (empty us) is skipped CLEANLY. CANARY: TAB is
## IFS-whitespace, so 'read' folds the leading tab and reads the label into us; a
## plain '-n' emptiness check (the pre-fix code) then lets 'junk' reach '$(( ))' and
## trips the caller's nounset -- stderr gets 'junk: unbound variable', and under the
## orchestrator's errexit that aborts the roll-up. The numeric guard skips it silently.
printf '%s\n' "${tab}junk" >>"${work}/dist-ai-tests-all.alpha.casetimes"
err5="${work}/err5"
mapfile -t rows2 < <( casetimes_slowest "${work}" 20 2>"${err5}" )
if [ "${#rows2[@]}" -eq 4 ] && [ ! -s "${err5}" ]; then
   pass "truncated (non-numeric key) row skipped cleanly: 4 rows, no stderr"
else
   fail "truncated row not handled: ${#rows2[@]} rows, stderr='$(cat -- "${err5}")'"
fi

## 6. FIFO sink must be SKIPPED, never block the harvest. CANARY: the pre-fix '[ -e ]'
## admitted the fifo and 'read < fifo' hung until the per-suite timeout; here that shows as
## the bounded 'timeout' killing the call (exit 124).
fifodir="$( mktemp --directory )"
printf '%s\n' "2000000${tab}real" >"${fifodir}/dist-ai-tests-all.alpha.casetimes"
mkfifo "${fifodir}/dist-ai-tests-all.beta.casetimes"
## A dedicated fixture (not an inline '-c' program): sources the lib and calls the function,
## run under a bounded 'timeout' so a regression's blocking read cannot hang the suite.
probe="${work}/fifo-probe.sh"
cat >"${probe}" <<'PROBE'
#!/bin/bash
# shellcheck disable=SC1090
. "${CASETIMES_LIB}"
casetimes_slowest "${1}" 20
PROBE
chmod +x "${probe}"
rc6=0
out6="$( CASETIMES_LIB="${lib}" timeout --kill-after=5 5 bash "${probe}" "${fifodir}" 2>/dev/null )" || rc6=$?
safe-rm --recursive --force -- "${fifodir}" || true
if [ "${rc6}" -ne 124 ] && [[ "${out6}" == *'alpha :: real'* ]]; then
   pass "fifo sink skipped, regular sink still rolled up (no block)"
else
   fail "fifo handling wrong: rc=${rc6}, out='${out6}'"
fi

## 7. LEADING-ZERO key is parsed as DECIMAL, not octal. CANARY: the pre-fix '$(( us/1000 ))'
## read '0900000' as octal and errored 'value too great for base', aborting the rest.
zdir="$( mktemp --directory )"
printf '%s\n' "0900000${tab}padded" >"${zdir}/dist-ai-tests-all.alpha.casetimes"
printf '%s\n' "1000${tab}fast" >>"${zdir}/dist-ai-tests-all.alpha.casetimes"
err7="${zdir}/err"
mapfile -t z7 < <( casetimes_slowest "${zdir}" 20 2>"${err7}" )
err7_content="$( cat -- "${err7}" 2>/dev/null || true )"
err7_empty=1
[ -s "${err7}" ] && err7_empty=0
safe-rm --recursive --force -- "${zdir}" || true
if [ "${#z7[@]}" -eq 2 ] && [[ "${z7[0]-}" == *'900ms'*'alpha :: padded'* ]] && [ "${err7_empty}" -eq 1 ]; then
   pass "leading-zero key parsed as decimal (900ms), no octal error"
else
   fail "leading-zero handling wrong: ${#z7[@]} rows, top='${z7[0]-}', stderr='${err7_content}'"
fi

## 8. SUCCESS EXIT when fewer rows than the limit. CANARY: without the explicit 'return 0'
## the trailing '[ shown -ge limit ]' (false here) became the function's exit status (1),
## failing a 'set -e' caller on a good run.
rcdir="$( mktemp --directory )"
printf '%s\n' "5000${tab}only" >"${rcdir}/dist-ai-tests-all.alpha.casetimes"
rc8=0
casetimes_slowest "${rcdir}" 20 >/dev/null 2>&1 || rc8=$?
safe-rm --recursive --force -- "${rcdir}" || true
if [ "${rc8}" -eq 0 ]; then
   pass "returns 0 when rows < limit"
else
   fail "non-zero exit (${rc8}) on a good run with rows < limit"
fi

## 9. SYMLINK sink is SKIPPED, not followed. CANARY: the '-f'-only guard dereferences a
## symlink, so a sink symlinked to a regular file (stand-in for a blocking type-regular
## pseudo-file like /proc/kmsg) was harvested; here the symlink target's row leaks in.
sldir="$( mktemp --directory )"
printf '%s\n' "1000${tab}realrow" >"${sldir}/dist-ai-tests-all.alpha.casetimes"
printf '%s\n' "9000000${tab}symlinked" >"${sldir}/target-file"
ln -s "${sldir}/target-file" "${sldir}/dist-ai-tests-all.beta.casetimes"
mapfile -t sl9 < <( casetimes_slowest "${sldir}" 20 )
safe-rm --recursive --force -- "${sldir}" || true
sl9_all="${sl9[*]-}"
if [ "${#sl9[@]}" -eq 1 ] && [[ "${sl9_all}" == *'alpha :: realrow'* ]] && [[ "${sl9_all}" != *symlinked* ]]; then
   pass "symlink sink skipped (only the real regular file harvested)"
else
   fail "symlink sink not skipped: rows=${#sl9[@]} '${sl9_all}'"
fi

## 10. UNREADABLE sink is SKIPPED, not aborting the harvest. CANARY: '-f' admits it, then
## 'done < "${f}"' fails under the inherited errexit and drops every later suite silently.
## Root reads a 0 mode file, so the unreadable path only exists as non-root -- skip as root.
if [ "$( id -u )" -ne 0 ]; then
   urdir="$( mktemp --directory )"
   printf '%s\n' "1000${tab}ok-a" >"${urdir}/dist-ai-tests-all.a.casetimes"
   printf '%s\n' "2000${tab}secret" >"${urdir}/dist-ai-tests-all.b.casetimes"
   chmod 000 "${urdir}/dist-ai-tests-all.b.casetimes"
   printf '%s\n' "3000${tab}ok-c" >"${urdir}/dist-ai-tests-all.c.casetimes"
   erru="${urdir}/err"
   rc10=0
   ## Capture casetimes_slowest's REAL exit: 'mapfile < <(cmd)' yields MAPFILE's status (0 on a clean
   ## read), NOT the process-substitution's, so '|| rc10=$?' there never fires and the rc assertion
   ## below would be vacuous (a regressed function that prints rows but returns 1 would still pass).
   ## Run to a file, record $?, THEN read -- the direct-call pattern Test 8 uses. 'out' is not a
   ## *.casetimes name, so the harvest glob ignores it; it lives under urdir, read before the rm.
   casetimes_slowest "${urdir}" 20 >"${urdir}/out" 2>"${erru}" || rc10=$?
   mapfile -t ur10 < "${urdir}/out"
   eru_empty=1
   [ -s "${erru}" ] && eru_empty=0
   ur10_all="${ur10[*]-}"
   safe-rm --recursive --force -- "${urdir}" || true
   if [ "${rc10}" -eq 0 ] && [ "${eru_empty}" -eq 1 ] \
      && [[ "${ur10_all}" == *'a :: ok-a'* ]] && [[ "${ur10_all}" == *'c :: ok-c'* ]] \
      && [[ "${ur10_all}" != *secret* ]]; then
      pass "unreadable sink skipped cleanly (later suites still harvested, no stderr)"
   else
      fail "unreadable sink mishandled: rc=${rc10} erru_empty=${eru_empty} rows='${ur10_all}'"
   fi
else
   pass "unreadable-sink check skipped (running as root; mode 000 is readable)"
fi

## 11. limit 0 emits NOTHING, not one row. CANARY: the per-row cap is a break tested AFTER the
## print, so the pre-fix code emitted the first row before breaking on a 0 limit.
mapfile -t zero < <( casetimes_slowest "${work}" 0 )
if [ "${#zero[@]}" -eq 0 ]; then
   pass "limit 0 -> no rows"
else
   fail "limit 0 emitted ${#zero[@]} row(s): ${zero[*]-}"
fi

## 12. A NON-NUMERIC limit -> no rows, exit 0, and NO stderr: a bad value must not reach '[' (an
## integer-expression error) nor be masked as a benign success. CANARY: a bare '[ "${limit}" -ge 1 ]'
## errored to stderr on 'abc' and '|| return 0' hid the exit 2.
errL="${work}/errL"
rcL=0
## Capture casetimes_slowest's REAL exit, same as Test 10: 'mapfile < <(cmd) || rcL=$?' records
## MAPFILE's status (0 on a clean read), NOT the function's, so the 'rc 0' assertion below would be
## vacuous (a regression returning non-zero on 'abc' would still pass). 'outL' is not a *.casetimes
## name, so the harvest glob ignores it; it lives under work, read before any cleanup.
casetimes_slowest "${work}" abc >"${work}/outL" 2>"${errL}" || rcL=$?
mapfile -t badlim < "${work}/outL"
if [ "${#badlim[@]}" -eq 0 ] && [ "${rcL}" -eq 0 ] && [ ! -s "${errL}" ]; then
   pass "non-numeric limit -> no rows, rc 0, no stderr"
else
   fail "non-numeric limit mishandled: ${#badlim[@]} rows, rc=${rcL}, stderr='$( cat -- "${errL}" 2>/dev/null )'"
fi

## 13. An OVERSIZED all-digit limit (overflows bash int64) -> no rows, exit 0, NO stderr. CANARY:
## reviewdrain reconcile -- the case guard admits an all-digit value, so a >18-digit limit reached
## '[ "${limit}" -ge 1 ]', which on a wrapped/overflowed int errored to stderr (or wrong-branched),
## and '|| return 0' masked it. The length bound rejects it as show-nothing before it reaches '['.
errBig="${work}/errBig"
rcBig=0
casetimes_slowest "${work}" 99999999999999999999999999 >"${work}/outBig" 2>"${errBig}" || rcBig=$?
mapfile -t biglim < "${work}/outBig"
if [ "${#biglim[@]}" -eq 0 ] && [ "${rcBig}" -eq 0 ] && [ ! -s "${errBig}" ]; then
   pass "oversized (int64-overflow) limit -> no rows, rc 0, no stderr"
else
   fail "oversized limit mishandled: ${#biglim[@]} rows, rc=${rcBig}, stderr='$( cat -- "${errBig}" 2>/dev/null )'"
fi

printf '%s\n' ""
if [ "${failures}" -eq 0 ]; then
   printf '%s\n' "casetimes-lib-test: all checks passed"
else
   printf '%s\n' "casetimes-lib-test: ${failures} check(s) failed" >&2
fi
[ "${failures}" -eq 0 ]
