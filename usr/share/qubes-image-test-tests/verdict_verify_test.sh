#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the serial-sentinel verdict reader qubes-verdict-verify.bsh, sourced define-only. The guest
## emits one QUBES_BOOTTEST_VERDICT line to its serial console; these tests feed controlled serial
## logs (boot noise + the sentinel, with and without ANSI colour) and assert the field parse, the
## last-line selection, and the full pass/fail verdict (systemcheck exit, remount-secure Result,
## pam_namespace), including the no-sentinel (boot hung) case.

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/../../libexec/image-test/qubes-verdict-verify.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FAIL: qubes-verdict-verify.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck source=../../libexec/image-test/qubes-verdict-verify.bsh
source "${lib}"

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

work="$(mktemp --directory --tmpdir qit-verdict.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

esc=$'\033'

## A realistic serial log: boot noise, then the end-of-boot sentinel. $1 = the sentinel's field
## tail (after "QUBES_BOOTTEST_VERDICT "); further args are extra lines appended after it.
make_serial() {
   local path="$1" fields="$2"
   shift 2
   {
      printf '%s\n' "[    0.000000] Linux version 6.x"
      printf '%s\n' "[    3.120000] systemd[1]: Reached target multi-user.target."
      printf '%s\n' "QUBES_BOOTTEST_VERDICT ${fields}"
      local extra
      for extra in "$@"; do
         printf '%s\n' "${extra}"
      done
   } > "${path}"
}

GOOD='QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=ok failed_units=none'

## --- qubes_verdict_field: value extraction ---
line="${GOOD}"
assert "field: systemcheck=0" test "$(qubes_verdict_field "${line}" systemcheck)" = 0
assert "field: remount_secure=ok" test "$(qubes_verdict_field "${line}" remount_secure)" = ok
assert "field: failed_units=none" test "$(qubes_verdict_field "${line}" failed_units)" = none
assert "field: absent key -> empty" test -z "$(qubes_verdict_field "${line}" nope)"
## a prefix key must not match a longer one (systemcheck vs systemcheck_foo ordering)
line2='QUBES_BOOTTEST_VERDICT remount_secure=failed systemcheck=3'
assert "field: picks exact key regardless of order" test "$(qubes_verdict_field "${line2}" systemcheck)" = 3

## --- qubes_verdict_line: last sentinel, ANSI-stripped, empty when absent/unreadable ---
S="${work}/clean.log"
make_serial "${S}" 'systemcheck=0 remount_secure=ok failed_units=none'
assert "line: finds the sentinel" test "$(qubes_verdict_line "${S}")" = "${GOOD}"

S_ANSI="${work}/ansi.log"
printf '%s\n' "${esc}[0;32msome colour${esc}[0m" > "${S_ANSI}"
printf '%s\n' "${esc}[1;31m${GOOD}" >> "${S_ANSI}"
assert "line: strips ANSI around the sentinel" test "$(qubes_verdict_line "${S_ANSI}")" = "${GOOD}"

## a REAL serial console writes CRLF -- the CR must be stripped or the last field keeps it (ok\r)
S_CR="${work}/cr.log"
cr=$'\r'
printf '%s\n' "boot noise${cr}" "${GOOD}${cr}" > "${S_CR}"
assert "line: strips the trailing CR (CRLF serial)" test "$(qubes_verdict_line "${S_CR}")" = "${GOOD}"

S_TWO="${work}/two.log"
make_serial "${S_TWO}" 'systemcheck=1 remount_secure=failed failed_units=rogue.service' "${GOOD}"
assert "line: picks the LAST sentinel" test "$(qubes_verdict_line "${S_TWO}")" = "${GOOD}"

assert "line: missing file -> empty" test -z "$(qubes_verdict_line "${work}/no-such.log")"

## --- hardening: root reads this log from a dir chowned to TEST_USER -> reject a symlink + a FIFO ---
## A SYMLINK is refused even when its target holds a valid sentinel: otherwise TEST_USER could aim
## root's read at a file it cannot itself open (info disclosure into the verdict).
S_LINK="${work}/link.log"
ln --symbolic -- "${S}" "${S_LINK}"
assert "line: a SYMLINK serial log is rejected (empty), even pointing at a valid sentinel" \
   test -z "$(qubes_verdict_line "${S_LINK}")"

## A FIFO is refused WITHOUT blocking: a bare read of a writer-less FIFO hangs root forever. Run it
## under a timeout so a regression (the [-f]/[! -L] guard removed) FAILS loud instead of hanging the
## suite. qubes_verdict_line is a shell function, so timeout drives a tiny probe script that re-sources
## the REAL lib (not a copy) and calls it; --kill-after SIGKILLs if the blocked read ignores SIGTERM.
S_FIFO="${work}/fifo.log"
mkfifo -- "${S_FIFO}"
fifo_probe="${work}/fifo-probe.sh"
cat > "${fifo_probe}" <<'PROBE'
#!/bin/bash
source -- "$1"
qubes_verdict_line "$2"
PROBE
chmod +x "${fifo_probe}"
fifo_out="$(timeout --kill-after=5 10 bash -- "${fifo_probe}" "${lib}" "${S_FIFO}")"
fifo_rc=$?
assert "line: a FIFO serial log is rejected (empty)" test -z "${fifo_out}"
assert "line: the FIFO read did NOT block root (timeout 124 did not fire)" test "${fifo_rc}" -ne 124

## REGRESSION (codex/grok b6027b05 #3): a NUL in the sentinel line. grep --text forwards it; the
## caller's $() DROPS it, concatenating a PASS record with the FAIL record after the NUL so the PASS
## fields win -> false PASS. Must fail CLOSED (empty line -> verify rc 1), not silently pass.
S_NUL="${work}/nul.log"
printf '%s\n' "[    3.120000] systemd[1]: Reached target multi-user.target." > "${S_NUL}"
printf 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=ok failed_units=none\000QUBES_BOOTTEST_VERDICT systemcheck=1 remount_secure=failed failed_units=rogue.service\n' >> "${S_NUL}"
assert "line: a NUL in the sentinel line -> empty (fail closed, no false PASS)" \
   test -z "$(qubes_verdict_line "${S_NUL}")"
rc=0
qubes_verdict_verify "${S_NUL}" >/dev/null 2>&1 || rc=$?
assert "verify: NUL-crafted verdict -> rc 1 (not a false PASS)" test "${rc}" = 1

## --- qubes_verdict_verify: full verdict ---
assert "verify: all-good -> rc 0" qubes_verdict_verify "${S}"
assert "verify: CRLF capture still passes (CR stripped)" qubes_verdict_verify "${S_CR}"

NOSENT="${work}/nosentinel.log"
printf '%s\n' "[    3.120000] systemd[1]: Reached target multi-user.target." > "${NOSENT}"
rc=0; qubes_verdict_verify "${NOSENT}" >/dev/null 2>&1 || rc=$?
assert "verify: no sentinel (boot hung) -> rc 1" test "${rc}" = 1
assert "verify: no sentinel report names the sentinel" \
   grep --quiet -- 'no QUBES_BOOTTEST_VERDICT sentinel' <(qubes_verdict_verify "${NOSENT}" 2>&1 || true)

## systemcheck's real output is HTML-ish (<p>...), NOT '[ERROR] [systemcheck]'-prefixed -- the fence
## block is what surfaces the full diagnostic. A keyword grep would miss these lines (the boot-2 blind
## spot this fence closes), so the fixture wraps the real-shaped messages in the fence.
SCFAIL="${work}/scfail.log"
make_serial "${SCFAIL}" 'systemcheck=1 remount_secure=ok failed_units=none' \
   'QUBES_BOOTTEST_SYSTEMCHECK_OUTPUT_BEGIN' \
   '<p>Qubes UpdatesProxy Status Files Check: Failed!</p>' \
   '<p>check_services: unit foo.service failed</p>' \
   'QUBES_BOOTTEST_SYSTEMCHECK_OUTPUT_END'
rc=0; qubes_verdict_verify "${SCFAIL}" >/dev/null 2>&1 || rc=$?
assert "verify: systemcheck!=0 -> rc 1" test "${rc}" = 1
assert "verify: systemcheck failure surfaces the FULL fenced diagnostic (HTML-ish, not keyword-grep)" \
   grep --quiet -- 'Qubes UpdatesProxy Status Files Check: Failed!' <(qubes_verdict_verify "${SCFAIL}" 2>&1 || true)
assert "verify: fence markers themselves are NOT echoed into the diagnostic" \
   test -z "$(qubes_verdict_verify "${SCFAIL}" 2>&1 | grep -- 'QUBES_BOOTTEST_SYSTEMCHECK_OUTPUT_BEGIN' || true)"

## remount-secure must be PROVEN ran: a non-ok value (incl. 'skipped' = condition did not hold) fails
RSFAIL="${work}/rsfail.log"
make_serial "${RSFAIL}" 'systemcheck=0 remount_secure=failed failed_units=none'
rc=0; qubes_verdict_verify "${RSFAIL}" >/dev/null 2>&1 || rc=$?
assert "verify: remount-secure not ok -> rc 1" test "${rc}" = 1
RSSKIP="${work}/rsskip.log"
make_serial "${RSSKIP}" 'systemcheck=0 remount_secure=skipped failed_units=none'
rc=0; qubes_verdict_verify "${RSSKIP}" >/dev/null 2>&1 || rc=$?
assert "verify: remount-secure skipped (condition did not hold) -> rc 1" test "${rc}" = 1

## --- per-unit gate (#31): the HOST applies its OWN allowlist to the guest-reported failed set,
## --- NOT trusting systemcheck's exit. pam_namespace is no longer a field (merged systemcheck covers it).
## only an allowlisted failed unit (tor@default.service, expected standalone) -> still PASS.
FUALLOW="${work}/fu-allow.log"
make_serial "${FUALLOW}" 'systemcheck=0 remount_secure=ok failed_units=tor@default.service'
assert "verify: only an allowlisted failed unit -> rc 0" qubes_verdict_verify "${FUALLOW}"
assert "verify: an allowlisted-only failure is reported as needing a Qubes host or network" \
   grep --quiet -- 'only units that need a Qubes host or network failed' <(qubes_verdict_verify "${FUALLOW}" 2>&1 || true)

## The report is published, so a PASS must say what it does not prove.
assert "verify: a PASS names the missing Qubes host and network" \
   grep --quiet -- '^scope: .*without a Qubes host and without network$' <(qubes_verdict_verify "${FUALLOW}" 2>&1 || true)
assert "verify: a PASS lists the checks that were not run" \
   grep --quiet --line-regexp -- 'scope: systemcheck parts not run: check_a check_b' \
   <(QUBES_INGEST_VERDICT_SKIP_CHECKS='check_a check_b' qubes_verdict_verify "${FUALLOW}" 2>&1 || true)

## a NON-allowlisted failed unit reds the verdict INDEPENDENT of systemcheck=0 -- the whole #31 point.
FUBAD="${work}/fu-bad.log"
make_serial "${FUBAD}" 'systemcheck=0 remount_secure=ok failed_units=rogue.service'
rc=0; qubes_verdict_verify "${FUBAD}" >/dev/null 2>&1 || rc=$?
assert "verify: a non-allowlisted failed unit -> rc 1 even when systemcheck=0" test "${rc}" = 1
assert "verify: the offending unit is named in the FAIL line" \
   grep --quiet -- 'rogue.service' <(qubes_verdict_verify "${FUBAD}" 2>&1 || true)

## a MIX of allowlisted + non-allowlisted still fails (on the non-allowlisted one).
FUMIX="${work}/fu-mix.log"
make_serial "${FUMIX}" 'systemcheck=0 remount_secure=ok failed_units=tor@default.service,rogue.service'
rc=0; qubes_verdict_verify "${FUMIX}" >/dev/null 2>&1 || rc=$?
assert "verify: a mixed allowlisted+rogue failed set -> rc 1" test "${rc}" = 1

## GLOB allowlist (#31, real-boot finding): the Qubes AppVM-integration families cannot run in a
## standalone non-Qubes boot. A TEMPLATED unit whose instance varies by device
## (qubes-input-sender-tablet@event3.service, @eventN device-dependent) must match the family glob
## qubes-input-sender-*.service, not a brittle exact string.
FUGLOB="${work}/fu-glob.log"
make_serial "${FUGLOB}" 'systemcheck=0 remount_secure=ok failed_units=qubes-input-sender-tablet@event3.service'
assert "verify: a templated input-sender@eventN unit matches the family glob -> rc 0" \
   qubes_verdict_verify "${FUGLOB}"
## the EXACT failed set observed on the real OVH kicksecure-18 boot must now pass (regression).
FUREAL="${work}/fu-real.log"
make_serial "${FUREAL}" 'systemcheck=0 remount_secure=ok failed_units=qubes-input-sender-tablet@event3.service,sdwdate-gui-qubes-proxy-helper.service'
assert "verify: the real-boot Qubes-integration failed set is host-allowlisted -> rc 0" \
   qubes_verdict_verify "${FUREAL}"
## the glob must NOT over-match: a non-Qubes rogue unit beside an allowlisted-glob one still FAILS.
FUGLOBBAD="${work}/fu-glob-bad.log"
make_serial "${FUGLOBBAD}" 'systemcheck=0 remount_secure=ok failed_units=qubes-input-sender-tablet@event3.service,rogue.service'
rc=0; qubes_verdict_verify "${FUGLOBBAD}" >/dev/null 2>&1 || rc=$?
assert "verify: a glob entry does not swallow a sibling rogue unit -> rc 1" test "${rc}" = 1

## A failed unit of the user manager fails the run, also under the name of an allowlisted system unit.
FUUSER="${work}/fu-user.log"
make_serial "${FUUSER}" 'systemcheck=0 remount_secure=ok failed_units=user:tor@default.service'
rc=0; qubes_verdict_verify "${FUUSER}" >/dev/null 2>&1 || rc=$?
assert "verify: a failed user unit -> rc 1" test "${rc}" = 1

## a MALFORMED sentinel with NO failed_units field fails CLOSED (ingest + verify ship in lockstep).
FUMISSING="${work}/fu-missing.log"
make_serial "${FUMISSING}" 'systemcheck=0 remount_secure=ok'
rc=0; qubes_verdict_verify "${FUMISSING}" >/dev/null 2>&1 || rc=$?
assert "verify: a sentinel with no failed_units field -> rc 1 (fail closed)" test "${rc}" = 1

## --- an AT/OVER-cap serial log is REJECTED, not read with a sliced-through sentinel (coderabbit #4) ---
## The head --bytes read cap can slice a sentinel line BETWEEN an allowlisted unit and a trailing ROGUE
## one, leaving a truncated line that parses as a false PASS (the rogue hidden). Reject an over-cap log
## outright. QUBES_VERDICT_MAX_BYTES overrides the cap so no 16 MiB fixture is needed. Fixture: a 13-byte
## pad line, then a sentinel whose ',zzz.service' tail sits PAST a 100-byte cap -- a read-cap stops right
## after the allowlisted 'tor@default.service' (byte 100 is the comma).
S_BIG="${work}/oversized.log"
BIGSENT='QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=ok failed_units=tor@default.service,zzz.service'
pad="$(head -c 12 /dev/zero | tr '\000' x)"
printf '%s\n%s\n' "${pad}" "${BIGSENT}" > "${S_BIG}"
## CANARY: pre-fix (read-cap only) returns the truncated 'failed_units=tor@default.service' (rogue hidden).
assert "line: an at/over-cap serial log is rejected, not truncated (no sliced-sentinel false PASS)" \
   test -z "$(QUBES_VERDICT_MAX_BYTES=100 qubes_verdict_line "${S_BIG}")"
rc=0; QUBES_VERDICT_MAX_BYTES=100 qubes_verdict_verify "${S_BIG}" >/dev/null 2>&1 || rc=$?
assert "verify: an oversized serial log fails closed (no sentinel) -> rc 1, NOT a truncated false PASS" \
   test "${rc}" = 1
## UNDER the cap the FULL sentinel is read (rogue present), so the reject is not over-eager.
assert "line: under the cap the FULL sentinel is read (rogue zzz.service not truncated away)" \
   test "$(QUBES_VERDICT_MAX_BYTES=100000 qubes_verdict_line "${S_BIG}")" = "${BIGSENT}"

## --- a NUL byte in the log must NOT suppress the sentinel (ai-review grok #6: grep --text) ---
S_NUL="${work}/nul.log"
## style-ok: printf-format -- a byte-exact fixture: an embedded NUL then the sentinel line.
printf 'boot\x00noise\n%s\n' "${GOOD}" > "${S_NUL}"
assert "line: a NUL byte in the log does not suppress the sentinel (grep --text)" \
   test "$(qubes_verdict_line "${S_NUL}")" = "${GOOD}"
assert "verify: a NUL byte in the log still passes a good verdict (no false FAIL)" \
   qubes_verdict_verify "${S_NUL}"

## --- a MID-line CR must SPLIT, not concatenate a stale prefix (ai-review grok #3: s/\r/\n/) ---
S_MIDCR="${work}/midcr.log"
BAD='QUBES_BOOTTEST_VERDICT systemcheck=1 remount_secure=failed failed_units=none'
## style-ok: printf-format -- a byte-exact fixture: GOOD, a bare mid-line CR, then BAD (no LF between).
printf '%s\r%s\n' "${GOOD}" "${BAD}" > "${S_MIDCR}"
assert "line: a mid-line CR splits so the LAST real sentinel wins (not the stale prefix)" \
   test "$(qubes_verdict_line "${S_MIDCR}")" = "${BAD}"
rc=0; qubes_verdict_verify "${S_MIDCR}" >/dev/null 2>&1 || rc=$?
assert "verify: a stale ok prefix before a mid-line CR does NOT mask the real failure" \
   test "${rc}" = 1

## --- a glob metacharacter in a token must NOT expand against cwd files (grok #4: noglob loop) ---
globdir="${work}/globdir"
mkdir --parents -- "${globdir}"
true > "${globdir}/systemcheck=9"
# shellcheck disable=SC2016  ## $1/$2 + the inner $() run in the spawned bash, not this shell -- literal intended
assert "field: a '*' token does not glob cwd files (no-glob loop)" \
   bash -c 'cd "$1" || exit 1; source "$2"; [ "$(qubes_verdict_field "QUBES_BOOTTEST_VERDICT systemcheck=* pad=x" systemcheck)" = "*" ]' _ "${globdir}" "${lib}"

## --- guest text in the report is cleaned; the fields are still judged on the raw value ---
S_HOSTILE="${work}/hostile.log"
printf '%s\n' \
   "QUBES_BOOTTEST_SYSTEMCHECK_OUTPUT_BEGIN" \
   "readable${esc}[2J"$'\xe2\x80\xae'"diagnostic" \
   "QUBES_BOOTTEST_SYSTEMCHECK_OUTPUT_END" \
   "QUBES_BOOTTEST_VERDICT systemcheck=1 remount_secure=bad${esc}]0;x failed_units=evil${esc}[2J.service" \
   > "${S_HOSTILE}"
rc=0
hostile_out="$(qubes_verdict_verify "${S_HOSTILE}" 2>&1)" || rc=$?
assert "verify: a hostile guest log still fails" test "${rc}" = 1
assert "verify: the report carries no ESC" test "${hostile_out}" = "${hostile_out//"${esc}"/}"
assert "verify: the report carries no bidi override" \
   test "${hostile_out}" = "${hostile_out//$'\xe2\x80\xae'/}"
assert "verify: the diagnostics stay readable" grep --quiet 'readable.*diagnostic' <<< "${hostile_out}"

printf '%s\n' "" "verdict_verify_test: ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ]
