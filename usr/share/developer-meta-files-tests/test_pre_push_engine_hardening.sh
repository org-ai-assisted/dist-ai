#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Engine hardening regressions, driven through the shell harness (so the suite
## runner picks them up) against the REAL dist_ai package:
##   * a '## style-ok:' waiver on a CRLF line is honored (fail-closed regression)
##   * the fixer's write refuses a symlink swapped in AFTER the scan (TOCTOU)
##   * source decode is OOM-safe (size cap) AND fail-closed (an over-cap
##     non-binary file fails loudly), classifies a long '#!' line correctly both
##     ways, is crash-free on an undecodable config file, and gates a NUL script

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

tool_test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
## Prefer the in-tree package (usr/share/<suite>/ -> usr/lib/...), else installed.
LIB="${tool_test_dir}/../../lib/python3/dist-packages"
if [ ! -d "${LIB}/dist_ai" ]; then
   LIB='/usr/lib/python3/dist-packages'
fi
export PYTHONPATH="${LIB}${PYTHONPATH:+:${PYTHONPATH}}"

for prereq in python3 safe-rm shellcheck; do
   type -P "${prereq}" >/dev/null 2>&1 || {
      printf '%s\n' "FATAL: '${prereq}' not on PATH; this test cannot run." >&2
      exit 1
   }
done

test_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${test_dir}"; }
trap cleanup EXIT

passc=0
fail=0
note_pass() { printf '%s\n' "PASS: ${1}"; passc=$(( passc + 1 )); }
note_fail() { printf '%s\n' "FAIL: ${1}" >&2; fail=$(( fail + 1 )); }

## --- CRLF-terminated style-ok waiver is honored ------------------------------
## Canary: the old '(?:[ \t]|$)' boundary matched '$' before '\n' (i.e. AFTER
## the '\r'), so a CRLF waiver with no space after the tag was dropped and the
## rule fired fail-closed. A real '\r' in the boundary fixes it.
crlf_waiver="$("${tool_test_dir}/crlf_waiver_probe.py")"
if [ "${crlf_waiver}" = "True" ]; then
   note_pass "CRLF-terminated style-ok waiver is honored"
else
   note_fail "CRLF-terminated style-ok waiver dropped (got '${crlf_waiver}')"
fi

## --- fixer TOCTOU: a symlink swapped in after the scan is not followed --------
## from_disk refuses a symlink when the context is BUILT; apply_fixes must refuse
## to write through one that replaces the path afterwards. Canary: a plain open()
## followed the symlink and overwrote an arbitrary victim file.
victim="${test_dir}/victim.txt"
target="${test_dir}/target.sh"
printf '%s\n' 'VICTIM ORIGINAL' > "${victim}"
## A fixable file (trailing whitespace) so apply_fixes actually wants to write.
printf '%s\n' '#!/bin/bash' 'true   ' > "${target}"
toctou="$("${tool_test_dir}/fixer_symlink_toctou_probe.py" "${target}" "${victim}")"
if [ "${toctou}" = "VICTIM ORIGINAL" ]; then
   note_pass "fixer write refuses a symlink swapped in after the scan"
else
   note_fail "fixer followed a swapped-in symlink and clobbered the victim (got '${toctou}')"
fi

## --- staged-blob shellcheck honors the project .shellcheckrc -----------------
## A virtual (staged) context materializes to a temp file; shellcheck discovers
## '.shellcheckrc' by walking up from the CHECKED file's dir, so a temp-dir blob
## dropped the project rc and the gate failed a file that is clean IN PLACE.
## Canary: the rc disables SC2016 and the content triggers ONLY SC2016, so a
## shellcheck finding here means the rc was not applied to the blob (the bug).
rcdir="${test_dir}/proj"
mkdir --parents -- "${rcdir}"
printf '%s\n' 'disable=SC2016' > "${rcdir}/.shellcheckrc"
sc_rc="$("${tool_test_dir}/staged_blob_shellcheckrc_probe.py" "${rcdir}/f.sh")"
if [ "${sc_rc}" = "0" ]; then
   note_pass "staged-blob shellcheck honors the project .shellcheckrc"
else
   note_fail "staged-blob shellcheck ignored .shellcheckrc (got ${sc_rc} SC2016 finding(s))"
fi

## --- staged-blob shellcheck reads .shellcheckrc from the BLOB'S TREE ----------
## In --staged/--range mode the file is a committed/staged BLOB, so its
## '.shellcheckrc' must come from the blob's OWN git tree (source_rev), NEVER the
## working tree -- else a dirty/unstaged 'disable=...' would suppress a real
## finding in the object that SHIPS (the dirty-rc bypass). Canary: commit a shell
## file with SC2016 and NO rc in the tree, then leave a DIRTY worktree
## .shellcheckrc disabling SC2016; the staged blob (source_rev='') must STILL
## report SC2016 (the dirty rc is ignored). FAILS pre-fix (the worktree rc, read
## from the on-disk dir, suppresses it).
sc_blob="$("${tool_test_dir}/staged_blob_dirty_rc_probe.py" "${test_dir}")"
if [ "${sc_blob}" != "0" ]; then
   note_pass "staged-blob shellcheck reads .shellcheckrc from the blob tree, not the dirty worktree"
else
   note_fail "staged-blob shellcheck applied the DIRTY worktree .shellcheckrc (dirty-rc bypass)"
fi

## --- staged-blob shellcheck rc lookup resists a git object-spec collision ------
## A blob path PREFIX is attacker-controlled: a PR that names a directory '0:pwn'
## made the walk-up rc lookup 'git show :0:pwn/.shellcheckrc', which git MISPARSES
## as ':<stage 0>:pwn/.shellcheckrc' -- reading a DIFFERENT, attacker-planted rc to
## SUPPRESS shellcheck on the PR's own scripts. Canary: stage a failing script under
## '0:pwn/' AND a 'disable=all' rc at 'pwn/.shellcheckrc' (the misparse target) but
## NONE in the real '0:pwn/' tree. A SHA-keyed whole-tree lookup finds no governing
## rc there, so SC2016 STILL fires. FAILS pre-fix (the misparse reads pwn/.shellcheckrc
## and the finding is suppressed -> a real shellcheck bypass on a malicious PR).
sc_collide="$("${tool_test_dir}/staged_blob_rc_collision_probe.py" "${test_dir}")"
if [ "${sc_collide}" != "0" ]; then
   note_pass "staged-blob shellcheck rc lookup resists a git object-spec collision (0:dir)"
else
   note_fail "staged-blob shellcheck rc: a '0:dir' object-spec collision SUPPRESSED the finding (bypass)"
fi

## --- staged-blob shellcheck rc ignores an UNMERGED (conflicted) .shellcheckrc ---
## 'git ls-files --stage' emits one record per conflict stage for an unmerged path
## and NO stage-0 entry; the rc lookup used to keep the LAST (stage 3, "theirs").
## Canary: leave 'sub/.shellcheckrc' conflicted with theirs='disable=all' and a
## failing 'sub/prog.sh'; the staged blob (source_rev='') must STILL report SC2016.
## FAILS pre-fix (theirs' 'disable=all' governs the run and suppresses the finding).
sc_unmerged="$("${tool_test_dir}/staged_blob_unmerged_rc_probe.py" "${test_dir}")"
if [ "${sc_unmerged}" != "0" ]; then
   note_pass "staged-blob shellcheck rc ignores an unmerged conflict-side .shellcheckrc"
else
   note_fail "staged-blob shellcheck rc: an unmerged 'theirs' .shellcheckrc SUPPRESSED the finding (bypass)"
fi

## --- have_on_path() rejects a same-named DIRECTORY on PATH --------------------------
## os.access(dir, X_OK) is True for a traversable directory, so a 'shellcheck'
## DIRECTORY on PATH read as "tool present"; detect() then exec'd it, hit
## PermissionError, and 'except OSError' swallowed it -- no NOTE, no FAIL (silent
## fail-open). Canary: PATH holds only a 'shellcheck/' subdir; have_on_path False.
have_dir="$("${tool_test_dir}/have_rejects_dir_probe.py" "${test_dir}")"
if [ "${have_dir}" = "False" ]; then
   note_pass "have_on_path() rejects a same-named directory on PATH (no silent fail-open)"
else
   note_fail "have_on_path() treated a directory on PATH as the tool (got '${have_dir}')"
fi

## --- source decode is OOM-safe, fail-closed, crash-free, correctly classified -
## Canary bundle (lazy_source_decode_probe asserts all of these): a non-binary
## file over the decode cap is NOT decoded (no OOM) yet FAILS loudly (never a
## silent skip of the source rules); a real shell script with a >256-byte first
## line is still is_shell while a non-shell truncated line is not; an undecodable
## (NUL-free, non-UTF-8) cron file does not crash the config rules (pre-fix:
## AttributeError aborting --detect); and a NUL-in-script is STILL gated.
lazy_dec="$("${tool_test_dir}/lazy_source_decode_probe.py")"
if [ "${lazy_dec}" = "True" ]; then
   note_pass "source decode is OOM-safe, fail-closed, crash-free, correctly classified"
else
   note_fail "source-decode hardening invariant broken (got '${lazy_dec}')"
fi

## --- oversized 'file too large' FAIL survives the machine --detect channel -----
## Canary: a file-level finding with no line crashes the US-delimited --detect
## formatter ('%d' on None) with a traceback and exit 3, aborting the batch --
## exactly the abort class test_pre_push_recursion_depth guards. The oversized
## finding must carry a line so --detect emits a clean FAIL record and exits 1.
## The probe above calls engine.detect() directly and never reaches this
## formatter, so this drives the REAL dist-ai-style CLI. '#'-padded past the cap,
## NUL-free, with a shell shebang (non-binary -> the oversized rule fires).
## Resolve the gate binary with the same in-tree -> installed fallback as LIB.
DISTAI_STYLE="${tool_test_dir}/../../bin/dist-ai-style"
[ -x "${DISTAI_STYLE}" ] || DISTAI_STYLE='/usr/bin/dist-ai-style'
## Hermetic git repo so is_binary / is_vendored's check-attr cannot inherit an
## enclosing repo's .gitattributes (e.g. a '*.sh binary' under $TMPDIR, which
## would exempt the fixture and mask the regression).
ovr_repo="$(mktemp --directory --tmpdir="${test_dir}" ovr.XXXXXX)"
git -C "${ovr_repo}" -c init.defaultBranch=master -c core.hooksPath=/dev/null init --quiet
big_file="${ovr_repo}/oversized.sh"
{ printf '%s\n' '#!/bin/bash' 'true'
  head --bytes=10485761 /dev/zero | tr '\0' '#'; } > "${big_file}"
ovr_rc=0
ovr_err="${test_dir}/ovr.err"
ovr_out="$( "${DISTAI_STYLE}" --detect "${big_file}" 2>"${ovr_err}" )" || ovr_rc=$?
## PASS requires all three: exit 1 (a FAIL finding -- NOT the exit-3 crash and
## NOT a NOTE fail-open at exit 0); the message in the emitted record; and NO
## python traceback -- checked on STDERR ALONE, so a '/Traceback/' segment in the
## fixture path (echoed into the stdout record) cannot vacuously match.
if [ "${ovr_rc}" -eq 1 ] \
   && ! grep --quiet --fixed-strings -- 'Traceback (most recent call last)' "${ovr_err}" \
   && grep --quiet --fixed-strings -- 'too large to style-gate' <<< "${ovr_out}"; then
   note_pass "oversized FAIL survives --detect (exit 1, clean record, no traceback)"
else
   note_fail "oversized FAIL crashed/omitted/fail-open on --detect (rc ${ovr_rc})"
fi

if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "pre-push-engine-hardening: ${passc} pass, ${fail} fail, 0 skip -- FAILURES above." >&2
   exit 1
fi
printf '%s\n' "pre-push-engine-hardening: ${passc} pass, 0 fail, 0 skip -- all assertions passed."
