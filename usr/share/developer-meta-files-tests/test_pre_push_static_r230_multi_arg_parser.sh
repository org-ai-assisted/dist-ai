#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent to match the sibling test_pre_push_static_*.sh files

## Basic test for R-230 (one argument parser per scope), two parts:
##  (1) the standalone detector: multi_arg_parser_probe.py in fixture mode runs
##      its built-in unit assertions (flagged / spared shapes) over the SHIPPED
##      arg_parser_loops_by_scope, and in sweep mode reports a flagged file.
##  (2) wiring: dist-ai-style --check FLAGS a file with a '$@' pre-scan ahead of a
##      '$#' drain parser (same scope), and HONORS the
##      '## style-ok: allow-multiple-arg-parsers' waiver.
## Deliberately small -- the exhaustive scope/spelling matrix lives in the probe's
## own fixtures, not here.
##
## Fixture bodies are written through a QUOTED heredoc: shfmt treats a heredoc
## body as DATA (no ForClause/WhileClause nodes), so the two parser loops in a
## fixture never trip R-230 on THIS tracked file when the gate scans it.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if ! test -r /usr/libexec/helper-scripts/has.bsh ; then
   printf '%s\n' "FATAL: helper-scripts has.bsh is not installed (/usr/libexec/helper-scripts/has.bsh)" >&2
   exit 1
fi
# shellcheck source=../../../../helper-scripts/usr/libexec/helper-scripts/has.bsh
source /usr/libexec/helper-scripts/has.bsh

if ! has safe-rm ; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi
if ! has git ; then
   printf '%s\n' "FATAL: git not on PATH" >&2
   exit 1
fi

## Resolve tools RELATIVE to this test (usr/share/<suite>/ -> usr/bin/) so a
## developer edits the in-tree copies, not the packaged ones.
tool_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
GATE="${tool_dir}/../../bin/dist-ai-style"
if [ ! -x "${GATE}" ]; then
   GATE='/usr/bin/dist-ai-style'
fi
PROBE="${tool_dir}/multi_arg_parser_probe.py"

## True iff the gate's output flags R-230. Anchored to line start
## ('^dist-ai-style: FAIL R-230 ') -- the gate quotes the (temp) file path at the
## END of every FAIL line, so an UNANCHORED substring match flips true when TMPDIR
## itself contains 'dist-ai-style: FAIL R-230 '. The verdict prefix only ever
## appears at column 0, never inside a quoted path, so the '^' anchor is exact.
gate_flags_r230() {
   grep -- "^dist-ai-style: FAIL R-230 " <<< "$1" >/dev/null
}

## realpath so a column-0 gate line begins with '/', never the R-230 verdict
## prefix: dist-ai-style renders a shellcheck diagnostic as an UNQUOTED '<path>:..'
## at column 0, so a relative TMPDIR literally named 'dist-ai-style: FAIL R-230 ..'
## would otherwise start such a line with the prefix and false-match the anchor.
test_dir="$(realpath -- "$(mktemp --directory)")"
cleanup_handler() {
   safe-rm -r -f -- "${test_dir}"
}
trap cleanup_handler EXIT

## A newline survives realpath and could split a non-R-230 FAIL line so a later
## fragment begins with the verdict prefix at column 0 -- indistinguishable from a
## real verdict without reinventing the gate's output parser. Reject it loud: a
## newline in a temp path is an environment bug, not a case to parse.
case "${test_dir}" in
   *$'\n'*)
      printf '%s\n' "FATAL: TMPDIR yields a newline in test_dir: '${test_dir}'" >&2
      exit 1
      ;;
esac

fail=0

## --- (0) the R-230 verdict matcher anchors to line start ---
## gate_flags_r230 must key off the gate's verdict LINE, not a substring anywhere
## in the output. The gate quotes the (temp) file path at the END of every FAIL
## line, so a path from a hostile TMPDIR can carry the literal
## 'dist-ai-style: FAIL R-230 '. A DIFFERENT rule's FAIL line with such a path must
## NOT read as an R-230 flag; a real R-230 verdict line still must. Keyed on hand-
## built lines (not the live gate) so this canary is TMPDIR-independent.
hostile_line="dist-ai-style: FAIL R-070 '/scratch/dist-ai-style: FAIL R-230 x/foo.sh'"
if gate_flags_r230 "${hostile_line}"; then
   printf '%s\n' "FAIL: gate_flags_r230 matched a quoted path, not the verdict line (unanchored)"
   fail=1
else
   printf '%s\n' "PASS: gate_flags_r230 anchors the R-230 verdict to line start"
fi
real_line="dist-ai-style: FAIL R-230 '/scratch/x/foo.sh'"
if gate_flags_r230 "${real_line}"; then
   printf '%s\n' "PASS: gate_flags_r230 matches a real R-230 verdict line"
else
   printf '%s\n' "FAIL: gate_flags_r230 missed a real R-230 verdict line (over-anchored)"
   fail=1
fi

## --- (1) the standalone probe: fixture unit assertions ---
if "${PROBE}"; then
   printf '%s\n' "PASS: multi_arg_parser_probe fixture assertions"
else
   printf '%s\n' "FAIL: multi_arg_parser_probe fixture assertions"
   fail=1
fi

## A flagged fixture, written as heredoc DATA (see header).
flagged="${test_dir}/flagged.sh"
cat <<'SUBJECT' >"${flagged}"
#!/bin/bash
for arg in "$@"; do
  case "${arg}" in
    --force) force=1 ;;
  esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift ;;
    *) break ;;
  esac
  shift
done
SUBJECT

## --- (1) the probe in sweep mode flags that file (non-zero exit, file:line) ---
## Capture first: the probe exits non-zero BY DESIGN when it finds an offender, so
## a 'probe | grep' pipeline would fail under pipefail even on a correct match.
sweep_out="$("${PROBE}" "${flagged}" 2>&1)" || true
if grep --fixed-strings -- "flagged.sh:7: R-230" <<< "${sweep_out}" >/dev/null; then
   printf '%s\n' "PASS: probe sweep reports the flagged file"
else
   printf '%s\n' "FAIL: probe sweep did not report the flagged file"
   printf '%s\n' "${sweep_out}" | tail -5
   fail=1
fi

## --- (1b) probe/gate PARITY on a comment-trailing-backslash file ---
## A 'shift' after a comment ending in '\' is a REAL command (bash does not
## continue a comment). The probe must parse_normalized like the gate's
## FileContext.tree, or it swallows the shift, the while stops looking like a
## drain, and the probe silently under-reports where the gate flags R-230. Assert
## both agree on the SAME file -- the actual drift bug is probe-vs-gate.
backslash="${test_dir}/backslash.sh"
cat <<'SUBJECT' >"${backslash}"
#!/bin/bash
for arg in "$@"; do
  case "${arg}" in --force) force=1 ;; esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in --out) out="$2" ;; *) break ;; esac
  true # note \
  shift
done
SUBJECT

bs_probe="$("${PROBE}" "${backslash}" 2>&1)" || true
bs_gate="$("${GATE}" --check "${backslash}" 2>&1)" || true
if grep --fixed-strings -- "backslash.sh:5: R-230" <<< "${bs_probe}" >/dev/null \
      && gate_flags_r230 "${bs_gate}"; then
   printf '%s\n' "PASS: probe and gate agree on the comment-backslash file"
else
   printf '%s\n' "FAIL: probe/gate disagree on the comment-backslash file (drift)"
   printf '%s\n' "probe: ${bs_probe}" | tail -3
   printf '%s\n' "gate:  ${bs_gate}" | tail -3
   fail=1
fi

## --- (1c) sweep robustness: a FIFO argument must NOT hang the sweep ---
## The probe reads via FileContext.from_disk, which skips a non-regular file, so a
## FIFO is never open()ed (an open() on a FIFO blocks forever). Pass one alongside
## a real flagged file under a timeout: the sweep must finish and still report the
## file. 'has mkfifo' is assumed (coreutils); its absence is an env bug, not a skip.
fifo="${test_dir}/pipe.sh"
mkfifo -- "${fifo}"
fifo_rc=0
fifo_out="$(timeout --kill-after=5 10 "${PROBE}" "${fifo}" "${flagged}" 2>&1)" || fifo_rc="$?"
if [ "${fifo_rc}" -eq 124 ]; then
   printf '%s\n' "FAIL: probe sweep HUNG on a FIFO argument (no regular-file guard)"
   fail=1
elif grep --fixed-strings -- "flagged.sh:7: R-230" <<< "${fifo_out}" >/dev/null; then
   printf '%s\n' "PASS: probe sweep skips a FIFO without hanging"
else
   printf '%s\n' "FAIL: probe sweep did not report the real file past the FIFO"
   printf '%s\n' "${fifo_out}" | tail -3
   fail=1
fi

## --- (1c) reader parity: a bare CR must not be newline-translated ---
## A bare CR (0x0d, no LF) after a '#' must be read as BYTES, not universal-newline
## translated to a line break (which would split 'shift' onto its own line and make
## the 'while' look like a drain). Probe and gate must AGREE on this file, whatever
## shfmt makes of the CR -- the two readers must not diverge. Built from a QUOTED
## heredoc (so the '$@' etc. stay literal file text), with an '@CR@' marker swapped
## for one real CR byte -- no literal CR in this tracked source (ASCII-only).
crfile="${test_dir}/cr.sh"
cr_marker=""
read -r -d '' cr_marker <<'SUBJECT' || true
#!/bin/bash
for arg in "$@"; do
  case "${arg}" in --force) force=1 ;; esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in --out) out="$2" ;; *) break ;; esac
  true # note@CR@shift
done
SUBJECT
cr_byte=$'\r'
printf '%s' "${cr_marker//@CR@/${cr_byte}}" > "${crfile}"
cr_probe="$("${PROBE}" "${crfile}" 2>&1)" || true
cr_gate="$("${GATE}" --check "${crfile}" 2>&1)" || true
## Reject a crash BEFORE comparing findings: both tools exit non-zero in NORMAL
## operation (the probe when it reports offenders, the gate on a style violation),
## so '|| true' is needed -- but it would also swallow a traceback. A CR-specific
## exception in BOTH would then leave both flags 0 and this assertion would falsely
## PASS. Each tool must instead have reached its own terminal summary line.
if ! grep --fixed-strings -- "scanned " <<< "${cr_probe}" >/dev/null; then
   printf '%s\n' "FAIL: probe did not complete on the bare-CR file (crash?)"
   printf '%s\n' "${cr_probe}" | tail -3
   fail=1
elif ! grep --extended-regexp -- "all static checks passed|check\(s\) failed" <<< "${cr_gate}" >/dev/null; then
   printf '%s\n' "FAIL: gate did not complete on the bare-CR file (crash?)"
   printf '%s\n' "${cr_gate}" | tail -3
   fail=1
else
   ## Anchor to the probe's finding marker and the gate's 'FAIL R-230' verdict, NOT
   ## a bare 'R-230' -- the gate prints the (temp) file path in its OTHER failure
   ## lines (R-010, shellcheck), so a bare match flips true when TMPDIR contains
   ## 'R-230'.
   cr_probe_flag=0
   cr_gate_flag=0
   if grep --fixed-strings -- "cr.sh:" <<< "${cr_probe}" >/dev/null; then cr_probe_flag=1; fi
   if gate_flags_r230 "${cr_gate}"; then cr_gate_flag=1; fi
   if [ "${cr_probe_flag}" -eq "${cr_gate_flag}" ]; then
      printf '%s\n' "PASS: probe and gate agree on the bare-CR file (reader parity)"
   else
      printf '%s\n' "FAIL: probe/gate disagree on the bare-CR file (newline-translation drift)"
      fail=1
   fi
fi

## --- (1d) a non-shell binary is skipped SILENTLY, not reported ---
## A PNG (regular, not valid UTF-8, no shell extension) is not shell source. The
## sweep must skip it with NO 'SKIP (not valid UTF-8)' line -- else it spams a
## tree of image/baseline blobs -- and must not count it. '\211' is the ASCII
## octal escape for the 0x89 PNG magic byte; only the temp file holds the byte.
pngfile="${test_dir}/image.png"
png_bytes=$'\211PNG\r\n\032\n'
printf '%s' "${png_bytes}" > "${pngfile}"
png_out="$("${PROBE}" "${pngfile}" 2>&1)" || true
if grep --fixed-strings -- "SKIP (not valid UTF-8)" <<< "${png_out}" >/dev/null; then
   printf '%s\n' "FAIL: sweep spams a bogus UTF-8 skip for a non-shell binary"
   fail=1
elif grep --fixed-strings -- "scanned 0 shell file" <<< "${png_out}" >/dev/null; then
   printf '%s\n' "PASS: sweep skips a non-shell binary silently"
else
   printf '%s\n' "FAIL: sweep did not skip the non-shell binary cleanly"
   printf '%s\n' "${png_out}" | tail -3
   fail=1
fi

## --- (1d) a non-UTF-8 extensionless SHEBANG script is REPORTED, not dropped ---
## An extensionless '#!/bin/bash' script with a stray non-UTF-8 byte is still a
## shell file the sweep must surface (as 'not valid UTF-8'), not silently drop:
## the gate's is_shell sees only the extension when source is None, so the sweep
## classifies by the raw-byte shebang. '\351' is the ASCII octal for 0xe9 (the
## latin-1 'e-acute' byte that makes the file invalid UTF-8).
shebang_bin="${test_dir}/mytool"
sb_bytes=$'#!/bin/bash\n# caf\351\nwhile [ "$#" -gt 0 ]; do case "$1" in --a) shift ;; *) break ;; esac; done\n'
printf '%s' "${sb_bytes}" > "${shebang_bin}"
sb_out="$("${PROBE}" "${shebang_bin}" 2>&1)" || true
if grep --fixed-strings -- "SKIP (not valid UTF-8): ${shebang_bin}" <<< "${sb_out}" >/dev/null; then
   printf '%s\n' "PASS: sweep reports a non-UTF-8 extensionless shebang script"
else
   printf '%s\n' "FAIL: sweep silently dropped a non-UTF-8 extensionless shebang script"
   printf '%s\n' "${sb_out}" | tail -3
   fail=1
fi

## --- (1e) an OVERSIZED valid-UTF-8 shell file FAILs, it is not silently passed -
## context.source returns None for TWO reasons -- invalid UTF-8 OR over the decode
## cap -- so an oversized but valid-UTF-8 shell file must NOT be mislabeled 'not
## valid UTF-8' and silently passed (exit 0): that is a fail-open, a multi-MB file
## slipping R-230. The sweep must mirror the gate (engine.oversized_finding) and
## FAIL it loudly. Padded past the 10 MiB cap with ASCII 'x' (valid UTF-8, no NUL,
## so NOT read as binary). FAILS pre-fix (prints 'SKIP (not valid UTF-8)', exit 0).
## Body via a QUOTED heredoc (shfmt reads it as DATA -- see this file's header --
## so the for+while pair never trips R-230 on THIS tracked file).
oversized="${test_dir}/oversized.sh"
cat <<'SUBJECT' > "${oversized}"
#!/bin/bash
for arg in "$@"; do case "${arg}" in --a) a=1 ;; esac; done
while [ "$#" -gt 0 ]; do case "$1" in --b) shift ;; *) break ;; esac; done
SUBJECT
{
   printf '%s' '# '
   head -c 11000000 /dev/zero | tr '\0' 'x'
   printf '%s\n' ""
} >> "${oversized}"
oversized_rc=0
oversized_out="$("${PROBE}" "${oversized}" 2>&1)" || oversized_rc="$?"
if grep --fixed-strings -- "SKIP (not valid UTF-8)" <<< "${oversized_out}" >/dev/null; then
   printf '%s\n' "FAIL: sweep mislabels an oversized shell file 'not valid UTF-8' (fail-open)"
   fail=1
elif grep --fixed-strings -- "oversized.sh:1: file too large" <<< "${oversized_out}" >/dev/null \
      && [ "${oversized_rc}" -ne 0 ]; then
   printf '%s\n' "PASS: sweep FAILs an oversized valid-UTF-8 shell file (mirrors the gate)"
else
   printf '%s\n' "FAIL: sweep did not fail-closed on an oversized shell file (rc=${oversized_rc})"
   printf '%s\n' "${oversized_out}" | tail -3
   fail=1
fi

## --- (1d) an unreadable regular shell file is REPORTED, not dropped ---
## from_disk folds EACCES into the same None as a symlink/FIFO; the sweep must
## still flag an unreadable REGULAR .sh (a real problem) rather than drop it
## silently. A 000 mode is meaningless to root (it bypasses the bits), so guard
## the check -- this is NOT an exit-77 skip, the suite still passes either way.
if [ "$(id -u)" -ne 0 ]; then
   unreadable="${test_dir}/unreadable.sh"
   cat > "${unreadable}" <<'SUBJECT'
#!/bin/bash
for arg in "$@"; do case "${arg}" in --a) a=1 ;; esac; done
while [ "$#" -gt 0 ]; do case "$1" in --b) b=1; shift ;; *) break ;; esac; done
SUBJECT
   chmod 000 -- "${unreadable}"
   unr_out="$("${PROBE}" "${unreadable}" 2>&1)" || true
   chmod 644 -- "${unreadable}"
   if grep --fixed-strings -- "SKIP (unreadable)" <<< "${unr_out}" >/dev/null; then
      printf '%s\n' "PASS: sweep reports an unreadable regular shell file"
   else
      printf '%s\n' "FAIL: sweep silently dropped an unreadable regular .sh"
      printf '%s\n' "${unr_out}" | tail -3
      fail=1
   fi
else
   ## Honest SKIP, NOT a PASS: as root the mode-000 setup is ineffective, so this
   ## canary cannot run and must not read as green (it would hide a regression that
   ## again drops an unreadable regular .sh). The pre-push-static suite runs
   ## non-root, where the check above runs for real.
   printf '%s\n' "SKIP: unreadable-file check requires non-root (root bypasses mode 000)"
fi

## --- (2) the gate FLAGS the same file end to end ---
gate_out="$("${GATE}" --check "${flagged}" 2>&1)" || true
if gate_flags_r230 "${gate_out}"; then
   printf '%s\n' "PASS: dist-ai-style flags R-230"
else
   printf '%s\n' "FAIL: dist-ai-style did not flag R-230"
   printf '%s\n' "${gate_out}" | tail -5
   fail=1
fi

## --- (2) the human-only waiver suppresses it ---
waived="${test_dir}/waived.sh"
cat <<'SUBJECT' >"${waived}"
#!/bin/bash
## style-ok: allow-multiple-arg-parsers wrapper must pre-dispatch --force
for arg in "$@"; do
  case "${arg}" in
    --force) force=1 ;;
  esac
done
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift ;;
    *) break ;;
  esac
  shift
done
SUBJECT

waived_out="$("${GATE}" --check "${waived}" 2>&1)" || true
## Match the gate's 'FAIL R-230' verdict, NOT bare 'R-230' -- the gate prints the
## (temp) file path in its OTHER FAIL lines (R-010, R-070, shellcheck), so a bare
## match flips true when TMPDIR contains 'R-230'.
if gate_flags_r230 "${waived_out}"; then
   printf '%s\n' "FAIL: waiver did not suppress R-230"
   printf '%s\n' "${waived_out}" | grep -- '^dist-ai-style: FAIL R-230 ' | head -2
   fail=1
else
   printf '%s\n' "PASS: '## style-ok: allow-multiple-arg-parsers' suppresses R-230"
fi

if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "" "FAILED"
   exit 1
fi
printf '%s\n' "" "OK"
