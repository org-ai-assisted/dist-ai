#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Two regressions on msgcollector's debian maintainer scripts:
##
## (1) dh_installdeb substitutes EVERY literal '#DEBHELPER#' token TEXTUALLY (it
##     does not skip shell comments). A second occurrence -- e.g. one buried in a
##     comment -- injects the autoscript block a SECOND time and in the wrong
##     place (the block's middle lines run as code at the stray site, before the
##     real marker), corrupting the generated maintainer script. Invariant: every
##     line that contains the token is EXACTLY the standalone marker line
##     '#DEBHELPER#'. A dead-simple exact line match, not a parser: a full canary
##     (dpkg-buildpackage + bash -n the generated DEBIAN/postinst) needs the whole
##     build toolchain and its failure symptom is shape-dependent on which
##     autoscripts dh injects; the stray-token invariant is the exact ROOT cause
##     and is environment-independent.
##
## (2) The postinst's active-session reprovision must be guarded by
##     '[ -z "${DPKG_ROOT:-}" ]'. On a chrootless install (dpkg --root / mmdebstrap
##     --mode=chrootless) on a systemd-booted build host, /run/systemd/system is
##     the HOST's, so an unguarded reprovision would mount spools on the build host
##     instead of skipping the offline target. The postinst hardcodes the literal
##     /run/systemd/system (correct for production, no test seam), so a behavioral
##     false-branch test is environment-fragile (needs /run/systemd/system present
##     and cannot fake it without a namespace); the exact guard-substring invariant
##     fails on the old code and is environment-independent.
## style-ok: no-has

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

debian_dir="${MSGCOLLECTOR_REPO:-}/debian"
postinst="${debian_dir}/msgcollector.postinst"
if [ ! -r "${postinst}" ]; then
  printf '%s\n' "FATAL: msgcollector.postinst not readable at ${postinst}." >&2
  exit 1
fi

fail=0

## True if NEEDLE (a literal) appears on a CODE line of FILE -- comment lines are
## stripped first, so a guard present ONLY in an explanatory comment does NOT count
## (that is the exact false-green: an unguarded script whose comment still mentions
## the guard must FAIL). Full-line comments only; a trailing comment on a code line
## is out of scope (AI-accident model -- the realistic regression is the guard moved
## into / left only as prose, not hidden after a live statement). Not a parser: the
## guard text is a verbatim fixed string, matched after dropping '#'-first lines.
condition_has() {
  local file="$1" needle="$2" code
  ## Drop full-line comments, capture into a var (no 'grep -q' consuming a pipe,
  ## which could SIGPIPE the upstream grep under pipefail -- R-161). The quoted
  ## needle in the case pattern is a LITERAL substring match, so the '['/']' in
  ## '[ -z "${DPKG_ROOT:-}" ]' are literal, not glob.
  code="$(grep -v '^[[:space:]]*#' -- "${file}")" || true
  case "${code}" in
    *"${needle}"*)
      return 0
      ;;
  esac
  return 1
}

## True iff NEEDLE (the teardown/reprovision call's absolute path) appears on EXACTLY
## ONE code line of FILE (comments stripped) AND that line is INDENTED -- nested inside
## a block, not a column-0 unconditional statement. Paired with condition_has (the
## guard text present on a code line), this catches the realistic un-gating accident:
## a SECOND unconditional call added beside the guarded one (count != 1), or the sole
## call demoted to an unconditional column-0 statement (not indented). NOT a bash
## control-flow parser: a call cosmetically indented yet gated by a sibling/no-op block
## is out of scope (same AI-accident model as condition_has) -- proving the call sits in
## the SAME block as the guard would need to reproduce bash's grammar (the parser trap).
## The shipped scripts are a single guarded if-block with the call indented inside it.
call_indented_once() {
  local file="$1" needle="$2"
  local line stripped count=0 all_indented=1
  while IFS= read -r line || [ -n "${line}" ]; do
    stripped="${line#"${line%%[![:space:]]*}"}"
    if [ -z "${stripped}" ] || [ "${stripped:0:1}" = "#" ]; then
      continue
    fi
    case "${line}" in
      *"${needle}"*)
        count=$(( count + 1 ))
        if [ "${line}" = "${stripped}" ]; then
          all_indented=0
        fi
        ;;
    esac
  done < "${file}"
  [ "${count}" -eq 1 ] && [ "${all_indented}" -eq 1 ]
}

## -- (1) no stray debhelper token in ANY maintainer script. Every occurrence must
## be the standalone marker line. The token is assembled from two string literals
## so this test file does not itself contain the contiguous literal (which a
## suite-wide token scan would otherwise false-flag).
debhelper_token="#DEB""HELPER#"
shopt -s nullglob
maint_scripts=(
  "${debian_dir}/msgcollector.postinst"
  "${debian_dir}/msgcollector.preinst"
  "${debian_dir}/msgcollector.postrm"
  "${debian_dir}/msgcollector.prerm"
)
for script in "${maint_scripts[@]}"; do
  [ -r "${script}" ] || continue
  ## '|| [ -n "${line}" ]' also processes a final line with NO trailing newline:
  ## plain 'read' returns non-zero at EOF on an unterminated last line, which would
  ## otherwise skip a stray token sitting on it.
  while IFS= read -r line || [ -n "${line}" ]; do
    case "${line}" in
      *"${debhelper_token}"*)
        ## Trim leading/trailing whitespace; the marker is the whole line.
        trimmed="${line#"${line%%[![:space:]]*}"}"
        trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
        if [ "${trimmed}" != "${debhelper_token}" ]; then
          printf '%s\n' \
            "FAIL: ${script##*/}: debhelper token on a non-marker line (dh_installdeb would mis-inject): ${line}" >&2
          fail=1
        fi
        ;;
    esac
  done < "${script}"
done

## -- (2) the reprovision guard carries the DPKG_ROOT check -- on a CODE line (the
## real gating condition), not merely somewhere in the file. The guard text is a
## LITERAL searched for in the postinst, not a shell expansion here.
# shellcheck disable=SC2016
dpkg_root_guard='[ -z "${DPKG_ROOT:-}" ]'
if ! condition_has "${postinst}" "${dpkg_root_guard}"; then
  printf '%s\n' \
    "FAIL: msgcollector.postinst: active-session reprovision guard missing ${dpkg_root_guard} on a code line (chrootless install would run against the host)." >&2
  fail=1
fi
## The reprovision call must be GATED (nested in the guarded block), not merely present
## alongside the guard text -- exactly one call, indented.
if ! call_indented_once "${postinst}" "/usr/libexec/msgcollector/reprovision-active-spools"; then
  printf '%s\n' \
    "FAIL: msgcollector.postinst: reprovision-active-spools is not a single indented (gated) call -- an unconditional or duplicated call would run against the host on upgrade/chrootless." >&2
  fail=1
fi

## -- (3) the prerm removal-time spool teardown carries the SAME DPKG_ROOT guard
## plus the remove-only gate (a chrootless removal must not tear down the build
## host's live mounts; an upgrade must not tear down a logged-in user's spool).
prerm="${debian_dir}/msgcollector.prerm"
# shellcheck disable=SC2016
remove_gate='[ "$1" = "remove" ]'
if [ ! -r "${prerm}" ]; then
  printf '%s\n' \
    "FAIL: msgcollector.prerm not readable at ${prerm} (removal-time spool teardown missing)." >&2
  fail=1
else
  if ! condition_has "${prerm}" "${dpkg_root_guard}"; then
    printf '%s\n' \
      "FAIL: msgcollector.prerm: removal teardown guard missing ${dpkg_root_guard} on a code line (chrootless removal would run against the host)." >&2
    fail=1
  fi
  if ! condition_has "${prerm}" "${remove_gate}"; then
    printf '%s\n' \
      "FAIL: msgcollector.prerm: teardown not gated on ${remove_gate} on a code line (would tear down a logged-in spool on upgrade)." >&2
    fail=1
  fi
  ## The teardown call must be GATED (nested in the guarded block), not merely present
  ## alongside the guard text -- exactly one call, indented.
  if ! call_indented_once "${prerm}" "/usr/libexec/msgcollector/deprovision-active-spools"; then
    printf '%s\n' \
      "FAIL: msgcollector.prerm: deprovision-active-spools is not a single indented (gated) call -- an unconditional or duplicated call would tear down live host mounts on upgrade/chrootless." >&2
    fail=1
  fi
fi

if [ "${fail}" -ne 0 ]; then
  exit 1
fi

printf '%s\n' "OK: msgcollector postinst/prerm have no stray debhelper token and guard spool (re)provision/teardown with DPKG_ROOT."
