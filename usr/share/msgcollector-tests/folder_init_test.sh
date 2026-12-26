#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## msgcollector_shared's folder_init(), exercised the way msgcollector / the
## dispatcher invoke it: sourced into an errexit+nounset shell and called at
## top level.
##
## THE INVARIANT: folder_init derives the spool dir deterministically from
## ${XDG_RUNTIME_DIR:-/run/user/$(id -u)} and creates ONLY the 'msgcollector'
## subdir, and ONLY when the runtime BASE already exists. It must NEVER create
## the base itself: the base is created mode 0700 by the system (pam_systemd), so
## creating it here would both violate the XDG spec and, for root without a logind
## session, leave a world-readable 0755 /run/user/0 whose spool files cross the
## UID DAC boundary. A guard-less 'mkdir --parents' (no 'test -d base') regressed
## exactly this: it created the base, and aborted a spool-LESS caller (--onlyecho,
## msgdispatcher_run_check) under errexit when the base was not creatable.
##
## No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""

if [ -n "${MSGCOLLECTOR_REPO}" ]; then
   shared_file="${MSGCOLLECTOR_REPO}/usr/libexec/msgcollector/msgcollector_shared"
else
   shared_file='/usr/libexec/msgcollector/msgcollector_shared'
fi

if [ ! -r "${shared_file}" ]; then
   printf '%s\n' "FATAL: msgcollector_shared not found at '${shared_file}'" >&2
   printf '%s\n' "set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
   exit 1
fi

## folder_init itself needs no helper-scripts function, but sourcing
## msgcollector_shared sources light_sleep.bsh + strings.bsh; require them (the
## same assumption every sibling suite makes) so the source does not fail.
if [ ! -r "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/strings.bsh" ]; then
   printf '%s\n' "FATAL: helper-scripts not available at ${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts" >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/msgcollector-folder-init-test.XXXXXX")"

test_cleanup_handler() {
   ## A case deliberately makes a dir mode 0555; restore write so cleanup can
   ## remove the tree.
   # shellcheck disable=SC2317
   chmod --recursive u+w -- "${work_dir}" 2>/dev/null || true
   # shellcheck disable=SC2317
   safe-rm --recursive --force -- "${work_dir}"
}
trap test_cleanup_handler EXIT

pass_count=0
fail_count=0

## run_caller <xdg_runtime_dir> <body>: mirror a real caller -- the R-010 preamble
## (errexit+nounset, as msgcollector sets), the source, then the body. Sourcing
## WITHOUT errexit/nounset would pass no matter what folder_init does, so the shape
## is what makes an abort-on-failure regression detectable. XDG_RUNTIME_DIR and the
## shared-file path reach the caller via the ENVIRONMENT, never embedded as script
## text, so a path with a space / newline / shell metacharacter cannot break or
## inject into the generated script. The last line printed is the exit status.
# shellcheck disable=SC2016
run_caller() {
   local xdg body caller output rc=0
   xdg="$1"
   body="$2"
   caller="${work_dir}/caller"
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' 'set -o errexit' 'set -o nounset' 'set -o pipefail' \
         'set -o errtrace' 'shopt -s inherit_errexit'
      printf '%s\n' 'source "${SHARED_FILE}"'
      printf '%s\n' "${body}"
   } >"${caller}"
   output="$(XDG_RUNTIME_DIR="${xdg}" SHARED_FILE="${shared_file}" \
      timeout --kill-after=20 20 bash "${caller}" 2>&1)" || rc="$?"
   printf '%s\n' "${output}" "EXIT_STATUS=${rc}"
}

## output_has_line <needle> <haystack>: does needle appear in haystack as a contiguous block of
## WHOLE lines -- anchored at line boundaries, with any newline IN the needle matched literally?
## A pure-bash fixed-string match, NOT 'grep --line-regexp --fixed-strings': GNU grep -F treats
## every newline in the PATTERN as an OR between sub-patterns, so a newline-bearing sentinel (a
## run_dir built from a TMP / XDG_RUNTIME_DIR that itself contains a newline) would false-PASS on
## a middle segment, or false-FAIL a must_not. Wrapping both sides in a newline and matching needle
## between them anchors it to line boundaries: a single-line needle matches iff it is a complete
## line, and a multiline needle matches only when all its lines appear contiguously and
## line-aligned. So a path that merely CONTAINS a sentinel as a substring, or a trailing/middle
## partial line, still cannot spuriously satisfy or trip a check.
output_has_line() {
   local needle="$1" haystack="$2"
   case $'\n'"${haystack}"$'\n' in
      *$'\n'"${needle}"$'\n'*)
         return 0
         ;;
   esac
   return 1
}

## check <description> <xdg> <must-contain> <must-NOT-contain|''> <body>
check() {
   local description xdg must_contain must_not body output verdict
   description="$1"
   xdg="$2"
   must_contain="$3"
   must_not="$4"
   body="$5"
   output="$(run_caller "${xdg}" "${body}")"
   verdict=PASS
   ## The exit codes of timeout.
   if output_has_line 'EXIT_STATUS=124' "${output}" || output_has_line 'EXIT_STATUS=137' "${output}"; then
      verdict=FAIL
      printf '%s\n' "FAIL: ${description}: the caller hung"
   elif [ -n "${must_contain}" ] && ! output_has_line "${must_contain}" "${output}"; then
      verdict=FAIL
      printf '%s\n' "FAIL: ${description}: expected line '${must_contain}'"
   elif [ -n "${must_not}" ] && output_has_line "${must_not}" "${output}"; then
      verdict=FAIL
      printf '%s\n' "FAIL: ${description}: must NOT contain line '${must_not}'"
   fi
   if [ "${verdict}" = PASS ]; then
      pass_count=$(( pass_count + 1 ))
      printf '%s\n' "PASS: ${description}"
   else
      fail_count=$(( fail_count + 1 ))
      printf '%s\n' "  output: $(printf '%s' "${output}" | tr '\n' '|' | head -c 200)"
   fi
}

## A missing base whose PARENT is writable: folder_init must NOT create the base
## (the guard-less mkdir --parents DID -- the 0755 /run/user/0 security class), and
## must set run_dir to the derived path. 'BASE_CREATED' means the regression is back.
base_a="${work_dir}/absent-a"
# shellcheck disable=SC2016  # literal shell snippet; expands inside the generated caller
check 'missing base (writable parent) is NOT created' "${base_a}" \
   "run_dir=${base_a}/msgcollector" 'BASE_CREATED' \
   'folder_init
if test -d "${XDG_RUNTIME_DIR}"; then printf "%s\n" "BASE_CREATED"; else printf "%s\n" "BASE_ABSENT"; fi
printf "run_dir=%s\n" "${msgcollector_run_dir}"'

## A missing base whose PARENT is NON-writable (0555): a spool-LESS caller must
## still survive -- folder_init must not abort under errexit. The guard-less mkdir
## --parents aborted here (EACCES). 'SURVIVED' after the call proves no abort.
ro_b="${work_dir}/ro-b"
install -d -m 0555 -- "${ro_b}"
# shellcheck disable=SC2016  # literal shell snippet; expands inside the generated caller
check 'missing base (non-writable parent) does not abort the caller' "${ro_b}/missing" \
   'SURVIVED' 'BASE_CREATED' \
   'folder_init
if test -d "${XDG_RUNTIME_DIR}"; then printf "%s\n" "BASE_CREATED"; fi
printf "%s\n" "SURVIVED"'

## An existing base: the 'msgcollector' subdir IS created (the primary path every
## supported environment takes -- logind /run/user/UID, or a consumer-exported
## XDG_RUNTIME_DIR that already exists). Assert the EXPECTED derived path exists
## directly (not just the folder_init-set variable), so a folder_init that pointed
## run_dir at the base itself without creating the subdir cannot false-pass.
base_c="${work_dir}/present-c"
mkdir --parents -- "${base_c}"
# shellcheck disable=SC2016  # literal shell snippet; expands inside the generated caller
check 'existing base gets the msgcollector subdir created' "${base_c}" \
   'SUBDIR_CREATED' '' \
   'folder_init
if test -d "${XDG_RUNTIME_DIR}/msgcollector"; then printf "%s\n" "SUBDIR_CREATED"; fi'

## Another process creates the subdir between the check and mkdir: no abort.
base_d="${work_dir}/present-d"
mkdir --parents -- "${base_d}"
# shellcheck disable=SC2016  # literal shell snippet; expands inside the generated caller
check 'losing the creation race does not abort the caller' "${base_d}" \
   'SURVIVED' '' \
   'mkdir() { command mkdir "$@"; command mkdir "$@"; }
folder_init
printf "%s\n" "SURVIVED"'
base_d2="${work_dir}/present-d2"
mkdir --parents -- "${base_d2}"
# shellcheck disable=SC2016  # literal shell snippet; expands inside the generated caller
check 'losing the creation race prints no error' "${base_d2}" \
   'SURVIVED' 'NOISE' \
   'mkdir() { command mkdir "$@"; command mkdir "$@"; }
folder_init 2>"${XDG_RUNTIME_DIR}/errors"
if [ -s "${XDG_RUNTIME_DIR}/errors" ]; then printf "%s\n" "NOISE"; fi
printf "%s\n" "SURVIVED"'

## The other way round: mkdir fails and no subdir exists. The caller must stop.
base_e="${work_dir}/present-e"
mkdir --parents -- "${base_e}"
# shellcheck disable=SC2016  # literal shell snippet; expands inside the generated caller
check 'a real creation failure still aborts the caller' "${base_e}" \
   'CALLING' 'EXIT_STATUS=0' \
   'mkdir() { return 1; }
printf "%s\n" "CALLING"
folder_init
exit 0'

## The real collector without a runtime base: --onlyecho has to print the message
## whichever options come with it, and must not write anything.
collector="${shared_file%/*}/msgcollector"
base_f="${work_dir}/absent-f"
onlyecho_output="$(XDG_RUNTIME_DIR="${base_f}" MSGCOLLECTOR_PATH="${MSGCOLLECTOR_REPO}" \
   timeout --kill-after=20 20 "${collector}" --identifier demo --onlyecho \
   --icon dialog-information --titlex title --passivepopupqueuextitle title \
   --progressbaridx 1 --progressbartitlex title --parenttty /dev/null --forceactive --progressx 50 \
   --typecli info --messagecli --message hello 2>&1)" || onlyecho_output+=' FAILED'
if [[ "${onlyecho_output}" = *'hello' ]] && [ ! -e "${base_f}" ]; then
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' "PASS: --onlyecho needs no spool"
else
   fail_count=$(( fail_count + 1 ))
   printf '%s\n' "FAIL: --onlyecho needs no spool: ${onlyecho_output}"
fi

## output_has_line must stay newline-safe: a run_dir built from a TMP / XDG_RUNTIME_DIR that
## itself contains a newline makes the must_contain sentinel SPAN a newline, so the match MUST
## treat that needle as a contiguous whole-line block (a per-line '=' compare cannot -- a line
## read with 'read -r' holds no newline). Positive: a multiline needle present as contiguous
## whole lines MATCHES. Negative: the same needle minus its final line must NOT match -- this
## pins line-end anchoring, rejecting a 'grep -F' approach whose newline-as-OR matches a prefix
## segment.
nl_base="${work_dir}/nl"$'\n'"seg"
nl_needle="run_dir=${nl_base}/msgcollector"
nl_output="BASE_ABSENT"$'\n'"${nl_needle}"
if output_has_line "${nl_needle}" "${nl_output}"; then
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' "PASS: multiline run_dir sentinel (newline in path) matches a whole-line block"
else
   fail_count=$(( fail_count + 1 ))
   printf '%s\n' "FAIL: multiline run_dir sentinel (newline in path) did not match"
fi
if output_has_line "run_dir=${nl_base}" "${nl_output}"; then
   fail_count=$(( fail_count + 1 ))
   printf '%s\n' "FAIL: a trailing partial of a multiline sentinel must NOT match"
else
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' "PASS: trailing partial of a multiline sentinel does not match"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" -eq 0 ]
