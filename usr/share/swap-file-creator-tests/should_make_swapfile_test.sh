#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## swap-file-creator: the PURE, source-able functions + the source-ability
## contract. (The privileged create/teardown path -- fallocate/mkswap/swapon/
## btrfs/safe-rm -- is exercised by the root+loop e2e lane, not here.)
##  (1) should_make_swapfile(): given DO_PRE_CHECK, the systemd-detect-virt
##      output and whether the swapfile path is on LUKS, returns exactly one of
##      skip-xen | skip-no-luks | proceed. The whole decision table is asserted.
##  (2) swap_size_field_to_gb(): swapon SIZE field (G/M) -> rounded integer GB,
##      or reject an unrecognized unit.
##  (3) swapon_last_record_matching(): EXACT first-field match (never a
##      substring), last matching row wins.
##  (4) Sourcing the REAL script does NOT auto-run main(), leaks no strict-mode
##      option and no trap, and the functions are defined. Probed by the
##      committed non-strict swap_file_creator_source_probe.sh.
##  (5) set_defaults() wires DO_PRE_CHECK to 'true' when unset (gate ON by
##      default; only an explicit config 'false' opts out).
##
## Drives the REAL swap-file-creator script -- no synthetic copy. A missing
## REQUIRED dependency (the subject, helper-scripts' check_runtime.bsh, the
## probe) is a HARD FAIL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

tool_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
probe="${tool_dir}/swap_file_creator_source_probe.sh"

## Subject: the REAL swap-file-creator from a checkout (SWAP_FILE_CREATOR_REPO)
## else the installed one.
[ -v SWAP_FILE_CREATOR_REPO ] || SWAP_FILE_CREATOR_REPO=""
if [ -n "${SWAP_FILE_CREATOR_REPO}" ]; then
   subject="${SWAP_FILE_CREATOR_REPO}/usr/share/swap-file-creator/swap-file-creator"
else
   subject='/usr/share/swap-file-creator/swap-file-creator'
fi

## helper-scripts libs: the subject sources check_runtime.bsh at source time.
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""
if [ -n "${HELPER_SCRIPTS_PATH}" ]; then
   libdir="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts"
else
   libdir='/usr/libexec/helper-scripts'
fi

## REQUIRED dependencies absent -> FATAL (R-220: never a silent skip).
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: subject not readable at '${subject}'" >&2
   printf '%s\n' "set SWAP_FILE_CREATOR_REPO to a swap-file-creator checkout, or install swap-file-creator" >&2
   exit 1
fi
if [ ! -r "${libdir}/check_runtime.bsh" ]; then
   printf '%s\n' "FATAL: check_runtime.bsh not readable under '${libdir}'" >&2
   printf '%s\n' "set HELPER_SCRIPTS_PATH to a helper-scripts checkout, or install helper-scripts" >&2
   exit 1
fi
if [ ! -x "${probe}" ]; then
   printf '%s\n' "FATAL: source probe missing next to '${tool_dir}'" >&2
   exit 1
fi

## The subject MUST be the source-able version. A pre-refactor swap-file-creator
## runs its top-level body on source (live-mode exit, root check, even do_start/
## do_stop with real I/O), which would false-pass or delete/allocate swap. Static
## check first -- fail loud instead of sourcing the wrong script. (R-220.)
## Require BOTH the renamed predicate AND the `was_executed` main-guard: the probe's
## behavioral checks catch an auto-run that EXITS or leaks strict-mode/traps, but a
## `main` that merely RETURNs (unguarded `main "$@"` at top level) writes no marker-
## suppressing exit and would slip past them -- so assert the guard directly here.
if ! grep --quiet -e 'should_make_swapfile' -- "${subject}" \
   || ! grep --quiet -e 'was_executed' -- "${subject}"; then
   printf '%s\n' "FATAL: subject at '${subject}' is not the source-able version (needs should_make_swapfile + a was_executed main-guard)" >&2
   printf '%s\n' "needs swap-file-creator with the source-able refactor; a pre-refactor script must not be sourced" >&2
   exit 1
fi

## The subject resolves its check_runtime.bsh via HELPER_SCRIPTS_PATH.
export HELPER_SCRIPTS_PATH

pass=0
fail=0
check() {
   local label got want
   label="$1"
   got="$2"
   want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')"
      fail=$((fail + 1))
   fi
}

## Run a predicate function and print its exit code (so an expected non-zero
## return does not trip the test's own errexit).
rc_of() {
   local rc=0
   "$@" >/dev/null 2>&1 || rc=$?
   printf '%s' "${rc}"
}

## Verify source-ability in ISOLATION before sourcing into THIS process. A subject that
## 'exit's during sourcing would otherwise exit the test here with success and ZERO
## assertions (an early 'exit 0' is indistinguishable from a clean source by rc+stdout
## alone). The probe writes a completion marker ONLY after sourcing runs to the end,
## and (like the real source below) clears positional args first, so a subject gated on
## $# cannot behave one way under the probe and another under the real source. Require
## the marker (plus no-leak / no-auto-run) before sourcing. Scope: this guards an
## accidental exit-on-source / leak / auto-run REGRESSION in the trusted project subject.
## It does NOT sandbox a hostile subject (a crafted top-level side effect, a forged marker,
## or a subject that overwrites test internals is out of scope -- the subject is the
## project's own script, not an adversary).
probe_tmp="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached via the EXIT trap
probe_tmp_cleanup() { safe-rm --recursive --force -- "${probe_tmp}"; }
trap probe_tmp_cleanup EXIT
marker="${probe_tmp}/source-complete"

## Do NOT swallow the probe's stderr: a leak reason (which trap/option leaked)
## must surface, not be hidden behind an opaque gate failure.
src_out=""
src_rc=0
src_out="$(SUBJECT="${subject}" SOURCE_COMPLETE_MARKER="${marker}" "${probe}" source)" || src_rc=$?
check "isolated source does not enable errexit (no leak)"   "${src_rc}" "0"
check "isolated source runs to completion (marker present)" \
   "$([ -f "${marker}" ] && printf '%s' yes || printf '%s' no)" "yes"
## Auto-run check is meaningful ONLY once the probe completed (marker + rc 0):
## on a premature exit src_out is empty and would FALSE-pass this emptiness test.
if [ -f "${marker}" ] && [ "${src_rc}" = "0" ]; then
   check "isolated source does not auto-run main"           "${src_out}" ""
else
   check "isolated source does not auto-run main"           "incomplete-probe" ""
fi

call_rc=0
SUBJECT="${subject}" "${probe}" call >/dev/null 2>&1 || call_rc=$?
check "calling should_make_swapfile stays pure (no leak)" "${call_rc}" "0"

## FATAL if ANY isolation check failed (exit-on-source, errexit/trap leak, auto-run main,
## or impure call): refuse to source a subject that would corrupt this process (a silent
## false green), fail loud instead. 'fail' here reflects only the four checks above.
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FATAL: subject at '${subject}' failed the source-ability isolation gate (src_rc=${src_rc}, auto-run='${src_out}', call_rc=${call_rc}, marker=$([ -f "${marker}" ] && printf '%s' present || printf '%s' absent)); refusing to source into the test process" >&2
   exit 1
fi

## Regression (bug-hunt finding): an inherited IGNORED signal (SIGHUP under
## nohup / a daemon / some CI) must NOT make the probe false-fail. The old bare
## '[ -n "$(trap -p)" ]' saw the inherited ignore and aborted, FATAL-ing the
## whole suite (all unit tests skipped). Run the probe with SIGHUP ignored and
## require a clean exit.
sighup_rc=0
( trap '' HUP; SUBJECT="${subject}" SOURCE_COMPLETE_MARKER="${probe_tmp}/sighup-marker" "${probe}" source ) >/dev/null 2>&1 || sighup_rc=$?
check "source probe tolerates an inherited SIGHUP-ignore trap" "${sighup_rc}" "0"

## Source the REAL subject to obtain should_make_swapfile (main() does not run:
## its was_executed guard is false when sourced). Clear positional args first so
## no forwarded arg can reach a dispatch in the sourced script.
set --
# shellcheck disable=SC1090,SC1091
source "${subject}"

if ! declare -F should_make_swapfile >/dev/null ; then
   printf '%s\n' "FATAL: should_make_swapfile not defined after sourcing subject" >&2
   exit 1
fi

## --- (1) decision table: should_make_swapfile <do_pre_check> <virt> <luks_ok> ---

## DO_PRE_CHECK opt-out: ONLY exact 'false' disables the gate (short-circuits
## before virt/luks are consulted).
check "pre-check 'false' -> proceed (ignores xen+no-luks)" "$(should_make_swapfile false xen false)" "proceed"
check "pre-check 'false', empty virt+luks -> proceed"      "$(should_make_swapfile false '' '')"      "proceed"

## SECURITY (fail closed): any value OTHER than exact 'false' keeps the gate ON. A
## 'FALSE' typo / wrong case / trailing space / empty / arbitrary string must NOT
## disable the LUKS+xen checks and silently allow plaintext swap.
check "pre-check empty string keeps gate on (xen) -> skip-xen"          "$(should_make_swapfile '' xen false)"      "skip-xen"
check "pre-check 'maybe' keeps gate on (xen) -> skip-xen"               "$(should_make_swapfile maybe xen false)"   "skip-xen"
check "pre-check 'FALSE' typo keeps gate on, no luks -> skip-no-luks"   "$(should_make_swapfile FALSE '' false)"    "skip-no-luks"
check "pre-check 'false ' trailing space keeps gate on -> skip-no-luks" "$(should_make_swapfile 'false ' '' false)" "skip-no-luks"
check "pre-check 'true' keeps gate on, luks ok -> proceed"              "$(should_make_swapfile true '' true)"      "proceed"

## xen wins over everything else under the gate (Qubes: host manages swap).
check "xen, luks true -> skip-xen"       "$(should_make_swapfile true xen true)"     "skip-xen"
check "xen, luks false -> skip-xen"      "$(should_make_swapfile true xen false)"    "skip-xen"
check "xen, luks unknown -> skip-xen"    "$(should_make_swapfile true xen unknown)"  "skip-xen"

## Not xen: LUKS decides.
check "no virt, luks true -> proceed"          "$(should_make_swapfile true '' true)"      "proceed"
check "no virt, luks false -> skip-no-luks"    "$(should_make_swapfile true '' false)"     "skip-no-luks"
check "no virt, luks unknown -> skip-no-luks"  "$(should_make_swapfile true '' unknown)"   "skip-no-luks"

## Only 'xen' is special; other virtualizers are treated like bare metal.
check "kvm, luks true -> proceed"                      "$(should_make_swapfile true kvm true)"        "proceed"
check "kvm, luks false -> skip-no-luks"                "$(should_make_swapfile true kvm false)"       "skip-no-luks"
check "qemu, luks true -> proceed"                     "$(should_make_swapfile true qemu true)"       "proceed"
check "oracle (vbox), luks true -> proceed"            "$(should_make_swapfile true oracle true)"     "proceed"
check "microsoft (hyperv), luks false -> skip-no-luks" "$(should_make_swapfile true microsoft false)" "skip-no-luks"

## luks_ok is a strict 'true' match: any other token is treated as not-on-LUKS.
check "luks token 'TRUE' (wrong case) -> skip-no-luks" "$(should_make_swapfile true '' TRUE)" "skip-no-luks"
check "luks token 'yes' -> skip-no-luks"               "$(should_make_swapfile true '' yes)"  "skip-no-luks"
check "luks token empty -> skip-no-luks"               "$(should_make_swapfile true '' '')"   "skip-no-luks"

## --- (2) swap_size_field_to_gb: swapon SIZE field -> rounded integer GB ---
check "4G -> 4"        "$(swap_size_field_to_gb 4G)"     "4"
check "16G -> 16"      "$(swap_size_field_to_gb 16G)"    "16"
check "1024M -> 1"     "$(swap_size_field_to_gb 1024M)"  "1"
check "2048M -> 2"     "$(swap_size_field_to_gb 2048M)"  "2"
check "6144M -> 6"     "$(swap_size_field_to_gb 6144M)"  "6"
check "1500M -> 1 (1.46 rounds down)" "$(swap_size_field_to_gb 1500M)" "1"
check "2600M -> 3 (2.53 rounds up)"   "$(swap_size_field_to_gb 2600M)" "3"
check "unknown unit K rejected"  "$(rc_of swap_size_field_to_gb 2048K)" "1"
check "no unit rejected"         "$(rc_of swap_size_field_to_gb 123)"   "1"
check "empty rejected"           "$(rc_of swap_size_field_to_gb '')"    "1"

## --- (3) swapon_last_record_matching: EXACT first-field match, never a substring ---
two=$'/var/swapfile 1024M\n/var/swapfile-old 8G'
check "exact match selects the right row"   "$(swapon_last_record_matching "${two}" /var/swapfile)"     "/var/swapfile 1024M"
check "sibling path matches itself exactly" "$(swapon_last_record_matching "${two}" /var/swapfile-old)" "/var/swapfile-old 8G"
check "no substring false-match"            "$(swapon_last_record_matching '/var/swapfile-old 8G' /var/swapfile)" ""
check "unrelated device -> empty"           "$(swapon_last_record_matching '/dev/dm-0 partition 8G' /var/swapfile)" ""
tbl=$'NAME TYPE SIZE\n/dev/dm-0 partition 8G\n/var/swapfile file 1G'
check "header + partition skipped, file row matched" "$(swapon_last_record_matching "${tbl}" /var/swapfile)" "/var/swapfile file 1G"
dup=$'/var/swapfile 1G\n/var/swapfile 2G'
check "duplicate exact row -> last wins"    "$(swapon_last_record_matching "${dup}" /var/swapfile)"     "/var/swapfile 2G"

## --- (4) source-ability contract: functions defined in THIS process after source ---
## (no-auto-run / no-leak / completion were proven by the isolation gate above.)
check "main defined after source"                  "$(declare -F main >/dev/null && printf '%s' yes || printf '%s' no)" "yes"
check "should_make_swapfile defined after source"  "$(declare -F should_make_swapfile >/dev/null && printf '%s' yes || printf '%s' no)" "yes"

## --- (5) set_defaults wires DO_PRE_CHECK to 'true' when unset (gate ON by default;
## an explicit config 'false' is the only opt-out). Call it in THIS shell (harmless:
## it only fills unset defaults) and read back the value. ---
unset DO_PRE_CHECK || true
set_defaults
## shellcheck cannot see set_defaults (in the sourced subject) assigns DO_PRE_CHECK.
# shellcheck disable=SC2154
check "DO_PRE_CHECK defaults to 'true' (gate on)" "${DO_PRE_CHECK}" "true"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
