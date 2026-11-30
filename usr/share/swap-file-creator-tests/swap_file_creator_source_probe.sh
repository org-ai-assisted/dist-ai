#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- deliberately NON-strict: this probe must start with
## errexit OFF to observe whether sourcing SUBJECT (or calling the pure function)
## turns it ON. Run by should_make_swapfile_test.sh, which asserts on its stdout
## and exit code. arg1: 'source' (just source) or 'call' (source, then call
## should_make_swapfile once).
##
## The subject sources check_runtime.bsh at source time via HELPER_SCRIPTS_PATH
## (inherited from the parent test env), and does NOT auto-run main() when
## sourced (its was_executed guard is false).
##
## Exit: 0 no leak and should_make_swapfile is defined; 1 sourcing or the call
## enabled errexit (leak); 3 should_make_swapfile is undefined.

## Clear positional args BEFORE sourcing, exactly as the caller test does, so the
## subject sees the same ${#} here as in the real source (a subject gated on $#, e.g.
## 'exit 0 when no args', must behave identically under the probe and the real path).
## Namespaced so the sourced subject (which may define its own 'mode') cannot clobber it.
__probe_mode="${1:-}"

## Snapshot the trap state to a FILE before sourcing. A '$(trap -p)' command
## substitution runs in a subshell that RESETS non-ignore traps (so it would
## MISS a leaked EXIT/ERR trap) yet INHERITS ignore traps (so it FALSE-fails on
## a benign inherited 'SIGHUP' ignore under nohup/daemon/CI, aborting the whole
## unit suite). A redirect runs in THIS shell, capturing the real state; the
## post-source compare then flags only a trap the SUBJECT installed.
__probe_traps_before="$(mktemp)"
__probe_traps_after="$(mktemp)"
trap -p > "${__probe_traps_before}"

set --
# shellcheck disable=SC1090,SC1091,SC2154  # SUBJECT: the swap-file-creator path, from the env
source "${SUBJECT}"

if ! declare -F should_make_swapfile >/dev/null ; then
   exit 3
fi

if [ "${__probe_mode}" = "call" ]; then
   should_make_swapfile false '' '' >/dev/null 2>&1 || true
fi

## main() must NOT have auto-run on source. There is no main-only state sentinel:
## the subject sources live-mode.sh (sets live_status_detected), check_runtime,
## strings and has at TOP LEVEL, so those are set by a plain source too. The checks
## that follow catch an auto-run that LEAVES OBSERVABLE STATE in this shell, with
## the args cleared (set --):
##  - main()'s first lines set errexit/nounset/pipefail/errtrace -> the option-leak
##    loop below flags them if main ran and did not exit;
##  - main() installs ERR + EXIT traps -> the pre/post trap-compare below flags them;
##  - with no args main() exits non-zero (root check, else "No arguments provided")
##    BEFORE any real swap I/O -> it 'exit's mid-source, so SOURCE_COMPLETE_MARKER is
##    never written, which the caller asserts on.
## LIMIT (honest scope): a main() that merely RETURNs rather than exits -- with
## side effects outside this shell's options/traps/stdout -- is NOT distinguishable
## here (source rc is ignored and the marker is still written). That regression is
## caught structurally by the caller, which greps the subject for its `was_executed`
## main-guard before trusting any source at all.

## No strict-mode option may have leaked from the subject into this shell
## (errexit is covered by the false/true oracle below too; pipefail/nounset/
## errtrace are NOT visible in $- so check each explicitly).
for __opt in errexit nounset pipefail errtrace; do
   if [[ -o "${__opt}" ]]; then
      printf '%s\n' "LEAK: shell option ${__opt} enabled on source" >&2
      exit 1
   fi
done

## No ERR/EXIT (or other) trap may have leaked -- a top-level 'trap ... EXIT'
## would hijack the caller's exit. Compare against the pre-source snapshot so
## only a trap the SUBJECT installed counts; traps inherited from the parent
## (e.g. a SIGHUP ignore) are in both files and cancel out.
trap -p > "${__probe_traps_after}"
if ! cmp -s "${__probe_traps_before}" "${__probe_traps_after}"; then
   printf '%s\n' "LEAK: a trap was installed after source" >&2
   safe-rm --force -- "${__probe_traps_before}" "${__probe_traps_after}"
   exit 1
fi
safe-rm --force -- "${__probe_traps_before}" "${__probe_traps_after}"

## If sourcing (or the call) enabled errexit, this 'false' aborts (exit 1);
## otherwise 'true' yields exit 0.
false
true

## Positive completion marker: written ONLY after sourcing (and the optional call) ran
## to the end with no early exit. Its ABSENCE lets the caller tell a clean source from
## a subject that 'exit 0's mid-source -- both give rc 0 and empty stdout, so rc/stdout
## alone cannot distinguish them.
if [ -n "${SOURCE_COMPLETE_MARKER:-}" ]; then
   true > "${SOURCE_COMPLETE_MARKER}"
fi
