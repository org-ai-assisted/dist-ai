#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for dm-clean-regenerable-caches: auto-remove regenerable
## Python tool caches (__pycache__, .mypy_cache, .pytest_cache) that local
## test/mypy runs leave in the source tree, so they never FATAL a packaging run
## or the dm-check-unicode scan (a manual pre-clean is a step easy to forget).
##
## Safe by construction, and this guards it:
##   * removes ONLY a cache dir holding ZERO git-tracked files (untracked
##     residue); a cache dir with a tracked file is a real surprise -> FATAL
##     (exit 1), never deleted;
##   * '--dry-run' reports, mutates nothing, but STILL surfaces a tracked
##     surprise (exit 1) so it cannot pass silently;
##   * usage errors (no dir, bad dir, unknown option) -> exit 2.
##
## Also asserts dm-packaging-helper-script actually WIRES the tool (not merely
## ships it beside it): an unwired tool would leave check_prerequisites FATALing
## on the very caches this is meant to auto-clean -- the false-green an
## existence-only check misses.
##
## Drives the REAL scripts from the checkout (no synthetic copy): resolved from
## DEVELOPER_META_FILES_DIR (standalone component checkout) or the
## derivative-maker submodule path. A missing REQUIRED subject is FATAL, not a
## skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## GIT_DIR and friends override 'git -C'; a caller with them set (a hook, a submodule
## foreach) would make the fixture's git ops touch the CALLER's repo instead of the
## temp tree. Scrub them before any git command.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
  dm_checkout="${HOME}/derivative-maker"
fi
dmf_bin="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}/usr/bin"
tool="${dmf_bin}/dm-clean-regenerable-caches"
helper="${dmf_bin}/dm-packaging-helper-script"
if [ ! -x "${tool}" ]; then
  printf '%s\n' "FATAL: dm-clean-regenerable-caches not found/executable at '${tool}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi
if [ ! -r "${helper}" ]; then
  printf '%s\n' "FATAL: dm-packaging-helper-script not found at '${helper}'." >&2
  exit 1
fi

pass() {
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  printf '%s\n' "FAIL: $*" >&2
  test_failures=$((test_failures + 1))
}
## check <msg> <got> <want>
check() {
  if [ "$2" = "$3" ]; then
    pass "$1"
  else
    fail "$1 (got [$2] want [$3])"
  fi
}
## run the tool WITHOUT aborting this errexit shell on its non-zero exit (several
## cases EXPECT a non-zero rc). Sets RC and OUT.
run() {
  OUT="$("${tool}" "$@" 2>&1)" && RC=0 || RC=$?
}
## count cache dirs remaining under a tree.
has_cache() {
  find "$1" -type d \( -name __pycache__ -o -name .mypy_cache -o -name .pytest_cache \) | wc -l
}
## present/gone state of a path, as printf output (R-034: no echo).
dir_state() {
  if [ -d "$1" ]; then printf '%s' present; else printf '%s' gone; fi
}
file_state() {
  if [ -f "$1" ]; then printf '%s' present; else printf '%s' gone; fi
}

## ---- INTEGRATION: dm-packaging-helper-script WIRES the tool (BEHAVIORAL) ------
## Proven by driving the real helper, not a static grep. See the WIRING section just
## below the temp-tree setup -- it sources the (source-able) helper and asserts
## check_prerequisites actually INVOKES dm-clean-regenerable-caches on both paths.

## ---- BEHAVIORAL: drive the real tool ----------------------------------------
work="$(mktemp --directory)"
test_cleanup_handler() {
  safe-rm --recursive --force -- "${work}"
}
trap test_cleanup_handler EXIT

## Source-safety gate (BEHAVIORAL, not a token grep): source the candidate helper in a
## subshell under a DEBUG trap that ABORTS the instant a top-level `main` invocation is
## about to run. A properly guarded helper (was_executed false when sourced) never reaches
## main, so the source completes (rc != 97); a regressed UNGUARDED `main "$@"` is caught
## BEFORE it executes -- the trap exits 97 and the real packaging tool never runs.
## WHY not grep the guard token: the helper carries `was_executed "${BASH_SOURCE[0]}"` in
## TWO places (a strict-mode block AND the auto-run guard), so a token grep passes even
## when only the auto-run tail is regressed to an unguarded `main "$@"` (codex F10).
_main_tripwire() {
  ## DEBUG handler: abort (exit 97) the instant a `main` function DEFINED IN the candidate
  ## runs. Detect it by the CALL STACK, not by parsing BASH_COMMAND's first word (which a
  ## `"main"` / `X=1 main` spelling evades). Under functrace bash labels the TOP-LEVEL script
  ## scope itself as a synthetic "main" FUNCNAME frame, so a name-only `*" main "*` test fires
  ## on every command -- the BASH_SOURCE pin is what distinguishes the HELPER's own main()
  ## (defined in the candidate file) from that synthetic frame and from any runner frame.
  ## FUNCNAME[i]'s defining file is BASH_SOURCE[i]. A `main() {` DEFINITION adds no frame, so
  ## only an actual invocation trips this; the trap does not re-enter while the handler runs.
  local n=${#FUNCNAME[@]} i
  for (( i=0; i<n; i++ )); do
    if [ "${FUNCNAME[i]}" = main ] && [ "${BASH_SOURCE[i]}" = "${_helper_under_probe}" ]; then
      exit 97
    fi
  done
  return 0
}

helper_source_safe() {
  ## Echoes "safe" | "ranmain" | "sourcefail:<rc>" and returns 0 only for "safe". Source-safe
  ## means sourcing BOTH never runs the candidate's main AND completes cleanly (rc 0): a helper
  ## that exits non-zero on source (syntax error, failed dependency source, top-level `exit 1`)
  ## is NOT source-safe either -- sourcing it would abort/corrupt the caller -- so any non-97
  ## non-zero rc is a failure too, never silently accepted (the old `rc != 97` test did).
  local candidate="$1" rc _helper_under_probe
  ## The tripwire reads _helper_under_probe (subshell-local; visible to the DEBUG handler).
  _helper_under_probe="${candidate}"
  ## set -o functrace is REQUIRED for the DEBUG trap to fire on a SOURCED file's commands
  ## (without it the handler never sees the sourced top-level `main`). Subshell-local.
  (
    set -o functrace
    trap '_main_tripwire' DEBUG
    # shellcheck disable=SC1090
    source "${candidate}" >/dev/null 2>&1
  )
  rc=$?
  case "${rc}" in
    0)
      printf '%s' safe
      return 0
      ;;
    97)
      printf '%s' ranmain
      return 1
      ;;
    *)
      printf '%s' "sourcefail:${rc}"
      return 1
      ;;
  esac
}

## ---- WIRING (behavioral SUB-CHECK): dm-packaging-helper-script INVOKES the tool ---------
## The helper is source-able (strict-in-main + was_executed guard), so source it and
## drive check_prerequisites with the EXTERNAL tools it shells out to replaced by
## recorder stubs on a reassigned MYDIR, `has` stubbed, and a throwaway source dir.
## This proves BOTH paths (dry-run and real) actually RUN dm-clean-regenerable-caches
## -- the invocation proof the old static grep could only approximate. Sourcing the
## helper runs its top-level, which sources siblings relative to a real derivative-maker
## tree, so this is a SUB-CHECK that needs a full checkout. The orchestrator wires
## DEVELOPER_META_FILES_DIR only (standalone), so it is the sweep that skips it.
## It is ONLY a sub-check: the behavioral safety phases below need just ${tool} and MUST
## run regardless -- an early `exit 77` here once aborted the whole test in a standalone
## checkout, SILENTLY skipping every one of them.
run_wiring_sub_check() {
  local wire_stub_bin wire_rec wire_src
  wire_stub_bin="${work}/stubbin"
  wire_rec="${work}/clean-invocations"
  mkdir --parents -- "${wire_stub_bin}"
  cat > "${wire_stub_bin}/dm-clean-regenerable-caches" <<REC
#!/bin/bash
printf '%s\n' "\$*" >> "${wire_rec}"
exit 0
REC
  ## check_prerequisites also shells out to dm-check-unicode (after the cleaner); stub
  ## it so the probe never scans a tree.
  cat > "${wire_stub_bin}/dm-check-unicode" <<'UNI'
#!/bin/bash
exit 0
UNI
  chmod +x -- "${wire_stub_bin}/dm-clean-regenerable-caches" "${wire_stub_bin}/dm-check-unicode"
  ## A throwaway source dir satisfying check_prerequisites' structural checks: a
  ## helper-scripts subdir, an existing binary dir, and NO empty dirs (its own gate).
  wire_src="${work}/wire-src"
  mkdir --parents -- "${wire_src}/packages/kicksecure/helper-scripts" "${wire_src}/bin"
  printf '%s' x > "${wire_src}/packages/kicksecure/helper-scripts/.keep"
  printf '%s' x > "${wire_src}/bin/.keep"
  printf '%s' x > "${wire_src}/.keep"

  ## Source the real helper in a subshell, then reassign its globals + stub `has` so
  ## check_prerequisites reaches the cleaner against our stubs, not the real tree.
  ## Called on the LHS of `|| true` below, so its whole body (the source included) runs
  ## with errexit suppressed -- the helper's top-level is strict-mode-free (strict lives
  ## in main) and the invocation we observe is control flow, not exit status.
  run_wire_check() {
    ## SC2034/SC2317: the reassigned globals and stubbed `has` are read/called by the
    ## sourced check_prerequisites, which shellcheck cannot follow; SC1090: dynamic source.
    # shellcheck disable=SC1090,SC2034,SC2317
    (
      source "${helper}" >/dev/null 2>&1
      MYDIR="${wire_stub_bin}"
      derivative_maker_source_code_dir="${wire_src}"
      derivative_binary_dir="${wire_src}/bin"
      has() { return 0; }
      check_prerequisites "$@"
    )
  }

  ## check_prerequisites takes the SCRIPT's own args and reads the reassigned
  ## derivative_maker_source_code_dir global for the tree -- not a '-- <dir>' (parse_args
  ## rejects a bare '--'). --dry-run selects the dry path; no args selects the real path.
  ## SAFETY + COUPLING: the probe SOURCES the helper, which only DEFINES its functions
  ## (rather than RUNNING the whole tool) once the helper is source-able (was_executed
  ## auto-run guard). If the coupled developer-meta-files source-ability change has not
  ## landed/pinned yet, fail LOUD without ever sourcing -- never execute the tool.
  ## `if cmd` captures stdout AND neutralizes errexit on the non-safe verdict.
  if helper_safety="$(helper_source_safe "${helper}")"; then
    printf '%s' '' > "${wire_rec}"
    run_wire_check --dry-run >/dev/null 2>&1 || true
    if grep --quiet -- '--dry-run' "${wire_rec}"; then
      pass "WIRING: check_prerequisites INVOKES dm-clean-regenerable-caches --dry-run (behavioral)"
    else
      fail "WIRING: dm-clean-regenerable-caches not invoked on the --dry-run path (recorded: '$(cat -- "${wire_rec}" 2>/dev/null)')"
    fi

    printf '%s' '' > "${wire_rec}"
    run_wire_check >/dev/null 2>&1 || true
    if [ -s "${wire_rec}" ] && ! grep --quiet -- '--dry-run' "${wire_rec}"; then
      pass "WIRING: check_prerequisites INVOKES dm-clean-regenerable-caches on the real path (behavioral)"
    else
      fail "WIRING: dm-clean-regenerable-caches not invoked on the real path (recorded: '$(cat -- "${wire_rec}" 2>/dev/null)')"
    fi
  else
    case "${helper_safety}" in
      ranmain)
        fail "WIRING: ${helper} is NOT source-safe -- sourcing it reaches an UNGUARDED top-level 'main' (the was_executed auto-run guard is missing/broken); refusing to drive it, as sourcing would run the real packaging tool"
        ;;
      sourcefail:*)
        fail "WIRING: ${helper} is NOT source-safe -- sourcing it exits non-zero (rc=${helper_safety#sourcefail:}: a syntax error, a failed dependency source, or a top-level exit); refusing to drive it"
        ;;
      *)
        fail "WIRING: ${helper} source-safety check returned an unexpected verdict '${helper_safety}'"
        ;;
    esac
  fi
}

## Whether the WIRING sub-check can RUN is decided by the HELPER's OWN superproject, never
## by ${HOME}/derivative-maker: dm-packaging-helper-script sources helper-scripts from
## <helper-dir>/../../../../.. (5 levels up from usr/bin to the derivative-maker root), so
## the sub-check is drivable iff THAT path carries packages/kicksecure/helper-scripts. Keying
## on ${dm_checkout} (=${HOME}/derivative-maker when DERIVATIVE_MAKER_DIR is unset) wrongly
## ENTERS the sub-check for a STANDALONE dmf checkout whenever ~/derivative-maker also exists,
## then sourcing the standalone helper fails to find helper-scripts and both asserts falsely
## fail. Echoes run | skip | fatal; reads only the helper path + the two env vars.
wiring_subcheck_decision() {
  local h="$1" superproject
  superproject="$(cd -- "$(dirname -- "${h}")/../../../../.." 2>/dev/null && pwd)" || superproject=""
  if [ -n "${superproject}" ] && [ -d "${superproject}/packages/kicksecure/helper-scripts" ]; then
    printf '%s' run
    return 0
  fi
  ## The helper resolved under a derivative-maker checkout -- the DEFAULT ${HOME}/derivative-maker
  ## or an explicit DERIVATIVE_MAKER_DIR -- without DEVELOPER_META_FILES_DIR redirecting it
  ## elsewhere, yet the helper-scripts fragment is missing: a real broken/partial FULL checkout
  ## -> FATAL (a required dep's absence is an env bug, never a skip). Only a DEVELOPER_META_FILES_DIR
  ## redirect (a standalone dmf checkout with no sibling helper-scripts) legitimately skips.
  if [ -z "${DEVELOPER_META_FILES_DIR:-}" ]; then
    printf '%s' fatal
    return 0
  fi
  printf '%s' skip
  return 0
}

case "$(wiring_subcheck_decision "${helper}")" in
  run)
    run_wiring_sub_check
    ;;
  fatal)
    printf '%s\n' "FATAL: DERIVATIVE_MAKER_DIR='${DERIVATIVE_MAKER_DIR:-}' but the helper's superproject lacks packages/kicksecure/helper-scripts; the behavioral wiring test needs a full derivative-maker checkout." >&2
    exit 1
    ;;
  skip)
    ## Standalone dmf-only checkout (the sandbox sweep wires DEVELOPER_META_FILES_DIR, not
    ## DERIVATIVE_MAKER_DIR): the helper's superproject carries no helper-scripts, so SKIP ONLY
    ## this wiring sub-check. The behavioral safety phases below STILL RUN (they are the whole
    ## point; an early exit here once masked every one of them).
    printf '%s\n' "NOTE: skipping the dm-packaging-helper-script WIRING sub-check; the helper's superproject carries no packages/kicksecure/helper-scripts (standalone dmf checkout; set DERIVATIVE_MAKER_DIR to a full checkout to include it). The behavioral safety phases still run." >&2
    ;;
esac

root="${work}/tree"
mkdir --parents -- "${root}"
git -C "${root}" init --quiet
git -C "${root}" config user.email test@example.com
git -C "${root}" config user.name test

seed_untracked_caches() {
  ## untracked __pycache__ (binary .pyc), untracked .mypy_cache (text json, no
  ## trailing newline -- the dm-check-unicode trigger), untracked .pytest_cache,
  ## and a plain tracked-able dir that must be left alone.
  mkdir --parents -- "${root}/a/__pycache__" "${root}/b/.mypy_cache" "${root}/c/.pytest_cache" "${root}/plain"
  printf '%s'       'x'        > "${root}/a/__pycache__/m.cpython-313.pyc"
  printf '%s'       '{"k":1}'  > "${root}/b/.mypy_cache/x.json"
  printf '%s'       'p'        > "${root}/c/.pytest_cache/CACHEDIR.TAG"
  printf '%s'       'keep'     > "${root}/plain/file.txt"
}

## Phase A: only untracked caches -> --dry-run reports, mutates nothing, exit 0.
seed_untracked_caches
run --dry-run -- "${root}"
check "A: dry-run exit 0" "${RC}" "0"
check "A: dry-run mutates nothing (3 caches remain)" "$(has_cache "${root}")" "3"
case "${OUT}" in
  *'would remove'*)
    pass "A: dry-run reports what it would remove"
    ;;
  *)
    fail "A: dry-run did not report a would-remove line"
    ;;
esac

## Phase B: a TRACKED file inside a __pycache__ is a surprise. Staged == tracked
## for ls-files (a commit would trip a cruft pre-commit hook anyway).
mkdir --parents -- "${root}/tracked/__pycache__"
printf '%s' 'realsource' > "${root}/tracked/__pycache__/committed.pyc"
git -C "${root}" add --force -- tracked/__pycache__/committed.pyc
## dry-run SURFACES the surprise (exit 1) yet still mutates nothing.
run --dry-run -- "${root}"
check "B: dry-run surfaces tracked surprise (exit 1)" "${RC}" "1"
check "B: dry-run still mutates nothing (4 caches remain)" "$(has_cache "${root}")" "4"
## real run: removes the 3 untracked, FATALs (exit 1) on the tracked one, keeps it.
run -- "${root}"
check "B: real run exit 1 on tracked surprise" "${RC}" "1"
check "B: removed untracked __pycache__" "$(dir_state "${root}/a/__pycache__")" "gone"
check "B: removed untracked .mypy_cache" "$(dir_state "${root}/b/.mypy_cache")" "gone"
check "B: removed untracked .pytest_cache" "$(dir_state "${root}/c/.pytest_cache")" "gone"
check "B: PRESERVED the tracked cache dir" "$(dir_state "${root}/tracked/__pycache__")" "present"
check "B: PRESERVED the tracked cache FILE content" \
  "$(cat -- "${root}/tracked/__pycache__/committed.pyc" 2>/dev/null)" "realsource"
check "B: preserved the plain dir" "$(dir_state "${root}/plain")" "present"
case "${OUT}" in
  *'git-tracked files'*)
    pass "B: FATAL message names the tracked-files reason"
    ;;
  *)
    fail "B: FATAL message did not explain the tracked-files refusal"
    ;;
esac

## Phase C: unstage + drop the surprise, add a fresh untracked cache -> clean run
## exit 0, tree cache-free, the plain file untouched.
git -C "${root}" rm --quiet --cached --force -- tracked/__pycache__/committed.pyc
safe-rm --recursive --force -- "${root}/tracked/__pycache__"
mkdir --parents -- "${root}/d/__pycache__"
printf '%s' 'y' > "${root}/d/__pycache__/n.pyc"
run -- "${root}"
check "C: clean run exit 0" "${RC}" "0"
check "C: removed all caches" "$(has_cache "${root}")" "0"
check "C: plain file untouched" "$(file_state "${root}/plain/file.txt")" "present"

## Phase D: no caches at all -> exit 0 (nothing to do).
run -- "${root}"
check "D: no-cache run exit 0" "${RC}" "0"

## Phase E: usage errors -> exit 2.
run
check "E: no argument -> exit 2" "${RC}" "2"
run -- "/nonexistent/does/not/exist"
check "E: non-existent dir -> exit 2" "${RC}" "2"
run --bogus -- "${root}"
check "E: unknown option -> exit 2" "${RC}" "2"

## Phase F: a NON-git tree makes the 'git ls-files' verification FAIL. Swallowing
## that failure into an empty listing would authorize deleting a cache whose
## tracked contents were never verified, so cleanup must REFUSE (exit 1) and
## PRESERVE the cache rather than delete on an unverifiable query.
nogit="$(mktemp --directory)"
mkdir --parents -- "${nogit}/a/__pycache__"
printf '%s' 'x' > "${nogit}/a/__pycache__/m.pyc"
run -- "${nogit}"
check "F: non-git tree refuses (exit 1)" "${RC}" "1"
check "F: non-git tree PRESERVES the unverifiable cache" \
  "$(dir_state "${nogit}/a/__pycache__")" "present"
check "F: non-git tree PRESERVES the unverifiable cache FILE content" \
  "$(cat -- "${nogit}/a/__pycache__/m.pyc" 2>/dev/null)" "x"
case "${OUT}" in
  *'git query failed'*)
    pass "F: message names the git-query-failed reason"
    ;;
  *)
    fail "F: message did not name the git-query-failed refusal"
    ;;
esac
safe-rm --recursive --force -- "${nogit}"

## Phase G: a cache whose PARENT path embeds a NEWLINE must not be split on that
## newline (line-splitting would target an unrelated prefix). NUL-delimited
## discovery keeps the full path intact, so an unrelated real dir sharing the
## prefix SURVIVES while the newline cache itself is still removed.
gtree="$(mktemp --directory)"
git -C "${gtree}" init --quiet
git -C "${gtree}" config user.email t@t
git -C "${gtree}" config user.name t
mkdir --parents -- "${gtree}/scratch"
printf '%s' 'KEEPME' > "${gtree}/scratch/sentinel"
## A parent dir whose name embeds a literal newline (ANSI-C quoting, no printf format).
weird="${gtree}/scratch"$'\n'"x"
mkdir --parents -- "${weird}/__pycache__"
printf '%s' 'y' > "${weird}/__pycache__/n.pyc"
run -- "${gtree}"
check "G: newline-path run exit 0" "${RC}" "0"
check "G: unrelated 'scratch' dir SURVIVES the newline split" \
  "$(file_state "${gtree}/scratch/sentinel")" "present"
check "G: the newline cache dir was removed" \
  "$(dir_state "${weird}/__pycache__")" "gone"
safe-rm --recursive --force -- "${gtree}"

## Phase H: the source-safety gate is BEHAVIORAL, not a token grep (codex F10). A
## was_executed-guarded helper is ACCEPTED; an UNGUARDED top-level `main` is REJECTED
## WITHOUT the real main ever running (the DEBUG trap aborts the source first). The
## unguarded fixture carries the guard STRING in a comment, so a token grep would wrongly
## accept it -- this phase FAILS if the gate ever regresses back to a grep.
htmp="$(mktemp --directory)"
cat > "${htmp}/guarded" <<'GRD'
#!/bin/bash
was_executed() { [ "${BASH_SOURCE[0]}" = "${0}" ]; }
main() { printf '%s' ran > "${SENTINEL}"; }
if was_executed "${BASH_SOURCE[0]}"; then
   main "$@"
fi
GRD
cat > "${htmp}/unguarded" <<'UNG'
#!/bin/bash
## guard string present so a naive grep still matches: was_executed "${BASH_SOURCE[0]}"
was_executed() { [ "${BASH_SOURCE[0]}" = "${0}" ]; }
main() { printf '%s' ran > "${SENTINEL}"; }
main "$@"
UNG
## A non-bare `main` invocation (quoted or var-prefixed): a BASH_COMMAND first-word match
## misses these; the FUNCNAME-stack tripwire catches main whatever the spelling.
cat > "${htmp}/quoted-main" <<'QM'
#!/bin/bash
main() { printf '%s' ran > "${SENTINEL}"; }
"main" "$@"
QM
cat > "${htmp}/prefixed-main" <<'PM'
#!/bin/bash
main() { printf '%s' ran > "${SENTINEL}"; }
X=1 main "$@"
PM
## A helper that EXITS non-zero on source (here before an unguarded main): not source-safe
## either -- sourcing it would abort the caller -- so it must be REJECTED, not accepted as
## "not 97". The old `rc != 97` test accepted this.
cat > "${htmp}/exits-first" <<'EF'
#!/bin/bash
main() { printf '%s' ran > "${SENTINEL}"; }
source /nonexistent/helper-xyz 2>/dev/null || exit 1
main "$@"
EF

## helper_source_safe echoes a verdict; capture it (quiet via command sub) and use its rc.
## SENTINEL is a command-prefix assignment on helper_source_safe (visible to the sourced
## candidate as a shell variable, the proven F10 pattern).
sent_g="${htmp}/ran-guarded"
if v="$(SENTINEL="${sent_g}" helper_source_safe "${htmp}/guarded")"; then
  pass "H: source-safety gate ACCEPTS a was_executed-guarded helper"
else
  fail "H: source-safety gate wrongly REJECTED a properly guarded helper (verdict '${v}')"
fi
check "H: guarded helper's main did NOT run on source" "$(file_state "${sent_g}")" "gone"

## Each of these MUST be rejected AND must not have run main.
h_reject() {
  ## $1 label, $2 sentinel, $3 fixture, $4 expected-verdict
  local label="$1" sent="$2" fixture="$3" want="$4" v
  if v="$(SENTINEL="${sent}" helper_source_safe "${fixture}")"; then
    fail "H: source-safety gate ACCEPTED ${label} (should reject; verdict '${v}')"
  else
    if [ "${v}" = "${want}" ]; then
      pass "H: source-safety gate REJECTS ${label} (verdict ${v})"
    else
      fail "H: ${label} rejected but verdict '${v}' != expected '${want}'"
    fi
  fi
  check "H: ${label} main did NOT execute during the probe" "$(file_state "${sent}")" "gone"
}
h_reject "an unguarded bare top-level main"  "${htmp}/ran-u"  "${htmp}/unguarded"      ranmain
h_reject "an unguarded quoted \"main\""       "${htmp}/ran-q"  "${htmp}/quoted-main"    ranmain
h_reject "an unguarded var-prefixed main"    "${htmp}/ran-p"  "${htmp}/prefixed-main"  ranmain
h_reject "a helper that exits non-zero on source" "${htmp}/ran-e" "${htmp}/exits-first" sourcefail:1
safe-rm --recursive --force -- "${htmp}"

## Phase I: the WIRING sub-check gate keys on the HELPER's OWN superproject, never on
## ${HOME}/derivative-maker (agy). A standalone helper (its 5-up carries no helper-scripts)
## must SKIP even when a ~/derivative-maker with helper-scripts exists; a helper inside a
## full checkout must RUN. HOME is set per-call so the canary is deterministic: the OLD
## dm_checkout-keyed gate consulted ${HOME}/derivative-maker and would return 'run' here.
itmp="$(mktemp --directory)"
## Full checkout: helper 5-up (itmp/full) carries packages/kicksecure/helper-scripts.
mkdir --parents -- "${itmp}/full/packages/kicksecure/helper-scripts"
mkdir --parents -- "${itmp}/full/packages/kicksecure/developer-meta-files/usr/bin"
full_helper="${itmp}/full/packages/kicksecure/developer-meta-files/usr/bin/dm-packaging-helper-script"
printf '%s' x > "${full_helper}"
## Standalone checkout: helper 5-up (itmp/standalone) has NO helper-scripts.
mkdir --parents -- "${itmp}/standalone/packages/kicksecure/developer-meta-files/usr/bin"
stand_helper="${itmp}/standalone/packages/kicksecure/developer-meta-files/usr/bin/dm-packaging-helper-script"
printf '%s' x > "${stand_helper}"
## A fake HOME that DOES carry the fragment -- the OLD gate would have used it to decide 'run'.
fake_home="${itmp}/fakehome"
mkdir --parents -- "${fake_home}/derivative-maker/packages/kicksecure/helper-scripts"

check "I: full-checkout helper -> run" \
  "$(wiring_subcheck_decision "${full_helper}")" "run"
## Standalone helper, DEVELOPER_META_FILES_DIR set (standalone), DERIVATIVE_MAKER_DIR unset,
## and a HOME that WOULD satisfy the old gate -> must still SKIP (not run, not fatal).
check "I: standalone helper + present ~/derivative-maker -> skip (not keyed on HOME)" \
  "$(HOME="${fake_home}" DEVELOPER_META_FILES_DIR="${itmp}/standalone" DERIVATIVE_MAKER_DIR="" \
     wiring_subcheck_decision "${stand_helper}")" "skip"
## Standalone helper under an EXPLICIT DERIVATIVE_MAKER_DIR (no DEVELOPER_META_FILES_DIR
## redirect) -> broken full-checkout -> fatal.
check "I: explicit DERIVATIVE_MAKER_DIR, fragment absent -> fatal" \
  "$(HOME="${fake_home}" DEVELOPER_META_FILES_DIR="" DERIVATIVE_MAKER_DIR="${itmp}/standalone" \
     wiring_subcheck_decision "${stand_helper}")" "fatal"
safe-rm --recursive --force -- "${itmp}"

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-clean-regenerable-caches auto-clean (wiring sub-check where the superproject is present)."
