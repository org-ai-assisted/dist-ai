#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Sourced-only fragment (like proc-lib.bash): no strict-mode preamble, no was_executed guard.
## style-ok: no-strict -- sourced-only fragment

## Install <cleanup_fn> as the cleanup trap AND make the script actually terminate on INT/TERM
## with the conventional exit status.
##
## `trap cleanup EXIT INT TERM` is WRONG: trapping INT/TERM REPLACES bash's default terminate
## action, so once the handler returns the script CONTINUES from where it was (the signal is
## SWALLOWED) and cleanup runs a SECOND time on the eventual EXIT -- a signalled test runs on to a
## false PASS, or re-signals stale PIDs. Route INT/TERM through `exit`, which fires the single
## EXIT trap (cleanup runs exactly once) then exits 130/143 -- so the signal terminates the
## script instead of being swallowed. Call this instead of writing the trap by hand, so the safe
## shape is the default.
##
## SCOPE: bash DEFERS a trap until the current foreground command returns, so this does NOT
## interrupt a process blocked in a hung foreground command (e.g. `sleep infinity`) -- that needs
## the hung child killed, not a trap. What it guarantees is that WHEN the handler runs, the
## script terminates rather than continuing past the signal.
dist_ai_trap_cleanup() {
  ## `${1:-}` not `$1`: a 0-argument call under the caller's `set -o nounset` would otherwise abort
  ## the shell on the unbound `$1` BEFORE the validation below can report it and return 1.
  local cleanup_fn="${1:-}"
  ## <cleanup_fn> is interpolated into the EXIT trap string that `trap` later EVALUATES, so reject
  ## anything that is not a bare function identifier -- else a name like `$(cmd)` would inject code
  ## or mis-split. Carrying it in the trap string (not a global) also keeps it unshadowable by a
  ## caller's like-named `local` (dynamic scoping).
  case "${cleanup_fn}" in
    '' | *[!A-Za-z0-9_]*)
      printf '%s\n' "dist_ai_trap_cleanup: cleanup must be a function name, got '${cleanup_fn}'" >&2
      return 1
      ;;
  esac
  trap -- "dist_ai_run_cleanup ${cleanup_fn}" EXIT
  trap -- 'exit 130' INT
  trap -- 'exit 143' TERM
}

## EXIT-trap shim ($1 = cleanup fn). Hand the PENDING exit status ($? at trap entry) and the fn to
## the errexit-off invoker. Reached only via the EXIT-trap string, so shellcheck sees it unreachable.
# shellcheck disable=SC2317
dist_ai_run_cleanup() {
  dist_ai_invoke_cleanup "$1" "$?" || true
}

## $1 = cleanup fn, $2 = pending exit status. Invoked on the LHS of `||`, so bash runs its WHOLE
## body with errexit OFF (no `set +o errexit` toggle, which R-011 bans): neither the status-restore
## nor a failing cleanup command aborts. Capture BOTH args into READONLY locals BEFORE running the
## callback: positional `$2` alone is NOT safe to carry across the callback -- a cleanup that mutates
## positional params (a `shift`/`set --` builtin passed as the name, or a DEBUG trap it installs that
## runs `set --`) would rewrite `$2` and turn a signalled 143 into a false 0. A readonly NAMED var is
## immune to positional mutation AND, being readonly, to a dynamic-scope assignment from the callback.
## `( exit "${__dist_ai_status}" )` re-establishes the pending status so the callback sees it in `$?`
## (as a bare EXIT-trap handler would). `exit` in an EXIT trap does not re-fire the trap.
## Out of scope (the base bare-EXIT-trap handler could not defend it either): a cleanup that itself
## calls `exit` -- directly or via a DEBUG trap running `exit` -- sets the exit code by definition.
## Reached only indirectly (dist_ai_run_cleanup, itself trap-invoked), hence SC2317-exempt.
# shellcheck disable=SC2317
dist_ai_invoke_cleanup() {
  local -r __dist_ai_cleanup_fn="$1" __dist_ai_status="$2"
  ( exit "${__dist_ai_status}" )
  "${__dist_ai_cleanup_fn}"
  exit "${__dist_ai_status}"
}
