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
  local cleanup_fn="$1"
  ## Carry <cleanup_fn> as a trap-string ARGUMENT, never a global: a global is shadowable by a
  ## caller's like-named `local` (dynamic scoping), which would run the WRONG cleanup on the signal.
  ## <cleanup_fn> is a bare function name.
  trap -- "dist_ai_run_cleanup ${cleanup_fn}" EXIT
  trap -- 'exit 130' INT
  trap -- 'exit 143' TERM
}

## EXIT-trap wrapper ($1 = cleanup fn): run cleanup to COMPLETION and preserve the pending exit
## status even under the caller's errexit. On INT/TERM the pending status is 130/143; without this a
## non-zero command inside cleanup would (under `set -o errexit` + inherit_errexit) ABORT the rest
## of cleanup AND replace that status with the failed command's (e.g. 1) -- the signal's exit code
## lost and teardown left half-done. `__dist_ai_rc` is namespaced so a cleanup assigning a plain
## `rc` (dynamic scoping) cannot clobber the saved status. `exit` in an EXIT trap does not re-fire it.
dist_ai_run_cleanup() {
  local __dist_ai_rc=$?
  dist_ai_invoke_cleanup "$1" "${__dist_ai_rc}" || true
  exit "${__dist_ai_rc}"
}

## Invoked on the LHS of `||`, so bash runs its WHOLE body with errexit OFF (no `set +o errexit`
## toggle, which R-011 bans): neither the status-restore nor a failing cleanup command aborts.
## `( exit "$2" )` re-establishes the pending status so the cleanup callback sees it in `$?` (as a
## bare EXIT-trap handler would); then cleanup runs to completion.
dist_ai_invoke_cleanup() {
  ( exit "$2" )
  "$1"
}
