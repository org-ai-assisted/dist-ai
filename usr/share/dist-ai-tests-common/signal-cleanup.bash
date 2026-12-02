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
## action, so after cleanup() returns the script CONTINUES from where the signal interrupted it
## (the signal is swallowed) and cleanup runs a SECOND time on the eventual EXIT -- a killed
## hung test can then run on to a false PASS, or re-signal stale PIDs. Route INT/TERM through
## `exit`, which fires the single EXIT trap (cleanup runs exactly once) and exits 130/143 -- so a
## Ctrl-C / kill still reaps + cleans AND the process really terminates with the signal status.
## Call this instead of writing the trap by hand, so the safe shape is the default.
dist_ai_trap_cleanup() {
  local cleanup_fn="$1"
  trap -- "${cleanup_fn}" EXIT
  trap -- 'exit 130' INT
  trap -- 'exit 143' TERM
}
