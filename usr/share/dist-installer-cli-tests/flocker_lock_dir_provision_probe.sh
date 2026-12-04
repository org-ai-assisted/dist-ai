#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- this probe sources SUBJECT (the real self-contained
## dist-installer-cli-standalone) and must observe its behaviour, so it must not
## let the subject's own strict-mode or a benign non-zero abort the probe. The
## standalone's strict preamble is inert when sourced (guarded by was_executed).
##
## Env: STANDALONE (standalone path), CASE_BASE (the flocker base to test),
## ARGS_FILE (where to record the argv provision_flocker_lock_dir hands root).
##
## root_cmd is stubbed to a recording sink (a sanctioned stub for a root action):
## the test needs no privilege and nothing is created under /run. It APPENDS the
## FULL argv NUL-delimited (the test pre-truncates ARGS_FILE per run) so the test
## sees arg boundaries unambiguously AND every call: a stray second privileged
## call accumulates rather than overwriting the first, and the test's exact-arg-
## count assertion then catches it. A no-op decision never calls root_cmd, so
## ARGS_FILE stays empty.

## FLOCKER_RUN_DIR_BASE below is READ by the sourced standalone's
## provision_flocker_lock_dir, not by this probe -- shellcheck cannot see across
## the source boundary. File-wide directive (blank line separates it from the
## first command).
# shellcheck disable=SC2034

# shellcheck disable=SC1090,SC2154  # STANDALONE: injected by the wiring harness
source "${STANDALONE}" >/dev/null 2>&1

## A sourcing failure must be LOUD, not surface downstream as a confusing
## "command not found" / empty recording the test then misreads.
if ! declare -F provision_flocker_lock_dir >/dev/null; then
  printf '%s\n' "FATAL: provision_flocker_lock_dir undefined after sourcing the standalone" >&2
  exit 1
fi

root_cmd() {
  printf '%s\0' "$@" >> "${ARGS_FILE}"
}

FLOCKER_RUN_DIR_BASE="${CASE_BASE}"
provision_flocker_lock_dir
