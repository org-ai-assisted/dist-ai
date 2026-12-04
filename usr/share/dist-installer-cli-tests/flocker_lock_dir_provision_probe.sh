#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- this probe sources SUBJECT (the real self-contained
## dist-installer-cli-standalone) and must observe its behaviour, so it must not
## let the subject's own strict-mode or a benign non-zero abort the probe. The
## standalone's strict preamble is inert when sourced (guarded by was_executed).
##
## Env: STANDALONE (standalone path), CASE_BASE (the flocker base to test).
## Prints the command provision_flocker_lock_dir would run AS ROOT (prefixed
## 'root_cmd:'), or nothing when it is a no-op.
##
## root_cmd is stubbed to a recording sink (a sanctioned stub for a root action):
## the test needs no privilege and nothing is created under /run. The decision
## (provision vs no-op) and the reused primitive invocation are what is asserted.

## FLOCKER_RUN_DIR_BASE below is READ by the sourced standalone's
## provision_flocker_lock_dir, not by this probe -- shellcheck cannot see across
## the source boundary. File-wide directive (blank line separates it from the
## first command).
# shellcheck disable=SC2034

# shellcheck disable=SC1090,SC2154  # STANDALONE: injected by the wiring harness
source "${STANDALONE}" >/dev/null 2>&1

root_cmd() { printf '%s\n' "root_cmd: $*"; }

FLOCKER_RUN_DIR_BASE="${CASE_BASE}"
provision_flocker_lock_dir
