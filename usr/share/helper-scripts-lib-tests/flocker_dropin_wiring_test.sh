#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Wiring canary for lockfile.sh's self-lock dir pivot off /run/user to the
## root-owned /run/flocker/<uid>. The mount MECHANICS of the shared
## per-uid-runtime-mount primitive are covered by msgcollector-tests'
## spool_nosymfollow_mount_test.sh (same primitive, different base). This asserts the
## flocker side's load-bearing CONNECTION: helper-scripts' user-runtime-dir@.service
## drop-in must invoke the primitive with the base /run/flocker and the instance uid
## %i, best-effort ('-' prefix) on ExecStartPost, torn down with --umount on
## ExecStopPost -- so a real user session gets the nosymfollow tmpfs under
## /run/flocker before any lock is taken. A typo'd path/base would silently leave the
## lock dir the degraded plain-dir fallback (safe, but no nosymfollow). Static
## text-match (no systemd needed); simple-match, not a unit-file parser.

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""

root="${HELPER_SCRIPTS_PATH}"
dropin="${root}/usr/lib/systemd/system/user-runtime-dir@.service.d/36_flocker-dir.conf"
primitive="${root}/usr/libexec/helper-scripts/per-uid-runtime-mount"

if [ ! -r "${dropin}" ]; then
  printf '%s\n' "$0: FATAL: flocker drop-in not found at '${dropin}'" >&2
  printf '%s\n' "$0: set HELPER_SCRIPTS_PATH to a helper-scripts checkout, or install the package" >&2
  exit 1
fi
if [ ! -x "${primitive}" ]; then
  printf '%s\n' "$0: FATAL: per-uid-runtime-mount not executable at '${primitive}'" >&2
  exit 1
fi

fail_count=0
ok() { printf '%s\n' "  PASS: $1"; }
notok() { printf '%s\n' "  FAIL: $1" >&2; fail_count=$(( fail_count + 1 )); }

mapfile -t lines < <(grep -v -e '^\s*#' -e '^\s*$' -- "${dropin}")

start_ok=0
stop_ok=0
for line in "${lines[@]}"; do
  case "${line}" in
    'ExecStartPost=-/usr/libexec/helper-scripts/per-uid-runtime-mount --mount --path /run/flocker --uid %i')
      start_ok=1
      ;;
    'ExecStopPost=-/usr/libexec/helper-scripts/per-uid-runtime-mount --umount --path /run/flocker --uid %i')
      stop_ok=1
      ;;
  esac
done

if [ "${start_ok}" = "1" ]; then
  ok "ExecStartPost mounts /run/flocker via per-uid-runtime-mount (%i, best-effort)"
else
  notok "ExecStartPost does not best-effort invoke per-uid-runtime-mount --mount --path /run/flocker --uid %i"
fi
if [ "${stop_ok}" = "1" ]; then
  ok "ExecStopPost tears down /run/flocker via per-uid-runtime-mount --umount"
else
  notok "ExecStopPost does not best-effort invoke per-uid-runtime-mount --umount --path /run/flocker --uid %i"
fi

if [ "${fail_count}" -eq 0 ]; then
  printf '%s\n' "$0: SUMMARY: PASS=1 FAIL=0"
  exit 0
fi
printf '%s\n' "$0: SUMMARY: PASS=0 FAIL=1" >&2
exit 1
