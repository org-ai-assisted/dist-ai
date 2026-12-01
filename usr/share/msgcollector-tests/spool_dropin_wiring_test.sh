#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Wiring canary for the msgcollector spool nosymfollow mount. The mount MECHANICS
## are covered by spool_nosymfollow_mount_test.sh, which calls the primitive
## directly. This asserts the load-bearing CONNECTION the mechanics test bypasses:
## the user-runtime-dir@.service drop-in must invoke the shared per-uid-runtime-mount
## primitive with the base /run/msgcollector and the instance uid %i, as a
## best-effort ('-' prefix) ExecStartPost, and tear it down with --umount in
## ExecStopPost. A typo'd path or base here would silently leave the spool a plain
## (symlink-followable) dir with NO nosymfollow -- a quiet loss of the #14 property.
## Static text-match (no systemd needed); simple-match, not a unit-file parser.

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v MSGCOLLECTOR_REPO ] || MSGCOLLECTOR_REPO=""
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""

dropin="${MSGCOLLECTOR_REPO}/usr/lib/systemd/system/user-runtime-dir@.service.d/35_msgcollector-spool.conf"
if [ ! -r "${dropin}" ]; then
  printf '%s\n' "$0: FATAL: msgcollector spool drop-in not found at '${dropin}'" >&2
  printf '%s\n' "$0: set MSGCOLLECTOR_REPO to a msgcollector checkout, or install the package" >&2
  exit 1
fi

## The primitive the drop-in names must be a real, executable shipped tool, not a
## typo. It lives in helper-scripts.
primitive="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/per-uid-runtime-mount"
if [ ! -x "${primitive}" ]; then
  printf '%s\n' "$0: FATAL: per-uid-runtime-mount not executable at '${primitive}'" >&2
  printf '%s\n' "$0: set HELPER_SCRIPTS_PATH to a helper-scripts checkout, or install the package" >&2
  exit 1
fi

fail_count=0
ok() { printf '%s\n' "  PASS: $1"; }
notok() { printf '%s\n' "  FAIL: $1" >&2; fail_count=$(( fail_count + 1 )); }

## Non-comment, non-blank directive lines.
mapfile -t lines < <(grep -v -e '^\s*#' -e '^\s*$' -- "${dropin}")

## ExecStartPost: best-effort invoke of the primitive with the msgcollector base + %i,
## WITHOUT --umount. ExecStopPost: the same, WITH --umount. The leading '-' (ignore
## failure) is required so a kernel without nosymfollow cannot block login.
start_ok=0
stop_ok=0
for line in "${lines[@]}"; do
  case "${line}" in
    'ExecStartPost=-/usr/libexec/helper-scripts/per-uid-runtime-mount --mount --path /run/msgcollector --uid %i')
      start_ok=1
      ;;
    'ExecStopPost=-/usr/libexec/helper-scripts/per-uid-runtime-mount --umount --path /run/msgcollector --uid %i')
      stop_ok=1
      ;;
  esac
done

if [ "${start_ok}" = "1" ]; then
  ok "ExecStartPost mounts /run/msgcollector via per-uid-runtime-mount (%i, best-effort)"
else
  notok "ExecStartPost does not best-effort invoke per-uid-runtime-mount --mount --path /run/msgcollector --uid %i"
fi
if [ "${stop_ok}" = "1" ]; then
  ok "ExecStopPost tears down /run/msgcollector via per-uid-runtime-mount --umount"
else
  notok "ExecStopPost does not best-effort invoke per-uid-runtime-mount --umount --path /run/msgcollector --uid %i"
fi

if [ "${fail_count}" -eq 0 ]; then
  printf '%s\n' "$0: SUMMARY: PASS=1 FAIL=0"
  exit 0
fi
printf '%s\n' "$0: SUMMARY: PASS=0 FAIL=1" >&2
exit 1
