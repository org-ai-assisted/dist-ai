#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression guard for the remount_secure_config_list_str DEFAULT.
##
## The drop-in search path defaults via "${remount_secure_config_list_str:-/etc/...;
## /usr/local/etc/...}". Wrapping that default in single quotes
## ("${x:-'/etc/...;...'}") is a bash footgun: inside double quotes the single
## quotes are LITERAL, so the first dir becomes "'/etc/remount-secure.d" (leading
## quote) -- a nonexistent path. Every drop-in is then silently ignored and the
## system falls back to the most-restrictive level 3, regardless of admin config.
##
## The other remount suites all OVERRIDE config_list_str, so none exercises this
## default. This drives the REAL default-assignment line (grepped from the shipped
## script, never copied -- so it cannot drift) and asserts it splits to exactly the
## two clean drop-in dirs. Canaried against a quote-wrapped default: it fails.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

rs_bin="${REMOUNT_SECURE_BIN:-${SECURITY_MISC_REPO:-}/usr/bin/remount-secure#security-misc-shared}"

if [ ! -f "${rs_bin}" ]; then
  printf '%s\n' "FAIL: remount-secure not found at '${rs_bin}'." >&2
  exit 1
fi

fail() {
  printf '%s\n' "FAIL: ${1}" >&2
  exit 1
}

## Grep the REAL top-level default assignment (anchored: not read_config's local).
## Require EXACTLY ONE match before eval: a second column-0 assignment (e.g. one
## added to a usage heredoc) would make eval run arbitrary text or let a later
## line mask a buggy default -- fail closed rather than eval an ambiguous match.
mapfile -t matches < <(grep -E '^remount_secure_config_list_str=' -- "${rs_bin}")
[ "${#matches[@]}" -ge 1 ] \
  || fail "default assignment for remount_secure_config_list_str not found."
[ "${#matches[@]}" -eq 1 ] \
  || fail "expected exactly 1 top-level config_list_str assignment, found ${#matches[@]}."
line="${matches[0]}"

## Evaluate it exactly as the shipped script does. Pre-set EMPTY (not unset) so
## the shipped ':-' default is still taken (':-' fires on an empty value too) AND
## shellcheck sees an assignment. A literal-quote footgun reproduces here verbatim.
remount_secure_config_list_str=''
eval "${line}"

IFS=';' read -r -a dirs <<< "${remount_secure_config_list_str}"
[ "${#dirs[@]}" -eq 2 ] \
  || fail "expected 2 drop-in dirs, got ${#dirs[@]} from '${remount_secure_config_list_str}'."
[ "${dirs[0]}" = '/etc/remount-secure.d' ] \
  || fail "dir[0] is '${dirs[0]}', expected '/etc/remount-secure.d' (stray quoting in the default?)."
[ "${dirs[1]}" = '/usr/local/etc/remount-secure.d' ] \
  || fail "dir[1] is '${dirs[1]}', expected '/usr/local/etc/remount-secure.d' (stray quoting in the default?)."

printf '%s\n' "PASS: remount-secure config_list_str default splits to clean drop-in dirs"
