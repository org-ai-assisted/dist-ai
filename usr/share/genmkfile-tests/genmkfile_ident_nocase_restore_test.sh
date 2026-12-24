#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent to match the genmkfile-tests siblings.

## _gmf_is_shell_ident (genmkfile-locate.bash) disables 'nocasematch' for its match and
## must RESTORE the caller's setting afterward -- regardless of the caller's IFS.
##
## THE BUG: the restore ran an UNQUOTED command string '${_gmf_restore_nocase}' and relied
## on IFS word-splitting to break 'shopt -s nocasematch' into three words. Under a non-space
## IFS (e.g. IFS=':') that split never happens: the whole string runs as ONE command word
## -> 'shopt -s nocasematch: command not found' AND the caller's nocasematch is left DISABLED.
## A caller that uses nocasematch after calling the identifier check then silently matches
## case-insensitively. Quoting the expansion does NOT fix it (a quoted non-empty string is
## still one bad command word); the fix saves/restores a BOOLEAN, IFS-independent.
##
## Sources the REAL genmkfile-locate.bash and calls _gmf_is_shell_ident directly (NOT in a
## command substitution -- a subshell would isolate the shopt state and hide the bug). No
## root, no network, no genmkfile binary needed.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Shared _gmf_is_shell_ident.
_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "  ok: $1"; }
notok() { fail_count=$(( fail_count + 1 )); printf '%s\n' "  NOT OK: $1" >&2; }

## Run _gmf_is_shell_ident under a chosen IFS and a chosen starting nocasematch state,
## WITHOUT a subshell, and report via globals: verdict_rc (0 accept / 1 reject) and
## nocase_after ('on'/'off'). IFS is saved and restored around the call so the rest of the
## test keeps default word-splitting. Called as an 'if' condition so the function's own
## return status (and, on the buggy code, an internal 'command not found') cannot trip
## errexit here.
probe() {
   local ifs_val="$1" start_state="$2" name="$3"
   local saved_ifs="${IFS}"
   if [ "${start_state}" = 'on' ]; then
      shopt -s nocasematch
   else
      shopt -u nocasematch
   fi
   IFS="${ifs_val}"
   if _gmf_is_shell_ident "${name}"; then
      verdict_rc=0
   else
      verdict_rc=1
   fi
   nocase_after='off'
   shopt -q nocasematch && nocase_after='on'
   IFS="${saved_ifs}"
}

## 1. THE REGRESSION CANARY: nocasematch ON + a non-space IFS -> must stay ON after the call.
##    Old code leaves it OFF (restore ran as one not-found command word).
probe ':' 'on' 'valid_Name_1'
if [ "${nocase_after}" = 'on' ]; then
   ok "nocasematch restored to ON under IFS=':' (no word-split dependency)"
else
   notok "nocasematch left OFF under IFS=':' -- unquoted-string restore fail (finding 1)"
fi

## 2. The identifier verdict is still correct under the non-space IFS: a valid name accepts.
if [ "${verdict_rc}" -eq 0 ]; then
   ok "valid identifier accepted under IFS=':'"
else
   notok "valid identifier WRONGLY rejected under IFS=':'"
fi

## 3. A bad identifier is still rejected under the non-space IFS.
probe ':' 'on' '1bad-name'
if [ "${verdict_rc}" -eq 1 ]; then
   ok "invalid identifier rejected under IFS=':'"
else
   notok "invalid identifier WRONGLY accepted under IFS=':'"
fi
## ... and restore still held for the reject path.
if [ "${nocase_after}" = 'on' ]; then
   ok "nocasematch restored to ON on the reject path under IFS=':'"
else
   notok "nocasematch left OFF on the reject path under IFS=':' (finding 1)"
fi

## 4. Starting OFF with a non-space IFS: must remain OFF (no spurious enable).
probe ':' 'off' 'valid_Name_1'
if [ "${nocase_after}" = 'off' ]; then
   ok "nocasematch left OFF when the caller had it OFF (no spurious enable)"
else
   notok "nocasematch spuriously ENABLED for a caller that had it off"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} passed, ${fail_count} failed"
[ "${fail_count}" -eq 0 ]
