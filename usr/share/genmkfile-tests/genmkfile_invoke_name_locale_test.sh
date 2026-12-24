#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## genmkfile_invoke's NAME=VALUE identifier check (genmkfile-locate.bash) must reject a
## non-ASCII assignment NAME REGARDLESS of the caller's locale.
##
## THE BUG: a bare [[ NAME == [A-Za-z_]* && NAME != *[^A-Za-z0-9_]* ]] bracket range is
## LOCALE-COLLATION dependent. Under a full-collation UTF-8 locale (en_US.utf8) glibc
## expands [A-Za-z] to code points that collate near ASCII (e.g. U+017F), so such a NAME
## PASSES the ASCII-only gate -- then /bin/sh (dash) SILENTLY DROPS the variable before
## exec, the exact env-drop the validator exists to stop. The fix pins LC_ALL=C inside
## the check (_gmf_is_shell_ident) so the ranges are byte/ASCII-deterministic.
##
## Sources the REAL genmkfile-locate.bash and calls genmkfile_invoke in a child subshell
## under a full-collation locale (the function uses 'exit 1' to reject, so it must run in
## a subshell). No raw non-ASCII in this source: the byte sequence is built with $'\xc5\xbf'
## (UTF-8 for U+017F LATIN SMALL LETTER LONG S). No root, no network, no genmkfile binary
## needed (rejection happens before the exec trampoline; the accept path runs /usr/bin/env).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## globasciiranges (DEFAULT ON in bash 5.x) forces [A-Za-z] ranges to C ordering regardless
## of LC_ALL on builds that honor it -- which would (a) make the range PROBE below find no
## bug-exposing locale and skip EVERY assertion (vacuous canary), and (b) let a revert of
## _gmf_is_shell_ident back to [A-Za-z] ranges pass this canary (the caller's option would
## protect it). Disable it HERE, at top level, so both the probe and the genmkfile_invoke
## checks (each in an inheriting subshell) run with ranges using the locale's collation --
## the condition under which the original bug manifests.
shopt -u globasciiranges

## Shared genmkfile_invoke + _gmf_is_shell_ident.
_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"

## UTF-8 bytes for U+017F LATIN SMALL LETTER LONG S (collates near ASCII 's' in a
## full-collation locale). Defined BEFORE the locale scan -- the scan probes each candidate
## with this very byte sequence.
nonascii_name=$'\xc5\xbf'
ascii_name='valid_Name_1'

## Pick the first locale that ACTUALLY EXPOSES the bug: the vulnerable RANGE predicate
## ([[ NAME == [A-Za-z_]* && NAME != *[^A-Za-z0-9_]* ]]) must ACCEPT this non-ASCII NAME
## under it. C / C.UTF-8 / POSIX never do; and a UTF-8 locale whose collation does NOT place
## U+017F inside [A-Za-z] (e.g. some ja_JP) cannot expose the regression either -- selecting
## it blindly would make this canary VACUOUS (green even on the reverted range code).
## Probing with the range predicate itself GUARANTEES that reverting _gmf_is_shell_ident to
## the range form fails this test.
bug_locale=""
while IFS= read -r loc; do
   case "${loc}" in
      C|C.*|POSIX|POSIX.*)
         continue
         ;;
      *.utf8|*.UTF-8|*.utf-8|*.UTF8)
         # shellcheck disable=SC2030,SC2031  ## subshell-local probe; parent LC_ALL unchanged
         if (
               export LC_ALL="${loc}"
               n="${nonascii_name}x"
               [[ "${n}" == [A-Za-z_]* && "${n}" != *[^A-Za-z0-9_]* ]]
            ); then
            bug_locale="${loc}"
            break
         fi
         ;;
   esac
done < <(locale -a 2>/dev/null || true)

if [ -z "${bug_locale}" ]; then
   ## No installed UTF-8 locale collates U+017F into [A-Za-z], so the collation bug cannot
   ## manifest here and there is nothing to exercise -- skip rather than pass hollowly.
   printf '%s\n' "SKIP: no UTF-8 locale exposes the [A-Za-z] collation bug; canary not exercised" >&2
   exit 77  ## style-ok: allow-skip: no bug-exposing UTF-8 locale; the collation bug cannot manifest
fi

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "  ok: $1"; }
notok() { fail_count=$(( fail_count + 1 )); printf '%s\n' "  NOT OK: $1" >&2; }

## 'env' is always an external binary, so 'type -P' yields an absolute path -- a harmless
## accept-path target (runs 'env' with no args -> exit 0). 'type -P' not 'command -v'
## (R-090). The reject path never reaches the exec, so this value is irrelevant there.
env_bin="$(type -P env || true)"

## Run genmkfile_invoke in a child subshell under locale $1 with NAME $2; echo its exit code.
## errexit is suppressed via '|| rc=$?' so the 0/1 verdict is captured, not aborted on.
invoke_rc() {
   local loc="$1" name="$2" rc=0
   (
      # shellcheck disable=SC2030,SC2031  ## subshell-local locale; parent LC_ALL unchanged
      export LC_ALL="${loc}"
      genmkfile_bin_path="${env_bin}" genmkfile_invoke "${name}=true" -- >/dev/null 2>&1
   ) || rc=$?
   printf '%s' "${rc}"
}

## bug_locale is the one that bites the range bug; C is byte-locale sanity.
for loc in "${bug_locale}" 'C'; do
   ## A non-ASCII NAME must be REJECTED (rc=1 from the FATAL), never accepted-and-run.
   rc="$(invoke_rc "${loc}" "${nonascii_name}")"
   case "${rc}" in
      1)
         ok "non-ASCII NAME rejected under locale ${loc}"
         ;;
      0)
         notok "non-ASCII NAME ACCEPTED under locale ${loc}; locale-dependent identifier gate"
         ;;
      *)
         notok "HARNESS ERROR under ${loc}: unexpected rc='${rc}' for the non-ASCII NAME"
         ;;
   esac

   ## A plain-ASCII NAME must still be ACCEPTED (rc=0: runs 'env' via the trampoline).
   rc="$(invoke_rc "${loc}" "${ascii_name}")"
   case "${rc}" in
      0)
         ok "plain-ASCII NAME accepted under locale ${loc}"
         ;;
      *)
         notok "plain-ASCII NAME '${ascii_name}' rejected under locale ${loc} (rc='${rc}')"
         ;;
   esac
done

printf '%s\n' ""
printf '%s\n' "${pass_count} passed, ${fail_count} failed (bug-exposing locale: ${bug_locale})"
[ "${fail_count}" -eq 0 ]
