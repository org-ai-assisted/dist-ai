#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent to match the genmkfile-tests siblings.

## genmkfile_scan_forbidden_env_shape (genmkfile-locate.bash) must flag the forbidden
## launcher shape REGARDLESS of the CALLER's locale. Its grep pipeline is byte-exact only
## when pinned to LC_ALL=C; run in the caller's locale it FAILS OPEN under a UTF-8 locale:
##   - finding 2/3: an invalid multibyte byte (e.g. 0xE9) in a forbidden line breaks the
##     match grep's '.*' / char classes (miss), and the comment-filter grep without -a can
##     binary-suppress a matched line -- both let a runnable forbidden sibling pass unseen;
##   - finding 4: '[[:blank:]]' is not byte-exact, so a runnable line led by a Unicode
##     whitespace char + '#' is mis-classified as a comment and dropped.
## The fix pins 'LC_ALL=C' (+ '-a') on both greps so the scan is byte-deterministic.
##
## Sources the REAL genmkfile-locate.bash and drives the scan from a subshell under an
## installed UTF-8 locale that demonstrably exposes the fail-open (probed, so the canary is
## never vacuous). No raw non-ASCII in this source: bytes are built with $'\xNN'. No root,
## no network, no genmkfile binary needed.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

## Shared genmkfile_scan_forbidden_env_shape.
_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"

## The scan's own match regex, reused to PROBE a locale for the fail-open (so selecting a
## locale that cannot expose the bug cannot make this canary vacuously green).
scan_regex='(^|[^[:alnum:]_])env[[:space:]].*\$\{?genmkfile_bin(_path)?([^[:alnum:]_]|$)'

## Forbidden launcher line carrying a raw 0xE9 (invalid UTF-8) between the 'env' and the bin
## variable. Assembled from halves so NO single line in THIS source holds 'env ... genmkfile_bin'
## -- the eq_path source guard scanning this suite must not flag it (the 'bi'|'n' split breaks
## the required literal 'genmkfile_bin').
# shellcheck disable=SC2016  ## the '${' is DELIBERATELY literal output, not expansion
e9_front=$'env X=1 \xe9 "${genmkfile_bi'
# shellcheck disable=SC2016
tail_half='n_path}" help'
e9_line="${e9_front}${tail_half}"

## Pick the first installed UTF-8 locale under which a BARE 'grep -aE' (the scan's own regex,
## run in the caller's locale as the pre-fix code did) MISSES the 0xE9 line. That miss is the
## fail-open; the fixed function's internal LC_ALL=C is exactly what defeats it. C/POSIX are
## skipped (byte locales never expose it).
bug_locale=""
while IFS= read -r loc; do
   case "${loc}" in
      ## Any UTF-8 locale is a candidate -- INCLUDING C.utf8 / C.UTF-8, which (unlike pure C /
      ## POSIX byte locales) is multibyte and DOES expose the fail-open, so minimal Debian hosts
      ## with only C/C.utf8/POSIX still exercise the canary instead of skipping.
      *.utf8|*.UTF-8|*.utf-8|*.UTF8)
         if ! LC_ALL="${loc}" grep --quiet --text --extended-regexp "${scan_regex}" <<< "${e9_line}"; then
            bug_locale="${loc}"
            break
         fi
         ;;
      *)
         ## Byte locales (C, POSIX, or any without a UTF-8 encoding) never expose it.
         continue
         ;;
   esac
done < <(locale -a 2>/dev/null || true)

if [ -z "${bug_locale}" ]; then
   printf '%s\n' "SKIP: no installed UTF-8 locale exposes the caller-locale grep fail-open; canary not exercised" >&2
   exit 77  ## style-ok: allow-skip: no bug-exposing UTF-8 locale; the locale fail-open cannot manifest
fi

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "  ok: $1"; }
notok() { fail_count=$(( fail_count + 1 )); printf '%s\n' "  NOT OK: $1" >&2; }

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-scan-locale.XXXXXX")"
work_dir="$(readlink --canonicalize -- "${work_dir}")"
# shellcheck disable=SC2317
cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
   return 0
}
trap cleanup_handler EXIT

## Run the scan from a subshell under the bug-exposing UTF-8 locale; echo 'rc|hits'.
scan_under_utf8() {
   local dir="$1" rc=0 hits
   # shellcheck disable=SC2030,SC2031  ## subshell-local locale; parent LC_ALL unchanged
   hits="$( export LC_ALL="${bug_locale}"; genmkfile_scan_forbidden_env_shape "${dir}" /no/self )" || rc=$?
   printf '%s' "${rc}|${hits}"
}

## --- findings 2,3: a forbidden line carrying a non-UTF-8 byte must still be flagged -------
e9_dir="${work_dir}/e9"
mkdir --parents -- "${e9_dir}"
printf '%s\n' '#!/bin/bash' "${e9_line}" > "${e9_dir}/e9_test.sh"
res="$(scan_under_utf8 "${e9_dir}")"
rc="${res%%|*}"
hits="${res#*|}"
if [ "${rc}" -ge 2 ]; then
   notok "non-UTF-8-byte forbidden sibling errored (rc=${rc}) under ${bug_locale}"
elif grep --quiet --fixed-strings 'e9_test.sh' <<< "${hits}"; then
   ok "non-UTF-8-byte forbidden sibling is flagged under ${bug_locale} (byte-wise grep pipeline)"
else
   notok "non-UTF-8-byte forbidden sibling MISSED under ${bug_locale} -- caller-locale fail-open (findings 2,3)"
fi

## --- finding 4: a runnable line led by a Unicode-whitespace '#' must NOT be comment-filtered
## Probe for a code point glibc classifies as [[:blank:]] under the bug locale (e.g. U+3000
## IDEOGRAPHIC SPACE). bash treats only ASCII space/tab as comment-leading, so '<WS>#x; env ...'
## RUNS and must be flagged; the pre-fix [[:blank:]] (non-C) drops it as a comment.
blank_ws=""
for ws in $'\xe3\x80\x80' $'\xc2\xa0' $'\xe2\x80\xa8' $'\xe2\x80\xaf'; do
   if LC_ALL="${bug_locale}" grep --quiet --extended-regexp '^[0-9]+:[[:blank:]]*#' <<< "5:${ws}#x"; then
      blank_ws="${ws}"
      break
   fi
done
if [ -n "${blank_ws}" ]; then
   # shellcheck disable=SC2016  ## the '${' is DELIBERATELY literal output, not expansion
   fb_front='env X=1 "${genmkfile_bi'
   # shellcheck disable=SC2016
   fb_tail='n_path}" help'
   ws_dir="${work_dir}/ws"
   mkdir --parents -- "${ws_dir}"
   {
      printf '%s\n' '#!/bin/bash'
      printf '%s\n' "${blank_ws}#x; ${fb_front}${fb_tail}"
   } > "${ws_dir}/ws_test.sh"
   res="$(scan_under_utf8 "${ws_dir}")"
   rc="${res%%|*}"
   hits="${res#*|}"
   if [ "${rc}" -ge 2 ]; then
      notok "Unicode-whitespace runnable sibling errored (rc=${rc}) under ${bug_locale}"
   elif grep --quiet --fixed-strings 'ws_test.sh' <<< "${hits}"; then
      ok "Unicode-whitespace-led runnable line is flagged under ${bug_locale} (byte-exact [[:blank:]])"
   else
      notok "Unicode-whitespace-led runnable line mis-filtered as a comment under ${bug_locale} (finding 4)"
   fi
else
   printf '%s\n' "  note: no [[:blank:]] Unicode code point under ${bug_locale}; finding-4 sub-case not exercised"
fi

## --- findings 3,4 (readonly LC_ALL): a caller that marks LC_ALL readonly must not defeat the
## byte-wise pin. 'env LC_ALL=C grep' sets the child environment directly; a 'LC_ALL=C grep'
## SHELL prefix is rejected (readonly variable) and grep then runs in the caller's UTF-8 locale
## -- fail-open. Reuse the 0xE9 sibling; it must still be flagged under a readonly UTF-8 LC_ALL.
ro_rc=0
# shellcheck disable=SC2030,SC2031  ## subshell-local readonly LC_ALL; parent locale unchanged
ro_hits="$( export LC_ALL="${bug_locale}"; readonly LC_ALL; genmkfile_scan_forbidden_env_shape "${e9_dir}" /no/self )" || ro_rc=$?
if [ "${ro_rc}" -ge 2 ]; then
   notok "readonly-LC_ALL scan errored (rc=${ro_rc}) under ${bug_locale}"
elif grep --quiet --fixed-strings 'e9_test.sh' <<< "${ro_hits}"; then
   ok "forbidden sibling still flagged under a readonly UTF-8 LC_ALL (env pin, not a shell prefix)"
else
   notok "forbidden sibling MISSED under readonly LC_ALL -- shell-prefix pin defeated (findings 3,4)"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} passed, ${fail_count} failed (bug-exposing locale: ${bug_locale})"
[ "${fail_count}" -eq 0 ]
