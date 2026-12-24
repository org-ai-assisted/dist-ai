#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## 3-space indent matches the helper-scripts-lib-tests siblings.
## style-ok: R-003

## Regression test: anon-consensus-del-files must delete BOTH the verified and
## the unverified microdesc consensus (plus the cert + microdesc caches), so a
## "cold cache" reset is actually cold. Leaving unverified-microdesc-consensus is
## the bug this guards: anondate --prefer-verified / --unverified-only reads that
## file, so a stale unverified consensus would survive the reset and still feed a
## time guess.
##
## Sources the REAL script (dist-ai: no copy) to obtain delete_consensus_files,
## then runs it against a temp TOR_DIR -- no root, no /var/lib/tor, no Tor.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   subject="${HELPER_SCRIPTS_REPO}/usr/sbin/anon-consensus-del-files"
   ## The sourced script resolves check_runtime.bsh via HELPER_SCRIPTS_PATH; point
   ## it at the checkout unless the suite runner already set it.
   [ -n "${HELPER_SCRIPTS_PATH:-}" ] || export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
else
   subject='/usr/sbin/anon-consensus-del-files'
fi
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: anon-consensus-del-files not readable at '${subject}'; set HELPER_SCRIPTS_REPO or install helper-scripts." >&2
   exit 1
fi
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/anon-consensus-del-files-test.XXXXXX")"
test_cleanup_handler() {
   ## Best-effort: a cleanup failure must not flip a passing run's exit code.
   safe-rm --recursive --force -- "${work_dir}" || true
}
trap test_cleanup_handler EXIT

test_failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; test_failures=$((test_failures + 1)); }

## Source the real script to obtain delete_consensus_files WITHOUT executing it:
## was_executed is false when sourced, so main() (and its root check) never runs.
# shellcheck disable=SC1090
source "${subject}"
if ! declare -F delete_consensus_files >/dev/null; then
   printf '%s\n' "FATAL: delete_consensus_files not defined after sourcing '${subject}' (not source-able?)." >&2
   exit 1
fi

tor_dir="${work_dir}/tor"
mkdir -- "${tor_dir}"

## Every file a cold-cache reset must remove. unverified-microdesc-consensus is
## the canary: a pre-fix anon-consensus-del-files omits it, so this test FAILS
## against the old code.
consensus_files=(
   cached-certs
   cached-microdesc-consensus
   unverified-microdesc-consensus
   cached-microdescs
   cached-microdescs.new
)
## Must survive: the reset deletes only the named consensus/cache files.
sentinel="unrelated-keep-me"

for a_file in "${consensus_files[@]}" "${sentinel}"; do
   printf '%s\n' "data" > "${tor_dir}/${a_file}"
done

TOR_DIR="${tor_dir}" delete_consensus_files

for a_file in "${consensus_files[@]}"; do
   if [ -e "${tor_dir}/${a_file}" ]; then
      fail "'${a_file}' was NOT deleted"
   else
      pass "'${a_file}' deleted"
   fi
done

if [ -e "${tor_dir}/${sentinel}" ]; then
   pass "sentinel '${sentinel}' preserved (only named files deleted)"
else
   fail "sentinel '${sentinel}' was wrongly deleted"
fi

if [ "${test_failures}" -ne 0 ]; then
   printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
   exit 1
fi
printf '%s\n' "OK: anon-consensus-del-files deletes verified + unverified consensus (and caches), sparing unrelated files."
