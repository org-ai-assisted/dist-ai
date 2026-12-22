#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## genmkfile_scan_forbidden_env_shape (genmkfile-locate.bash) must FLAG a sibling that
## reintroduces the misparse-prone launcher shape even when that sibling contains a NUL
## byte.
##
## THE BUG: the scan used GNU 'grep -nE' WITHOUT -a. A sibling that holds a NUL byte AND
## matches the forbidden pattern makes grep treat the file as binary: it prints 'binary
## file matches' to STDERR, writes NOTHING to stdout, and exits 0. The guard then saw an
## empty result with a success exit and SKIPPED the file -- PASS/exit 0 while bash (which
## only sniffs the first ~80 bytes) still runs the forbidden sibling. The fix is 'grep -a'
## (scan as text) so a later NUL can never binary-suppress a real match.
##
## Drives the REAL shared scan function on a crafted temp directory. This suite's own
## source never pairs 'env' with the literal bin-variable on one line (the forbidden token
## is assembled from a variable at runtime), so the eq_path source guard does not flag it.
## No root, no network, no genmkfile binary needed.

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

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "  ok: $1"; }
notok() { fail_count=$(( fail_count + 1 )); printf '%s\n' "  NOT OK: $1" >&2; }

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-guard-nul.XXXXXX")"
work_dir="$(readlink --canonicalize -- "${work_dir}")"
# shellcheck disable=SC2317
cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
   return 0
}
trap cleanup_handler EXIT

## Assemble the forbidden launcher line at runtime: the bin-variable NAME lives in a
## variable, so no single line in THIS source matches the guard's own pattern.
bin_var='genmkfile_bin_path'
## The ${...} around bin_var is DELIBERATELY literal in the file we write (the forbidden
## shape's own text); only "${bin_var}" expands. This is why it is NOT written as a single
## plain string -- that string would itself match the eq_path guard scanning THIS suite.
# shellcheck disable=SC2016  ## single-quoted ${...} is intentional literal output
forbidden_line='env X=1 "${'"${bin_var}"'}" help'

## --- crafted sibling: forbidden shape in the first ~80 bytes, then a TRAILING NUL ---
## 'runnable': the forbidden line precedes the NUL, so bash would execute it; the NUL only
## defeats the (pre-fix) binary-sniffing grep.
evil="${work_dir}/evil_test.sh"
printf '%s\n' '#!/bin/bash' "${forbidden_line}" > "${evil}"
## A NUL byte after the forbidden line: '%s\0' puts it in the data (R-030), then a final
## text line so the NUL sits mid-file, exactly where a crafted sibling would hide it.
printf '%s\0' 'trailing' >> "${evil}"
printf '%s\n' 'nul' >> "${evil}"

## --- control sibling: clean, no forbidden shape (must NOT be flagged) ---
clean="${work_dir}/clean_test.sh"
printf '%s\n' '#!/bin/bash' 'genmkfile_invoke FOO=bar -- help' > "${clean}"

## 1. The crafted NUL-bearing sibling MUST be flagged (this is the regression canary).
##    A nonexistent self-path so nothing is excluded from the scan.
scan_rc=0
hits="$(genmkfile_scan_forbidden_env_shape "${work_dir}" "${work_dir}/__no_such_self__")" || scan_rc=$?
if [ "${scan_rc}" -ge 2 ]; then
   notok "scan reported a read error (rc=${scan_rc}) on the crafted dir"
elif grep --quiet --fixed-strings 'evil_test.sh' <<< "${hits}"; then
   ok "NUL-bearing forbidden sibling is flagged (grep -a scans as text)"
else
   notok "NUL-bearing forbidden sibling was NOT flagged -- binary-suppression fail-open"
fi

## 2. The clean sibling alone MUST NOT be flagged (no false positive). Scan a dir that
##    holds ONLY the clean sibling, so the evil one cannot account for a match.
onlyclean_dir="${work_dir}/onlyclean"
mkdir --parents -- "${onlyclean_dir}"
cp -- "${clean}" "${onlyclean_dir}/clean_test.sh"
scan_rc=0
hits="$(genmkfile_scan_forbidden_env_shape "${onlyclean_dir}" "${work_dir}/__no_such_self__")" || scan_rc=$?
if [ "${scan_rc}" -eq 0 ] && [ -z "${hits}" ]; then
   ok "a clean sibling is not flagged (no false positive)"
else
   notok "a clean sibling was flagged or errored (rc=${scan_rc}, hits='${hits}')"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} passed, ${fail_count} failed"
[ "${fail_count}" -eq 0 ]
