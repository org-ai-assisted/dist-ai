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

## 3. A NUL byte that SPLITS the required bin-variable literal must still be flagged: bash
##    discards a NUL past its first bytes and runs the line, so the scan strips NULs to see
##    what bash executes. The NUL goes INSIDE 'genmkfile_bin' (between 'bi' and 'n'), so the
##    raw bytes do NOT contain the literal 'genmkfile_bin' the pattern requires -- only after
##    the strip do they. (A NUL at the 'bin|_path' boundary would be matched anyway, as the
##    pattern accepts a NUL there as a non-word char, so it would NOT exercise the strip.)
##    The literal name halves live OFF any 'env' line so the eq_path guard scanning THIS
##    suite is not tripped.
nultoken_dir="${work_dir}/nultoken"
mkdir --parents -- "${nultoken_dir}"
nultoken="${nultoken_dir}/nultoken_test.sh"
## 'front' holds 'genmkfile_bi' and 'tail' holds 'n_path' -- neither source line carries the
## full required literal 'genmkfile_bin' on an 'env' line, so the eq_path guard scanning THIS
## suite is not tripped; the NUL between them rejoins to 'genmkfile_bin_path' only after the
## scan's strip.
# shellcheck disable=SC2016  ## the '${' here is DELIBERATELY literal output, not expansion
front='env X=1 "${genmkfile_bi'
tail='n_path}" help'
## '%s\0' emits the NUL in the data (R-030), splitting the bin-variable token mid-name.
{
   printf '%s\n' '#!/bin/bash'
   printf '%s' "${front}"
   printf '%s\0' ''
   printf '%s\n' "${tail}"
} > "${nultoken}"
scan_rc=0
hits="$(genmkfile_scan_forbidden_env_shape "${nultoken_dir}" /no/self)" || scan_rc=$?
if [ "${scan_rc}" -eq 0 ] && grep --quiet --fixed-strings 'nultoken_test.sh' <<< "${hits}"; then
   ok "NUL inside the forbidden token is flagged (scan strips NULs like bash)"
else
   notok "NUL-split token was NOT flagged (rc=${scan_rc}) -- token-split fail-open"
fi

## 4. A runnable line starting with form-feed + '#' must be flagged: bash treats only space
##    and tab as comment-leading, so '\f#...; env ...' runs -- the comment filter must use
##    [[:blank:]], not [[:space:]].
ff_dir="${work_dir}/ff"
mkdir --parents -- "${ff_dir}"
ff=$'\f'
printf '%s\n' '#!/bin/bash' "${ff}#x; ${forbidden_line}" > "${ff_dir}/ff_test.sh"
scan_rc=0
hits="$(genmkfile_scan_forbidden_env_shape "${ff_dir}" /no/self)" || scan_rc=$?
if [ "${scan_rc}" -eq 0 ] && grep --quiet --fixed-strings 'ff_test.sh' <<< "${hits}"; then
   ok "a form-feed-led runnable line is flagged (comment filter uses [[:blank:]])"
else
   notok "a '\\f#' runnable line was NOT flagged (rc=${scan_rc}) -- comment-filter fail-open"
fi

## 5. An unreadable sibling (dangling symlink) is a FATAL read error (rc 2), never a silent
##    skip that would fail open.
dang_dir="${work_dir}/dang"
mkdir --parents -- "${dang_dir}"
ln --symbolic -- "${dang_dir}/missing_target" "${dang_dir}/dangling_test.sh"
scan_rc=0
hits="$(genmkfile_scan_forbidden_env_shape "${dang_dir}" /no/self)" || scan_rc=$?
if [ "${scan_rc}" -eq 2 ]; then
   ok "a dangling-symlink sibling is a read error (rc 2), not a silent skip"
else
   notok "a dangling-symlink sibling did not fail closed (rc=${scan_rc})"
fi

## 6. A DIRECTORY named like a sibling '*_test.sh' is a FATAL read error (rc 2), never a
##    silent skip: the glob matches it and '[ -r ]' alone passes for a directory, so the scan
##    must reject it as a non-regular file (reading it would fail 'Is a directory').
dir_dir="${work_dir}/dir"
mkdir --parents -- "${dir_dir}/evil_test.sh"
scan_rc=0
hits="$(genmkfile_scan_forbidden_env_shape "${dir_dir}" /no/self)" || scan_rc=$?
if [ "${scan_rc}" -eq 2 ]; then
   ok "a directory named '*_test.sh' is a read error (rc 2), not a silent skip"
else
   notok "a directory sibling did not fail closed (rc=${scan_rc}, hits='${hits}')"
fi

## 7. A symlink-LOOP sibling, scanned from a BARE errexit shell (not a conditional), must
##    return 2 WITH a diagnostic -- never abort silently. 'readlink --canonicalize' exits 1
##    on a loop; the in-process cases above mask that via '|| scan_rc=$?' (errexit off in a
##    ||-context, even inside a subshell), so this is driven in a genuine child 'bash -e'
##    process -- the finding's own repro. Pre-fix: the unguarded command substitution aborts
##    the function at exit 1, printing nothing and skipping remaining siblings (fail-silent).
loop_dir="${work_dir}/loop"
mkdir --parents -- "${loop_dir}"
ln --symbolic -- a_loop_test.sh "${loop_dir}/a_loop_test.sh"
errexit_child="${work_dir}/errexit_child.sh"
cat > "${errexit_child}" <<'CHILD_EOF'
#!/bin/bash
## Source the real fragment ($1) and call the scan BARE under errexit over dir $2.
set -o errexit
set -o nounset
# shellcheck disable=SC1090
source "$1"
genmkfile_scan_forbidden_env_shape "$2" /no/self
CHILD_EOF
child_err="${work_dir}/errexit_child.err"
child_rc=0
bash -- "${errexit_child}" "${_common_dir}/genmkfile-locate.bash" "${loop_dir}" \
   >/dev/null 2>"${child_err}" || child_rc=$?
if [ "${child_rc}" -eq 2 ] && [ -s "${child_err}" ]; then
   ok "symlink-loop sibling under a bare errexit shell returns 2 with a diagnostic (no silent abort)"
else
   notok "symlink-loop sibling under errexit did not fail closed loudly (rc=${child_rc}, stderr-bytes=$(wc -c < "${child_err}")) -- finding 5"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} passed, ${fail_count} failed"
[ "${fail_count}" -eq 0 ]
