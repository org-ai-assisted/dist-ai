#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## get-user-list reads FIRST_UID/LAST_UID from /etc/adduser.conf to bound the
## human-user UID range. adduser SHELL-SOURCES that file, so a duplicated key
## means the LAST assignment wins.
##
## THE BUG: the old code grepped ALL matching lines, so a duplicated FIRST_UID
## produced a multi-line value that failed the strict-numeric check and aborted
## the script ("not strictly numeric"). The fix anchors the key and takes the
## last line, matching adduser.
##
## Drives the REAL get-user-list with fixture files injected via the
## GET_USER_LIST_ADDUSER_CONF / GET_USER_LIST_PASSWD overrides (no root, no
## touching the system's /etc). No network.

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
   subject="${HELPER_SCRIPTS_REPO}/usr/libexec/helper-scripts/get-user-list"
else
   subject='/usr/libexec/helper-scripts/get-user-list'
fi

if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: get-user-list not readable at '${subject}'" >&2
   printf '%s\n' "set HELPER_SCRIPTS_REPO to a checkout, or install helper-scripts" >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/get-user-list-test.XXXXXX")"

test_cleanup_handler() {
   ## Best-effort: a cleanup failure must not fire errexit in the trap and flip a
   ## passing case to a non-zero exit (the suite runner keys on the exit code).
   safe-rm --recursive --force -- "${work_dir}" || true
}
## safe-rm is a required dep (dist-ai CI installs it); the cleanup trap's
## 'safe-rm ... || true' tolerates a runtime rm failure but would also MASK
## safe-rm being absent -- assert it up front so a missing dep fails loud.
if ! type -P safe-rm >/dev/null 2>&1; then
   printf '%s\n' "FATAL: safe-rm not on PATH" >&2
   exit 1
fi

trap test_cleanup_handler EXIT

## A passwd shared by every case: root (special-cased in), bob (uid 1200),
## alice (uid 2500).
passwd_file="${work_dir}/passwd"
printf '%s\n' \
   'root:x:0:0:root:/root:/bin/bash' \
   'bob:x:1200:1200::/home/bob:/bin/bash' \
   'alice:x:2500:2500::/home/alice:/bin/bash' >"${passwd_file}"

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "  ok: $1"; }
notok() { fail_count=$(( fail_count + 1 )); printf '%s\n' "  NOT OK: $1" >&2; }

## $1 desc, $2 adduser.conf contents, then runs the subject and captures.
run_case() {
   local conf_file
   conf_file="${work_dir}/adduser.conf"
   printf '%s' "$2" >"${conf_file}"
   run_rc=0
   run_out="$(
      GET_USER_LIST_ADDUSER_CONF="${conf_file}" \
      GET_USER_LIST_PASSWD="${passwd_file}" \
      "${subject}"
   )" || run_rc=$?
}

## Duplicated FIRST_UID/LAST_UID: last wins (FIRST_UID=2000), so bob (1200) is
## below the range and excluded; alice (2500) and root remain.
run_case "duplicate keys" $'FIRST_UID=1000\nFIRST_UID=2000\nLAST_UID=1500\nLAST_UID=59999\n'
if [ "${run_rc}" -eq 0 ]; then
   ok "duplicate keys: exit 0 (old code aborted on the multi-line value)"
else
   notok "duplicate keys: expected exit 0, got ${run_rc}"
fi
if grep --quiet --line-regexp -- 'alice' <<<"${run_out}" \
   && grep --quiet --line-regexp -- 'root' <<<"${run_out}"; then
   ok "duplicate keys: root and alice listed"
else
   notok "duplicate keys: expected root and alice, got: ${run_out//$'\n'/,}"
fi
if grep --quiet --line-regexp -- 'bob' <<<"${run_out}"; then
   notok "duplicate keys: bob listed, so the last FIRST_UID (2000) was not used"
else
   ok "duplicate keys: bob excluded (last FIRST_UID=2000 honored)"
fi

## A single normal key set still works.
run_case "single keys" $'FIRST_UID=1000\nLAST_UID=59999\n'
if [ "${run_rc}" -eq 0 ] \
   && grep --quiet --line-regexp -- 'bob' <<<"${run_out}" \
   && grep --quiet --line-regexp -- 'alice' <<<"${run_out}"; then
   ok "single keys: bob and alice listed (range 1000-59999)"
else
   notok "single keys: rc=${run_rc}, out: ${run_out//$'\n'/,}"
fi

## A non-numeric value must still be rejected.
run_case "non-numeric" $'FIRST_UID=notanumber\nLAST_UID=59999\n'
if [ "${run_rc}" -ne 0 ]; then
   ok "non-numeric FIRST_UID is rejected (exit ${run_rc})"
else
   notok "non-numeric FIRST_UID was accepted"
fi

## A commented-out key must be ignored even when it is the LAST matching line.
## A non-anchored match would pick '# FIRST_UID=3000' and exclude alice (2500);
## the anchored match uses FIRST_UID=1000, so bob and alice are both listed.
run_case "commented key ignored" $'FIRST_UID=1000\n# FIRST_UID=3000\nLAST_UID=59999\n'
if [ "${run_rc}" -eq 0 ] \
   && grep --quiet --line-regexp -- 'bob' <<<"${run_out}" \
   && grep --quiet --line-regexp -- 'alice' <<<"${run_out}"; then
   ok "commented key ignored: FIRST_UID=1000 used (bob and alice listed)"
else
   notok "commented key not ignored: rc=${run_rc}, out: ${run_out//$'\n'/,}"
fi

## Modern adduser ships FIRST_UID/LAST_UID commented out (the defaults are built
## into adduser), so no uncommented key exists at all. get-user-list must fall back
## to the built-in defaults (1000-59999), not abort on the empty value -- the abort
## broke image builds (autologinchange -> user-sysmaint-split postinst).
run_case "all keys commented -> defaults" $'# Default: FIRST_UID=1000, LAST_UID=59999\n#FIRST_UID=1000\n#LAST_UID=59999\n'
if [ "${run_rc}" -eq 0 ] \
   && grep --quiet --line-regexp -- 'bob' <<<"${run_out}" \
   && grep --quiet --line-regexp -- 'alice' <<<"${run_out}"; then
   ok "all keys commented: defaults 1000-59999 used (bob and alice listed)"
else
   notok "all keys commented: expected exit 0 with defaults, rc=${run_rc}, out: ${run_out//$'\n'/,}"
fi

## --- passwd/adduser.conf parsing robustness ---

## $1 desc, $2 passwd contents, $3 adduser.conf contents (written as-is). Used to
## exercise a newline-less last line in adduser.conf (get-user-list tolerates
## that; /etc/passwd itself is expected well-formed and is newline-terminated).
run_raw_case() {
   local conf_file pw_file
   conf_file="${work_dir}/adduser.conf"
   pw_file="${work_dir}/passwd_case"
   printf '%s' "$3" >"${conf_file}"
   printf '%s' "$2" >"${pw_file}"
   run_rc=0
   run_out="$(
      GET_USER_LIST_ADDUSER_CONF="${conf_file}" \
      GET_USER_LIST_PASSWD="${pw_file}" \
      "${subject}" 2>"${work_dir}/stderr"
   )" || run_rc=$?
   run_err="$(cat -- "${work_dir}/stderr")"
}

## adduser.conf FIRST_UID on a newline-less last line must still be honored
## (read_adduser_conf_field tolerates a missing final newline).
run_raw_case "adduser.conf no trailing newline" \
   $'root:x:0:0:r:/root:/bin/bash\nbob:x:1200:1200::/home/bob:/bin/bash\nalice:x:2500:2500::/home/alice:/bin/bash\n' \
   $'# adduser.conf\nFIRST_UID=2000'
if [ "${run_rc}" -eq 0 ] \
   && ! grep --quiet --line-regexp -- 'bob' <<<"${run_out}" \
   && grep --quiet --line-regexp -- 'alice' <<<"${run_out}"; then
   ok "adduser.conf no trailing newline: FIRST_UID=2000 honored (bob excluded)"
else
   notok "adduser.conf no trailing newline: rc=${run_rc}, out: ${run_out//$'\n'/,}"
fi

## A passwd row with a non-numeric UID is SKIPPED, not fatal: the '[' numeric test
## prints '[: integer expression expected' to stderr for that row and the loop
## continues (get-user-list documents this as accepted, NOT guarded -- do not add an
## is_whole_number guard). Overall exit stays 0 and the well-formed accounts still
## list. stderr noise is accepted, so it is not asserted. A regression that aborts
## (exit non-zero) on a bad UID, or one that silently drops the valid rows, fails here.
run_raw_case "malformed passwd UID skipped, not fatal" \
   $'root:x:0:0:r:/root:/bin/bash\nbaduid:x:notanumber:1300::/home/baduid:/bin/bash\nbob:x:1200:1200::/home/bob:/bin/bash\nalice:x:2500:2500::/home/alice:/bin/bash\n' \
   $'FIRST_UID=1000\nLAST_UID=59999\n'
if [ "${run_rc}" -eq 0 ] \
   && ! grep --quiet --line-regexp -- 'baduid' <<<"${run_out}" \
   && grep --quiet --line-regexp -- 'bob' <<<"${run_out}" \
   && grep --quiet --line-regexp -- 'alice' <<<"${run_out}"; then
   ok "malformed UID skipped cleanly: exit 0, bad row dropped, valid accounts listed"
else
   notok "malformed UID: rc=${run_rc}, out: ${run_out//$'\n'/,}, err: ${run_err//$'\n'/,}"
fi

printf '%s\n' ""
printf '%s\n' "${pass_count} passed, ${fail_count} failed"
[ "${fail_count}" -eq 0 ]
