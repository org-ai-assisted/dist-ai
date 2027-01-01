#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## anon-verify must report on the files that Tor is checked with: the ones in the
## command of the privleap action. Otherwise it cannot say which file has the error.
## A file that the user cannot read must not end the report.
##
## Runs the real scripts. Only leaprun is replaced. No network, no tor.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v ANON_GW_ANONYMIZER_CONFIG_REPO ] || ANON_GW_ANONYMIZER_CONFIG_REPO=""
usr_dir="${ANON_GW_ANONYMIZER_CONFIG_REPO}/usr"
export ANON_GW_ANONYMIZER_CONFIG_PATH="${ANON_GW_ANONYMIZER_CONFIG_REPO}"
privleap_conf="${usr_dir}/lib/privleap/conf.d/anon-gw-anonymizer-config.conf"

## style-ok: R-170 -- other users cannot enter the TMPDIR of root
work_dir="$(mktemp --directory --tmpdir=/tmp)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

pass_count=0
fail_count=0
## check DESCRIPTION OUTPUT EXPECTED_TEXT
check() {
  if [[ "$2" = *"$3"* ]]; then
    pass_count=$((pass_count + 1))
    printf '%s\n' "PASS: $1"
  else
    fail_count=$((fail_count + 1))
    printf '%s\n' "FAIL: $1: expected '$3', got: $(printf '%q' "$2")"
  fi
}

## Not a file: with a 'noexec' /tmp, bash would use an installed leaprun instead.
# shellcheck disable=SC2317  # called by anon-verify
leaprun() {
  printf '%s\n' 'stand-in for leaprun'
}
export -f leaprun

tor_command="$(grep --after-context=1 --fixed-strings -- '[action:anonymizer-tor-verify-config]' "${privleap_conf}")"
mkdir -- "${work_dir}/tmp"
report="$(TMPDIR="${work_dir}/tmp" timeout --kill-after=5 60 "${usr_dir}/bin/anon-verify" --verbose 2>&1)" || true
check 'the stand-in for leaprun is used' "${report}" 'stand-in for leaprun'
check 'the report is complete' "${report}" 'files are used as Tor configuration files'
check 'no copy of the configuration is left behind' "files: $(find "${work_dir}/tmp" -type f | wc --lines)." 'files: 0.'
for option in --defaults-torrc -f; do
  file="${tor_command#* "${option}" }"
  file="${file%% *}"
  check "the command of Tor has ${option}" "${file}" '/'
  ## Where Tor is not installed, the report has the name in an error message, in quotes.
  ## The whole name: other files of Tor have names that start the same.
  check "anon-verify reads the file of ${option}" "${report//[\'$'\n']/ }" " ${file} "
done

mkdir -- "${work_dir}/conf"
printf '%s\n' 'SocksPort 1' > "${work_dir}/conf/a.conf"
printf '%s\n' 'Foo 1' > "${work_dir}/conf/b.conf"
true > "${work_dir}/conf/empty.conf"
chmod 000 -- "${work_dir}/conf/a.conf" "${work_dir}/conf/empty.conf"
mkdir -- "${work_dir}/locked"
printf '%s\n' "%include ${work_dir}/locked" > "${work_dir}/conf/c.conf"
chmod 000 -- "${work_dir}/locked"
cat > "${work_dir}/unreadable.sh" <<'CASE'
#!/bin/bash
set -o errexit -o nounset -o pipefail
VERY_VERBOSE=""
source "${ANON_GW_ANONYMIZER_CONFIG_PATH}/usr/libexec/anon-gw-anonymizer-config/torrc-parser"
parser "$1"
unknown_option_specifier Foo
safe-rm --force -- "${temp_verbose_torrc}"
CASE
## Root can read every file. The owner of the scripts can read them in any case.
as_owner=()
if [ "$(id --user)" = 0 ]; then
  owner="$(stat --format=%u -- "${usr_dir}/bin/anon-verify")"
  chown --recursive -- "${owner}" "${work_dir}"
  as_owner=( env TMPDIR="${work_dir}" setpriv --reuid="${owner}" --clear-groups --bounding-set=-all -- )
fi
report="$("${as_owner[@]}" bash "${work_dir}/unreadable.sh" "${work_dir}/conf" 2>&1)" || true
check 'an unreadable file is named' "${report}" "no permission to read '${work_dir}/conf/a.conf'"
check 'an unreadable folder is named' "${report}" "no permission to read folder '${work_dir}/locked'"
check 'an empty file needs no permission: Tor ignores it' "${report//empty.conf/EMPTY}." "${report}."
check 'the other files are still searched' "${report}" 'b.conf:1:Foo 1'

printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" = 0 ]
