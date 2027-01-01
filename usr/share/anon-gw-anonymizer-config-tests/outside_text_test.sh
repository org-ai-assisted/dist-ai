#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Text from Tor, its log and its configuration must reach the terminal without
## control characters. Runs the real scripts. Only the commands that need root
## or a running Tor are replaced.
##
## No root, no network, no tor.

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
## A colour terminal: colour codes can hide the text that follows them.
unset NO_COLOR
export COLORTERM=truecolor

for subject in bin/anon-verify bin/anon-log libexec/gateway-shortcuts/restarttor; do
  if [ ! -r "${usr_dir}/${subject}" ]; then
    printf '%s\n' "FATAL: not readable: '${usr_dir}/${subject}'" >&2
    exit 1
  fi
done

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

export HOSTILE=$'before\e]0;title\aafter\e[30;40m'
for command_name in leaprun journalctl; do
  cat > "${work_dir}/${command_name}" <<'STUB'
#!/bin/bash
printf '%s\n' "[warn] ${HOSTILE}" "[err] Unknown option '${HOSTILE}'"
exit "${STUB_EXIT_CODE}"
STUB
done
## The shortcuts keep their window open with this.
printf '%s\n' '#!/bin/bash' > "${work_dir}/sleep"
chmod +x -- "${work_dir}/leaprun" "${work_dir}/journalctl" "${work_dir}/sleep"

pass_count=0
fail_count=0
## check SUBJECT STUB_EXIT_CODE EXPECTED_TEXT
check() {
  local output unprintable
  output="$(STUB_EXIT_CODE="$2" PATH="${work_dir}:${PATH}" \
    timeout --kill-after=5 60 "${usr_dir}/$1" 2>&1)" || true
  unprintable="${output//[[:print:]$'\n\t']/}"
  if [ -z "${unprintable}" ] && [[ "${output}" = *"$3"* ]]; then
    pass_count=$((pass_count + 1))
    printf '%s\n' "PASS: $1"
  else
    fail_count=$((fail_count + 1))
    printf '%s\n' "FAIL: $1: $(printf '%q' "${output}")"
  fi
}

check bin/anon-verify 1 "[warn] before_]0;title_after"
check bin/anon-verify 1 "contain unknown option 'before_]0;title_after_[30;40m'"
check bin/anon-log 0 "[warn] before_]0;title_after"
check libexec/gateway-shortcuts/restarttor 0 "[warn] before_]0;title_after"

## The option name is searched literally, not as a pattern.
printf '%s\n' 'a(b[c^ 1' 'Bridge secret' '+Added 1' 'SocksPort secret' \
  'Commented#1' $'Continued\\' '1' > "${work_dir}/torrc"
cat > "${work_dir}/search.sh" <<'CASE'
#!/bin/bash
source "${ANON_GW_ANONYMIZER_CONFIG_PATH}/usr/libexec/anon-gw-anonymizer-config/torrc-parser"
torrc_files=("$1")
unknown_option_specifier "$2"
safe-rm --force -- "${temp_verbose_torrc}"
CASE
## check_search OPTION EXPECTED_TEXT
check_search() {
  local output
  output="$(bash "${work_dir}/search.sh" "${work_dir}/torrc" "$1" 2>&1)" || true
  if [[ "${output}" = *"$2"* ]] && [[ "${output}" != *secret* ]]; then
    pass_count=$((pass_count + 1))
    printf '%s\n' "PASS: search for option '$1'"
  else
    fail_count=$((fail_count + 1))
    printf '%s\n' "FAIL: search for option '$1': $(printf '%q' "${output}")"
  fi
}

check_search 'a(b[c^' 'torrc:1:a(b[c^ 1'
check_search '.*' '(none -- no files'
check_search 'Added' 'torrc:3:+Added 1'
check_search 'Commented' 'torrc:5:Commented#1'
check_search 'Continued' $'torrc:6:Continued\\'
check_search 'Socks' '(none -- no files'
check_search '' 'name of the unknown option could not be read'
check_search $'missing\nsecret' '(none -- no files'

printf '%s\n' "${pass_count} pass, ${fail_count} fail"
[ "${fail_count}" = 0 ]
