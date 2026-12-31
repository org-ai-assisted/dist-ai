#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## qvm-sync-clock.anondist and torified-updates-proxy-check must report an
## invalid reply of any size. Linux refuses a single argument of 128 KiB or
## more, so passing the reply to a program as an argument ends the script with
## exit code 126 and without the report.
## https://github.com/Whonix/qubes-whonix/issues/12
##
## Runs both real scripts with the real stcat. Only the reply, the journal and
## the Qubes template environment are stand-ins. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v QUBES_WHONIX_REPO ] || QUBES_WHONIX_REPO=""
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""
[ -v PYTHONPATH ] || PYTHONPATH=""
export QUBES_WHONIX_REPO

sync_clock="${QUBES_WHONIX_REPO}/usr/bin/qvm-sync-clock.anondist"
proxy_check="${QUBES_WHONIX_REPO}/usr/lib/qubes-whonix/init/torified-updates-proxy-check"

for subject in "${sync_clock}" "${proxy_check}"; do
   if [ ! -r "${subject}" ]; then
      printf '%s\n' "FATAL: '${subject}' not found -- set QUBES_WHONIX_REPO to a qubes-whonix checkout" >&2
      exit 1
   fi
done

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

mkdir -- "${work_dir}/bin"
export PATH="${work_dir}/bin:${HELPER_SCRIPTS_PATH}/usr/bin:${PATH}"
export PYTHONPATH="${HELPER_SCRIPTS_PATH}/usr/lib/python3/dist-packages:${PYTHONPATH}"

reply_size=140000
export REPLY_FILE="${work_dir}/reply"
export JOURNAL_FILE="${work_dir}/journal"
head --bytes="${reply_size}" /dev/zero | tr '\0' '#' > "${REPLY_FILE}"

## qvm-sync-clock.anondist gets the reply of dom0 through 'timeout'.
cat > "${work_dir}/bin/timeout" <<'EOF'
#!/bin/bash
cat -- "${REPLY_FILE}"
EOF
cat > "${work_dir}/bin/systemd-cat" <<'EOF'
#!/bin/bash
cat >> "${JOURNAL_FILE}"
EOF
chmod +x -- "${work_dir}/bin/timeout" "${work_dir}/bin/systemd-cat"

## torified-updates-proxy-check runs in a Qubes template only, under its own
## account, and uses absolute paths.
cat > "${work_dir}/proxy-env.bsh" <<'EOF'
test() {
   if [ "$*" = "-f /run/qubes/this-is-templatevm" ]; then
      return 0
   fi
   builtin test "$@"
}
## The state files of a real template must not decide the result.
function [ {
   case "$*" in
      "-e /run/"*)
         return 1
         ;;
   esac
   builtin [ "$@"
}
source() {
   builtin source "${QUBES_WHONIX_REPO}$1"
}
whoami() {
   printf '%s\n' "updatesproxycheck"
}
curl() {
   cat -- "${REPLY_FILE}"
}
touch() {
   true
}
safe-rm() {
   true
}
EOF

fail=0

check() {
   local description actual expected
   description="$1"
   actual="$2"
   expected="$3"
   if [ "${actual}" = "${expected}" ]; then
      printf '%s\n' "PASS: ${description}"
   else
      printf '%s\n' "FAIL: ${description} (got '${actual}', expected '${expected}')"
      fail=1
   fi
}

## The reply consists of '#' only, which neither script prints otherwise.
count_reply_bytes() {
   tr --delete --complement '#' < "$1" | wc --bytes
}

count_lines() {
   grep --count --regexp="$1" -- "$2" || true
}

touch -- "${JOURNAL_FILE}"
rc=0
"${sync_clock}" > "${work_dir}/clock.out" 2> "${work_dir}/clock.err" || rc="$?"
check "clock: exit code" "${rc}" "0"
for output in "${work_dir}/clock.out" "${JOURNAL_FILE}"; do
   name="$(basename -- "${output}")"
   check "clock: whole reply in ${name}" "$(count_reply_bytes "${output}")" "${reply_size}"
   check "clock: END message in ${name}" "$(count_lines ': END$' "${output}")" "1"
done

rc=0
BASH_ENV="${work_dir}/proxy-env.bsh" "${proxy_check}" \
   > "${work_dir}/proxy.out" 2> "${work_dir}/proxy.err" || rc="$?"
check "proxy: exit code" "${rc}" "1"
check "proxy: whole reply on stderr" "$(count_reply_bytes "${work_dir}/proxy.err")" "${reply_size}"
check "proxy: error message on stderr" \
   "$(count_lines 'does not contain PROXY_META' "${work_dir}/proxy.err")" "1"

exit "${fail}"
