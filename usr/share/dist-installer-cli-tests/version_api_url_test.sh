#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.

## Regression test for dist-installer-cli version autodetection.
##
## The website is static: the version is served at /wiki/api/version-stable.txt and
## /wiki/api/version-testers.txt, and a MediaWiki '/w/index.php?...&action=raw' query
## is a 404 page. A wrong URL breaks every install without '--guest-version'.
##
## SUBJECT: the shipped dist-installer-cli-standalone, SOURCED by
## version_api_url_probe.sh, which runs the real get_download_links and
## get_version. Only curl is stubbed: it serves the documented endpoints and
## answers anything else as the website does, a 404 with an HTML body, honoring
## '--fail'. No root, no network.
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL (exit 1), never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
   repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
standalone="${repo}/usr/share/usability-misc/dist-installer-cli-standalone"
tests_dir="$( dirname -- "$( readlink --canonicalize -- "$0" )" )"
probe="${tests_dir}/version_api_url_probe.sh"
for subject in "${standalone}" "${probe}"; do
   if [ ! -r "${subject}" ]; then
      printf '%s\n' "FATAL: not readable: '${subject}'" >&2
      printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
      exit 1
   fi
done

work="$( mktemp --directory )"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

mkdir -- "${work}/bin"
cat > "${work}/bin/curl" <<'STUB'
#!/bin/bash
fail='false'
url=''
while [ "$#" -gt 0 ]; do
   case "$1" in
      --fail)
         fail='true'
         ;;
      --url)
         url="$2"
         shift
         ;;
   esac
   shift
done
printf '%s\n' "${url}" >> "${CURL_LOG}"
if [ "${CURL_ALL_404:-}" != 'true' ]; then
   case "${url}" in
      */wiki/api/version-stable.txt)
         printf '%s\n' '1.2.3.4'
         exit 0
         ;;
      */wiki/api/version-testers.txt)
         printf '%s\n' '1.2.3.5'
         exit 0
         ;;
   esac
fi
if [ "${fail}" = 'true' ]; then
   exit 22
fi
printf '%s\n' '<!DOCTYPE html>'
STUB
chmod +x -- "${work}/bin/curl"

curl_all_404='false'
pass_count=0
fail_count=0
ok() {
   printf '%s\n' "PASS: ${1}"
   pass_count=$(( pass_count + 1 ))
}
notok() {
   printf '%s\n' "FAIL: ${1}" >&2
   fail_count=$(( fail_count + 1 ))
}

## Sets: probe_rc probe_out probe_url
run_probe() {
   true > "${work}/curl.log"
   probe_rc=0
   probe_out="$( env PATH="${work}/bin:${PATH}" CURL_LOG="${work}/curl.log" \
      CURL_ALL_404="${curl_all_404}" \
      STANDALONE="${standalone}" /usr/bin/bash -- "${probe}" "$@" )" || probe_rc=$?
   probe_url="$( cat -- "${work}/curl.log" )"
}

## $1 guest, $2 hypervisor, $3 testers, $4 onion, $5 expected URL, $6 expected version
check() {
   run_probe "$1" "$2" "$3" "$4"
   if [ "${probe_rc}" -eq 0 ] && [ "${probe_url}" = "$5" ] && [ "${probe_out}" = "$6" ]; then
      ok "$1 $2 testers='$3' onion='$4' -> $5"
   else
      notok "$1 $2 testers='$3' onion='$4': rc '${probe_rc}', url '${probe_url}', version '${probe_out}' (expected '$5', '$6')"
   fi
}

whonix_onion='dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion'
kicksecure_onion='w5j6stm77zs6652pgsij4awcjeel3eco7kvipheu6mtr623eyyehj4yd.onion'

check whonix virtualbox '' '' 'https://www.whonix.org/wiki/api/version-stable.txt' '1.2.3.4'
check whonix virtualbox 1 '' 'https://www.whonix.org/wiki/api/version-testers.txt' '1.2.3.5'
check whonix kvm '' '' 'https://www.whonix.org/wiki/api/version-stable.txt' '1.2.3.4'
check kicksecure virtualbox '' '' 'https://www.kicksecure.com/wiki/api/version-stable.txt' '1.2.3.4'
check kicksecure virtualbox 1 '' 'https://www.kicksecure.com/wiki/api/version-testers.txt' '1.2.3.5'
check whonix virtualbox '' 1 "http://www.${whonix_onion}/wiki/api/version-stable.txt" '1.2.3.4'
check kicksecure virtualbox '' 1 "http://www.${kicksecure_onion}/wiki/api/version-stable.txt" '1.2.3.4'

## 22 is curl's HTTP-error code: the 404 itself must stop detection, not a later
## complaint about the size or characters of the error page.
curl_all_404='true'
run_probe whonix virtualbox '' ''
if [ "${probe_rc}" -eq 22 ] && [ -z "${probe_out}" ]; then
   ok "an HTTP 404 fails detection as an HTTP error"
else
   notok "an HTTP 404 gave rc '${probe_rc}', output '${probe_out}' (expected rc 22, no output)"
fi

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli version API: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
