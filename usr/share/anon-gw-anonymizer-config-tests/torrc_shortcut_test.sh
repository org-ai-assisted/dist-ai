#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The 'torrc' shortcut must open the user configuration file of Tor with gsudoedit, and
## say so if sudo is unavailable.
##
## Runs the real script. gsudoedit is a stand-in that records how it is called. No root,
## no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v ANON_GW_ANONYMIZER_CONFIG_REPO ] || ANON_GW_ANONYMIZER_CONFIG_REPO=""

subject="${ANON_GW_ANONYMIZER_CONFIG_REPO}/usr/libexec/gateway-shortcuts/torrc"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: '${subject}' not found -- set ANON_GW_ANONYMIZER_CONFIG_REPO to a checkout" >&2
  exit 1
fi

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${script_dir}/../dist-ai-tests-common/harness.bash"

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

export CALL_LOG="${work_dir}/calls"
mkdir -- "${work_dir}/bin" "${work_dir}/no-sudo"
for name in sudo gsudoedit; do
  printf '%s\n' '#!/bin/bash' "printf '<%s>' \"\${0##*/}\" \"\$@\" >> \"\${CALL_LOG}\"" > "${work_dir}/bin/${name}"
  chmod +x -- "${work_dir}/bin/${name}"
done
touch -- "${CALL_LOG}"

exit_code=0
PATH="${work_dir}/bin:${PATH}" "${subject}" >/dev/null 2>&1 || exit_code="$?"
check_eq "${exit_code}" '0' 'exit code'
check_eq "$(cat -- "${CALL_LOG}")" '<gsudoedit></usr/local/etc/torrc.d/50_user.conf>' 'opens the user configuration file'

## Only what the script needs besides sudo.
for name in bash cat id; do
  ln --symbolic -- "$(type -P "${name}")" "${work_dir}/no-sudo/${name}"
done
ln --symbolic -- "${work_dir}/bin/gsudoedit" "${work_dir}/no-sudo/gsudoedit"
true > "${CALL_LOG}"
exit_code=0
output="$(PATH="${work_dir}/no-sudo" "$(type -P bash)" "${subject}" 2>/dev/null)" || exit_code="$?"
check_eq "${exit_code}" '1' 'no sudo: exit code'
check_eq "${output}" 'ERROR: sudo unavailable. Boot into sysmaint session?' 'no sudo: message'
check_eq "$(cat -- "${CALL_LOG}")" '' 'no sudo: the editor does not start'

harness_summary
exit "$(harness_rc)"
