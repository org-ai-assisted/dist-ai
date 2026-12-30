#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The real privleap.postrm must succeed when privleapd is not loaded: that is the
## case for a purge after a removal, and a failure there leaves dpkg with an error.
##
## Needs PRIVLEAP_REPO: the installed postrm also holds the commands of debhelper,
## which would act on the running system.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

postrm="${PRIVLEAP_REPO:?}/debian/privleap.postrm"

work_dir="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT
calls="${work_dir}/calls"

## As systemctl does for a unit that is not loaded.
mkdir -- "${work_dir}/bin" "${work_dir}/booted"
printf '%s\n' '#!/bin/bash' "printf '%s\n' \"invoke \$*\" >> '${calls}'" 'exit 5' > "${work_dir}/bin/deb-systemd-invoke"
printf '%s\n' '#!/bin/bash' "printf '%s\n' \"helper \$*\" >> '${calls}'" > "${work_dir}/bin/deb-systemd-helper"
chmod -- 0755 "${work_dir}/bin/deb-systemd-invoke" "${work_dir}/bin/deb-systemd-helper"

## A container has no /run/systemd/system.
script="$(< "${postrm}")"
printf '%s\n' "${script//'/run/systemd/system'/"${work_dir}/booted"}" > "${work_dir}/postrm"
## Run it as dpkg does: the interpreter line counts.
chmod -- 0755 "${work_dir}/postrm"

fail=0
## $1: action. $2: expected calls.
check() {
  local rc=0
  true > "${calls}"
  PATH="${work_dir}/bin:${PATH}" DPKG_MAINTSCRIPT_PACKAGE=privleap DPKG_MAINTSCRIPT_NAME=postrm \
    "${work_dir}/postrm" "$1" > "${work_dir}/log" 2>&1 || rc="$?"
  if [ "${rc}" = 0 ] && [ "$(< "${calls}")" = "$2" ]; then
    printf '%s\n' "PASS: postrm $1 with privleapd not loaded"
    return 0
  fi
  printf '%s\n' "FAIL: postrm $1 with privleapd not loaded: rc=${rc}, calls: $(< "${calls}")"
  cat -- "${work_dir}/log"
  fail=1
}

check remove 'invoke stop privleapd'
check purge 'invoke stop privleapd
helper purge privleapd.service'
check upgrade ''

[ "${fail}" = 0 ]
