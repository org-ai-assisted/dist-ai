#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The build must not use /tmp: with pam_namespace, sudo sees another /tmp, and
## genmkfile then does not find the package that cowbuilder built as root.
## Drives the real main() with a recorder in place of the build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject="${DM_IMAGE_BUILD:-${test_dir}/../../bin/dm-image-build}"

work="$(mktemp --directory)"
## main() writes below HOME and honors an inherited build slot.
export HOME="${work}"
unset dist_build_slot
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

fakedir="${work}/dm"
export HOME="${work}/home"
export RECORD="${work}/record"
mkdir --parents -- "${HOME}" "${fakedir}/.git" "${fakedir}/help-steps"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## expands when the recorder runs
printf '%s\n' '#!/bin/bash' \
  'made="$(mktemp --directory)"' \
  'printf "%s\n" "${made%/*}" > "${RECORD}"' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

# shellcheck disable=SC2317  ## called by the sourced main()
git() { case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac; }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { printf '%s\n' amd64; }

# shellcheck disable=SC1090
source "${subject}"

# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

fail=0
expected="${HOME}/dm-image-build-tmp"
mkdir -- "${work}/inherited"
for inherited in "" "${work}/inherited"; do
  true > "${RECORD}"
  ( export TMPDIR="${inherited}"; main --dir "${fakedir}" ) >/dev/null 2>&1 || true
  got="$(cat -- "${RECORD}")"
  if [ "${got}" = "${expected}" ]; then
    printf '%s\n' "PASS: TMPDIR='${inherited}': the build uses the home"
  else
    printf '%s\n' "FAIL: TMPDIR='${inherited}': the build uses '${got}'"
    fail=1
  fi
done
exit "${fail}"
