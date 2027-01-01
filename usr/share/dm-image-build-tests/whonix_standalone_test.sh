#!/bin/bash

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A single Whonix flavor must be built with dist_build_standalone=true. Otherwise the gateway and the
## workstation go into one combined archive, which a build of only one of them never produces: it
## runs for most of an hour and leaves no image.
##
## Drives the REAL main() (sourced define-only) in a subshell. The build steps are recorder stubs
## in a fake checkout, and git/sudo/dpkg are stubbed as functions. No VM, no root, no git repo.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=../dist-ai-tests-common/subject-resolve.bash
source "${test_dir}/../dist-ai-tests-common/subject-resolve.bash"
subject="$(resolve_test_subject DM_IMAGE_BUILD dm-image-build "${test_dir}")" || exit 1

work="$(mktemp --directory)"
## main() writes below HOME and honors an inherited build slot.
export HOME="${work}"
unset dist_build_slot
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## A fake checkout: a .git dir (so the checkout guard passes) + recorder build-spine stubs.
fakedir="${work}/dm"
mkdir -p -- "${fakedir}/.git" "${fakedir}/help-steps"
export DMBO_STANDALONE="${work}/standalone"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## recorder body: the variables expand when the STUB runs
printf '%s\n' '#!/bin/bash' 'printf "%s" "${dist_build_standalone:-unset}" > "${DMBO_STANDALONE}"' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

## Stub the host-poking commands main() runs in its cascade, so the test needs no git repo/root.
## Each stub returns 0 (the case/if falls through to a success), so an unguarded `git rev-parse`
## etc. in main() cannot trip the test shell's errexit.
# shellcheck disable=SC2317  ## called by the sourced main()
git() { case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac; }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { if [ "${1:-}" = "--print-architecture" ]; then printf '%s\n' amd64; fi; }

# shellcheck disable=SC1090
source "${subject}"

## Simulate the OVH build host: the build path is refused inside a Qubes qube (the suite's
## own environment), so override the host guard to let main() reach the build spine.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }

check_standalone() {
  local expected="$1" actual rc=0
  shift
  true > "${DMBO_STANDALONE}"
  ## main() ends in 'exit', so run it in a subshell. It fails here, since the stubs build no image.
  ( main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || true
  actual="$(cat -- "${DMBO_STANDALONE}")"
  [ "${actual}" = "${expected}" ] || rc=1
  check "standalone=${expected} (got '${actual}'): ${*:-default flavor}" "${rc}"
}

check_standalone true --flavor whonix-gateway-lxqt --target virtualbox
check_standalone true --flavor whonix-workstation-lxqt --target virtualbox
check_standalone true --flavor whonix-gateway-cli --target qcow2
check_standalone true --flavor ' whonix-gateway-lxqt' --target virtualbox
check_standalone true --flavor whonix-workstation-lxqt --target virtualbox --target windows
check_standalone true --flavor whonix-gateway-lxqt --target windows --target virtualbox
check_standalone true --flavor 'whonix-workstation-lxqt kicksecure-lxqt' --target virtualbox
## Not a pair of the same kind, or the workstation first: no combined archive.
check_standalone true --flavor 'whonix-gateway-cli whonix-workstation-lxqt' --target virtualbox
check_standalone true --flavor 'whonix-gateway-lxqt whonix-workstation-lxqt whonix-gateway-cli' --target virtualbox
check_standalone true --flavor 'whonix-workstation-lxqt whonix-gateway-lxqt' --target virtualbox
## A file name in the checkout must not complete the pair.
true > "${fakedir}/whonix-workstation-lxqt"
check_standalone true --flavor 'whonix-gateway-lxqt whonix-workstation-*' --target virtualbox
check_standalone true --flavor $'kicksecure-lxqt\nwhonix-gateway-lxqt' --target virtualbox

## An inherited value must not reach these builds.
export dist_build_standalone=true
check_standalone false
check_standalone false --flavor kicksecure-cli --target virtualbox
check_standalone false --flavor 'whonix-gateway-lxqt whonix-workstation-lxqt' --target virtualbox
check_standalone false --flavor $'whonix-gateway-lxqt\nwhonix-workstation-lxqt' --target virtualbox
check_standalone false --flavor 'whonix-gateway-lxqt whonix-gateway-cli whonix-workstation-lxqt whonix-workstation-cli' --target qcow2
check_standalone false --flavor whonix-workstation-lxqt --target windows
check_standalone false --flavor whonix-workstation-lxqt --target windows --target windows
check_standalone false --flavor whonix-workstation-lxqt --target iso --target windows
check_standalone false --release-set
check_standalone false --only-packages 'helper-scripts'

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
