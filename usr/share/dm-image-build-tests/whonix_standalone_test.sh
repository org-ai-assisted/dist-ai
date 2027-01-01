#!/bin/bash

## Copyright (C) 2027 - 2027 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A single Whonix flavor must be built with '--standalone true'. Otherwise the gateway and the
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

subject=""
for candidate in "${DM_IMAGE_BUILD:-}" \
  "${test_dir}/../../bin/dm-image-build" \
  "/usr/bin/dm-image-build"; do
  [ -n "${candidate}" ] || continue
  if [ -x "${candidate}" ]; then
    subject="$(readlink --canonicalize -- "${candidate}")"
    break
  fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: dm-image-build not found (set DM_IMAGE_BUILD)." >&2; exit 1; }

work="$(mktemp --directory)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## A fake checkout: a .git dir (so the checkout guard passes) + recorder build-spine stubs.
fakedir="${work}/dm"
mkdir -p -- "${fakedir}/.git" "${fakedir}/help-steps"
export DMBO_ARGV="${work}/dmbo.argv"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## recorder body: ${DMBO_ARGV} expands when the STUB runs
printf '%s\n' '#!/bin/bash' 'printf "%s\n" "$*" > "${DMBO_ARGV}"' 'exit 0' > "${fakedir}/help-steps/dm-build-official"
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
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## Records the argv of dm-build-official. main() ends in 'exit', so run it in a subshell. It fails
## here, since the stubs build no image.
run_main() {
  true > "${DMBO_ARGV}"
  ( main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || true
}

check_standalone() {
  local expected="$1" actual=no rc=0
  shift
  run_main "$@"
  [ -s "${DMBO_ARGV}" ] || rc=1
  if has '--standalone true' "$(cat -- "${DMBO_ARGV}")"; then actual=yes; fi
  [ "${actual}" = "${expected}" ] || rc=1
  check "standalone=${expected}: ${*:-default flavor}" "${rc}"
}

check_standalone yes --flavor whonix-gateway-lxqt --target virtualbox
check_standalone yes --flavor whonix-workstation-lxqt --target virtualbox
check_standalone yes --flavor whonix-gateway-cli --target qcow2
check_standalone no
check_standalone no --flavor kicksecure-cli --target virtualbox
check_standalone no --release-set
check_standalone no --only-packages 'helper-scripts'

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
