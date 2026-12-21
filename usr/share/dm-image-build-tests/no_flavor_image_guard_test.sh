#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling dm-image-build tests.

## Regression for dm-image-build's two fail-loud guards against a SILENT base-only build (a
## non-ISO flavor whose per-flavor VM image, and its package install, were never requested, so
## the tool produced only the shared base image and still exited 0 -- a false success):
##   Guard 1 (arg-time): '--target qcow2' / '--target virtualbox' / '--target ova' is REJECTED
##     (exit 2) because --target is the ISO target only; VM images come from --multi-target.
##   Guard 2 (post-build): rc=0 with only base-image*.raw (or no image) is turned into a nonzero
##     exit -- no flavor image means nothing shippable was built.
##   Pass case: a flavor image present (.qcow2) exits 0 with no guard error.
## Drives the REAL main() (sourced define-only) with HOME pointed at a fake output tree; the build
## spine + host pokes are stubbed. No VM, no root, no git repo.
## CANARY: drop Guard 1 and the '--target qcow2' case stops exiting 2 (the stubbed spine lets it
## reach a clean rc=0); drop Guard 2 and the base-only case exits 0 instead of nonzero.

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

## Fake checkout (.git so the host guard passes) + no-op build-spine stubs: the guards run during
## arg-parse (Guard 1) and after the spine (Guard 2), so the spine only has to succeed.
fakedir="${work}/dm"
mkdir -p -- "${fakedir}/.git" "${fakedir}/help-steps"
for s in signing-key-create sign-and-tag dm-build-official; do
   printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/${s}"
done
chmod +x -- "${fakedir}/help-steps/"*

# shellcheck disable=SC2317  ## called by the sourced main()
git() { case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac; }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { if [ "${1:-}" = "--print-architecture" ]; then printf '%s\n' amd64; fi; }

# shellcheck disable=SC1090
source "${subject}"

## Simulate the OVH build host: the build path is refused inside a Qubes qube (the suite's own
## environment), so override the host guard to let main() reach the build spine + image listing.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## run_main sets OUT (merged stdout+stderr) and RC from a main() invocation, with HOME pointed at a
## fresh fake output tree holding the image basenames in IMAGES[] (under a version subdir). main()
## ends in exit, so run it in a subshell; `|| RC=$?` captures the exit code without aborting the
## errexit suite. dist_build_slot is unset per call: the fixtures are UNSLOTTED and an ambient slot
## would slot-qualify the listing glob and miss them.
OUT=""
RC=0
declare -a IMAGES=()
run_main() {
   local home verdir f
   home="$(mktemp --directory -p "${work}")"
   verdir="${home}/derivative-binary/18.0-gdeadbeef"
   mkdir -p -- "${verdir}"
   for f in "${IMAGES[@]}"; do touch -- "${verdir}/${f}"; done
   RC=0
   OUT="$( unset dist_build_slot; HOME="${home}" main "$@" 2>&1 )" || RC=$?
}

## --- Guard 1: a VM format passed to --target is rejected at arg-parse (exit 2) ------------------
## raw + utm are non-ISO image formats too (build base-only like qcow2); RED pre-fix: they fell
## through the reject case and were accepted as an ISO target.
for vmfmt in qcow2 virtualbox ova raw utm; do
   IMAGES=()
   run_main --dir "${fakedir}" --flavor whonix-workstation-lxqt --target "${vmfmt}"
   rc=0; [ "${RC}" -eq 2 ] || rc=1
   check "Guard 1: --target ${vmfmt} exits 2" "${rc}"
   ## Match guard 1's unique error text, not a bare 'multi-target' (the build-info line prints
   ## "multi-target=''" on the pre-guard path, which would pass spuriously -> a weak canary).
   rc=0; has 'VM image format' "${OUT}" || rc=1
   check "Guard 1: --target ${vmfmt} names it a VM image format" "${rc}"
done

## --- Guard 2: rc=0 with ONLY the shared base image is turned into a nonzero exit ----------------
IMAGES=(base-image.raw)
run_main --dir "${fakedir}" --flavor whonix-workstation-lxqt
rc=0; [ "${RC}" -ne 0 ] || rc=1
check 'Guard 2: base-image-only result exits nonzero' "${rc}"
rc=0; has 'no flavor image' "${OUT}" || rc=1
check 'Guard 2: base-image-only prints the no-flavor-image error' "${rc}"

## --- Guard 2: an empty output tree (rc=0, nothing built) also exits nonzero ---------------------
IMAGES=()
run_main --dir "${fakedir}" --flavor whonix-workstation-lxqt
rc=0; [ "${RC}" -ne 0 ] || rc=1
check 'Guard 2: empty-tree result exits nonzero' "${rc}"

## --- Pass case: a flavor image present -> exit 0, no guard error --------------------------------
## The fixture is the REAL KVM/libvirt artifact name (<flavor>.qcow2.libvirt.xz), NOT a bare .qcow2:
## RED pre-fix the listing glob matched only *.qcow2, missed the real artifact, and Guard 2 fired a
## false "no flavor image" on a valid --multi-target qcow2 build.
IMAGES=(Whonix-Workstation.qcow2.libvirt.xz base-image.raw)
run_main --dir "${fakedir}" --flavor whonix-workstation-lxqt --multi-target qcow2
rc=0; [ "${RC}" -eq 0 ] || rc=1
check 'Pass: a flavor .qcow2.libvirt.xz present exits 0' "${rc}"
rc=0; if has 'no flavor image' "${OUT}"; then rc=1; fi
check 'Pass: a flavor .qcow2.libvirt.xz present has no guard error' "${rc}"
rc=0; has 'DM-IMAGE-BUILD-DONE rc=0' "${OUT}" || rc=1
check 'Pass: a flavor .qcow2.libvirt.xz present reports rc=0' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
