#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling dm-image-build tests.

## Regression for dm-image-build's final "resulting images" listing. It globs several image
## kinds ({iso,ova,qcow2,img,raw}) into an array and prints "no image found" only when the array
## is EMPTY. nullglob makes an absent image kind DROP OUT of the brace glob; a build produces
## only a SUBSET, so without nullglob every unmatched pattern stays LITERAL and the array is
## never empty.
##   - only an .ova present (a virtualbox build) -> the .ova is listed, NO false "no image found"
##   - only an .iso present (the default build)  -> the .iso is listed, NO false "no image found"
##   - an empty output tree                      -> "no image found" IS printed (true negative)
## Drives the REAL main() (sourced define-only) with HOME pointed at a fake output tree; the
## build spine + host pokes are stubbed. No VM, no root, no git repo.
## CANARY: strip nullglob and the empty-tree case regresses -- the literal unmatched patterns
## leave the array non-empty, so the true "no image found" is suppressed. (The .ova/.iso cases
## still pass: the real file is listed and the count-based branch dodges a false negative.)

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

## Fake checkout (.git so the guard passes) + no-op build-spine stubs: the listing runs AFTER the
## spine, so the spine only has to succeed.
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

## Simulate the OVH build host: the build path is refused inside a Qubes qube (the suite's
## own environment), so override the host guard to let main() reach the image listing.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## run_list sets OUT to main()'s stdout, with HOME pointed at a fresh fake output tree holding the
## image basenames in "$@" (under a version subdir). main() ends in exit, so run it in a subshell.
OUT=""
run_list() {
   ## mktemp, not "${work}/home.${RANDOM}": a $RANDOM collision across scenarios would reuse an
   ## earlier scenario's output tree, leaving its image under the "empty tree" case -> a flaky
   ## false failure against a correct implementation.
   local home verdir
   home="$(mktemp --directory -p "${work}")"
   verdir="${home}/derivative-binary/18.0-gdeadbeef"
   mkdir -p -- "${verdir}"
   local f
   for f in "$@"; do touch -- "${verdir}/${f}"; done
   ## unset dist_build_slot per call: the fixtures are UNSLOTTED, but main() slot-qualifies the
   ## image-listing glob from an inherited dist_build_slot (derivative-binary/<slot>/*/*). An
   ## ambient slot (as the OVH sweep sets) would make every scenario miss its tree -> false "no
   ## image found". Neutralize here so the test is deterministic regardless of the environment.
   ## '|| true': main() ends in 'exit', and this command substitution is not in a conditional
   ## under the file's errexit/inherit_errexit -- a non-zero exit would abort the whole suite with
   ## NO verdict. Tolerate it so the assertions below read OUT (the listing prints before the exit)
   ## and a regression surfaces as a clean FAIL, not a silent abort.
   OUT="$( unset dist_build_slot; HOME="${home}" main --dir "${fakedir}" --flavor kicksecure-cli 2>/dev/null )" || true
}

## --- only an .ova (a virtualbox build): listed, and NO false "no image found" ------------------
run_list Kicksecure-arm64.ova
rc=0; has 'Kicksecure-arm64.ova' "${OUT}" || rc=1
check 'ova-only build: the .ova is listed' "${rc}"
rc=0; if has 'no image found' "${OUT}"; then rc=1; fi
check 'ova-only build: no false "no image found"' "${rc}"

## --- only an .iso (the default build): listed, and NO false "no image found" -------------------
run_list Kicksecure.iso
rc=0; has 'Kicksecure.iso' "${OUT}" || rc=1
check 'iso-only build: the .iso is listed' "${rc}"
rc=0; if has 'no image found' "${OUT}"; then rc=1; fi
check 'iso-only build: no false "no image found"' "${rc}"

## --- an empty output tree: the "no image found" message IS printed (true negative) -------------
run_list
rc=0; has 'no image found' "${OUT}" || rc=1
check 'empty tree: "no image found" is printed' "${rc}"

## --- an inherited dist_build_slot must NOT reach main(): the fixtures are unslotted, so a leaked
## slot would slot-qualify the glob and miss them (the OVH-sweep failure mode). run_list unsets it
## per call. CANARY: without that unset, an ambient dist_build_slot empties every listing. ---------
export dist_build_slot=leakedslot
run_list Kicksecure.iso
rc=0; has 'Kicksecure.iso' "${OUT}" || rc=1
check 'inherited dist_build_slot is neutralized (unslotted image still listed)' "${rc}"
unset dist_build_slot

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
