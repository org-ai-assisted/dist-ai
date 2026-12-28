#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression for dm-image-build's `--release-set`: build the WHOLE idiomatic release set in ONE
## invocation (packages built ONCE by dm-build-official-one Phase 2, every flavor/target assembled
## from it in Phase 3), instead of looping dm-image-build per flavor (each separate invocation
## re-runs the full package build + reprepro republish). dm-build-official-one requires EXPLICIT
## flavor + target selection (no implicit default), so dm-image-build OWNS the release matrix and
## must:
##   - EXPORT the full explicit flavor list (all six release flavors), clobbering any inherited
##     flavors_list;
##   - EXPORT the explicit arch-appropriate target set with 'iso' an ordinary member
##     ("iso virtualbox qcow2" on amd64), clobbering any inherited dist_build_multi_target_list;
##   - NOT forward a top-level --target (dm-build-official-one supplies each step's own --target
##     from the exported set; a leaked --target iso would make every per-flavor VM build ALSO build
##     an ISO);
##   - reject combining --release-set with --flavor/--target (contradictory: the release set owns
##     the whole matrix) with a "mutually exclusive" error, exit 2.
## Drives the REAL main() (sourced define-only), build spine as recorder stubs capturing the
## EXPORTED flavors_list / dist_build_multi_target_list + argv, in a fake checkout. No VM, no root,
## no git repo.
## CANARY: a dm-image-build without --release-set treats it as an unknown argument (exit 2, message
## "unknown argument") and never reaches the recorder, so the assertions below do not hold -- the
## suite catches a tool that lost the mode.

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

## Fake checkout: a .git dir (so the checkout guard passes) + recorder build-spine stubs. The
## dm-build-official recorder captures flavors_list / dist_build_multi_target_list (with `-UNSET`
## so UNSET and set-empty are DISTINGUISHED) plus the forwarded argv.
fakedir="${work}/dm"
mkdir -p -- "${fakedir}/.git" "${fakedir}/help-steps"
export DMBO_FLAVORS="${work}/dmbo.flavors"
export DMBO_MULTI="${work}/dmbo.multi"
export DMBO_ARGV="${work}/dmbo.argv"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## recorder body: the vars + $* expand when the STUB runs
printf '%s\n' '#!/bin/bash' \
  'printf "%s" "${flavors_list-UNSET}" > "${DMBO_FLAVORS}"' \
  'printf "%s" "${dist_build_multi_target_list-UNSET}" > "${DMBO_MULTI}"' \
  'printf "%s\n" "$*" > "${DMBO_ARGV}"' \
  'sleep 0.1; touch -- "${HOME}/derivative-binary/kicksecure-lxqt_amd64/Kicksecure.iso"' \
  'exit 0' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

## main()'s post-build image listing globs "${HOME}/derivative-binary"; point HOME at a fake output
## tree where the stub build creates one flavor image, so the Guard-2 backstop (rc=0 yet no flavor image) stays satisfied
## deterministically, independent of the real home. Without this the happy-path rc assertions would
## silently depend on a primed host.
fakehome="${work}/home"
mkdir -p -- "${fakehome}/derivative-binary/kicksecure-lxqt_amd64"
export HOME="${fakehome}"
## The fixture above is UNSLOTTED; dm-image-build globs "${HOME}/derivative-binary/${effective_slot}/*/*",
## so an inherited dist_build_slot would miss it and trip the no-flavor-image guard. Neutralize it
## (matches build_slot_test.sh / no_flavor_image_guard_test.sh).
unset dist_build_slot

## Stub the host-poking commands main() runs in its cascade. No git repo/root needed.
# shellcheck disable=SC2317  ## called by the sourced main()
git() { case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac; }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { if [ "${1:-}" = "--print-architecture" ]; then printf '%s\n' amd64; fi; }

# shellcheck disable=SC1090
source "${subject}"

## Simulate the OVH build host: the build path is refused inside a Qubes qube (the suite's own
## environment), so override the host guard to let main() reach the build spine.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## run_main ARGS... -> sets MAIN_RC, records the recorder files (empty if the build spine was never
## reached) and MAIN_ERR (captured stderr). main() ends in `exit`, so run it in a subshell.
MAIN_ERR=""
run_main() {
  true > "${DMBO_FLAVORS}"
  true > "${DMBO_MULTI}"
  true > "${DMBO_ARGV}"
  local errfile="${work}/dmbo.err"
  MAIN_RC=0
  ( main --dir "${fakedir}" "$@" ) >/dev/null 2>"${errfile}" || MAIN_RC=$?
  MAIN_ERR="$(cat -- "${errfile}")"
}

## run_main_env NAME=VAL ... -- ARGS...: run main() with the given vars EXPORTED in the caller
## environment (the subshell inherits them), to prove --release-set CLOBBERS an inherited
## flavors_list / empty dist_build_multi_target_list instead of letting it survive into the build.
run_main_env() {
  local -a env_assign=()
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do env_assign+=("$1"); shift; done
  shift  ## drop the "--"
  true > "${DMBO_FLAVORS}"
  true > "${DMBO_MULTI}"
  true > "${DMBO_ARGV}"
  local errfile="${work}/dmbo.err"
  MAIN_RC=0
  ( export "${env_assign[@]}"; main --dir "${fakedir}" "$@" ) >/dev/null 2>"${errfile}" || MAIN_RC=$?
  MAIN_ERR="$(cat -- "${errfile}")"
}

## --- sanity: a single-flavor default exports flavors_list + the 'iso' target set ----------------
## (guards against the release-set branch leaking into the default path.)
run_main
rc=0; [ "${MAIN_RC}" -eq 0 ] && [ "$(cat -- "${DMBO_FLAVORS}")" = "kicksecure-lxqt" ] || rc=1
check 'default (no --release-set) -> flavors_list exported single-flavor' "${rc}"
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "iso" ] || rc=1
check 'default -> dist_build_multi_target_list exported "iso" (default single-image target)' "${rc}"
rc=0; if has '--target' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check 'default -> no top-level --target forwarded (target set rides in the env)' "${rc}"

## --- --release-set: EXPLICIT full flavor list + arch target set exported --------------------------
release_flavors="kicksecure-lxqt kicksecure-cli whonix-gateway-lxqt whonix-workstation-lxqt whonix-gateway-cli whonix-workstation-cli"
run_main --release-set
rc=0; [ "${MAIN_RC}" -eq 0 ] || rc=1
check '--release-set -> build spine reached (happy path)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" = "${release_flavors}" ] || rc=1
check '--release-set -> flavors_list = explicit full release flavor list' "${rc}"
## Explicit arch-appropriate target set, 'iso' an ordinary member (dpkg stub -> amd64).
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "iso virtualbox qcow2" ] || rc=1
check '--release-set -> dist_build_multi_target_list = "iso virtualbox qcow2" (amd64)' "${rc}"
## No top-level --target leaked (would make every per-flavor VM build also build an ISO).
rc=0; if has '--target' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check '--release-set -> no top-level --target forwarded' "${rc}"
## Still forwards the CI-style env axis (--freshness / --freedom).
rc=0; has '--freshness' "$(cat -- "${DMBO_ARGV}")" && has '--freedom' "$(cat -- "${DMBO_ARGV}")" || rc=1
check '--release-set -> --freshness/--freedom still forwarded' "${rc}"

## --- inherited flavors_list must NOT survive --release-set (explicit export clobbers it) ----------
run_main_env flavors_list=kicksecure-cli -- --release-set
rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" = "${release_flavors}" ] || rc=1
check 'inherited flavors_list=kicksecure-cli + --release-set -> clobbered to full release list' "${rc}"

## --- inherited dist_build_multi_target_list must NOT survive (explicit export clobbers it) ---------
run_main_env dist_build_multi_target_list=qcow2 -- --release-set
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "iso virtualbox qcow2" ] || rc=1
check 'inherited dist_build_multi_target_list=qcow2 + --release-set -> clobbered to full set' "${rc}"

## --- --release-set is mutually exclusive with the per-image selectors -----------------------------
## Assert the "mutually exclusive" message (not just exit 2): a tool missing the mode also exits 2,
## but with "unknown argument" -- the message is what proves the guard fired.
for conflict in "--flavor kicksecure-cli" "--target iso"; do
  # shellcheck disable=SC2086  ## intentional word-split of the conflict arg pair
  run_main --release-set ${conflict}
  rc=0
  [ "${MAIN_RC}" -eq 2 ] || rc=1
  has 'mutually exclusive' "${MAIN_ERR}" || rc=1
  [ ! -s "${DMBO_ARGV}" ] || rc=1
  check "--release-set ${conflict} -> rejected (exit 2, mutually exclusive, spine not reached)" "${rc}"
done

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
