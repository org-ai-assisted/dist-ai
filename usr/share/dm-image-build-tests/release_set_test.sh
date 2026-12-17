#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression for dm-image-build's `--release-set`: build the WHOLE idiomatic release set in ONE
## invocation (packages built ONCE by dm-build-official-one Phase 2, every flavor/target assembled
## from it in Phase 3), instead of looping dm-image-build per flavor (each separate invocation
## re-runs the full package build + reprepro republish). The mode hands the flavor/target matrix
## to dm-build-official-one's committed default, so dm-image-build must:
##   - NOT export a single-flavor flavors_list -> UNSET it, so the default flavor list drives AND
##     an inherited flavors_list from the caller cannot survive;
##   - NOT export dist_build_multi_target_list -> UNSET it (never export-empty): dm-build-official-one
##     tests it with `+x`, so an empty string SUPPRESSES all VM targets (ISO-only), while UNSET
##     falls back to the per-arch default (virtualbox+qcow2 on amd64). An inherited empty value must
##     likewise be cleared;
##   - NOT forward a top-level --target (dm-build-official-one supplies each step's own --target;
##     a leaked --target iso would make every per-flavor VM build ALSO build an ISO);
##   - reject combining --release-set with --flavor/--target/--multi-target (contradictory: the
##     release set owns the whole matrix) with a "mutually exclusive" error, exit 2.
## Drives the REAL main() (sourced define-only), build spine as recorder stubs capturing the
## EXPORTED flavors_list / dist_build_multi_target_list (UNSET vs empty distinguished) + argv, in a
## fake checkout. No VM, no root, no git repo.
## CANARY: a dm-image-build without --release-set treats it as an unknown argument (exit 2, message
## "unknown argument") and never reaches the recorder, so the UNSET/forwarding assertions and the
## "mutually exclusive" rejection assertions below do not hold -- the suite catches a tool that lost
## the mode.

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
  'exit 0' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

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

## --- sanity: a single-flavor default still exports flavors_list + forwards --target iso ----------
## (guards against the release-set branch leaking into the default path.)
run_main
rc=0; [ "${MAIN_RC}" -eq 0 ] && [ "$(cat -- "${DMBO_FLAVORS}")" = "kicksecure-lxqt" ] || rc=1
check 'default (no --release-set) -> flavors_list exported single-flavor' "${rc}"
rc=0; has '--target iso' "$(cat -- "${DMBO_ARGV}")" || rc=1
check 'default -> top-level --target iso still forwarded' "${rc}"

## --- --release-set: flavors_list UNSET (dm-build-official-one default flavor list drives) ---------
run_main --release-set
rc=0; [ "${MAIN_RC}" -eq 0 ] || rc=1
check '--release-set -> build spine reached (happy path)' "${rc}"
rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" = "UNSET" ] || rc=1
check '--release-set -> flavors_list UNSET (committed default flavor list drives)' "${rc}"
## dist_build_multi_target_list UNSET (NOT empty): empty would suppress all VM targets (+x test in
## dm-build-official-one); UNSET falls back to the per-arch default virtualbox+qcow2.
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "UNSET" ] || rc=1
check '--release-set -> dist_build_multi_target_list UNSET (per-arch default VM targets apply)' "${rc}"
## No top-level --target leaked (would make every per-flavor VM build also build an ISO).
rc=0; if has '--target' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check '--release-set -> no top-level --target forwarded' "${rc}"
## Still forwards the CI-style env axis (--freshness / --freedom).
rc=0; has '--freshness' "$(cat -- "${DMBO_ARGV}")" && has '--freedom' "$(cat -- "${DMBO_ARGV}")" || rc=1
check '--release-set -> --freshness/--freedom still forwarded' "${rc}"

## --- inherited flavors_list must NOT survive --release-set ----------------------------------------
run_main_env flavors_list=kicksecure-cli -- --release-set
rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" = "UNSET" ] || rc=1
check 'inherited flavors_list=kicksecure-cli + --release-set -> clobbered UNSET' "${rc}"

## --- inherited EMPTY dist_build_multi_target_list must NOT survive (would be ISO-only) -------------
run_main_env dist_build_multi_target_list= -- --release-set
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "UNSET" ] || rc=1
check 'inherited empty dist_build_multi_target_list + --release-set -> cleared to UNSET' "${rc}"

## --- --release-set is mutually exclusive with the per-image selectors -----------------------------
## Assert the "mutually exclusive" message (not just exit 2): a tool missing the mode also exits 2,
## but with "unknown argument" -- the message is what proves the guard fired.
for conflict in "--flavor kicksecure-cli" "--target iso" "--multi-target virtualbox"; do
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
