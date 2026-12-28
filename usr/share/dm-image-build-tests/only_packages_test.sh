#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent matches the dm-image-build-tests suite siblings.

## Regression for dm-image-build's `--only-packages 'P...'` packages-only mode:
##   - --only-packages 'tb-updater foo' -> the build spine receives EXPORTED
##     flavors_list=source, dist_build_only_packages='tb-updater foo', and
##     dist_build_multi_target_list exported EMPTY (set-empty, not UNSET -- the belt that
##     suppresses every VM target so no image is assembled even if a Phase-3 path were reached).
##   - packages-only forwards NO image --target to dm-build-official (a leaked '--target iso'
##     would make dm's parse-cmd demand an image build).
##   - --build-slot composes with packages-only (dist_build_slot still exported).
##   - --only-packages is mutually exclusive with --flavor / --target / --release-set /
##     --smbios-reader: each combination errors (exit 2) and NEVER reaches the build spine
##     (recorder stays empty).
##   - --only-packages with an empty value errors (exit 2).
## Drives the REAL main() (sourced define-only), with the build spine as a recorder stub that
## captures the EXPORTED env, in a fake checkout. No VM, no root, no git repo.
## CANARY: pre-change dm-image-build has no --only-packages flag, so `--only-packages X` errors as
## an unknown argument (exit 2) and never reaches the recorder -> the flavors_list=source and
## dist_build_only_packages assertions FAIL on the old code.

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
## dm-build-official recorder captures the env vars this suite asserts on, plus $*.
fakedir="${work}/dm"
mkdir -p -- "${fakedir}/.git" "${fakedir}/help-steps"
export DMBO_FLAVORS="${work}/dmbo.flavors"
export DMBO_ONLYPKG="${work}/dmbo.onlypkg"
export DMBO_MULTI="${work}/dmbo.multi"
export DMBO_SLOT="${work}/dmbo.slot"
export DMBO_ARGV="${work}/dmbo.argv"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## recorder body: the dist_build_* vars + $* expand when the STUB runs
printf '%s\n' '#!/bin/bash' \
   'printf "%s" "${flavors_list-UNSET}" > "${DMBO_FLAVORS}"' \
   'printf "%s" "${dist_build_only_packages-UNSET}" > "${DMBO_ONLYPKG}"' \
   'printf "%s" "${dist_build_multi_target_list-UNSET}" > "${DMBO_MULTI}"' \
   'printf "%s" "${dist_build_slot-UNSET}" > "${DMBO_SLOT}"' \
   'printf "%s\n" "$*" > "${DMBO_ARGV}"' \
   'exit 0' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

## Stub the host-poking commands main() runs in its cascade. dpkg --print-architecture returns a
## fixed native arch so the default-arch path is deterministic.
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

## run_main ARGS... -> sets MAIN_RC and the recorder files (empty if the build spine was never
## reached). main() ends in `exit`, so run it in a subshell.
run_main() {
   true > "${DMBO_FLAVORS}"
   true > "${DMBO_ONLYPKG}"
   true > "${DMBO_MULTI}"
   true > "${DMBO_SLOT}"
   true > "${DMBO_ARGV}"
   MAIN_RC=0
   ( main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || MAIN_RC=$?
}
has() { case "$2" in *"$1"*) return 0 ;; *) return 1 ;; esac }

## --- --only-packages: packages-only env reaches the build spine -------------------------------
run_main --only-packages 'tb-updater foo'
rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" = "source" ] || rc=1
check "--only-packages -> flavors_list=source" "${rc}"
rc=0; [ "$(cat -- "${DMBO_ONLYPKG}")" = "tb-updater foo" ] || rc=1
check "--only-packages -> dist_build_only_packages verbatim" "${rc}"
## Exported EMPTY (set-empty, not UNSET): the belt that suppresses every VM target.
rc=0; [ "$(cat -- "${DMBO_MULTI}")" = "" ] || rc=1
check "--only-packages -> dist_build_multi_target_list exported empty (not UNSET)" "${rc}"
## MUST NOT forward an image --target: dm's parse-cmd would otherwise demand an image build.
rc=0; if has '--target' "$(cat -- "${DMBO_ARGV}")"; then rc=1; fi
check "--only-packages -> no image --target forwarded" "${rc}"

## --- --build-slot composes with packages-only -------------------------------------------------
run_main --only-packages tb-updater --build-slot dmb-test
rc=0; [ "$(cat -- "${DMBO_ONLYPKG}")" = "tb-updater" ] && [ "$(cat -- "${DMBO_SLOT}")" = "dmb-test" ] || rc=1
check "--only-packages + --build-slot -> packages-only AND dist_build_slot exported" "${rc}"

## --- mutual exclusion: each combo errors (exit 2) and NEVER reaches the build spine -----------
for bad in "--flavor kicksecure-cli" "--target iso" "--release-set" "--smbios-reader true"; do
   # shellcheck disable=SC2086  ## intentional word-split of the test combo
   run_main --only-packages tb-updater ${bad}
   rc=0; [ "${MAIN_RC}" -eq 2 ] || rc=1
   check "--only-packages + ${bad} -> exit 2" "${rc}"
   rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" = "" ] || rc=1
   check "--only-packages + ${bad} -> build spine NOT reached" "${rc}"
done

## --- empty value rejected ---------------------------------------------------------------------
for blank in '' '  '; do
   run_main --only-packages "${blank}"
   rc=0; [ "${MAIN_RC}" -eq 2 ] || rc=1
   check "--only-packages '${blank}' -> exit 2 (non-empty list required)" "${rc}"
done

## --- inherited dist_build_only_packages must NOT leak into a normal build (no --only-packages) ---
## dm-build-official-one's gate reads this var from the env, so a stray inherited value would
## silently turn a full image build into a packages-only one (no image, misleading banner).
export dist_build_only_packages=tb-updater
run_main
unset dist_build_only_packages
rc=0; [ "$(cat -- "${DMBO_ONLYPKG}")" != "tb-updater" ] || rc=1
check 'inherited dist_build_only_packages does NOT reach the build spine on a normal build' "${rc}"
rc=0; [ "$(cat -- "${DMBO_FLAVORS}")" != "source" ] || rc=1
check 'inherited dist_build_only_packages does NOT force the source pseudo-flavor on a normal build' "${rc}"

printf '%s\n' "----"
printf '%s\n' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
