#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent matches the dm-image-build-tests suite.

## Regression for dm-image-build's '--target' VALUE validation (the arg loop, before any
## host-mutating prep). A '--target' value is a bare token: a format name with no whitespace
## and no leading '-'. The guard must reject:
##   - ''               empty (would set ${#targets[@]}=1, BYPASS the 'targets=( iso )' default
##                      and pass --check-only, then run the destructive pre-build cascade)
##   - '   '            whitespace-only (same bypass)
##   - ' --check-only'  LEADING-SPACE flag-like value: a '${2#-}' prefix-strip sees the space,
##                      not the '-', so an untrimmed hyphen test slips this through (the bug)
##   - '-x'            leading '-' (a bare flag-like value)
##   - 'iso qcow2'      internal whitespace (would split into a bogus single token)
## and ACCEPT a valid bare token ('qcow2'), which reaches the build spine.
## Target NAME validity (iso/qcow2/virtualbox/...) stays dm's parse-cmd job -- only the
## empty-bypass and flag-like evasion are closed here.
##
## Drives the REAL main() (sourced define-only) in a subshell with a recorder build-spine stub
## in a fake checkout; git/sudo/dpkg stubbed. No VM, no root, no git repo.
## CANARY: an untrimmed flag-like check (the pre-fix code) accepts ' --check-only' and runs the
## destructive cascade -> the leading-space case FAILS here.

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

## Stub the host-poking commands main() runs, so the test needs no git repo/root.
# shellcheck disable=SC2317  ## called by the sourced main()
git() { case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac; }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { if [ "${1:-}" = "--print-architecture" ]; then printf '%s\n' amd64; fi; }

## main() validates an inherited dist_build_slot right after option parsing (exit 2 on a bad
## value) BEFORE the build spine; an ambient bad slot would false-fail the valid-target cases
## and mask a rejected-target regression. Unset it (sibling-test convention).
unset dist_build_slot 2>/dev/null || true

# shellcheck disable=SC1090
source "${subject}"

## Simulate the OVH build host: the build path is refused inside a Qubes qube (the suite's own
## environment), so override the host guard to let main() reach the build spine.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }

## run_main ARGS... -> MAIN_RC, records dm-build-official argv in DMBO_ARGV (empty if the build
## spine was never reached). main() ends in `exit`, so run it in a subshell.
run_main() {
  true > "${DMBO_ARGV}"
  MAIN_RC=0
  ( main --dir "${fakedir}" "$@" ) >/dev/null 2>&1 || MAIN_RC=$?
}

## Each rejected value: exit 2 AND the build spine never reached (DMBO_ARGV empty).
for bad in '' '   ' ' --check-only' '-x' 'iso qcow2'; do
  run_main --target "${bad}"
  rc=0; [ "${MAIN_RC}" -eq 2 ] || rc=1
  check "--target '${bad}' rejected (exit 2)" "${rc}"
  rc=0; [ ! -s "${DMBO_ARGV}" ] || rc=1
  check "--target '${bad}' never reached the build spine" "${rc}"
done

## A valid bare token is ACCEPTED by the value guard -- it is NOT rejected (MAIN_RC != 2) and
## reaches the build spine (argv recorded). MAIN_RC itself is not asserted 0: the recorder stub
## stages no image, so the downstream no-flavor-image guard exits non-zero -- orthogonal to
## whether 'qcow2' passed VALUE validation, which is all this test covers.
run_main --target qcow2
rc=0; [ "${MAIN_RC}" -ne 2 ] || rc=1
check '--target qcow2 (valid bare token) is NOT value-rejected (exit != 2)' "${rc}"
rc=0; [ -s "${DMBO_ARGV}" ] || rc=1
check '--target qcow2 reaches the build spine (accepted)' "${rc}"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
