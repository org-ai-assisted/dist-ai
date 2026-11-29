#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the sibling dm-image-build-tests suites.

## Regression for dm-image-build's OVH-host-only guard (assert_build_host): the BUILD path
## runs destructive tree-prep (git clean -dfx + submodule reset-to-pins, detaching every
## submodule off 'ai') and must be REFUSED inside a Qubes qube, where the canonical EDITING
## checkout lives. Only '--check-only' validation stays usable in a qube.
##
## Drives the REAL main() (sourced define-only) with git/sudo/dpkg stubbed; the git stub
## RECORDS every call so the test can prove the cascade never ran. No VM, no root, no git repo.
## CANARY: pre-change dm-image-build has no host guard, so a build inside a qube proceeds into
## the cascade -- the "refused, no mutation" assertions FAIL.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Hermetic: the qube-detection seams must be UNSET before the top-of-suite real-running_in_qube
## checks, so an ambient export from the caller's environment cannot silently flip a case --
## DM_IMAGE_BUILD_ASSUME_BUILD_HOST (host-assertion) OR DM_IMAGE_BUILD_QUBE_MARKER (runtime-marker
## path), both of which running_in_qube honors.
unset DM_IMAGE_BUILD_ASSUME_BUILD_HOST DM_IMAGE_BUILD_QUBE_MARKER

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
export GIT_CALLS="${work}/git.calls"
ERRF="${work}/stderr"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/signing-key-create"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${fakedir}/help-steps/sign-and-tag"
# shellcheck disable=SC2016  ## recorder body: ${DMBO_ARGV} expands when the STUB runs
printf '%s\n' '#!/bin/bash' 'printf "%s\n" "$*" > "${DMBO_ARGV}"' 'exit 0' > "${fakedir}/help-steps/dm-build-official"
chmod +x -- "${fakedir}/help-steps/"*

## Stub the host-poking commands main() runs. The git stub RECORDS every invocation so a test
## can assert the destructive cascade (clean / submodule update) never ran.
# shellcheck disable=SC2317  ## called by the sourced main()
git() { printf '%s\n' "$*" >> "${GIT_CALLS}"; case "$*" in "rev-parse HEAD") printf '%s\n' deadbeefdeadbeef ;; *) : ;; esac }
# shellcheck disable=SC2317
sudo() { return 0; }
# shellcheck disable=SC2317
dpkg() { if [ "${1:-}" = "--print-architecture" ]; then printf '%s\n' amd64; fi; }

# shellcheck disable=SC1090
source "${subject}"

pass=0
fail=0
check() { if [ "$2" -eq 0 ]; then pass=$(( pass + 1 )); printf '%s\n' "PASS: $1"; else fail=$(( fail + 1 )); printf '%s\n' "FAIL: $1"; fi; }

## run_main ARGS... -> sets MAIN_RC; resets the DMBO_ARGV + GIT_CALLS + ERRF recorders first
## (DMBO_ARGV/GIT_CALLS empty if the guard refused before the build spine / before any git ran).
## main() ends in `exit`, so run it in a subshell.
run_main() {
   true > "${DMBO_ARGV}"
   true > "${GIT_CALLS}"
   true > "${ERRF}"
   MAIN_RC=0
   ( main --dir "${fakedir}" "$@" ) >/dev/null 2>"${ERRF}" || MAIN_RC=$?
}

## refused -> the host guard fired (its refusal reached stderr).
refused() { grep --quiet -- 'refusing to build inside a Qubes qube' "${ERRF}"; }

## --- real detector keys on the LIVE qrexec runtime, not a package dir -------------------------
## The suite runs in the temp-claude sandbox qube (or the dev VM); on bare metal it must NOT
## false-positive. The real invariant is the live qrexec runtime /run/qubes -- NOT /usr/share/qubes,
## which Kicksecure base-files ships empty on every install (qube or not, incl. the OVH build host).
## Validate the REAL running_in_qube against an independent read of /run/qubes, BEFORE the stubs
## below override it.
if [ -d /run/qubes ]; then
   rc=0
   running_in_qube || rc=1
   check 'real running_in_qube detects this Qubes qube (/run/qubes present)' "${rc}"
else
   rc=0
   if running_in_qube; then rc=1; fi
   check 'real running_in_qube returns false on bare metal' "${rc}"
fi

## CANARY (fails on the pre-fix `|| test -d /usr/share/qubes`): a host like the OVH build host --
## /usr/share/qubes PRESENT (base-files empty dir) but NO qrexec runtime -- must read as NOT a qube.
## Simulate via the marker seam pointed at a nonexistent path. On the old code the seam is ignored
## and the real /usr/share/qubes (present wherever this suite runs) makes running_in_qube wrongly
## return true, failing this case; the fix keys only on the (absent) runtime marker.
DM_IMAGE_BUILD_QUBE_MARKER="${work}/no-such-qrexec-runtime"; export DM_IMAGE_BUILD_QUBE_MARKER
rc=0; if running_in_qube; then rc=1; fi
check 'running_in_qube false when qrexec runtime absent (OVH: /usr/share/qubes present, no /run/qubes)' "${rc}"
## Positive: an EXISTING runtime marker reads as a qube.
mkdir -p -- "${work}/fake-qrexec-runtime"
DM_IMAGE_BUILD_QUBE_MARKER="${work}/fake-qrexec-runtime"
rc=0; running_in_qube || rc=1
check 'running_in_qube true when qrexec runtime present' "${rc}"
unset DM_IMAGE_BUILD_QUBE_MARKER

## --- inside a qube: every MUTATING path is REFUSED before any git runs -------------------------
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 0; }

run_main --dry-run true
rc=0; { [ "${MAIN_RC}" -eq 2 ] && refused; } || rc=1
check 'build inside a qube is refused (exit 2)' "${rc}"
rc=0; [ ! -s "${DMBO_ARGV}" ] || rc=1
check 'refused build never reached the build spine' "${rc}"
## The guard fires BEFORE any git runs, so not a single git call (let alone clean / submodule
## update) is recorded -- the canonical checkout is untouched.
rc=0; [ ! -s "${GIT_CALLS}" ] || rc=1
check 'refused build ran no git at all (no clean / submodule update)' "${rc}"

## '--check-only --ref' is a MUTATING path (its `git reset --hard` discards tracked edits), so it
## too is refused in a qube -- BEFORE any git runs (no reset, no core.autocrlf write).
run_main --check-only --ref somecommitish
rc=0; { [ "${MAIN_RC}" -eq 2 ] && refused; } || rc=1
check '--check-only --ref inside a qube is refused (exit 2)' "${rc}"
rc=0; [ ! -s "${GIT_CALLS}" ] || rc=1
check 'refused --check-only --ref ran no git at all (no reset --hard, no config write)' "${rc}"

## Pure '--check-only' (no --ref) is read-only, so it is NOT refused in a qube.
run_main --check-only
rc=0; if refused; then rc=1; fi
check 'pure --check-only (no --ref) is NOT refused in a qube' "${rc}"

## --- on the OVH build host: the build proceeds past the guard ----------------------------------
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 1; }

run_main --dry-run true
rc=0; { [ -s "${DMBO_ARGV}" ] && ! refused; } || rc=1
check 'build on the OVH host proceeds past the guard (reaches the build spine)' "${rc}"
## Confirm it really went through the cascade it was gating (the submodule reset-to-pins ran).
rc=0; grep --quiet -- 'submodule update' "${GIT_CALLS}" || rc=1
check 'OVH build runs the persistent-checkout cascade (submodule update)' "${rc}"

## --- the host-assertion seam overrides qube detection (used by the freshness suite) ------------
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 0; }

export DM_IMAGE_BUILD_ASSUME_BUILD_HOST=1
run_main --dry-run true
unset DM_IMAGE_BUILD_ASSUME_BUILD_HOST
rc=0; { [ -s "${DMBO_ARGV}" ] && ! refused; } || rc=1
check 'DM_IMAGE_BUILD_ASSUME_BUILD_HOST overrides qube detection (build proceeds)' "${rc}"

## The seam is fail-CLOSED on off-spellings: an off value ('false'/'0') must NOT open the gate
## (those are this program's own off-spellings, e.g. --dry-run false), so the build stays refused.
# shellcheck disable=SC2317  ## called by the sourced main()
running_in_qube() { return 0; }
for off_value in false 0; do
   export DM_IMAGE_BUILD_ASSUME_BUILD_HOST="${off_value}"
   run_main --dry-run true
   unset DM_IMAGE_BUILD_ASSUME_BUILD_HOST
   rc=0; { [ "${MAIN_RC}" -eq 2 ] && refused && [ ! -s "${GIT_CALLS}" ]; } || rc=1
   check "DM_IMAGE_BUILD_ASSUME_BUILD_HOST=${off_value} does NOT bypass the guard (still refused)" "${rc}"
done

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
