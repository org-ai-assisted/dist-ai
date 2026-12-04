#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.

## Regression test for dist-installer-cli flocker lock-dir late-provisioning.
##
## The installer runs NON-root (not_as_root), and the inlined lockfile.sh
## self-locks under the ROOT-OWNED <base>/<EUID> (base: /run/flocker, override
## FLOCKER_RUN_DIR_BASE). In a login session helper-scripts' drop-in created it,
## but outside one (vanilla host, image build) it is absent and lockfile.sh would
## FAIL CLOSED. provision_flocker_lock_dir() closes that: before the lock, when
## the dir is missing, it (re)creates it as root via the SAME primitive
## helper-scripts uses -- per_uid_runtime_mount_main --mkdir-only -- shipped into
## the root shell with declare -f (so the self-contained standalone needs no
## per-uid-runtime-mount on PATH). When the dir already exists it is a no-op (no
## sudo), so a live session is undisturbed.
##
## SUBJECT: the shipped self-contained dist-installer-cli-standalone, SOURCED by
## flocker_lock_dir_provision_probe.sh (its 'was_executed' guard stops main; the
## inlined primitive's own guard also requires its basename, so it stays inert).
## root_cmd is stubbed to record -- no root, nothing created under /run.
##
## Canary: dropping provision_flocker_lock_dir (the pre-fix bottom block sourced
## lockfile.sh directly) leaves the function undefined, so case A records no
## invocation and fails; a provision that fires when the dir already exists (a
## needless sudo every run) fails case B.
##
## Exit: 0 pass | 1 fail. A missing subject or probe is FATAL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
   repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
standalone="${repo}/usr/share/usability-misc/dist-installer-cli-standalone"
if [ ! -r "${standalone}" ]; then
   printf '%s\n' "FATAL: standalone not readable at '${standalone}'" >&2
   printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
   exit 1
fi

tests_dir="$( dirname -- "$( readlink --canonicalize -- "$0" )" )"
probe="${tests_dir}/flocker_lock_dir_provision_probe.sh"
if [ ! -r "${probe}" ]; then
   printf '%s\n' "FATAL: probe helper not found at '${probe}'" >&2
   exit 1
fi

work="$( mktemp --directory )"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

pass_count=0
fail_count=0
ok() {
   printf '%s\n' "PASS: ${1}"
   pass_count=$(( pass_count + 1 ))
}
notok() {
   printf '%s\n' "FAIL: ${1}" >&2
   fail_count=$(( fail_count + 1 ))
}

run_provision() {
   local base="${1}"
   env STANDALONE="${standalone}" CASE_BASE="${base}" \
      /usr/bin/bash -- "${probe}"
}

## A. Missing lock dir (vanilla host / no session): provision must invoke the
##    canonical primitive, as root, --mkdir-only, for THIS base and uid.
missing_base="${work}/absent-base"
out_a="$( run_provision "${missing_base}" )"
if grep --quiet -- "per_uid_runtime_mount_main --mkdir-only --path ${missing_base} --uid ${EUID}" <<< "${out_a}"; then
   ok "provision invokes per-uid-runtime-mount --mkdir-only (as root) when the lock dir is absent"
else
   notok "provision did not invoke the primitive for an absent lock dir" \
      "got: $( printf '%s' "${out_a}" | tr '\n' ' ' | cut -c1-160 )"
fi

## B. Lock dir already present and caller-owned (live session / prior run):
##    provision must be a NO-OP (no root_cmd, so no needless sudo).
present_base="${work}/present-base"
mkdir --mode=0711 -- "${present_base}"
mkdir --mode=0700 -- "${present_base}/${EUID}"
out_b="$( run_provision "${present_base}" )"
if [ -z "${out_b}" ]; then
   ok "provision is a no-op (no sudo) when the lock dir already exists"
else
   notok "provision ran a privileged command for an already-present lock dir" \
      "got: $( printf '%s' "${out_b}" | tr '\n' ' ' | cut -c1-160 )"
fi

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli flocker lock-dir provisioning: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
