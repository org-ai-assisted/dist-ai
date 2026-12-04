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
## inlined primitive stays inert via the 'per_uid_runtime_mount_no_autorun' marker
## the host sets before the inlined region).
## root_cmd is stubbed to record the FULL argv (NUL-delimited) -- no root,
## nothing created under /run.
##
## FLOCKER_RUN_DIR_BASE is an env override, so the root 'bash -c' must pass the
## base + uid as POSITIONAL ARGS ("$1"/"$2"), never interpolate them into the
## program text (that would run shell metacharacters AS ROOT). Cases A + C assert
## exactly that: the program references "$1"/"$2", and the base (even one carrying
## shell metacharacters) arrives as a single verbatim data arg.
##
## Canary: dropping provision_flocker_lock_dir leaves the function undefined, so
## case A records no invocation and fails; the PRE-injection-fix form (base
## spliced into the program, no trailing args) puts the base INSIDE the program
## arg and leaves no data arg, failing cases A + C; a provision that fires when
## the dir already exists (a needless sudo every run) fails case B.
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
   if [ "$#" -ge 2 ]; then
      printf '%s\n' "      ${2}" >&2
   fi
   fail_count=$(( fail_count + 1 ))
}

## Run provision for ${1}=base, recording the root argv NUL-delimited into ${2}.
## The probe's exit code is deliberately ignored (|| true): under this script's
## errexit a fail-closed provision (non-zero) -- or a probe exit 77/78 -- must not
## abort before the recorded argv is inspected, nor be misread as SKIP.
run_provision() {
   local base="${1}" args_file="${2}"
   ## Pre-create empty: a no-op case never has the probe write it, and the reader
   ## must still find an (empty) file.
   printf '%s' '' > "${args_file}"
   env STANDALONE="${standalone}" CASE_BASE="${base}" ARGS_FILE="${args_file}" \
      /usr/bin/bash -- "${probe}" || true
}

## Assert the recorded argv is the injection-SAFE shape for ${1}=base:
##   bash -c <program> _ <base> <uid>
## i.e. the program references "$1"/"$2" and does NOT contain the base value,
## and the base arrives verbatim as the second-to-last (data) arg. ${2} labels
## the case in PASS/FAIL output.
assert_positional_invocation() {
   local base="${1}" label="${2}" args_file="${3}"
   local -a argv=()
   mapfile -d '' -t argv < "${args_file}"
   local prog base_arg uid_arg
   if [ "${#argv[@]}" -lt 6 ]; then
      notok "${label}: too few args (base spliced into the program?)" \
         "got ${#argv[@]} args: $( printf '%s' "${argv[*]}" | cut -c1-200 )"
      return
   fi
   prog="${argv[2]}"
   base_arg="${argv[-2]}"
   uid_arg="${argv[-1]}"
   ## The pattern intentionally matches the LITERAL "$1"/"$2" the program hands
   ## the inner shell; they must not expand here.
   # shellcheck disable=SC2016
   case "${prog}" in
      *'per_uid_runtime_mount_main --mkdir-only --path "$1" --uid "$2"'*)
         ;;
      *)
         notok "${label}: program does not call the primitive with positional \"\$1\"/\"\$2\""
         return
         ;;
   esac
   case "${prog}" in
      *"${base}"*)
         notok "${label}: base value is INTERPOLATED into the program text (injection surface)"
         return
         ;;
   esac
   if [ "${base_arg}" != "${base}" ] || [ "${uid_arg}" != "${EUID}" ]; then
      notok "${label}: base/uid not passed verbatim as data args" \
         "base_arg='${base_arg}' uid_arg='${uid_arg}'"
      return
   fi
   ok "${label}"
}

## A. Missing lock dir (vanilla host / no session): provision must invoke the
##    canonical primitive, as root, --mkdir-only, base+uid as positional args.
missing_base="${work}/absent-base"
args_a="${work}/args-a"
run_provision "${missing_base}" "${args_a}"
assert_positional_invocation "${missing_base}" \
   "provision invokes per-uid-runtime-mount --mkdir-only (as root) with base+uid as positional args when the lock dir is absent" \
   "${args_a}"

## B. Lock dir already present and caller-owned (live session / prior run):
##    provision must be a NO-OP (no root_cmd, so no needless sudo).
present_base="${work}/present-base"
mkdir --mode=0711 -- "${present_base}"
mkdir --mode=0700 -- "${present_base}/${EUID}"
args_b="${work}/args-b"
run_provision "${present_base}" "${args_b}"
if [ ! -s "${args_b}" ]; then
   ok "provision is a no-op (no sudo) when the lock dir already exists"
else
   notok "provision ran a privileged command for an already-present lock dir"
fi

## C. Injection canary: a base carrying shell metacharacters must arrive as a
##    single verbatim DATA arg, never spliced into the root program text.
inj_base="/run/x; touch ${work}/PWNED #"
args_c="${work}/args-c"
run_provision "${inj_base}" "${args_c}"
assert_positional_invocation "${inj_base}" \
   "a FLOCKER_RUN_DIR_BASE with shell metacharacters is passed as data, not run as root (no injection)" \
   "${args_c}"

## D. Base parent present but the caller's uid dir ABSENT (the real vanilla-host
##    partial state): provision must still fire -- it keys on <base>/<uid>, not
##    on the parent alone.
partial_base="${work}/partial-base"
mkdir --mode=0711 -- "${partial_base}"
args_d="${work}/args-d"
run_provision "${partial_base}" "${args_d}"
assert_positional_invocation "${partial_base}" \
   "provision fires when the base exists but the caller's uid dir is absent (keys on <base>/<uid>, not the parent)" \
   "${args_d}"

## E. The caller's uid dir is a SYMLINK (even to a caller-owned dir): provision
##    must still fire -- the present-dir fast path demands a real, non-symlink,
##    caller-owned dir (-d && ! -L && -O), so a symlink is NOT "already provisioned".
symlink_base="${work}/symlink-base"
mkdir --mode=0711 -- "${symlink_base}"
mkdir --mode=0700 -- "${work}/symlink-target"
ln --symbolic -- "${work}/symlink-target" "${symlink_base}/${EUID}"
args_e="${work}/args-e"
run_provision "${symlink_base}" "${args_e}"
assert_positional_invocation "${symlink_base}" \
   "provision fires when the caller's uid dir is a symlink (present-dir fast path requires -d && ! -L && -O)" \
   "${args_e}"

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli flocker lock-dir provisioning: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
