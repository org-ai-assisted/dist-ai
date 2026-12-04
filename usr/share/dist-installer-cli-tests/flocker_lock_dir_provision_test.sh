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
## Captures the probe's exit status in the global 'probe_rc' rather than aborting
## (|| probe_rc=$?): under this script's errexit a fail-closed provision (non-zero)
## or a probe exit 77/78 must not abort before the recording is inspected. A
## NON-zero probe_rc means the probe did not complete -- distinct from a genuine
## no-op (rc 0, empty recording), so a crash cannot masquerade as a no-op.
run_provision() {
   local base="${1}" args_file="${2}"
   ## Pre-create empty: a no-op case never has the probe write it, and the reader
   ## must still find an (empty) file.
   printf '%s' '' > "${args_file}"
   probe_rc=0
   env STANDALONE="${standalone}" CASE_BASE="${base}" ARGS_FILE="${args_file}" \
      /usr/bin/bash -- "${probe}" || probe_rc=$?
}

## Predicate: is the recorded argv the injection-SAFE shape for ${1}=base?
##   bash -c <program> _ <base> <uid>   (EXACTLY 6 args)
## The program must reference the inner positionals "$1"/"$2", must NOT contain
## the base value, and base/uid must sit at the FIXED data positions [4]/[5] --
## not merely at the tail. A 7-arg layout 'bash -c prog _ EXTRA base uid' keeps
## base/uid at the tail yet feeds EXTRA as the inner $1, misrouting positionals;
## requiring exactly 6 args at fixed positions rejects it. Sets 'pos_reason';
## returns 0 (safe) / 1 (not).
positional_invocation_ok() {
   local base="${1}" args_file="${2}"
   local -a argv=()
   mapfile -d '' -t argv < "${args_file}"
   pos_reason=""
   if [ "${#argv[@]}" -ne 6 ]; then
      pos_reason="expected exactly 6 args (bash -c prog _ base uid), got ${#argv[@]}: $( printf '%s' "${argv[*]}" | cut -c1-200 )"
      return 1
   fi
   if [ "${argv[0]}" != "bash" ] || [ "${argv[1]}" != "-c" ] || [ "${argv[3]}" != "_" ]; then
      pos_reason="unexpected invocation frame '${argv[0]} ${argv[1]} <prog> ${argv[3]}'"
      return 1
   fi
   local prog="${argv[2]}" base_arg="${argv[4]}" uid_arg="${argv[5]}"
   ## The pattern intentionally matches the LITERAL "$1"/"$2" the program hands
   ## the inner shell; they must not expand here.
   # shellcheck disable=SC2016
   case "${prog}" in
      *'per_uid_runtime_mount_main --mkdir-only --path "$1" --uid "$2"'*)
         ;;
      *)
         pos_reason="program does not call the primitive with positional \"\$1\"/\"\$2\""
         return 1
         ;;
   esac
   case "${prog}" in
      *"${base}"*)
         pos_reason="base value is INTERPOLATED into the program text (injection surface)"
         return 1
         ;;
   esac
   if [ "${base_arg}" != "${base}" ] || [ "${uid_arg}" != "${EUID}" ]; then
      pos_reason="base/uid not at fixed data positions [4]/[5]: base_arg='${base_arg}' uid_arg='${uid_arg}'"
      return 1
   fi
   return 0
}

## Run a case: the probe must have completed (probe_rc 0), then the argv must be
## the injection-safe positional shape. ${2} labels the case.
assert_positional_invocation() {
   local base="${1}" label="${2}" args_file="${3}"
   if [ "${probe_rc}" -ne 0 ]; then
      notok "${label}: probe did not complete (rc=${probe_rc})"
      return
   fi
   if positional_invocation_ok "${base}" "${args_file}"; then
      ok "${label}"
   else
      notok "${label}: ${pos_reason}"
   fi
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
if [ "${probe_rc}" -eq 0 ] && [ ! -s "${args_b}" ]; then
   ok "provision is a no-op (no sudo) when the lock dir already exists"
else
   notok "provision did not cleanly no-op for an already-present lock dir" \
      "rc=${probe_rc}; recording $( wc -c < "${args_b}" ) bytes (a crash before root_cmd also lands here)"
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

## F. Canary for the assertion itself: a 7-arg layout
##    'bash -c prog _ EXTRA base uid' keeps base/uid at the tail but misroutes
##    the inner positionals (EXTRA becomes $1). positional_invocation_ok MUST
##    reject it; otherwise the injection-safety checks above could pass a
##    misrouted call. Craft the recording directly (no provision run).
args_f="${work}/args-f"
## The program field embeds the literal inner positionals "$1"/"$2"; they must
## not expand here.
# shellcheck disable=SC2016
printf '%s\0' \
   'bash' '-c' \
   'per_uid_runtime_mount_main --mkdir-only --path "$1" --uid "$2"' \
   '_' 'EXTRA' '/run/flocker' "${EUID}" > "${args_f}"
if positional_invocation_ok "/run/flocker" "${args_f}"; then
   notok "assertion wrongly accepts a 7-arg (misrouted-positional) layout"
else
   ok "assertion rejects a 7-arg misrouted-positional layout (${pos_reason})"
fi

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli flocker lock-dir provisioning: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
