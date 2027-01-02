#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## augment-squashfs-pack: source-count guard, stale-output removal, and the
## overlay-mode failure guard.
##  (1) The "choose exactly one source" guard counts into source_type_count, so
##      it must TEST source_type_count (a prior typo tested an unset source_count
##      which, under 'set -o nounset', aborted EVERY run before any packing).
##      Zero or two sources -> the friendly guard error; exactly one source
##      proceeds past the guard.
##  (2) The no-overlay-upperdir skip path removes any stale output from a prior
##      run before exiting, so a leftover image cannot be installed.
##  (3) mksquashfs is invoked with -exit-on-error so a per-file read error fails
##      the run instead of shipping a silently incomplete image.
##  (4) On mksquashfs failure the run ABORTS in BOTH modes (overlay included):
##      a failed augment is install-critical, so there is no warn-and-continue
##      (exit 0) swallow -- shipping a silently-incomplete overlay is refused.
##
## Findings (1) and (2) are driven behaviorally through the REAL script via the
## no-upperdir skip path (reached with --from-overlay on a path that is not an
## overlay mount), which exits before any mksquashfs run. Finding (3) is static.
## Finding (4): the shared mksquashfs-failure branch is driven behaviorally in
## non-overlay mode by shadowing mksquashfs with a non-zero stub (forcing the
## real failure branch), and the ABSENCE of the former overlay exit-0 swallow is
## asserted statically (the overlay branch itself needs a root-mounted upperdir).
## mksquashfs (squashfs-tools) is a REQUIRED subject dependency -- the script's
## startup 'has' check demands it -- so its absence is a FATAL environment bug,
## never a stub. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
   subject="${HELPER_SCRIPTS_REPO}/usr/bin/augment-squashfs-pack"
   HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
else
   subject='/usr/bin/augment-squashfs-pack'
   HELPER_SCRIPTS_PATH=''
fi
export HELPER_SCRIPTS_PATH

## The SUBJECT and its runtime dependencies are REQUIRED: absent means
## helper-scripts is not installed / HELPER_SCRIPTS_REPO is unset, or the suite's
## declared apt packages are incomplete -- an environment bug -> FATAL, never a
## skip (R-220), matching the sibling lanes.
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: subject not readable at '${subject}'" >&2
   printf '%s\n' "set HELPER_SCRIPTS_REPO to a helper-scripts checkout, or install helper-scripts" >&2
   exit 1
fi

has_bsh="${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/has.bsh"
if [ ! -r "${has_bsh}" ]; then
   printf '%s\n' "FATAL: has.bsh not readable at '${has_bsh}'" >&2
   exit 1
fi
# shellcheck disable=SC1090,SC1091
source "${has_bsh}"

## mksquashfs (squashfs-tools) plus the coreutils helpers are the subject's own
## startup 'has' preconditions; a missing one is a FATAL environment bug.
if ! has mksquashfs safe-rm cp mkdir chmod realpath; then
   printf '%s\n' "FATAL: a required dependency (mksquashfs/safe-rm/cp/mkdir/chmod/realpath) is missing" >&2
   exit 1
fi

test_dir="$(mktemp --directory)"
cleanup() {
   safe-rm --recursive --force -- "${test_dir}" 2>/dev/null || true
}
trap cleanup EXIT

pass_count=0
fail_count=0
ok() { pass_count=$(( pass_count + 1 )); printf '%s\n' "  ok: $1"; }
notok() { fail_count=$(( fail_count + 1 )); printf '%s\n' "  NOT OK: $1" >&2; }

## Run the REAL script; capture combined output in RUN_OUT and exit code in RUN_RC.
RUN_OUT=''
RUN_RC=0
run_subject() {
   RUN_RC=0
   RUN_OUT="$(/usr/bin/bash "${subject}" "$@" 2>&1)" || RUN_RC=$?
}

## --- finding 1: source-count guard -----------------------------------------
## Zero sources -> friendly guard error (old code: 'source_count: unbound
## variable' under nounset, never the friendly message).
run_subject
if [ "${RUN_RC}" -ne 0 ] && [[ "${RUN_OUT}" == *'choose exactly one'* ]]; then
   ok "no source -> friendly 'choose exactly one' error"
else
   notok "no source: rc=${RUN_RC} out='${RUN_OUT}'"
fi

## Two sources -> same friendly guard error.
run_subject --from-dir "${test_dir}" --from-overlay "${test_dir}/noexist"
if [ "${RUN_RC}" -ne 0 ] && [[ "${RUN_OUT}" == *'choose exactly one'* ]]; then
   ok "two sources -> friendly 'choose exactly one' error"
else
   notok "two sources: rc=${RUN_RC} out='${RUN_OUT}'"
fi

## --- finding 1 (pass-through) + finding 2 (stale-output removal) ------------
## Exactly one source via --from-overlay on a non-overlay path: passes the guard
## (old code aborts here) and reaches the no-upperdir skip, which must drop any
## stale output before exiting 0.
stale_out="${test_dir}/augment.squashfs"
printf '%s\n' 'stale-from-a-previous-run' > "${stale_out}"
run_subject --from-overlay "${test_dir}/noexist" --output "${stale_out}"
if [ "${RUN_RC}" -eq 0 ] && [[ "${RUN_OUT}" == *'no overlay upperdir'* ]] && [ ! -e "${stale_out}" ]; then
   ok "one source, no upperdir -> exit 0, skip note, stale output removed"
else
   if [ -e "${stale_out}" ]; then stale_exists=yes; else stale_exists=no; fi
   notok "skip path: rc=${RUN_RC} stale_exists=${stale_exists} out='${RUN_OUT}'"
fi

## A directory --output on the skip path must still exit 0, not abort under
## errexit (safe-rm without --recursive fails on a directory).
dir_out="${test_dir}/outdir"
mkdir -- "${dir_out}"
run_subject --from-overlay "${test_dir}/noexist" --output "${dir_out}"
if [ "${RUN_RC}" -eq 0 ] && [ -d "${dir_out}" ]; then
   ok "no upperdir, directory output -> clean exit 0 (directory left in place)"
else
   notok "directory-output skip: rc=${RUN_RC} out='${RUN_OUT}'"
fi

## --- escaped mountinfo paths --------------------------------------------------
## The kernel writes a space as '\040' and a backslash as '\134'. A digit after the escape
## belongs to the name. mksquashfs is replaced by a stub that prints its source folder.
source_shim_dir="${test_dir}/sourceshim"
mkdir -- "${source_shim_dir}"
# shellcheck disable=SC2016  # literal in the emitted stub, expanded when it runs
printf '%s\n' '#!/bin/bash' 'printf "%s\n" "SOURCE=[$1]"' > "${source_shim_dir}/mksquashfs"
chmod 0755 -- "${source_shim_dir}/mksquashfs"
upper_dir="${test_dir}/upper 1\\x"
mkdir -- "${upper_dir}"
printf '%s\n' \
   "100 1 0:50 / /mnt/disk\\0401\\134x rw,relatime - overlay overlay rw,lowerdir=/lower,upperdir=${test_dir}/upper\\0401\\134x,workdir=/work" \
   > "${test_dir}/mountinfo"
RUN_RC=0
RUN_OUT="$(PATH="${source_shim_dir}:${PATH}" \
   AUGMENT_SQUASHFS_PACK_MOUNTINFO="${test_dir}/mountinfo" /usr/bin/bash "${subject}" \
   --from-overlay '/mnt/disk 1\x' --output "${test_dir}/escaped.squashfs" 2>&1)" || RUN_RC=$?
if [[ "${RUN_OUT}" == *"SOURCE=[${upper_dir}]"* ]]; then
   ok "escaped mountinfo paths are decoded"
else
   notok "escaped mountinfo paths: rc=${RUN_RC} out='${RUN_OUT}'"
fi

## --- finding 3: mksquashfs -exit-on-error (static) --------------------------
if grep --quiet --fixed-strings -- '-exit-on-error' "${subject}"; then
   ok "mksquashfs invocation carries -exit-on-error"
else
   notok "mksquashfs invocation is missing -exit-on-error"
fi

## --- finding 4 (behavioral): mksquashfs failure aborts + drops partial -------
## Force the shared mksquashfs-failure branch by shadowing mksquashfs with a
## stub that exits non-zero -- the only clean way to reach that branch without a
## real, root-mounted overlay. The run must ABORT (non-zero) and remove any
## partial output, never warn-and-continue.
shim_dir="${test_dir}/shimbin"
mkdir -- "${shim_dir}"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${shim_dir}/mksquashfs"
chmod 0755 -- "${shim_dir}/mksquashfs"
src_dir="${test_dir}/src"
mkdir -- "${src_dir}"
printf '%s\n' 'content' > "${src_dir}/file"
fail_out="${test_dir}/fail.squashfs"
printf '%s\n' 'stale' > "${fail_out}"
RUN_RC=0
RUN_OUT="$(PATH="${shim_dir}:${PATH}" /usr/bin/bash "${subject}" \
   --from-dir "${src_dir}" --output "${fail_out}" 2>&1)" || RUN_RC=$?
if [ "${RUN_RC}" -ne 0 ] && [[ "${RUN_OUT}" == *'mksquashfs failed'* ]] && [ ! -e "${fail_out}" ]; then
   ok "mksquashfs failure -> abort (non-zero) + partial output removed"
else
   if [ -e "${fail_out}" ]; then fail_out_exists=yes; else fail_out_exists=no; fi
   notok "mksquashfs failure: rc=${RUN_RC} fail_out_exists=${fail_out_exists} out='${RUN_OUT}'"
fi

## --- finding 4 (static): the overlay exit-0 swallow is gone ------------------
## Old code warned ('WARNING: mksquashfs failed') and exit 0'd in overlay mode;
## the install-critical fix removed it. Its absence FAILS on the pre-fix source,
## guarding against a re-introduced swallow on the root-only overlay branch.
if ! grep --quiet --fixed-strings -- 'WARNING: mksquashfs failed' "${subject}"; then
   ok "no non-fatal overlay warn: mksquashfs failure aborts in every mode"
else
   notok "overlay mksquashfs failure still warns and continues (exit 0 swallow)"
fi

printf '%s\n' ""
printf '%s\n' "===== augment-squashfs-pack: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
