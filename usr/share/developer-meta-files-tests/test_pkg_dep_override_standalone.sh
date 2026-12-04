#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent, matching the developer-meta-files-tests siblings

## Canary: dm-packaging-helper-script resolves its source-time helper-scripts +
## genmkfile dependencies via the HELPER_SCRIPTS_PATH / GENMKFILE_PATH overrides,
## so a STANDALONE consumer-CI checkout (no derivative-maker superproject, the
## siblings as separate checkouts) can source it. This is what makes every
## source-based developer-meta-files test RUN in consumer CI instead of aborting at
## the top-level 'source .../helper-scripts/...'.
##
##   1. OVERRIDES HONORED: with the superproject layout ABSENT and
##      HELPER_SCRIPTS_PATH + GENMKFILE_PATH pointed at real checkouts, sourcing the
##      subject succeeds and defines its functions (was_executed, git_remote_is_noop).
##      A pre-fix subject ignores the overrides, resolves to the absent superproject
##      path, and aborts -> this assertion FAILS loud (canary-verified against the
##      old code).
##   2. OVERRIDE IS LOAD-BEARING (harness integrity): the SAME standalone tree with
##      the overrides unset FAILS to source -- proving the superproject really is
##      absent there, so assertion 1 cannot pass trivially.
##
## Drives the REAL subject via a SYMLINK into a throwaway tree (never a copy --
## dist-ai rule). The was_executed guard means sourcing defines functions without
## running main(); no root, no network, no build, no push.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

pass_count=0
pass() {
   pass_count=$(( pass_count + 1 ))
   printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
   test_failures=$(( test_failures + 1 ))
   printf '%s\n' "FAIL: $*" >&2
}

## Resolve the real CHECKOUT subject (path only -- this canary does NOT source it in
## place; it relocates it into a superproject-free tree first).
dm_checkout="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}"
rel='usr/bin/dm-packaging-helper-script'
subject=""
for candidate in \
   "${DM_PACKAGING_HELPER_SCRIPT:-}" \
   "${DEVELOPER_META_FILES_DIR:+${DEVELOPER_META_FILES_DIR}/${rel}}" \
   "${dm_checkout}/packages/kicksecure/developer-meta-files/${rel}"; do
   [ -n "${candidate}" ] || continue
   [ -r "${candidate}" ] || continue
   subject="${candidate}"
   break
done
if [ -z "${subject}" ]; then
   printf '%s\n' "FATAL: dm-packaging-helper-script CHECKOUT not found -- set DEVELOPER_META_FILES_DIR (or DM_PACKAGING_HELPER_SCRIPT)." >&2
   exit 1
fi
## Absolutize: a relative candidate (e.g. a relative DEVELOPER_META_FILES_DIR) is
## readable from the cwd, but stored as a relative SYMLINK target below it would
## resolve against the symlink's own dir (${work}/usr/bin) and point elsewhere.
subject="$(readlink --canonicalize -- "${subject}")"

## Real helper-scripts + genmkfile roots: the wired overrides (standalone CI), else
## the superproject layout derived from the subject (local full-checkout run).
subject_dir="$(cd -- "$(dirname -- "${subject}")" && pwd)"
dm_src="$(cd -- "${subject_dir}/../../../../.." 2>/dev/null && pwd)" || dm_src=''
real_hs="${HELPER_SCRIPTS_PATH:-${dm_src}/packages/kicksecure/helper-scripts}"
real_gm="${GENMKFILE_PATH:-${dm_src}/packages/kicksecure/genmkfile}"
if [ ! -r "${real_hs}/usr/libexec/helper-scripts/has.bsh" ]; then
   printf '%s\n' "FATAL: helper-scripts checkout absent ('${real_hs}/usr/libexec/helper-scripts/has.bsh'); set HELPER_SCRIPTS_PATH or run inside a full derivative-maker tree." >&2
   exit 1
fi
if [ ! -r "${real_gm}/usr/share/genmkfile/make-helper-one.bsh" ]; then
   printf '%s\n' "FATAL: genmkfile checkout absent ('${real_gm}/usr/share/genmkfile/make-helper-one.bsh'); set GENMKFILE_PATH or run inside a full derivative-maker tree." >&2
   exit 1
fi
## The subject also sources spdx-reuse.bsh from ${MYDIR}/../libexec (keyed off its
## own location, not an override), so the relocated tree must carry it too.
spdx_real="${subject_dir}/../libexec/developer-meta-files/spdx-reuse.bsh"
if [ ! -r "${spdx_real}" ]; then
   printf '%s\n' "FATAL: spdx-reuse.bsh absent beside the subject ('${spdx_real}')." >&2
   exit 1
fi
spdx_real="$(cd -- "$(dirname -- "${spdx_real}")" && pwd)/spdx-reuse.bsh"

## Throwaway standalone tree: a REAL usr/bin + usr/libexec holding SYMLINKS to the
## real subject and its spdx sibling. No packages/kicksecure/ anywhere, so the
## subject's own 'five levels up' derivation lands on a superproject-free ancestor.
work=""
cleanup() {
   [ -z "${work}" ] || safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT
work="$(mktemp --directory)"
mkdir --parents -- "${work}/usr/bin" "${work}/usr/libexec/developer-meta-files"
ln --symbolic -- "${subject}" "${work}/usr/bin/dm-packaging-helper-script"
ln --symbolic -- "${spdx_real}" "${work}/usr/libexec/developer-meta-files/spdx-reuse.bsh"
standalone_subject="${work}/usr/bin/dm-packaging-helper-script"

## Source the relocated subject in a subshell with the given dep bases. An empty
## base is treated as unset by the subject's ${VAR:-default}, so it falls back to
## the (absent) superproject layout. Scrub the subject-locating vars so resolution
## is purely the symlink's own location. Returns the subshell's exit status.
##
## Each step is an EXPLICIT '|| exit 1' rather than relying on 'set -o errexit': a
## subshell invoked in an 'if' condition / '||' list (as below) runs with errexit
## SUPPRESSED, so a 'set -o errexit' here would be a no-op and a failed source would
## not abort. An explicit exit is honored regardless.
probe_source() {
   (
      export HELPER_SCRIPTS_PATH="$1"
      export GENMKFILE_PATH="$2"
      unset DEVELOPER_META_FILES_DIR DM_PACKAGING_HELPER_SCRIPT DERIVATIVE_MAKER_DIR
      # shellcheck disable=SC1090  # relocated subject path resolved at runtime
      source "${standalone_subject}" || exit 1
      declare -F was_executed >/dev/null || exit 1
      declare -F git_remote_is_noop >/dev/null || exit 1
   ) >/dev/null 2>&1
}

## 1. Overrides honored: superproject absent, bases pointed at real checkouts.
if probe_source "${real_hs}" "${real_gm}"; then
   pass "subject sources via HELPER_SCRIPTS_PATH + GENMKFILE_PATH with the superproject absent"
else
   fail "subject did NOT source via the overrides -- it ignores HELPER_SCRIPTS_PATH/GENMKFILE_PATH and resolves to the absent superproject layout (the pre-fix defect)"
fi

## 2. Override is load-bearing: same tree, bases unset -> must FAIL (proves the
##    superproject genuinely is absent, so assertion 1 is not a trivial pass).
rc=0
probe_source "" "" || rc=$?
if [ "${rc}" -ne 0 ]; then
   pass "subject FAILS to source with the overrides unset (superproject genuinely absent in the standalone tree)"
else
   fail "subject sourced even with the overrides unset -- the standalone tree is not superproject-free, so assertion 1 proves nothing"
fi

printf '%s\n' "${pass_count} pass, ${test_failures} fail, 0 skip"
[ "${test_failures}" -eq 0 ]
