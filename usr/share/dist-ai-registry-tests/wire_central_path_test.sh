#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the dist-ai-registry-tests siblings.

## dist-ai-tests-all's wire() must put an in-tree helper-scripts checkout's tool dirs
## FIRST on the subject PATH whenever it wires HELPER_SCRIPTS_PATH but the suite set no
## PATH of its own -- so a bare-name helper (sanitize-string, an usr/sbin tool, ...)
## resolves to the checkout, not the installed copy, and a test can override one tool by
## prepending its own dir. A suite that DOES set an explicit PATH (its own hand-tuned bin
## ordering) must keep it untouched. This pins both: the central prepend (bin AND sbin)
## for a gap suite, and the no-clobber guard for an explicit-PATH suite. Extracts the REAL
## pkg_dir()/wire() from the shipped orchestrator (not source-able; same approach as
## wire_absent_auxiliary_checkout_test.sh).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
orch="${test_dir}/../../bin/dist-ai-tests-all"
if [ ! -r "${orch}" ]; then
   orch='/usr/bin/dist-ai-tests-all'
fi
if [ ! -r "${orch}" ]; then
   printf '%s\n' 'FATAL: wire_central_path_test: dist-ai-tests-all not found' >&2
   exit 1
fi

## Extract a function body -- from its header line to the first column-0 '}'.
extract_fn() {
   awk -v hdr="$1" '
      index($0, hdr) == 1 { f = 1 }
      f { print }
      f && /^\}$/ { exit }
   ' "${orch}"
}
pkg_dir_src="$(extract_fn 'pkg_dir() {')"
wire_src="$(extract_fn 'wire() {')"
if [ -z "${pkg_dir_src}" ] || [ -z "${wire_src}" ]; then
   printf '%s\n' 'FATAL: could not extract pkg_dir()/wire() from dist-ai-tests-all' >&2
   exit 1
fi
eval "${pkg_dir_src}"
eval "${wire_src}"

## Clear ambient overrides that would make the resolution non-deterministic: per-subject
## pkg_dir pins, and the secure-terminal/corpus repos the qube-ctl arm folds into its PATH.
for __ov in ${!DIST_AI_PKG_@}; do unset "${__ov}"; done
unset SECURE_TERMINAL_REPO TERMINAL_POC_CORPUS_REPO 2>/dev/null || true

## Resolution context wire()/pkg_dir() read via dynamic scope.
# shellcheck disable=SC2034
component=''
# shellcheck disable=SC2034
component_root=''
# shellcheck disable=SC2034
helper_scripts_root=''
# shellcheck disable=SC2034
genmkfile_root=''
mydir='/opt/dist-ai/usr/bin'
wire_env=()
# shellcheck disable=SC2034
wire_args=()

work="$(mktemp --directory)"
override_dir="$(mktemp --directory)"
## Preserve the test's real exit status across cleanup; safe-rm is a required dependency, so
## call it directly (no '|| true') -- an absent/failed one must be loud, not silently leave
## the temp trees while the result still reads green.
cleanup() {
   local rc=$?
   safe-rm --recursive --force -- "${work}" "${override_dir}"
   exit "${rc}"
}
trap cleanup EXIT

pass=0
fail=0
check() {
   local label got want
   label="$1"
   got="$2"
   want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')"
      fail=$((fail + 1))
   fi
}

## Return the EFFECTIVE PATH=... value of wire_env, or 'NONE'. env(1) applies
## duplicate NAME=VALUE args left-to-right, so the LAST PATH= wins -- return that
## one, not the first. A broken no-clobber guard appends a second PATH=; reading
## the first would hide it (the effective, central-injected PATH is the last).
wired_path() {
   local e found='NONE'
   for e in "${wire_env[@]}"; do
      if [[ "${e}" == PATH=* ]]; then
         found="${e#PATH=}"
      fi
   done
   printf '%s' "${found}"
}

# shellcheck disable=SC2034  # read by the eval'd wire()/pkg_dir() via dynamic scope.
repo_root="${work}"
hs_dir="${work}/packages/kicksecure/helper-scripts"
mkdir --parents -- "${hs_dir}/usr/bin" "${hs_dir}/usr/sbin" \
   "${work}/packages/kicksecure/developer-meta-files"

## A real executable in each tool dir, so 'command -v' under the wired PATH proves the
## checkout actually wins resolution (not just that the string is present).
printf '%s\n' '#!/bin/bash' 'printf "%s\n" checkout-bin' \
   > "${hs_dir}/usr/bin/sanitize-string"
printf '%s\n' '#!/bin/bash' 'printf "%s\n" checkout-sbin' \
   > "${hs_dir}/usr/sbin/anondate"
printf '%s\n' '#!/bin/bash' 'printf "%s\n" override' \
   > "${override_dir}/sanitize-string"
chmod +x -- "${hs_dir}/usr/bin/sanitize-string" \
   "${hs_dir}/usr/sbin/anondate" "${override_dir}/sanitize-string"

## Case 1: a GAP suite (wires HELPER_SCRIPTS_PATH, sets no PATH of its own) gains a central
## PATH with the checkout's usr/bin AND usr/sbin first.
wire github-org-tools
gap_path="$(wired_path)"
case "${gap_path}" in
   "${hs_dir}/usr/bin:${hs_dir}/usr/sbin:"*)
      prefix_ok='yes'
      ;;
   *)
      prefix_ok='no'
      ;;
esac
check "gap suite: central prepends checkout usr/bin + usr/sbin first" "${prefix_ok}" 'yes'

## Case 2: a bare name resolves to the checkout's tool (usr/bin and usr/sbin both on PATH).
got_bin="$(env "${wire_env[@]}" bash -c 'command -v sanitize-string' || true)"
check "gap suite: bare sanitize-string resolves to checkout usr/bin" \
   "${got_bin}" "${hs_dir}/usr/bin/sanitize-string"
got_sbin="$(env "${wire_env[@]}" bash -c 'command -v anondate' || true)"
check "gap suite: bare usr/sbin tool resolves to checkout usr/sbin" \
   "${got_sbin}" "${hs_dir}/usr/sbin/anondate"

## Case 3: a test override (its own dir prepended ahead of the wired PATH) WINS.
got_override="$(env "${wire_env[@]}" PATH="${override_dir}:${gap_path}" \
   bash -c 'command -v sanitize-string' || true)"
check "override dir prepended to PATH wins over the checkout" \
   "${got_override}" "${override_dir}/sanitize-string"

## The qubes-whonix subjects call stcat by its bare name.
wire qubes-whonix
qubes_whonix_tool="$(env "${wire_env[@]}" bash -c 'command -v sanitize-string' || true)"
check "qubes-whonix: a bare helper resolves to the checkout" \
   "${qubes_whonix_tool}" "${hs_dir}/usr/bin/sanitize-string"

## Case 4: an explicit-PATH suite keeps its hand-tuned ordering -- central must NOT inject.
wire private-ai-config
guard_path="$(wired_path)"
case "${guard_path}" in
   "${mydir}:"*)
      mydir_first='yes'
      ;;
   *)
      mydir_first='no'
      ;;
esac
check "explicit-PATH suite: hand-tuned ordering kept (mydir first)" "${mydir_first}" 'yes'
case "${guard_path}" in
   *"${hs_dir}/usr/sbin"*)
      injected='yes'
      ;;
   *)
      injected='no'
      ;;
esac
check "explicit-PATH suite: central did not inject checkout usr/sbin" "${injected}" 'no'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
