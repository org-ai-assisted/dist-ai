#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## genmkfile_invoke is the ONE '='-path-safe way the genmkfile-tests suite execs the
## genmkfile binary with env + argv. This guards BOTH halves of that contract:
##
##   A. FUNCTIONAL: under a genmkfile binary path that contains '=', genmkfile_invoke
##      still runs the REAL genmkfile -- with and without env assignments. A CANARY
##      first proves the fixture path genuinely triggers the misparse (the naive
##      'env NAME=VALUE "${bin}"' form silently runs coreutils 'install' instead), so
##      a future env change that stopped misparsing could not leave the guard vacuous.
##   B. SOURCE: no sibling suite hand-rolls 'env ... "${genmkfile_bin...}"' again --
##      the exact shape that misparses. The safe path is the DEFAULT; reintroducing
##      the trap fails the gate here, not silently at some green-but-wrong run.
##
## WHY the misparse: GNU env treats ANY operand containing '=' as an assignment and
## does NOT validate the name, so even an absolute '='-bearing binary path is swallowed
## as one; env then runs the NEXT operand (a target like 'install') as the command ->
## coreutils 'install', the wrong program. genmkfile_invoke passes the binary as an
## argument to an 'sh -c exec' trampoline (never env's command word), so env never
## inspects it. See genmkfile-locate.bash.
##
## Hermetic: a temp workdir + a symlink to the real binary; no root, nothing outside
## the workdir touched.
##
## Exit: 0 pass | 1 fail | 77 skip when genmkfile is not present.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v TMP ] || TMP=/tmp

## Shared genmkfile binary discovery + checkout capability gate + genmkfile_invoke.
_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
real_bin="${genmkfile_bin_path}"
printf '%s\n' "INFO: genmkfile under test: ${real_bin}"

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-invoke-eq.XXXXXX")"
checks=0
failures=0

# shellcheck disable=SC2317
cleanup_handler() {
   safe-rm --recursive --force -- "${work_dir}" || true
   return 0
}
trap cleanup_handler EXIT

pass() {
   checks=$(( checks + 1 ))
   printf '%s\n' "PASS  $1"
}
fail() {
   checks=$(( checks + 1 ))
   failures=$(( failures + 1 ))
   printf '%s\n' "FAIL  $1" >&2
}

## --- fixture: a '='-bearing path to the REAL binary --------------------------
## A real directory named with '=' (NOT a symlink -- readlink --canonicalize would
## strip a symlinked component), containing a symlink to the real binary. The kernel
## execs the real genmkfile; the '=' survives in the path STRING env/sh are handed,
## which is all the misparse needs. No copy of the binary (no drift).
eq_dir="${work_dir}/g=d"
mkdir --parents -- "${eq_dir}"
eq_bin="${eq_dir}/genmkfile"
ln --symbolic -- "${real_bin}" "${eq_bin}"

## --- A1. CANARY: the naive 'env' form DOES misparse this fixture -------------
## Proves the '=' path reproduces the bug, so the positive checks below are not vacuous.
## 'env FOO=bar "${eq_bin}" install': env eats "${eq_bin}" as an assignment and runs the
## next operand ('install') as the command -> coreutils 'install' with no operands.
canary_rc=0
canary_out="$( cd -- "${work_dir}" && env FOO=bar "${eq_bin}" install 2>&1 )" || canary_rc=$?
if [ "${canary_rc}" -ne 0 ] && grep --quiet --ignore-case 'missing file operand' <<< "${canary_out}"; then
   pass "canary: naive 'env NAME=VAL \"\${bin}\"' misparses a '='-path -> coreutils 'install' (rc=${canary_rc})"
else
   fail "canary: naive env form did NOT misparse as expected (rc=${canary_rc}); fixture no longer reproduces the bug, positive checks would be vacuous: $(printf '%s' "${canary_out}" | tail -2)"
fi

## --- A2. POSITIVE: genmkfile_invoke runs the REAL genmkfile under the '='-path ---
## Point the binary the helper reads at the '='-bearing path, then invoke via the helper.
## 'Show this help.' is emitted only by genmkfile's own help target -- coreutils 'install'
## (or a mis-run 'help' command) never prints it.
genmkfile_bin_path="${eq_bin}"

## No env assignments (exercises the empty-assignment path).
noenv_rc=0
noenv_out="$( cd -- "${work_dir}" && genmkfile_invoke -- help 2>&1 )" || noenv_rc=$?
if [ "${noenv_rc}" -eq 0 ] && grep --quiet --fixed-strings 'Show this help.' <<< "${noenv_out}"; then
   pass "genmkfile_invoke (no env) runs the real genmkfile under a '='-path"
else
   fail "genmkfile_invoke (no env) did not run genmkfile under a '='-path (rc=${noenv_rc}): $(printf '%s' "${noenv_out}" | tail -2)"
fi

## With an env assignment (exercises the assignment-passing path).
env_rc=0
env_out="$( cd -- "${work_dir}" && genmkfile_invoke FOO=bar -- help 2>&1 )" || env_rc=$?
if [ "${env_rc}" -eq 0 ] && grep --quiet --fixed-strings 'Show this help.' <<< "${env_out}"; then
   pass "genmkfile_invoke (with env assignment) runs the real genmkfile under a '='-path"
else
   fail "genmkfile_invoke (with env assignment) did not run genmkfile under a '='-path (rc=${env_rc}): $(printf '%s' "${env_out}" | tail -2)"
fi

## --- B. SOURCE guard: no sibling suite reintroduces the misparse-prone shape ---
## Flags any line in a sibling *_test.sh where 'env ...' references the genmkfile bin
## variable -- the only reason to put that variable on an 'env' line is the launcher
## form that misparses. Use genmkfile_invoke instead (or, when wrapping with e.g.
## 'timeout', keep the bin OUT of env's command slot). Scope (honest): a single-line
## match, excluding comments; this suite itself is skipped -- it holds the canary's
## deliberate naive form and this very pattern text.
tests_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
self_base="$(basename -- "${BASH_SOURCE[0]}")"
forbidden=""
for f in "${tests_dir}"/*_test.sh; do
   [ "$(basename -- "${f}")" = "${self_base}" ] && continue
   while IFS= read -r line; do
      forbidden+="${line}"$'\n'
   done < <(grep -nE '(^|[^[:alnum:]_])env[[:space:]].*\$\{genmkfile_bin(_path)?[:}]' "${f}" \
               | grep -vE '^[0-9]+:[[:space:]]*##' \
               | sed "s|^|${f}:|")
done
if [ -z "${forbidden}" ]; then
   pass "no sibling suite hand-rolls 'env ... \"\${genmkfile_bin}\"' (the misparse-prone shape)"
else
   fail "a sibling suite reintroduced the misparse-prone 'env ... \"\${genmkfile_bin}\"' shape -- use genmkfile_invoke:"
   printf '%s\n' "${forbidden}" >&2
fi

printf '%s\n' "" "${checks} check(s), ${failures} failure(s)"
if [ "${failures}" -ne 0 ]; then
   exit 1
fi
printf '%s\n' 'OK: genmkfile_invoke is '\''='\''-path-safe and nothing bypasses it'
exit 0
