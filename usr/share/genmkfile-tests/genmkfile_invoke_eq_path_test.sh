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

## An exported-but-EMPTY TMP must not resolve to '/' (mktemp would land under /).
[ -n "${TMP:-}" ] || TMP=/tmp

## Shared genmkfile binary discovery + checkout capability gate + genmkfile_invoke.
_common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -r "${_common_dir}/genmkfile-locate.bash" ] || _common_dir="/usr/share/dist-ai-tests-common"
# shellcheck source=../dist-ai-tests-common/genmkfile-locate.bash
source "${_common_dir}/genmkfile-locate.bash"
genmkfile_require_bin
# shellcheck disable=SC2154  ## set by genmkfile_require_bin in the sourced helper
real_bin="${genmkfile_bin_path}"
printf '%s\n' "INFO: genmkfile under test: ${real_bin}"

## genmkfile finds its library by walking two dirs up from the binary's OWN location
## (BASH_SOURCE, symlink NOT dereferenced) and probing ./usr/share/genmkfile etc. The
## fixture binary below is a symlink in a temp tree, so that auto-detect would miss the
## selected checkout and fall back to whatever /usr/share/genmkfile happens to be
## installed (or fail on a host without it). Pin GENMKFILE_PATH to the SELECTED binary's
## own share dir -- the same '<bin>/../../share/genmkfile' the locate helper derives --
## so the fixture runs the checkout under test on any host, no install dependency.
genmkfile_share="$(dirname -- "$(dirname -- "${real_bin}")")/share/genmkfile"
if [ ! -r "${genmkfile_share}/make-helper.bsh" ]; then
   printf '%s\n' "FATAL: cannot locate the share dir of '${real_bin}' at '${genmkfile_share}'." >&2
   exit 1
fi

work_dir="$(mktemp --directory -- "${TMP}/genmkfile-invoke-eq.XXXXXX")"
## Absolute, so a relative TMP cannot leave work_dir (hence eq_bin) relative -- the
## positive checks 'cd' into work_dir before exec'ing eq_bin.
work_dir="$(readlink --canonicalize -- "${work_dir}")"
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
   fail "canary: naive env form did NOT misparse as expected (rc=${canary_rc}); fixture no longer reproduces the bug, positive checks would be vacuous: $(tail -2 <<< "${canary_out}")"
fi

## --- A2. POSITIVE: genmkfile_invoke runs the REAL genmkfile under the '='-path ---
## Point the binary the helper reads at the '='-bearing path, then invoke via the helper.
## GENMKFILE_PATH pins the SELECTED checkout's library (the fixture symlink defeats
## genmkfile's own auto-detect). 'Show this help.' is emitted only by genmkfile's own
## help target -- coreutils 'install' (or a mis-run 'help' command) never prints it.
genmkfile_bin_path="${eq_bin}"

## No caller env assignments beyond the pinned GENMKFILE_PATH (exercises a single-item
## assignment list, and that the global-read path works under a '='-binary).
noenv_rc=0
noenv_out="$( cd -- "${work_dir}" && genmkfile_invoke GENMKFILE_PATH="${genmkfile_share}" -- help 2>&1 )" || noenv_rc=$?
if [ "${noenv_rc}" -eq 0 ] && grep --quiet --fixed-strings 'Show this help.' <<< "${noenv_out}"; then
   pass "genmkfile_invoke runs the real genmkfile under a '='-path"
else
   fail "genmkfile_invoke did not run genmkfile under a '='-path (rc=${noenv_rc}): $(tail -2 <<< "${noenv_out}")"
fi

## With an extra caller env assignment (exercises a multi-item assignment list).
env_rc=0
env_out="$( cd -- "${work_dir}" && genmkfile_invoke GENMKFILE_PATH="${genmkfile_share}" FOO=bar -- help 2>&1 )" || env_rc=$?
if [ "${env_rc}" -eq 0 ] && grep --quiet --fixed-strings 'Show this help.' <<< "${env_out}"; then
   pass "genmkfile_invoke runs the real genmkfile under a '='-path with extra env assignments"
else
   fail "genmkfile_invoke (with extra env) did not run genmkfile under a '='-path (rc=${env_rc}): $(tail -2 <<< "${env_out}")"
fi

## --- A3. mis-use is rejected loud, not silently run as the wrong program ------
## A pre-'--' token that is not a NAME=VALUE assignment must FATAL, not become env's
## command (the exact silent-wrong-program class the helper exists to prevent).
misuse_rc=0
misuse_out="$( cd -- "${work_dir}" && genmkfile_invoke GENMKFILE_PATH="${genmkfile_share}" notanassignment -- help 2>&1 )" || misuse_rc=$?
if [ "${misuse_rc}" -ne 0 ] && grep --quiet --fixed-strings 'not a NAME=VALUE assignment' <<< "${misuse_out}"; then
   pass "genmkfile_invoke rejects a non-assignment pre-'--' token loudly (rc=${misuse_rc})"
else
   fail "genmkfile_invoke did not reject a bogus pre-'--' token (rc=${misuse_rc}): $(tail -2 <<< "${misuse_out}")"
fi

## --- B. SOURCE guard: no sibling suite reintroduces the misparse-prone shape ---
## Flags any line in a sibling *_test.sh where 'env ...' references the genmkfile bin
## variable (braced or unbraced) -- the only reason to put that variable on an 'env'
## line is the launcher form that misparses. Use genmkfile_invoke instead (or, when
## wrapping with e.g. 'timeout', keep the bin OUT of env's command slot). Scope (honest):
## a single-line match, excluding '#' comments; this suite is skipped by CANONICAL path
## (it holds the canary's deliberate naive form and this very pattern text). grep -H
## carries the filename (no sed over an untrusted path, no silent empty-on-error pass).
tests_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
self_real="$(readlink --canonicalize -- "${BASH_SOURCE[0]}")"
forbidden=""
guard_error=0
for f in "${tests_dir}"/*_test.sh; do
   [ "$(readlink --canonicalize -- "${f}")" = "${self_real}" ] && continue
   ## grep -nE (no -H): 'lineno:content'. Capture its exit EXPLICITLY (no '|| true',
   ## which would hide exit 2 = an unreadable/dangling sibling and fail OPEN). 0=match,
   ## 1=no match, >=2=read error -> flag it, never a silent pass.
   raw=""
   grc=0
   raw="$(grep -nE '(^|[^[:alnum:]_])env[[:space:]].*\$\{?genmkfile_bin(_path)?([^[:alnum:]_]|$)' "${f}")" || grc=$?
   if [ "${grc}" -ge 2 ]; then
      fail "source guard: cannot read sibling '${f}' (grep exit ${grc})"
      guard_error=1
      continue
   fi
   [ -n "${raw}" ] || continue
   ## Drop '#' comments on the 'lineno:content' form BEFORE prefixing the filename, so
   ## a ':' in the checkout path cannot break the comment anchor. Second grep reads a
   ## string (no file I/O, so no exit-2 class); 1 = all lines filtered, which is fine.
   while IFS= read -r line; do
      [ -n "${line}" ] && forbidden+="${f}:${line}"$'\n'
   done < <(grep -vE '^[0-9]+:[[:space:]]*#' <<< "${raw}" || true)
done
if [ -n "${forbidden}" ]; then
   fail "a sibling suite reintroduced the misparse-prone 'env ... \"\${genmkfile_bin}\"' shape -- use genmkfile_invoke:"
   printf '%s\n' "${forbidden}" >&2
elif [ "${guard_error}" -eq 0 ]; then
   pass "no sibling suite hand-rolls 'env ... \"\${genmkfile_bin}\"' (the misparse-prone shape)"
fi

printf '%s\n' "" "${checks} check(s), ${failures} failure(s)"
if [ "${failures}" -ne 0 ]; then
   exit 1
fi
printf '%s\n' 'OK: genmkfile_invoke is '\''='\''-path-safe and nothing bypasses it'
exit 0
