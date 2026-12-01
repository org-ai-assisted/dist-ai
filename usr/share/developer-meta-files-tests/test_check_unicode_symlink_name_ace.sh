#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test: find_symlinks must NOT execute a command embedded in a symlink
## NAME. dm-check-unicode is a CI/PR lint over untrusted contributed source, so a
## symlink named e.g. 'x[$(cmd)]' must stay inert.
##
## The dedup test uses ${seen_symlink[key]+_} (associative string key). The naive
## [ -v "seen_symlink[key]" ] form arithmetic-evaluates the subscript EVEN for an
## associative array, so the crafted name runs cmd -- arbitrary command execution
## on the build/CI host, before any scan reports. This pins the safe form.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
  dm_checkout="${HOME}/derivative-maker"
fi
## Standalone dmf component checkout wins (DEVELOPER_META_FILES_DIR); else the
## derivative-maker submodule path.
dmf_dir="${DEVELOPER_META_FILES_DIR:-${dm_checkout}/packages/kicksecure/developer-meta-files}"
script="${dmf_dir}/usr/bin/dm-check-unicode"
if [ ! -r "${script}" ]; then
  printf '%s\n' "FATAL: dm-check-unicode not found at '${script}' (set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR)." >&2
  exit 1
fi

if [ -z "${HELPER_SCRIPTS_PATH:-}" ]; then
  HELPER_SCRIPTS_PATH="$(cd -- "${dmf_dir}/.." && pwd)/helper-scripts"
fi
export HELPER_SCRIPTS_PATH
check_runtime="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${check_runtime}" ]; then
  printf '%s\n' "FATAL: check_runtime.bsh not readable at '${check_runtime}' (set HELPER_SCRIPTS_PATH)." >&2
  exit 1
fi

pass() {
  printf '%s\n' "PASS: $*"
}
test_failures=0
fail() {
  printf '%s\n' "FAIL: $*" >&2
  test_failures=$((test_failures + 1))
}

## Source the REAL gate (was_executed guard keeps the scan from running).
# shellcheck disable=SC1090  # subject path resolved at runtime from DEVELOPER_META_FILES_DIR
source "${script}"

if [ "$(type -t find_symlinks)" = 'function' ]; then
  pass "find_symlinks() sourced from dm-check-unicode"
else
  fail "find_symlinks() not defined after sourcing"
fi

work="$(mktemp --directory)"
cleanup_handler() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup_handler EXIT

## A symlink whose NAME carries a command substitution. The literal '$(...)' must
## reach the filesystem name unexpanded, so build it with single-quoted segments.
## Payload is a BARE relative name -- a filename cannot contain '/', and the
## injected 'touch' runs with find_symlinks' cwd (the work dir) as $PWD.
marker_name='ACE_MARKER'
## The literal '$(...)' is the attack payload and must reach the filesystem name
## UNEXPANDED; the single-quoted segments are deliberate.
# shellcheck disable=SC2016
linkname='evil[$(touch '"${marker_name}"')]'
ln --symbolic -- target "${work}/${linkname}"

## find_symlinks finds the untracked symlink, dedups it (the guarded line), then
## reports it as NOT whitelisted and exit 1. The exit is expected; the marker is
## what matters. A subshell contains the exit; git_symlink_paths / symlink_whitelist
## are the sourced empty globals.
( cd -- "${work}" && find_symlinks ) >/dev/null 2>&1 || true

if [ -e "${work}/${marker_name}" ]; then
  fail "find_symlinks executed a command from a crafted symlink name -- arithmetic-eval ACE (use \${arr[key]+_}, not [ -v ])"
else
  pass "a crafted symlink name does not execute (seen_symlink subscript is a string key, not arithmetic)"
fi

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: dm-check-unicode symlink-name command-injection guard."
