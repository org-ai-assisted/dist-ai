#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003

## check-module-origin.py is the fail-CLOSED import-origin verifier the GUI test
## runners trust to prove the module resolves from the checkout, not the installed
## copy. It MUST reject misuse instead of passing vacuously:
##   - no module args -> the per-module loop ran 0 times and rc stayed 0, so the
##     gate passed having verified NOTHING (the silent fail-open this test canaries;
##     RED on the old code that exited 0);
##   - a non-absolute / empty root -> binds the check to CWD instead of the checkout.
## Also pins the still-correct behaviour: a module under the checkout passes (0), a
## built-in (no file location) fails (nonzero). Drives the REAL checker.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
checker="${script_dir}/../dist-ai-tests-common/check-module-origin.py"
if [ ! -x "${checker}" ]; then
   checker='/usr/share/dist-ai-tests-common/check-module-origin.py'
fi
if [ ! -x "${checker}" ]; then
   printf '%s\n' "FATAL: check-module-origin.py not found (checkout or installed)" >&2
   exit 1
fi

## A throwaway checkout holding one resolvable module under the canonical layout.
root="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${root}"
}
trap cleanup EXIT
pkg_dir="${root}/usr/lib/python3/dist-packages/originprobe"
mkdir --parents -- "${pkg_dir}"
touch -- "${pkg_dir}/__init__.py"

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

## Run the real checker under the SAME path hygiene the runners export, printing
## only its exit code. PYTHONPATH points at the fixture checkout.
probe_rc() {
   local rc=0
   PYTHONPATH="${root}/usr/lib/python3/dist-packages" \
   PYTHONSAFEPATH=1 \
   PYTHONNOUSERSITE=1 \
      "${checker}" "$@" >/dev/null 2>&1 || rc=$?
   printf '%s' "${rc}"
}

zeroness() {
   if [ "$1" = '0' ]; then
      printf '%s' 'zero'
   else
      printf '%s' 'nonzero'
   fi
}

## Fail-open canary: a root but NO module -> must be rejected. Old code looped zero
## times and exited 0 (false pass); fail-closed exits nonzero.
check "empty module list -> nonzero (fail-open canary)" \
   "$(zeroness "$(probe_rc "${root}")")" 'nonzero'

## No args at all -> rejected, never a crash-masked pass.
check "no args -> nonzero" "$(zeroness "$(probe_rc)")" 'nonzero'

## Non-absolute root -> rejected (would otherwise resolve against CWD).
check "relative root -> nonzero" \
   "$(zeroness "$(probe_rc 'relative/root' originprobe)")" 'nonzero'
check "empty root -> nonzero" \
   "$(zeroness "$(probe_rc '' originprobe)")" 'nonzero'

## Still-correct behaviour: a module under the checkout passes.
check "module under checkout -> 0" "$(probe_rc "${root}" originprobe)" '0'

## A built-in module has no file location -> fail closed.
check "built-in module -> nonzero" \
   "$(zeroness "$(probe_rc "${root}" sys)")" 'nonzero'

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
