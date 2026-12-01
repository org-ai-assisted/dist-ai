#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Unit test for the SOURCE-ABLE form of deprovision-active-spools: sourcing the
## real script must define its functions WITHOUT auto-running (was_executed guard),
## and deprovision_active_spools must be directly callable with a stubbed findmnt /
## per-uid-runtime-mount. It enumerates actual MOUNTS (findmnt) under the spool base
## and tears each down -- the removal-time inverse of the reprovision helper. Drives
## the base at a temp tree via MSGCOLLECTOR_RUN_DIR_BASE so the helper's rmdir never
## touches the host's /run/msgcollector. Mirror of reprovision_active_spools_sourced_test.sh.
## style-ok: no-has

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
[ -n "${TMP:-}" ] || TMP=/tmp

subject="${MSGCOLLECTOR_REPO:-}/usr/libexec/msgcollector/deprovision-active-spools"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: deprovision-active-spools not readable at ${subject}." >&2
  exit 1
fi

real_check_runtime="${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${real_check_runtime}" ]; then
  printf '%s\n' "FATAL: check_runtime.bsh not readable at ${real_check_runtime}." >&2
  exit 1
fi

workdir="$(mktemp -d -- "${TMP}/deprovision_sourced.XXXXXX")"
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

## Temp spool base the helper operates on (never the host's /run/msgcollector).
spool_base="${workdir}/run/msgcollector"
mkdir --parents -- "${spool_base}"

## Fake HELPER_SCRIPTS_PATH tree: a stub per-uid-runtime-mount recording its argv,
## plus a symlink to the REAL check_runtime.bsh so the source resolves.
record="${workdir}/puh.calls"
touch -- "${record}"
helper_tree="${workdir}/helpers"
puh_dir="${helper_tree}/usr/libexec/helper-scripts"
mkdir --parents -- "${puh_dir}"
cat > "${puh_dir}/per-uid-runtime-mount" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${record}"
exit 0
STUB
chmod +x -- "${puh_dir}/per-uid-runtime-mount"
ln --symbolic -- "${real_check_runtime}" "${puh_dir}/check_runtime.bsh"

## Stub findmnt on PATH: emit two per-uid spool mounts plus entries the base-prefix
## filter must EXCLUDE -- an unrelated mount and a '<base>X' look-alike.
stub_bin="${workdir}/bin"
mkdir --parents -- "${stub_bin}"
write_findmnt_stub() {
  cat > "${stub_bin}/findmnt" <<STUB
#!/bin/bash
printf '%s\n' \\
$1
exit 0
STUB
  chmod +x -- "${stub_bin}/findmnt"
}
write_findmnt_stub "\
  \"${spool_base}/1000\" \\
  \"${spool_base}/1234\" \\
  \"/run/user/1000\" \\
  \"${spool_base}X/9999\""

export HELPER_SCRIPTS_PATH="${helper_tree}"
export PATH="${stub_bin}:${PATH}"
export MSGCOLLECTOR_RUN_DIR_BASE="${spool_base}"

fail=0

## (1) Sourcing defines the functions and does NOT auto-run.
src_out="${workdir}/src.out"
# shellcheck disable=SC1090  # dynamic path to the real subject under test
source "${subject}" > "${src_out}" 2>&1
if [ -s "${src_out}" ]; then
  printf '%s\n' "FAIL: sourcing produced output (auto-run on source?): $(cat -- "${src_out}")" >&2
  fail=1
fi
if [ "$(type -t deprovision_active_spools)" != "function" ] \
  || [ "$(type -t main)" != "function" ]; then
  printf '%s\n' "FAIL: sourcing did not define deprovision_active_spools / main." >&2
  fail=1
fi
if [ -s "${record}" ]; then
  printf '%s\n' "FAIL: sourcing auto-ran the umount (record non-empty): $(cat -- "${record}")" >&2
  fail=1
fi

## (2) The sourced function tears down each per-uid spool mount under the base,
## excluding /run/user and the '<base>X' look-alike.
deprovision_active_spools
expected="$(printf '%s\n' \
  "--umount --path ${spool_base} --uid 1000" \
  "--umount --path ${spool_base} --uid 1234")"
actual="$(cat -- "${record}")"
if [ "${actual}" != "${expected}" ]; then
  printf '%s\n' "FAIL: deprovision_active_spools call -> expected '${expected}', got '${actual}'." >&2
  fail=1
fi

## (3) No spool mounts present: the record must not grow (nothing enumerated).
## Re-create the base (step 2's rmdir removed it) and point findmnt elsewhere.
mkdir --parents -- "${spool_base}"
write_findmnt_stub "  \"/run/user/1000\""
before="$(cat -- "${record}")"
deprovision_active_spools
after="$(cat -- "${record}")"
if [ "${after}" != "${before}" ]; then
  printf '%s\n' "FAIL: deprovision_active_spools umounted with no spool mounts present: ${after}" >&2
  fail=1
fi

if [ "${fail}" -ne 0 ]; then
  exit 1
fi

printf '%s\n' "OK: deprovision-active-spools is source-able (no auto-run) and deprovision_active_spools tears down each per-uid spool mount, skips when none present."
