#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Unit test for the SOURCE-ABLE form of reprovision-active-spools: sourcing the
## real script must define its functions WITHOUT auto-running (was_executed guard),
## and reprovision_active_spools must be directly callable with stubbed systemctl /
## per-uid-runtime-mount. (No strict-mode leak is guaranteed structurally by the
## source-able style gate -- strict lives only inside main(), never at column 0.)
## Complements postinst_spool_reprovision_test.sh, which drives the EXECUTED path.
## style-ok: no-has

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
[ -n "${TMP:-}" ] || TMP=/tmp

subject="${MSGCOLLECTOR_REPO:-}/usr/libexec/msgcollector/reprovision-active-spools"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: reprovision-active-spools not readable at ${subject}." >&2
  exit 1
fi

real_check_runtime="${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${real_check_runtime}" ]; then
  printf '%s\n' "FATAL: check_runtime.bsh not readable at ${real_check_runtime}." >&2
  exit 1
fi

workdir="$(mktemp -d -- "${TMP}/reprovision_sourced.XXXXXX")"
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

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

## Stub systemctl on PATH: emit one active user-runtime-dir@ session.
stub_bin="${workdir}/bin"
mkdir --parents -- "${stub_bin}"
cat > "${stub_bin}/systemctl" <<'STUB'
#!/bin/bash
for arg in "$@"; do
  case "${arg}" in
    user-runtime-dir@*.service)
      printf '%s\n' \
        "user-runtime-dir@1000.service loaded active exited User Runtime Directory /run/user/1000"
      exit 0
      ;;
  esac
done
exit 0
STUB
chmod +x -- "${stub_bin}/systemctl"

systemd_marker="${workdir}/systemd-system"
mkdir --parents -- "${systemd_marker}"

export HELPER_SCRIPTS_PATH="${helper_tree}"
export PATH="${stub_bin}:${PATH}"
export SYSTEMD_SYSTEM_DIR="${systemd_marker}"

fail=0

## (1) Sourcing defines the functions and does NOT auto-run (was_executed guard):
## even with an active session stubbed, no mount is recorded on the source alone.
src_out="${workdir}/src.out"
# shellcheck disable=SC1090  # dynamic path to the real subject under test
source "${subject}" > "${src_out}" 2>&1
if [ -s "${src_out}" ]; then
  printf '%s\n' "FAIL: sourcing produced output (auto-run on source?): $(cat -- "${src_out}")" >&2
  fail=1
fi
if [ "$(type -t reprovision_active_spools)" != "function" ] \
  || [ "$(type -t main)" != "function" ]; then
  printf '%s\n' "FAIL: sourcing did not define reprovision_active_spools / main." >&2
  fail=1
fi
if [ -s "${record}" ]; then
  printf '%s\n' "FAIL: sourcing auto-ran the mount (record non-empty): $(cat -- "${record}")" >&2
  fail=1
fi

## (2) The sourced function is directly callable and provisions the active uid.
reprovision_active_spools
expected="--mount --path /run/msgcollector --uid 1000"
actual="$(cat -- "${record}")"
if [ "${actual}" != "${expected}" ]; then
  printf '%s\n' "FAIL: reprovision_active_spools call -> expected '${expected}', got '${actual}'." >&2
  fail=1
fi

## (3) Early return when no systemd is running: the record must not grow (nothing
## enumerated or mounted). Compare against the post-(2) state, no truncation.
before="$(cat -- "${record}")"
SYSTEMD_SYSTEM_DIR="${workdir}/absent" reprovision_active_spools
after="$(cat -- "${record}")"
if [ "${after}" != "${before}" ]; then
  printf '%s\n' "FAIL: reprovision_active_spools mounted with no systemd present: ${after}" >&2
  fail=1
fi

if [ "${fail}" -ne 0 ]; then
  exit 1
fi

printf '%s\n' "OK: reprovision-active-spools is source-able (no auto-run) and reprovision_active_spools provisions active sessions when called, skips when no systemd."
