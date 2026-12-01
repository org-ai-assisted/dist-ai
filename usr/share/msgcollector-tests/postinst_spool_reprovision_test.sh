#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: msgcollector's postinst re-provisions the per-uid /run/msgcollector
## spool for sessions active across an upgrade (dpkg does not restart
## user-runtime-dir@, so its ExecStartPost mount would not fire for logged-in
## users). The reprovision-active-spools helper must enumerate every ACTIVE
## user-runtime-dir@ instance and call
##   per-uid-runtime-mount --mount --path /run/msgcollector --uid <uid>
## for each, extracting the uid from the instance name. A regression (wrong awk
## field, dropped per-session loop, bad instance strip) leaves active sessions
## without a spool, silently.
##
## Drives the REAL helper with two sanctioned isolation stubs: systemctl (queries
## live session state) and per-uid-runtime-mount (performs a ROOT mount). The
## per-uid-runtime-mount stub records its argv so the exact calls can be asserted.
## Self-contained; no root, no network.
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
if [ ! -x "${subject}" ]; then
  printf '%s\n' "FATAL: reprovision-active-spools not found or not executable at ${subject}." >&2
  exit 1
fi

workdir="$(mktemp -d -- "${TMP}/reprovision_spool.XXXXXX")"
cleanup() {
  safe-rm --recursive --force -- "${workdir}"
}
trap cleanup EXIT

## Stub systemctl: emulate 'list-units --plain --no-legend ... user-runtime-dir@*.service'
## (field 1 = unit). Emit two active sessions. Any other systemctl call prints nothing.
stub_bin="${workdir}/bin"
mkdir --parents -- "${stub_bin}"
cat > "${stub_bin}/systemctl" <<'STUB'
#!/bin/bash
for arg in "$@"; do
  case "${arg}" in
    user-runtime-dir@*.service)
      printf '%s\n' \
        "user-runtime-dir@1000.service loaded active exited User Runtime Directory /run/user/1000" \
        "user-runtime-dir@1234.service loaded active exited User Runtime Directory /run/user/1234"
      exit 0
      ;;
  esac
done
exit 0
STUB
chmod +x -- "${stub_bin}/systemctl"

## Stub per-uid-runtime-mount under a fake HELPER_SCRIPTS_PATH tree: record argv.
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

## reprovision-active-spools sources check_runtime.bsh (for was_executed) via
## HELPER_SCRIPTS_PATH. The fake tree overrides HELPER_SCRIPTS_PATH to stub
## per-uid-runtime-mount, so the REAL check_runtime.bsh must resolve there too --
## symlink the real lib in (a symlink, not a drifting copy).
real_check_runtime="${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${real_check_runtime}" ]; then
  printf '%s\n' "FATAL: check_runtime.bsh not readable at ${real_check_runtime}." >&2
  exit 1
fi
ln --symbolic -- "${real_check_runtime}" "${puh_dir}/check_runtime.bsh"

## Fake the systemd-running marker so the helper's active-session path runs even
## in a systemd-less CI container (systemctl itself is already stubbed above).
systemd_marker="${workdir}/systemd-system"
mkdir --parents -- "${systemd_marker}"

PATH="${stub_bin}:${PATH}" HELPER_SCRIPTS_PATH="${helper_tree}" \
  SYSTEMD_SYSTEM_DIR="${systemd_marker}" "${subject}"

## Assert: exactly one --mount call per active uid, correct path and uid.
expected="$(printf '%s\n' \
  "--mount --path /run/msgcollector --uid 1000" \
  "--mount --path /run/msgcollector --uid 1234")"
actual="$(cat -- "${record}")"

if [ "${actual}" != "${expected}" ]; then
  printf '%s\n' "FAIL: reprovision-active-spools did not call per-uid-runtime-mount as expected." >&2
  printf '%s\n' "expected:" >&2
  printf '%s\n' "${expected}" >&2
  printf '%s\n' "actual:" >&2
  printf '%s\n' "${actual}" >&2
  exit 1
fi

printf '%s\n' "OK: reprovision-active-spools provisions /run/msgcollector for each active user-runtime-dir@ session."
