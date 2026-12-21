#!/bin/bash
## Copyright (C) 2025 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for 'remount-secure --set-level' / '--print-config-level'.
##
## These subcommands back the System Maintenance Panel "Mount Security Options"
## dialog. --set-level COPIES the matching shipped per-level template drop-in
## (/usr/share/security-misc/remount-secure-levels/level-N.conf) into the managed
## drop-in (/etc/remount-secure.d/40_managed.conf); --print-config-level reads the
## configured level back so the GUI can preselect.
##
## Asserts:
##   - absent config -> --print-config-level reports the hardcoded default (3)
##   - --set-level N installs the managed drop-in BYTE-IDENTICAL to the shipped
##     template (copied, not generated), mode 644, and round-trips
##   - a /usr/local/etc drop-in overrides /etc (last sourced wins)
##   - a drop-in that sets no level falls back to the default
##   - level 0 is recorded explicitly
##   - an invalid level fails closed (non-zero exit)
##   - --set-level as non-root fails closed (writes a root-only drop-in)
##
## Drives the REAL remount-secure and the REAL shipped templates (a symlink farm
## bridges the '#security-misc-shared' install-name suffix -- no copy, so the test
## cannot drift from the templates). The drop-in dirs, template dir and managed
## path are redirected via the environment; 'source_config' is stubbed on
## HELPER_SCRIPTS_PATH (its hardened ownership/mode/symlink checks are
## helper-scripts' own concern), and 'id' is stubbed so the root-only write path
## runs without real root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${SECURITY_MISC_REPO:-}"
rs_bin="${REMOUNT_SECURE_BIN:-${repo}/usr/bin/remount-secure#security-misc-shared}"
template_src_dir="${repo}/usr/share/security-misc/remount-secure-levels"

if [ ! -f "${rs_bin}" ]; then
  printf '%s\n' "FAIL: remount-secure not found at '${rs_bin}'." >&2
  exit 1
fi

test_dir="$(mktemp --directory -t rs-set-level-test.XXXXXX)"

cleanup() {
  safe-rm --recursive --force -- "${test_dir}"
}
trap cleanup EXIT

fail() {
  printf '%s\n' "FAIL: ${1}" >&2
  exit 1
}

## Redirect the drop-in config dirs and managed path into the temp dir.
etc_dir="${test_dir}/etc"
local_dir="${test_dir}/local"
mkdir --parents -- "${etc_dir}" "${local_dir}"
export remount_secure_config_list_str="${etc_dir};${local_dir}"
export remount_secure_managed_conf="${etc_dir}/40_managed.conf"
## A clean cmdline (no 'noremountsecure') so --print-config-level is unaffected.
export remount_secure_cmdline_file=/dev/null

## Symlink farm: expose each shipped template under its installed name
## 'level-N.conf' (production strips the '#security-misc-shared' suffix). Symlinks,
## not copies -- 'install' follows them and copies the real template bytes.
tmpl_dir="${test_dir}/templates"
mkdir --parents -- "${tmpl_dir}"
for n in 0 1 2 3; do
  src="${template_src_dir}/level-${n}.conf#security-misc-shared"
  [ -f "${src}" ] || fail "shipped template missing: '${src}'."
  ln --symbolic -- "${src}" "${tmpl_dir}/level-${n}.conf"
done
export remount_secure_level_template_dir="${tmpl_dir}"

## Stub 'source_config' via HELPER_SCRIPTS_PATH: source every *.conf in directory
## order, later files win -- the contract the real hardened source_config honors.
helper_lib_dir="${test_dir}/helper/usr/libexec/helper-scripts"
mkdir --parents -- "${helper_lib_dir}"
cat > "${helper_lib_dir}/source_folder.bsh" <<'STUB'
source_config() {
  local dir_item file_item
  shopt -s nullglob
  for dir_item in "$@"; do
    for file_item in "${dir_item}"/*.conf; do
      # shellcheck disable=SC1090
      source "${file_item}"
    done
  done
}
STUB
export HELPER_SCRIPTS_PATH="${test_dir}/helper"

## Stub 'id' so remount-secure's root detection ('id -u' -> 0) passes without real
## root: --set-level writes a root-owned drop-in. Toggled off for the non-root case.
stub_dir="${test_dir}/stub"
mkdir --parents -- "${stub_dir}"
cat > "${stub_dir}/id" <<'STUB'
#!/bin/bash
[ "${1:-}" = "-u" ] && { printf '%s\n' 0; exit 0; }
exit 0
STUB
chmod 0755 -- "${stub_dir}/id"
export PATH="${stub_dir}:${PATH}"

print_config_level() {
  bash -- "${rs_bin}" --print-config-level
}

## Absent config must report the hardcoded default level.
level="$(print_config_level)"
[ "${level}" = '3' ] \
  || fail "absent config: expected default '3', got '${level}'."

## --set-level 2 must install the managed drop-in byte-identical to the template.
bash -- "${rs_bin}" --set-level 2 >/dev/null \
  || fail "--set-level 2 exited non-zero."
cmp --silent -- "${remount_secure_managed_conf}" "${template_src_dir}/level-2.conf#security-misc-shared" \
  || fail "managed drop-in is not byte-identical to the shipped level-2 template."

## The drop-in must be world-readable: set_level runs as root, but
## --print-config-level is read unprivileged (the GUI).
mode="$(stat --format='%a' -- "${remount_secure_managed_conf}")"
[ "${mode}" = '644' ] \
  || fail "drop-in mode is '${mode}', expected 644 (unprivileged read must work)."

level="$(print_config_level)"
[ "${level}" = '2' ] \
  || fail "after set-level 2: expected '2', got '${level}'."

## A /usr/local/etc drop-in must override /etc (last sourced wins).
printf '%s\n' 'remount_secure_level=1' > "${local_dir}/50_local.conf"
level="$(print_config_level)"
[ "${level}" = '1' ] \
  || fail "local drop-in should override etc: expected '1', got '${level}'."
safe-rm --force -- "${local_dir}/50_local.conf"

## A drop-in that sets no level must fall back to the default.
printf '%s\n' '## comment only, no level' > "${remount_secure_managed_conf}"
level="$(print_config_level)"
[ "${level}" = '3' ] \
  || fail "drop-in without remount_secure_level: expected default '3', got '${level}'."

## Off must be recorded explicitly, not left to the default.
bash -- "${rs_bin}" --set-level 0 >/dev/null \
  || fail "--set-level 0 exited non-zero."
cmp --silent -- "${remount_secure_managed_conf}" "${template_src_dir}/level-0.conf#security-misc-shared" \
  || fail "after set-level 0: managed drop-in not byte-identical to level-0 template."
level="$(print_config_level)"
[ "${level}" = '0' ] \
  || fail "after set-level 0: expected '0', got '${level}'."

## An out-of-range level must fail closed.
rc=0
bash -- "${rs_bin}" --set-level 9 >/dev/null 2>&1 || rc="$?"
[ "${rc}" -ne 0 ] \
  || fail "--set-level 9 should fail but exited 0."

## --set-level as non-root must fail closed: drop the 'id' stub so root detection
## sees the real (non-root) uid.
rc=0
PATH="${PATH#"${stub_dir}":}" bash -- "${rs_bin}" --set-level 2 >/dev/null 2>&1 || rc="$?"
[ "${rc}" -ne 0 ] \
  || fail "--set-level as non-root should fail but exited 0."

printf '%s\n' "PASS: remount-secure --set-level / --print-config-level"
