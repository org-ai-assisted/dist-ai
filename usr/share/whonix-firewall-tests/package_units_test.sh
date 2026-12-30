#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Which units the package enables on a first installation. Runs the step of
## debian/rules and the install script that it generates, on a throwaway root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./firewall_lib.bash
source "${script_dir}/firewall_lib.bash"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${script_dir}/../dist-ai-tests-common/harness.bash"

firewall_require_subject /debian/rules /usr/lib/systemd/system/whonix-firewall.service

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

root="${work_dir}/debian/whonix-firewall"
mkdir --parents -- "${root}/usr/lib/systemd" "${work_dir}/stubs"
cp --recursive --no-target-directory -- "${firewall_repo}/debian" "${work_dir}/debian"
cp --recursive -- "${firewall_repo}/usr/lib/systemd/system" "${root}/usr/lib/systemd/"

( cd -- "${work_dir}" && debian/rules override_dh_installsystemd ) >&2

## The script reloads and starts the units on a machine with systemd.
for tool in systemctl deb-systemd-invoke; do
  ln --symbolic -- /usr/bin/true "${work_dir}/stubs/${tool}"
done
shopt -s nullglob
snippets=(
  "${work_dir}"/debian/.debhelper/generated/whonix-firewall/postinst.*
  "${work_dir}"/debian/whonix-firewall.postinst*.debhelper
)
shopt -u nullglob
if [ "${#snippets[@]}" -eq 0 ]; then
  result_fail "FATAL: debian/rules generated no install script"
fi
cat -- "${snippets[@]}" > "${work_dir}/postinst"
env PATH="${work_dir}/stubs:${PATH}" DPKG_ROOT="${root}" DPKG_MAINTSCRIPT_PACKAGE=whonix-firewall \
  sh -e "${work_dir}/postinst" configure "" >&2

setting_of() {
  ## Exits non-zero for a disabled unit, too.
  systemctl --root="${root}" is-enabled "$1" || true
}
check_eq "$(setting_of whonix-firewall.service)" enabled "whonix-firewall.service is enabled by the package"
check_eq "$(setting_of whonix-firewall-timesync.path)" disabled "the time sync gate stays opt-in"

harness_summary
exit "$(harness_rc)"
