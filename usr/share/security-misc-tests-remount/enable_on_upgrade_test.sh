#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## An upgrade must enable remount-secure.service if the installed version had it
## disabled by its preset, but only once, and not against the administrator.
##
## Lets debhelper complete the real postinst, and runs its part for units on
## throwaway root folders.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${script_dir}/../dist-ai-tests-common/harness.bash"

repo="${SECURITY_MISC_REPO:?}"
suffix='#security-misc-shared'
unit='remount-secure.service'

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## The package content that debhelper looks at.
build_dir="${work_dir}/build"
package_dir="${build_dir}/debian/security-misc-shared"
mkdir --parents -- "${package_dir}/usr/lib/systemd/system" "${work_dir}/stubs"
cp -- "${repo}/debian/control" "${repo}/debian/changelog" "${repo}/debian/rules" \
  "${repo}/debian/security-misc-shared.postinst" "${build_dir}/debian/"
for unit_file in "${repo}/usr/lib/systemd/system/"*"${suffix}"; do
  name="${unit_file##*/}"
  cp -- "${unit_file}" "${package_dir}/usr/lib/systemd/system/${name%"${suffix}"}"
done
make --directory="${build_dir}" --file=debian/rules override_dh_installsystemd >&2

## DEB_RULES_REQUIRES_ROOT=no: do not change the owner of files to root.
( cd -- "${build_dir}" && DEB_RULES_REQUIRES_ROOT=no dh_installdeb --package=security-misc-shared ) >&2

## The rest of the postinst changes the machine that it runs on.
unit_part="${work_dir}/postinst-unit-part"
sed --quiet '/^true "INFO: debhelper beginning here."$/,/^true "INFO: Done with debhelper."$/p' \
  "${package_dir}/DEBIAN/postinst" > "${unit_part}"
if ! grep --quiet --fixed-strings -- "deb-systemd-helper enable '${unit}'" "${unit_part}"; then
  printf '%s\n' "FATAL: debhelper's part for ${unit} is not between the two INFO lines of the postinst" >&2
  exit 1
fi

## The generated script reloads and starts units on a machine with systemd.
ln --symbolic -- /usr/bin/true "${work_dir}/stubs/deb-systemd-invoke"
cat > "${work_dir}/stubs/systemctl" <<'EOS'
#!/bin/bash
if [[ " $* " = *" --root="* ]]; then
  exec /usr/bin/systemctl "$@"
fi
EOS
chmod -- +x "${work_dir}/stubs/systemctl"

root=''
## $1: name of a new, empty system.
new_system() {
  root="${work_dir}/$1"
  mkdir --parents -- "${root}/usr/bin" "${root}/usr/lib/systemd/system-preset" "${root}/etc/systemd/system-preset"
  ## deb-systemd-helper ignores presets if the root has no systemctl.
  ln --symbolic -- /usr/bin/systemctl "${root}/usr/bin/systemctl"
  cp --recursive -- "${package_dir}/usr/lib/systemd/system" "${root}/usr/lib/systemd/"
}
## $1: 'configure' argument of dpkg, the version installed before.
configure() {
  local rc=0
  env PATH="${work_dir}/stubs:${PATH}" DPKG_ROOT="${root}" DPKG_MAINTSCRIPT_PACKAGE=security-misc-shared \
    bash -o errexit -- "${unit_part}" configure "$1" > "${work_dir}/log" 2>&1 || rc="$?"
  cat -- "${work_dir}/log" >&2
  check_eq "${rc}" 0 "${root##*/}: configure after '$1' succeeds"
}
## The preset of these versions is what differs.
install_released_version() {
  printf '%s\n' "disable ${unit}" > "${root}/usr/lib/systemd/system-preset/50-security-misc.preset"
  configure ''
}
## $1: as above.
install_current_version() {
  cp -- "${repo}/usr/lib/systemd/system-preset/50-security-misc.preset${suffix}" \
    "${root}/usr/lib/systemd/system-preset/50-security-misc.preset"
  configure "$1"
}
setting() {
  ## Exits non-zero for a disabled unit, too.
  systemctl --root="${root}" is-enabled "${unit}" || true
}

new_system upgrade
install_released_version
check_eq "$(setting)" disabled "the released version has it disabled"
install_current_version 3:54.3-1
check_eq "$(setting)" enabled "the upgrade enables it"
check_eq "$(grep --count --fixed-strings -- "systemctl disable ${unit}" "${work_dir}/log" || true)" 1 "the upgrade says how to turn it off"
systemctl --root="${root}" disable "${unit}" >&2
install_current_version 3:54.4-1
check_eq "$(setting)" disabled "a later upgrade keeps it disabled by the administrator"

new_system fresh
install_current_version ''
check_eq "$(setting)" enabled "a new installation enables it"
check_eq "$(grep --count --fixed-strings -- "systemctl disable ${unit}" "${work_dir}/log" || true)" 0 "a new installation does not speak of a change"
systemctl --root="${root}" disable "${unit}" >&2
install_current_version 3:54.4-1
check_eq "$(setting)" disabled "the first upgrade of a new installation keeps it disabled by the administrator"

new_system enabled-by-admin
install_released_version
systemctl --root="${root}" enable "${unit}" >&2
printf '%s\n' "disable ${unit}" > "${root}/etc/systemd/system-preset/10-admin.preset"
install_current_version 3:54.3-1
check_eq "$(setting)" enabled "the upgrade keeps it enabled by the administrator"

new_system masked
install_released_version
systemctl --root="${root}" mask "${unit}" >&2
install_current_version 3:54.3-1
check_eq "$(setting)" masked "the upgrade keeps it masked"

new_system admin-preset
install_released_version
printf '%s\n' "disable ${unit}" > "${root}/etc/systemd/system-preset/10-admin.preset"
install_current_version 3:54.3-1
check_eq "$(setting)" disabled "the upgrade respects a preset of the administrator"

new_system masked-runtime
install_released_version
systemctl --root="${root}" mask --runtime "${unit}" >&2
install_current_version 3:54.3-1
check_eq "$(setting)" masked-runtime "the upgrade keeps it masked until the next boot"
systemctl --root="${root}" unmask --runtime "${unit}" >&2
install_current_version 3:54.4-1
check_eq "$(setting)" enabled "the first upgrade after that boot enables it"

## 'noexec' must not apply during an upgrade. A restart of the target starts the service.
restarted="$(grep -- 'deb-systemd-invoke' "${unit_part}" || true)"
check_eq "$(grep --count --fixed-strings -- "'proc-hidepid.service'" <<< "${restarted}")" 1 "the package restarts other units"
for name in "${unit}" sysinit-post.target; do
  check_eq "$(grep --count --fixed-strings -- "'${name}'" <<< "${restarted}" || true)" 0 "the package does not start ${name}"
done

harness_summary
exit "$(harness_rc)"
