#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## '--unsafe-io true' must reach dpkg inside mmdebstrap. mmdebstrap runs apt-get
## with 'Dir::Bin::dpkg=env', so a 'Dpkg::Options::' in the configuration file it
## gets is passed to env, which fails with "unrecognized option". The dpkg
## configuration that replaces it must not stay in the image.
##
## Runs the real variables.d/60_apt-opts.bsh and the real help-steps/mmdebstrap
## with a stub mmdebstrap. No root, no network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./help_steps_test_lib.bsh
source "${test_dir}/help_steps_test_lib.bsh"

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317,SC2329
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

mkdir -- "${work_dir}/bin"
cat > "${work_dir}/bin/mmdebstrap" <<'EOS'
#!/bin/bash
printf '%s\n' "$@" > "${ARGUMENT_FILE}"
EOS
chmod +x -- "${work_dir}/bin/mmdebstrap"
cat > "${work_dir}/options-and-wrapper" <<'EOS'
#!/bin/bash
set -o errexit
set -o nounset
DIST_APTGETOPT=()
DIST_APTGETOPT_WITHOUT_APT_CACHE=()
dist_aptgetopt_file_content=""
source "$1/variables.d/60_apt-opts.bsh"
printf '%s' "${dist_aptgetopt_file_content}" > "${dist_aptgetopt_file}"
export DIST_APTGETOPT_SERIALIZED
"$1/help-steps/mmdebstrap"
EOS
true > "${work_dir}/sources"

## Leaves the configuration file and the arguments of mmdebstrap in work_dir.
run_wrapper() {
  env -i PATH="${work_dir}/bin:${PATH}" ARGUMENT_FILE="${work_dir}/arguments" \
    dist_build_unsafe_io="$1" APPROX_PROXY_ENABLE=no \
    dist_sources_list_temp_build_folder="${work_dir}" \
    dist_aptgetopt_file="${work_dir}/apt.conf" \
    dist_build_sources_list_primary="${work_dir}/sources" \
    dist_build_target_arch=amd64 dist_build_multiarch_package_item=amd64 \
    dist_build_apt_stable_release=trixie dist_build_apt_sources_mirror=mirror \
    BUILDPLACE="${work_dir}/buildplace" \
    bash "${work_dir}/options-and-wrapper" "${dm_checkout}" >"${work_dir}/log" 2>&1 \
    || { printf '%s\n' "FATAL: wrapper failed:" >&2; tail --lines=20 -- "${work_dir}/log" >&2; exit 1; }
}

expect_count() {
  local name="$1" expected="$2" pattern="$3" file="$4" got
  got="$(grep --count --extended-regexp -- "${pattern}" "${file}" || true)"
  if [ "${got}" = "${expected}" ]; then
    pass "${name}"
  else
    fail "${name}: got ${got}, expected ${expected}"
  fi
}

run_wrapper true
expect_count "canary: the configuration file has content" 1 '^APT::Update::Error-Mode' "${work_dir}/apt.conf"
expect_count "no dpkg option in the configuration file" 0 '^Dpkg::Options::' "${work_dir}/apt.conf"
expect_count "dpkg gets the option" 1 '^--dpkgopt=force-unsafe-io$' "${work_dir}/arguments"
# shellcheck disable=SC2016  ## literal text of the hook
expect_count "the dpkg configuration is deleted from the image" 1 \
  '^--customize-hook=rm .*"\$1/etc/dpkg/dpkg.cfg.d/99mmdebstrap"' "${work_dir}/arguments"

run_wrapper false
expect_count "without the switch dpkg gets no option" 0 'unsafe-io' "${work_dir}/arguments"
expect_count "without the switch there is no empty argument" 0 '^$' "${work_dir}/arguments"

if [ "${test_failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${test_failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK"
