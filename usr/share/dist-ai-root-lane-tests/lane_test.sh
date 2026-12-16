#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space indent to match dist-ai suite siblings.

## Regression test for dist-ai-root-lane.sh, the bare-runner lane that runs a
## component's REAL-root dist-ai tests. Drives the lane's source-able parts and
## its no-op path WITHOUT the privileged body (no sudo, no apt):
##   - consumer_apt_packages echoes the component's dm-consumer.yml
##     dist-ai-tests.apt-packages (and empty when there is no config);
##   - main() is a clean no-op (exit 0, loud message, NO sudo/apt reached) for a
##     component that ships no '<component>-tests-root' runner -- the contract the
##     reusable relies on so a consumer without a root suite is never red.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

self_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
lane="${DIST_AI_ROOT_LANE_SCRIPT:-${self_dir}/../../../ci/dist-ai-root-lane.sh}"
if [ ! -r "${lane}" ]; then
   printf '%s\n' "FATAL: cannot find dist-ai-root-lane.sh at '${lane}'." >&2
   exit 1
fi

fail=0
check() {
   local desc="$1"
   shift
   if "$@"; then
      printf '%s\n' "ok   ${desc}"
   else
      printf '%s\n' "FAIL ${desc}" >&2
      fail=1
   fi
}

## -- source-able contract: the foot guard must NOT run main on source --
# shellcheck source=../../../ci/dist-ai-root-lane.sh disable=SC1091
source "${lane}"
is_defined() { declare -F "$1" >/dev/null; }
check 'consumer_apt_packages is defined'   is_defined consumer_apt_packages
check 'component_installer_path is defined' is_defined component_installer_path
check 'main is defined'                    is_defined main

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Derive the dist-ai root from the LANE under test, not self_dir: when this test
## runs installed (/usr/share/dist-ai-root-lane-tests, no ci/ shipped) with a
## DIST_AI_ROOT_LANE_SCRIPT override, self_dir/../../.. is /usr (no loader),
## while the lane's own root (<root>/ci/dist-ai-root-lane.sh) has it.
dist_ai_root="$(readlink --canonicalize -- "$(dirname -- "${lane}")/..")"

## component_installer_path: a clean root yields the installer path; a '='-bearing
## root is REFUSED (invoked as 'env PATH=... <installer> ...', env would mis-parse a
## '=' in <installer> as an assignment and run the first package token as root).
inst="$(component_installer_path "${dist_ai_root}")"
check 'installer path resolves for a clean root' \
   test "${inst}" = "${dist_ai_root}/usr/bin/dm-apt-install-best-effort"
installer_guard_rejects_eq() { ! component_installer_path "${work}/has=eq/dist-ai" >/dev/null 2>&1; }
check 'installer path guard rejects "=" in root' installer_guard_rejects_eq

## No dm-consumer.yml -> empty, no error (the early-return path, needs no yq).
no_cfg="${work}/no-cfg"
mkdir --parents -- "${no_cfg}"
out="$(consumer_apt_packages "${no_cfg}" "${dist_ai_root}")"
check 'absent dm-consumer.yml -> empty apt list' test -z "${out}"

## With a dm-consumer.yml the real reader (ci/dm-consumer-load.sh) parses the
## list. That reader needs yq; absent it, this one assertion is skipped loudly
## (still a required tool in CI/sandbox -- just not on every dev host).
if type -P yq >/dev/null; then
   cfg="${work}/with-cfg"
   mkdir --parents -- "${cfg}/.github"
   printf '%s\n' \
      'dist-ai-tests:' \
      '  apt-packages: "foo-pkg bar-pkg"' \
      > "${cfg}/.github/dm-consumer.yml"
   out="$(consumer_apt_packages "${cfg}" "${dist_ai_root}")"
   check 'dm-consumer.yml apt-packages parsed' test "${out}" = 'foo-pkg bar-pkg'
else
   printf '%s\n' "note: yq absent; skipping the dm-consumer.yml parse assertion" >&2
fi

## no-op path: a component with no '-tests-root' runner must exit 0 with a loud
## message and reach NO sudo/apt. A fake 'sudo' shim (prepended to PATH, so real
## coreutils still resolve) records any call; it must stay un-triggered -- proving
## the no-op returns before any privileged step.
fakebin="${work}/fakebin"
mkdir --parents -- "${fakebin}"
## sudo_marker is a mktemp path (no quotes/specials), safe to embed as data.
sudo_marker="${work}/sudo-was-called"
printf '%s\n' '#!/bin/bash' "touch -- '${sudo_marker}'" 'exit 0' > "${fakebin}/sudo"
chmod 0755 -- "${fakebin}/sudo"

noop_rc=0
noop_out="$(
   PATH="${fakebin}:${PATH}" \
   DIST_AI_ROOT_COMPONENT='zzz-nonexistent-component' \
   DIST_AI_ROOT_COMPONENT_ROOT="${work}" \
   bash -- "${lane}" 2>&1
)" || noop_rc=$?
check 'no-op component exits 0'              test "${noop_rc}" -eq 0
check 'no-op prints the no-op message'       grep -q 'root lane is a no-op' <<< "${noop_out}"
check 'no-op reaches no sudo'                test ! -e "${sudo_marker}"

if [ "${fail}" -ne 0 ]; then
   printf '%s\n' 'FAIL: dist-ai-root-lane regression test' >&2
   exit 1
fi
printf '%s\n' 'PASS: dist-ai-root-lane regression test'
