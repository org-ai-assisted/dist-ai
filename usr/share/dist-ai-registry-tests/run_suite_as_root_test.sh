#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the sibling registry tests.

## A '*-tests-root' suite skips itself without root. A sweep in the sandbox runs as the
## login user, so run_suite() must start these suites with sudo, and only these, and
## only in the sandbox. Otherwise all of them skip and the sweep is still green.
##
## Drives the real run_suite() with fake suites. 'sudo' and 'id' are stand-ins: the
## test itself needs no root, and CI runs it as root.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
orch="${test_dir}/../../bin/dist-ai-tests-all"

## dist-ai-tests-all runs at top level, so it cannot be sourced.
for name in run_suite heartbeat_interval; do
   src="$(awk -v header="${name}() {" '$0 == header { f = 1 } f { print } f && /^}$/ { exit }' "${orch}")"
   if [ -z "${src}" ]; then
      printf '%s\n' "FATAL: no function ${name} in ${orch}" >&2
      exit 1
   fi
   eval "${src}"
done

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

mydir="${work}/suites"
log_dir="${work}/logs"
mkdir -- "${mydir}" "${log_dir}" "${work}/bin"

# shellcheck disable=SC2016  # expanded by the stand-in
printf '%s\n' '#!/bin/sh' 'echo "${FAKE_UID}"' > "${work}/bin/id"
## Like the real one: a clean environment.
# shellcheck disable=SC2016  # expanded by the stand-in
printf '%s\n' '#!/bin/bash' \
   '[ "$1 $2" = "--non-interactive --" ] || exit 99' 'shift 2' \
   'exec env --ignore-environment PATH=/usr/bin:/bin VIA_SUDO=yes "$@"' > "${work}/bin/sudo"
# shellcheck disable=SC2016  # expanded by the fake suite
printf '%s\n' '#!/bin/bash' \
   'echo "sudo=${VIA_SUDO:-no} lane=${DIST_AI_ROOT_LANE:-} wired=${WIRED:-} path=${PATH}"' \
   'echo "tmp=${TMPDIR:-},${TMP:-} inherited=${INHERITED_REPO:-} both=${BOTH_REPO:-}"' \
   'echo "helpers=${HELPER_SCRIPTS_PATH:-} program=${INHERITED_BIN:-}"' \
   > "${mydir}/demo-tests-root"
cp -- "${mydir}/demo-tests-root" "${mydir}/demo-tests"
chmod 0755 -- "${work}/bin/id" "${work}/bin/sudo" "${mydir}/demo-tests-root" "${mydir}/demo-tests"

## Collaborators of run_suite.
emit() { :; }
effective_timeout() { printf '%s' "$2"; }
skip_is_fatal() { return 1; }
# shellcheck disable=SC2034  # used by run_suite
wire() { wire_env=( WIRED=yes "PATH=/wired/bin:/usr/bin:/bin" BOTH_REPO=/wired ); }
## wire() leaves some checkouts to the caller, and use_exec_tmpdir sets the folder for programs.
export TMPDIR="${work}" TMP="${work}" INHERITED_REPO='/with space' BOTH_REPO='/caller'
export HELPER_SCRIPTS_PATH='/helpers' INHERITED_BIN='/program'
# shellcheck disable=SC2034  # used by run_suite
declare -A suite_elapsed_map
# shellcheck disable=SC2034  # used by run_suite
wire_args=()
# shellcheck disable=SC2034  # used by run_suite
pass_count=0 fail_count=0 skip_count=0

pass=0
fail=0
## Usage: check DESCRIPTION UID IN_SANDBOX SUITE EXPECTED_OUTPUT
check() {
   local got
   PATH="${work}/bin:${PATH}" FAKE_UID="$2" DIST_AI_IN_SANDBOX="$3" run_suite "$4" integration 30
   got="$(cat -- "${log_dir}/dist-ai-tests-all.$4.log")"
   if [ "${got}" = "$5" ]; then
      printf '%s\n' "PASS: $1"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: $1" "  got:  ${got}" "  want: $5"
      fail=$((fail + 1))
   fi
}

environment="tmp=${work},${work} inherited=/with space both=/wired
helpers=/helpers program=/program"
plain="sudo=no lane= wired=yes path=/wired/bin:/usr/bin:/bin
${environment}"
check 'root suite, user, sandbox: with sudo, keeps the environment, has sbin' 1000 1 demo-tests-root \
   "sudo=yes lane=1 wired=yes path=/wired/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin
${environment}"
check 'root suite, not in the sandbox: no sudo' 1000 '' demo-tests-root "${plain}"
check 'root suite, already root: no sudo' 0 1 demo-tests-root "${plain}"
check 'other suite: no sudo' 1000 1 demo-tests "${plain}"

printf '%s\n' "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ]
