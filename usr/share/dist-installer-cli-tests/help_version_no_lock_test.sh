#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: '--help' and '--version' must work while another instance holds
## the lock and without a per-user runtime directory. An installation must not.
##
## SUBJECT: the real dist-installer-cli-standalone. A PATH 'sudo' stub runs each
## command directly. No root, no network.
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${test_dir}/../dist-ai-tests-common/harness.bash"

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
  repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
subject="${repo}/usr/share/usability-misc/dist-installer-cli-standalone"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: not readable: '${subject}'" >&2
  printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
  exit 1
fi

work="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked via the EXIT trap below
cleanup_handler() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup_handler EXIT

lock_error='another instance is already running|cannot create a lock directory'

## check DESCRIPTION RUNTIME_DIR WANT_LOCK_ERROR OPTION...
check() {
  local description runtime_dir want out got
  description="${1}"
  runtime_dir="${2}"
  want="${3}"
  shift 3
  out="$(env --unset=FLOCKER XDG_RUNTIME_DIR="${runtime_dir}" PATH="${work}/bin:${PATH}" \
    "${subject}" "$@" 2>&1)" || true
  got="no"
  if grep --quiet --extended-regexp -- "${lock_error}" <<< "${out}"; then
    got="yes"
  fi
  if [ "${got}" = "${want}" ]; then
    pass "${*}: ${description}"
    return 0
  fi
  fail "${*}: ${description}"
  tail --lines=5 <<< "${out}" >&2
}

mkdir -- "${work}/bin"
# shellcheck disable=SC2016  # expanded by the stub, not here
printf '%s\n' '#!/bin/bash' \
  'while [[ "${1-}" == -* ]]; do' \
  '  case "${1}" in --user|-u) shift;; --) shift; break;; esac' \
  '  shift' \
  'done' \
  'exec -- "$@"' > "${work}/bin/sudo"
chmod +x -- "${work}/bin/sudo"

lock_dir="${work}/runtime/flocker-temp-folder"
mkdir --parents -- "${lock_dir}"
exec {lock_fd}> "${lock_dir}/dist-installer-cli"
flock --exclusive "${lock_fd}"

for option in -h --help -V --version; do
  check "works while locked" "${work}/runtime" no "${option}"
  check "works without a runtime directory" "${work}/missing" no "${option}"
done
check "stays locked out" "${work}/runtime" yes --dry-run --guest whonix
check "refused without a runtime directory" "${work}/missing" yes --dry-run --guest whonix

harness_summary
exit "$(harness_rc)"
