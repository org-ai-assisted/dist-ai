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

## The subject logs via the python3 package 'sanitize_string' from helper-scripts,
## which a checkout does not put on the default path.
if [ -n "${HELPER_SCRIPTS_PATH:-}" ]; then
  export PYTHONPATH="${HELPER_SCRIPTS_PATH}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}"
fi

## The subject refuses root.
if [ "$(id --user)" = "0" ]; then
  printf '%s\n' "FATAL: this test must run as a non-root user." >&2
  exit 1
fi

work="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked via the EXIT trap below
cleanup_handler() {
  safe-rm --recursive --force -- "${work}"
}
trap cleanup_handler EXIT

## check DESCRIPTION RUNTIME_DIR WANT_RC WANT_REGEX OPTION...
check() {
  local description runtime_dir want_rc want_regex out rc
  description="${1}"
  runtime_dir="${2}"
  want_rc="${3}"
  want_regex="${4}"
  shift 4
  rc=0
  out="$(env --unset=FLOCKER HOME="${work}/home" XDG_RUNTIME_DIR="${runtime_dir}" \
    PATH="${work}/bin:${PATH}" \
    "${subject}" "$@" 2>&1)" || rc=$?
  if [ "${rc}" = "${want_rc}" ] && [[ "${out}" =~ ${want_regex} ]]; then
    pass "${*}: ${description}"
    return 0
  fi
  fail "${*}: ${description} (exit code ${rc}, expected ${want_rc} and '${want_regex}')"
  tail --lines=5 <<< "${out}" >&2
}

mkdir -- "${work}/bin" "${work}/home"
# shellcheck disable=SC2016  # expanded by the stub, not here
printf '%s\n' '#!/bin/bash' \
  'while [[ "${1-}" == -* ]]; do' \
  '  case "${1}" in --user|-u|--chdir) shift;; --) shift; break;; esac' \
  '  shift' \
  'done' \
  'exec -- "$@"' > "${work}/bin/sudo"
chmod +x -- "${work}/bin/sudo"

lock_dir="${work}/runtime/flocker-temp-folder"
mkdir --parents -- "${lock_dir}"
exec {lock_fd}> "${lock_dir}/dist-installer-cli"
flock --exclusive "${lock_fd}"

locked='another instance is already running'
for option in -h --help -V --version; do
  case "${option}" in
    -h|--help)
      want_regex='^Usage: '
      ;;
    *)
      want_regex='^dist-installer-cli-standalone '
      ;;
  esac
  check "works while locked" "${work}/runtime" 0 "${want_regex}" "${option}"
  check "works without a runtime directory" "${work}/missing" 0 "${want_regex}" "${option}"
done
if [ -z "$(ls --almost-all -- "${work}/home")" ]; then
  pass "help and version write no files"
else
  fail "help and version write files: $(ls --almost-all -- "${work}/home")"
fi
check "stays locked out" "${work}/runtime" 75 "${locked}" \
  --dry-run --non-interactive --guest whonix
check "option value is not a help request" "${work}/runtime" 75 "${locked}" \
  --dry-run --non-interactive --directory-prefix "${work}/a --help b"
check "help after end of options stays locked out" "${work}/runtime" 75 "${locked}" \
  --dry-run --non-interactive -- --help
check "refused without a runtime directory" "${work}/missing" 1 'no per-user runtime dir' \
  --dry-run --non-interactive --guest whonix

harness_summary
exit "$(harness_rc)"
