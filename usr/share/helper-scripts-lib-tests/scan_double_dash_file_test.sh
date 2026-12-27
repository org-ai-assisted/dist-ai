#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## unicode-show drops a leading '--'. Tools that hand it a file name from outside
## must still have a file named '--' scanned, not stdin.
##
## Targets the installed package by default; HELPER_SCRIPTS_REPO points it at a
## checkout. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages"
fi

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}" || true
}
trap cleanup EXIT
cd -- "${work_dir}"
printf '%s\n' $'a\xe2\x80\xaeb' > ./--

fail_count=0
check() {
  if [ "$2" = "$3" ]; then
    printf '%s\n' "PASS: $1"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: $1: exit code '$2' (want '$3')"
  fi
}

rc=0
"${HELPER_SCRIPTS_REPO}/usr/bin/text-safety-scan" -- -- </dev/null >/dev/null 2>&1 || rc="$?"
check 'text-safety-scan: file named --' "${rc}" '1'

cat > ./scan.sh <<'CASE'
#!/bin/bash
source "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/log_run_die.sh"
review_tool='test'
source "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/git-review-scan.sh"
git_review_unicode_scan -- label </dev/null
exit "${git_review_unicode_rc}"
CASE
chmod +x -- ./scan.sh
rc=0
./scan.sh >./scan.log 2>&1 || rc="$?"
check 'git-review-scan: file named --' "${rc}" '1'

printf '%s\n' "${fail_count} failed"
[ "${fail_count}" -eq 0 ]
