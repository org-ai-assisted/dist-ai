#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The test account owns the firmware-evidence file and can swap it for a symlink to a root-only
## file, whose content root would then publish. rt_read_fw_evidence must read it AS THE ACCOUNT.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

subject="${DM_RELEASE_RUN_BIN:-}"
if [ -z "${subject}" ]; then
  if [ -f "${test_dir}/../../bin/dm-release-run" ]; then
    subject="${test_dir}/../../bin/dm-release-run"
  else
    subject='/usr/bin/dm-release-run'
  fi
fi
[ -r "${subject}" ] || { printf '%s\n' "FATAL: dm-release-run not found at ${subject}" >&2; exit 1; }
# shellcheck disable=SC1090
source "${subject}"

failures=0
work="$(mktemp --directory --tmpdir dm-release-run-fwread.XXXXXX)"

fw_test_cleanup() {
  [ -n "${work}" ] || return 0
  safe-rm --recursive --force -- "${work}"
}
trap fw_test_cleanup EXIT

check() {
  local label want got
  label="$1"
  want="$2"
  got="$3"
  if [ "${want}" = "${got}" ]; then
    printf '%s\n' "ok: ${label}"
  else
    printf '%s\n' "FAIL: ${label}: want '${want}', got '${got}'" >&2
    failures=$((failures + 1))
  fi
}

## What the ACCOUNT sees differs from what root sees through the swapped file.
stubbin="${work}/bin"
mkdir -- "${stubbin}"
cat > "${stubbin}/sudo" <<'EOF'
#!/bin/bash
[ "${ACCOUNT_CAN_READ}" = 1 ] || exit 1
printf '%s\n' 'DETECTED=efi' 'MATCH=yes' 'probe line 1' 'probe line 2'
EOF
chmod 0770 -- "${stubbin}/sudo"
export PATH="${stubbin}:${PATH}"
printf '%s\n' 'DETECTED=root-secret' 'MATCH=root-secret' 'root-secret' > "${work}/secret"
ln --symbolic -- "${work}/secret" "${work}/evidence"
# shellcheck disable=SC2034  ## read by the sourced function
firmware='efi'

rt_fw_declared=''; rt_fw_detected=''; rt_fw_match=''; rt_fw_evidence=''
export ACCOUNT_CAN_READ=1
rt_read_fw_evidence acct "${work}/evidence"
check "detected comes from the account's read" 'efi' "${rt_fw_detected}"
check "match comes from the account's read" 'yes' "${rt_fw_match}"
check "evidence comes from the account's read" $'probe line 1\nprobe line 2' "${rt_fw_evidence}"

export ACCOUNT_CAN_READ=0
rt_read_fw_evidence acct "${work}/evidence"
check 'a file the account cannot read publishes nothing' '||' "${rt_fw_declared}|${rt_fw_detected}|${rt_fw_evidence}"

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "" "${failures} firmware-evidence assertion(s) failed" >&2
  exit 1
fi
printf '%s\n' "" "all firmware-evidence assertions passed"
