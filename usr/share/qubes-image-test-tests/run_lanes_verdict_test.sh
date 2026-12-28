#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## qubes-image-test-run: a real failure of one lane outranks an inconclusive lane (2), in either
## order. server-exec is a stub; no server, no network, no root.

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/qubes-image-test-run"
[ -x "${tool}" ] || { printf '%s\n' "FAIL: qubes-image-test-run not found at ${tool}" >&2; exit 1; }

work="$(mktemp --directory --tmpdir qit-run-lanes.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Exits with the lane's own flavor name.
cat > "${work}/server-exec" <<'STUB'
#!/bin/bash
cmd="${*: -1}"
flavor="${cmd#*--flavor }"
exit "${flavor%% *}"
STUB
chmod +x -- "${work}/server-exec"

fail=0
for sequence in '5 2:5' '2 5:5' '2 0:2' '5 0:5' '0 0:0'; do
   read -r -a lanes <<< "${sequence%:*}"
   rc=0
   PATH="${work}:${PATH}" "${tool}" --no-publish "${lanes[@]}" 2>/dev/null || rc=$?
   if [ "${rc}" -eq "${sequence#*:}" ]; then
      printf '%s\n' "PASS: lanes that exit ${sequence%:*}: ${rc}"
   else
      printf '%s\n' "FAIL: lanes that exit ${sequence%:*}: want ${sequence#*:}, got ${rc}"
      fail=$(( fail + 1 ))
   fi
done
[ "${fail}" -eq 0 ]
