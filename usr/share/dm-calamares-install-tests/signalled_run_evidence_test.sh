#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## A killed install run must publish its failure screen, not a "run complete" story: bash hands the
## EXIT trap status 0 in that case. Kills a script that holds the REAL on_exit; the VM tools are stubs.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
work="$(mktemp --directory --tmpdir signalled-run.XXXXXX)"
# shellcheck disable=SC2317  # invoked via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

mkdir --parents -- "${work}/home" "${work}/shots"
cat > "${work}/guestctl" <<'EOF'
#!/bin/bash
[ "${STUB_MODE:-}" != 'hang' ] || exec sleep 60
[ "$2" != 'shot' ] || printf '%s\n' 'PNG' > "$3"
EOF
cat > "${work}/vboxmanage" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${RECORD}"
EOF
## args: <tool> <shot-dir> <check-log>
cat > "${work}/driver" <<'EOF'
#!/bin/bash
set -o errexit
source "$1"
vm='testvm'
vm_started='true'
keep_failed='false'
shot_dir="$2"
check_log="$3"
trap on_exit EXIT
while true; do
   sleep 0.2
done
EOF
chmod 0755 -- "${work}/guestctl" "${work}/vboxmanage" "${work}/driver"

pass=0
fail=0
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 ))
      printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 ))
      printf '%s\n' "FAIL: ${label}"
   fi
}

## A killed run, as dm-vm-lock ends one: TERM, then KILL 30s later. $1: how the screenshot tool behaves.
killed_run() {
   true > "${work}/record"
   true > "${work}/check.log"
   STUB_MODE="$1" RECORD="${work}/record" HOME="${work}/home" GUESTCTL="${work}/guestctl" \
      VBOXMANAGE="${work}/vboxmanage" STORY_CAPTURE=framebuffer VBOX_EXEC_LOCAL=true run_finished=true \
      timeout --signal=TERM --kill-after=30 2 \
      "${work}/driver" "${here}/../../bin/dm-calamares-install" "${work}/shots" "${work}/check.log" >/dev/null 2>&1 || true
}
powered_off() { grep --quiet --line-regexp --fixed-strings -- 'controlvm testvm poweroff' "${work}/record"; }

killed_run hang
assert "hanging screenshot: the VM is powered off before the KILL" powered_off

killed_run ok
assert "the VM is powered off" powered_off
assert "the failure screen is published" test -s "${work}/shots/99-failure.png"
assert "the check log says FAILED" grep --quiet --fixed-strings -- 'FAILED (rc=143)' "${work}/check.log"
assert "no success story is published" test -z "$(compgen -G "${work}/shots/7*" || true)"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
