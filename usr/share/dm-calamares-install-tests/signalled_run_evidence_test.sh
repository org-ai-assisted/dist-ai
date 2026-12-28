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
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${here}/../dist-ai-tests-common/proc-lib.bash"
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
[ "$1" != 'showvminfo' ] || printf '%s\n' 'VBox log text'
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
if [ "${RUN_ENDS:-}" = 'normally' ]; then
   run_finished='true'
   exit 0
fi
printf '%s\n' 'ready' >> "${RECORD}"
while true; do
   sleep 0.2
done
EOF
## The screen text check, killed with the rest of its process group by dm-vm-lock's TERM.
cat > "${work}/text-assert" <<'EOF'
#!/bin/bash
kill -TERM 0
sleep 5
EOF
mkdir --parents -- "${work}/bin"
cat > "${work}/bin/grim" <<'EOF'
#!/bin/bash
printf '%s\n' 'PNG' > "$1"
EOF
printf '%s\n' '#!/bin/bash' 'exit 1' > "${work}/bin/vbox-host-shot"
chmod 0755 -- "${work}/bin/vbox-host-shot" "${work}/guestctl" "${work}/vboxmanage" "${work}/driver" "${work}/text-assert" "${work}/bin/grim"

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
      proc_term_when_logged ready "${work}/record" \
      "${work}/driver" "${here}/../../bin/dm-calamares-install" "${work}/shots" "${work}/check.log" >/dev/null 2>&1 || true
}
powered_off() { grep --quiet --line-regexp --fixed-strings -- 'controlvm testvm poweroff' "${work}/record"; }

killed_run hang
assert "hanging screenshot: the VM is powered off before the KILL" powered_off

killed_run ok
assert "the VM is powered off" powered_off
assert "the failure screen is published" test -s "${work}/shots/99-failure.png"
assert "the VBox log is kept with the evidence" \
   grep --quiet --recursive --include=VBox.log --fixed-strings -- 'VBox log text' "${work}/home/vm-failures"
assert "the check log says FAILED" grep --quiet --fixed-strings -- 'FAILED (rc=143)' "${work}/check.log"
assert "no success story is published" test -z "$(compgen -G "${work}/shots/7*" || true)"

## A run that ended normally. $1: how the screenshot tool behaves. $2: capture mode. $3: golden dir.
finished_run() {
   true > "${work}/record"
   finished_rc=0
   PATH="${work}/bin:${PATH}" RUN_ENDS=normally VBOX_CAPTURE_LIMIT_S=1 STUB_MODE="$1" STORY_CAPTURE="$2" \
      CALAMARES_GOLDEN_DIR="$3" IMAGE_TEXT_ASSERT="${work}/text-assert" IMAGE_DUP_CHECK=true RECORD="${work}/record" \
      HOME="${work}/home" GUESTCTL="${work}/guestctl" VBOXMANAGE="${work}/vboxmanage" VBOX_EXEC_LOCAL=true \
      timeout --kill-after=1 20 setsid --wait \
      "${work}/driver" "${here}/../../bin/dm-calamares-install" "${work}/shots" "${work}/check.log" >/dev/null 2>&1 \
      || finished_rc=$?
}

mkdir --parents -- "${work}/golden" "${work}/no-golden"
printf '%s\n' 'Welcome' > "${work}/golden/welcome.tokens"

safe-rm --force -- "${work}"/shots/*.png
finished_run hang window "${work}/no-golden"
assert "hanging screenshot in window mode: the VM is powered off" powered_off

safe-rm --force -- "${work}"/shots/*.png
printf '%s\n' 'PNG' > "${work}/shots/31-welcome.png"
finished_run ok framebuffer "${work}/golden"
assert "a killed content gate fails the run (rc=${finished_rc})" test "${finished_rc}" -eq 1

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
