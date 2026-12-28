#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs the real dm-mount-vdi, dm-unmount-vdi and dm-unmount-vdi-force with stub
## tools and a stub derivative-maker environment:
##  - they do not abort because of an unset variable
##  - guestmount finds the root partition itself, its number varies
##  - root made the mount, so root removes it
##  - the unmount returns only after guestmount is done writing to the disk

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

packages_folder="${DERIVATIVE_MAKER_DIR:-${HOME}/derivative-maker}/packages/kicksecure"
script_folder="${DM_VDI_SCRIPT_FOLDER:-${DEVELOPER_META_FILES_DIR:-${packages_folder}/developer-meta-files}/usr/bin}"
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_PATH:-${packages_folder}/helper-scripts}"
for script in dm-mount-vdi dm-unmount-vdi dm-unmount-vdi-force; do
  if [ ! -x "${script_folder}/${script}" ]; then
    printf '%s\n' "FATAL: not found: '${script_folder}/${script}'; set DEVELOPER_META_FILES_DIR or DERIVATIVE_MAKER_DIR." >&2
    exit 1
  fi
done

work_folder="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${work_folder}"
}
trap cleanup EXIT

failure_count=0
check() {
  local description="$1"
  shift
  if "$@"; then
    printf '%s\n' "PASS: ${description}"
  else
    printf '%s\n' "FAIL: ${description}"
    failure_count=$(( failure_count + 1 ))
  fi
}
gone() {
  [ ! -e "$1" ]
}

export HOME="${work_folder}/home"
export CALL_LOG="${work_folder}/calls"
export CHROOT_FOLDER="${work_folder}/image"
stub_folder="${work_folder}/stub"
help_steps_folder="${HOME}/derivative-maker/help-steps"
mkdir --parents -- "${stub_folder}" "${help_steps_folder}" "${HOME}/VirtualBox VMs/test-vm"
touch -- "${HOME}/VirtualBox VMs/test-vm/disk.vdi" "${CALL_LOG}"

cat > "${help_steps_folder}/pre" <<'EOT'
red="" green="" cyan="" bold="" reset=""
root_check() { true; }
EOT
cat > "${help_steps_folder}/variables" <<'EOT'
HOMEVAR="${HOME}"
VMNAME="test-vm"
SUDO_TO_ROOT="as-root"
dist_source_help_steps_folder="${HOME}/derivative-maker/help-steps"
EOT
cat > "${stub_folder}/as-root" <<'EOT'
#!/bin/bash
printf '%s\n' "as-root $*" >> "${CALL_LOG}"
AS_ROOT=1 exec "$@"
EOT
cat > "${stub_folder}/guestmount" <<'EOT'
#!/bin/bash
printf '%s\n' "root=${AS_ROOT:-0} guestmount $*" >> "${CALL_LOG}"
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--pid-file" ]; then
    ## Like guestmount: still busy for a while after the unmount. The outer
    ## shell reaps the worker, because PID 1 of a CI container does not, and
    ## 'tail --pid' waits for a zombie. Ends by itself if nothing unmounts.
    (
      (
        for (( i = 0; i < 300; i++ )); do
          [ ! -e "${CALL_LOG}.unmounted" ] || break
          sleep 0.1
        done
        sleep 1
        touch -- "${CALL_LOG}.written"
      ) &
      printf '%s\n' "$!" > "$2"
      wait
    ) >/dev/null 2>&1 &
    until [ -s "$2" ]; do sleep 0.1; done
  fi
  shift
done
EOT
cat > "${stub_folder}/guestunmount" <<'EOT'
#!/bin/bash
printf '%s\n' "root=${AS_ROOT:-0} guestunmount $*" >> "${CALL_LOG}"
touch -- "${CALL_LOG}.unmounted"
EOT
for name in unprevent-daemons-from-starting unchroot-raw; do
  cat > "${help_steps_folder}/${name}" <<'EOT'
#!/bin/bash
printf '%s\n' "${0##*/} $*" >> "${CALL_LOG}"
EOT
done
for name in VBoxManage sync; do
  printf '%s\n' '#!/bin/bash' 'true' > "${stub_folder}/${name}"
done
chmod +x -- "${stub_folder}/"* "${help_steps_folder}/un"*
export PATH="${stub_folder}:${PATH}"

for unmount_script in dm-unmount-vdi dm-unmount-vdi-force; do
  safe-rm --force -- "${CALL_LOG}.unmounted" "${CALL_LOG}.written"
  true > "${CALL_LOG}"

  check "dm-mount-vdi exits 0" "${script_folder}/dm-mount-vdi" --flavor test 2>/dev/null
  check "guestmount runs as root and finds the partitions itself" \
    grep --quiet -- '^root=1 guestmount .*--inspector' "${CALL_LOG}"

  check "${unmount_script} exits 0" timeout --kill-after=5 20 "${script_folder}/${unmount_script}" --flavor test 2>/dev/null
  check "${unmount_script} unmounts as root" \
    grep --quiet --line-regexp --fixed-strings -- "root=1 guestunmount ${CHROOT_FOLDER}" "${CALL_LOG}"
  ## A strict umask makes the pid file readable for root only.
  check "${unmount_script} reads the pid file as root" \
    grep --quiet --line-regexp --fixed-strings -- "as-root cat -- ${CHROOT_FOLDER}.guestmount.pid" "${CALL_LOG}"
  check "${unmount_script} waits until the disk is written" test -e "${CALL_LOG}.written"
  check "${unmount_script} removes the mount folder" gone "${CHROOT_FOLDER}"
  check "${unmount_script} removes the pid file" gone "${CHROOT_FOLDER}.guestmount.pid"
  touch -- "${CALL_LOG}.unmounted"
done
for name in unprevent-daemons-from-starting unchroot-raw; do
  check "dm-unmount-vdi-force hands its options on to ${name}" \
    grep --quiet --line-regexp --fixed-strings -- "${name} --flavor test" "${CALL_LOG}"
done

if [ "${failure_count}" -ne 0 ]; then
  printf '%s\n' "${failure_count} checks failed"
  exit 1
fi
printf '%s\n' "All checks passed"
