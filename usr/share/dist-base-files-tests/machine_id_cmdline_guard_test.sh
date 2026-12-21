#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the dist-base-files-tests siblings.

## Regression test for dist-base-files.preinst etc_machine_id_modify: it must NOT clobber a
## machine-id the PLATFORM assigned via the kernel cmdline (systemd.machine_id=, as Qubes R4.3
## does), yet still impose the static anti-fingerprinting id everywhere else. Sources the REAL
## preinst (source-able: the bottom guard runs main only when EXECUTED by dpkg) and calls the real
## function with its path seams pointed at a temp tree. Drives the REAL helper-scripts
## get-kernel-param (no reimplemented parser) via its cmdline-file arg. `ischroot` is shadowed by a
## PATH stub whose exit is set per case (default: not-a-chroot), so the chroot term is deterministic
## wherever this runs.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Resolve the REAL preinst: a checkout via DIST_BASE_FILES_REPO, else the installed maintainer
## script. Sourcing it defines etc_machine_id_modify without executing main (source-able guard).
[ -v DIST_BASE_FILES_REPO ] || DIST_BASE_FILES_REPO=""
if [ -n "${DIST_BASE_FILES_REPO}" ]; then
   preinst="${DIST_BASE_FILES_REPO}/debian/dist-base-files.preinst"
else
   preinst="/var/lib/dpkg/info/dist-base-files.preinst"
fi
[ -r "${preinst}" ] || { printf '%s\n' "FATAL: dist-base-files.preinst not found/readable at ${preinst}" >&2; exit 1; }

## helper-scripts get-kernel-param (+ its python package) from the checkout when HELPER_SCRIPTS_PATH
## is set, else the installed copy. Required dependency -- absence is FATAL, never a silent skip.
[ -n "${HELPER_SCRIPTS_PATH:-}" ] || HELPER_SCRIPTS_PATH=""
hs_bin=""
if [ -n "${HELPER_SCRIPTS_PATH}" ]; then
   hs_bin="${HELPER_SCRIPTS_PATH}/usr/bin"
   ## An explicitly selected checkout is honored EXACTLY: if it lacks get-kernel-param, FATAL rather
   ## than let PATH fall through to the installed /usr copy (which would silently test the wrong
   ## subject -- the absent-checkout fail-closed contract).
   if [ ! -x "${hs_bin}/get-kernel-param" ]; then
      printf '%s\n' "FATAL: HELPER_SCRIPTS_PATH set but '${hs_bin}/get-kernel-param' is not executable" >&2
      exit 1
   fi
   ## The CLI does `from kernel_cmdline... import` -- make the checkout's package importable.
   export PYTHONPATH="${HELPER_SCRIPTS_PATH}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}"
fi

work="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked via the EXIT trap, not a straight-line call
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## ischroot stub: exits per TEST_ISCHROOT_RC (default 1 = not-a-chroot). Shadows the real binary so
## the guard's `! ischroot --default-false` term is deterministic here.
stubdir="${work}/stub"
mkdir --parents -- "${stubdir}"
cat > "${stubdir}/ischroot" <<'STUB'
#!/bin/sh
exit "${TEST_ISCHROOT_RC:-1}"
STUB
chmod +x -- "${stubdir}/ischroot"

## Minimal bin for the "get-kernel-param absent" case: only the coreutils the function needs, so
## `command -v get-kernel-param` fails even though helper-scripts is installed on this host.
minbin="${work}/minbin"
mkdir --parents -- "${minbin}"
for util in cat tee mkdir touch; do
   ## Merged-/usr Debian: these coreutils live in /usr/bin. A dangling link fails the case loudly.
   ln --symbolic -- "/usr/bin/${util}" "${minbin}/${util}"
done

normal_path="${stubdir}${hs_bin:+:${hs_bin}}:${PATH}"
noget_path="${stubdir}:${minbin}"

## Preflight: the real get-kernel-param must run (required dep). FATAL, not skip, if broken.
printf '%s\n' 'BOOT_IMAGE=/vmlinuz systemd.machine_id=1234567890abcdef1234567890abcdef ro' > "${work}/cmdline.preflight"
if ! PATH="${normal_path}" get-kernel-param systemd.machine_id "${work}/cmdline.preflight" >/dev/null 2>&1; then
   printf '%s\n' "FATAL: get-kernel-param not runnable (PATH=${hs_bin:-system}, PYTHONPATH=${PYTHONPATH:-unset})" >&2
   exit 1
fi

# shellcheck disable=SC1090  # subject preinst path resolved at runtime from DIST_BASE_FILES_REPO
source "${preinst}"
if ! declare -F etc_machine_id_modify >/dev/null; then
   printf '%s\n' "FATAL: sourcing ${preinst} did not define etc_machine_id_modify" >&2
   exit 1
fi

static_id="b08dfa6083e7567a1921a715000001fb"
plat_id="d2ca5c213a394b458c63c2d4a7eae20d"

pass=0
fail=0
check() {
   local desc="$1" want="$2" got="$3"
   if [ "${got}" = "${want}" ]; then
      pass=$(( pass + 1 )); printf '%s\n' "PASS: ${desc}"
   else
      fail=$(( fail + 1 )); printf '%s\n' "FAIL: ${desc} -- got [${got}], want [${want}]"
   fi
}

## Build a fresh case sandbox: a machine-id file (preset content), a cmdline file, an empty do_once
## dir, and a runtime dir that either exists or not. Echoes nothing; sets the per-case seam vars.
case_n=0
setup_case() {
   case_n=$(( case_n + 1 ))
   c_dir="${work}/case${case_n}"
   mkdir --parents -- "${c_dir}"
   machine_id_file="${c_dir}/machine-id"
   do_once_dir="${c_dir}/do_once"
   kernel_cmdline_file="${c_dir}/cmdline"
   systemd_runtime_dir="${c_dir}/run-systemd-system"
}

## 1. CANARY (Qubes-live): runtime present, not-a-chroot, cmdline carries a real id, marker absent
##    -> file left at the platform id. RED on the pre-guard preinst (it overwrites to static_id).
setup_case
printf '%s' "${plat_id}" > "${machine_id_file}"
printf '%s\n' "BOOT_IMAGE=/vmlinuz systemd.machine_id=${plat_id} ro quiet" > "${kernel_cmdline_file}"
mkdir --parents -- "${systemd_runtime_dir}"
(
   PATH="${normal_path}" TEST_ISCHROOT_RC=1 \
      machine_id_file="${machine_id_file}" do_once_dir="${do_once_dir}" \
      kernel_cmdline_file="${kernel_cmdline_file}" systemd_runtime_dir="${systemd_runtime_dir}" \
      etc_machine_id_modify
)
check 'canary: live + cmdline id -> platform id kept' "${plat_id}" "$(cat "${machine_id_file}")"
## The platform-id skip is STICKY: it writes the do_once marker so a later run that cannot read the
## cmdline (get-kernel-param briefly absent) cannot revisit and clobber it. RED before the marker write.
check 'platform-id skip writes the do_once marker (sticky)' 'yes' \
   "$([ -e "${do_once_dir}/etc_machine_id_modify_version_1" ] && printf '%s' yes || printf '%s' no)"

## 2. No platform id (live, not-a-chroot, cmdline lacks it) -> static id imposed.
setup_case
printf '%s' "00000000000000000000000000000000" > "${machine_id_file}"
printf '%s\n' "BOOT_IMAGE=/vmlinuz ro quiet" > "${kernel_cmdline_file}"
mkdir --parents -- "${systemd_runtime_dir}"
(
   PATH="${normal_path}" TEST_ISCHROOT_RC=1 \
      machine_id_file="${machine_id_file}" do_once_dir="${do_once_dir}" \
      kernel_cmdline_file="${kernel_cmdline_file}" systemd_runtime_dir="${systemd_runtime_dir}" \
      etc_machine_id_modify
)
check 'live, no cmdline id -> static id imposed' "${static_id}" "$(cat "${machine_id_file}")"

## 3. Build chroot (runtime dir ABSENT) even with a cmdline id -> static id imposed (short-circuits
##    before reading the cmdline; the cmdline here is the builder's, not the target's).
setup_case
printf '%s' "00000000000000000000000000000000" > "${machine_id_file}"
printf '%s\n' "BOOT_IMAGE=/vmlinuz systemd.machine_id=${plat_id} ro" > "${kernel_cmdline_file}"
## systemd_runtime_dir intentionally NOT created.
(
   PATH="${normal_path}" TEST_ISCHROOT_RC=1 \
      machine_id_file="${machine_id_file}" do_once_dir="${do_once_dir}" \
      kernel_cmdline_file="${kernel_cmdline_file}" systemd_runtime_dir="${systemd_runtime_dir}" \
      etc_machine_id_modify
)
check 'build chroot (no /run/systemd/system) -> static id imposed' "${static_id}" "$(cat "${machine_id_file}")"

## 4. Secondary guard: runtime present but ischroot says IN-chroot, with a cmdline id -> static id
##    imposed (the host-/run-bind-mounted-into-a-chroot edge the primary term would miss).
setup_case
printf '%s' "00000000000000000000000000000000" > "${machine_id_file}"
printf '%s\n' "BOOT_IMAGE=/vmlinuz systemd.machine_id=${plat_id} ro" > "${kernel_cmdline_file}"
mkdir --parents -- "${systemd_runtime_dir}"
(
   PATH="${normal_path}" TEST_ISCHROOT_RC=0 \
      machine_id_file="${machine_id_file}" do_once_dir="${do_once_dir}" \
      kernel_cmdline_file="${kernel_cmdline_file}" systemd_runtime_dir="${systemd_runtime_dir}" \
      etc_machine_id_modify
)
check 'ischroot=in-chroot + cmdline id -> static id imposed' "${static_id}" "$(cat "${machine_id_file}")"

## 5. get-kernel-param absent (helper-scripts not yet unpacked) -> static id imposed (fallback).
setup_case
printf '%s' "00000000000000000000000000000000" > "${machine_id_file}"
printf '%s\n' "BOOT_IMAGE=/vmlinuz systemd.machine_id=${plat_id} ro" > "${kernel_cmdline_file}"
mkdir --parents -- "${systemd_runtime_dir}"
(
   PATH="${noget_path}" TEST_ISCHROOT_RC=1 \
      machine_id_file="${machine_id_file}" do_once_dir="${do_once_dir}" \
      kernel_cmdline_file="${kernel_cmdline_file}" systemd_runtime_dir="${systemd_runtime_dir}" \
      etc_machine_id_modify
)
check 'get-kernel-param absent -> static id imposed' "${static_id}" "$(cat "${machine_id_file}")"

## 6. do_once marker present -> early return, file untouched (short-circuit, even on a live Qubes).
setup_case
printf '%s' "cafecafecafecafecafecafecafecafe" > "${machine_id_file}"
printf '%s\n' "BOOT_IMAGE=/vmlinuz systemd.machine_id=${plat_id} ro" > "${kernel_cmdline_file}"
mkdir --parents -- "${systemd_runtime_dir}" "${do_once_dir}"
touch -- "${do_once_dir}/etc_machine_id_modify_version_1"
(
   PATH="${normal_path}" TEST_ISCHROOT_RC=1 \
      machine_id_file="${machine_id_file}" do_once_dir="${do_once_dir}" \
      kernel_cmdline_file="${kernel_cmdline_file}" systemd_runtime_dir="${systemd_runtime_dir}" \
      etc_machine_id_modify
)
check 'do_once marker present -> file untouched' "cafecafecafecafecafecafecafecafe" "$(cat "${machine_id_file}")"

## 7. Malformed cmdline id (not 32 lowercase hex) -> static id imposed: systemd would reject it and
##    fall back to /etc/machine-id too, so the guard must NOT treat it as platform-assigned. RED on
##    the pre-validation preinst (it skipped on any non-empty, non-sentinel value).
setup_case
printf '%s' "00000000000000000000000000000000" > "${machine_id_file}"
printf '%s\n' "BOOT_IMAGE=/vmlinuz systemd.machine_id=deadbeef ro" > "${kernel_cmdline_file}"
mkdir --parents -- "${systemd_runtime_dir}"
(
   PATH="${normal_path}" TEST_ISCHROOT_RC=1 \
      machine_id_file="${machine_id_file}" do_once_dir="${do_once_dir}" \
      kernel_cmdline_file="${kernel_cmdline_file}" systemd_runtime_dir="${systemd_runtime_dir}" \
      etc_machine_id_modify
)
check 'malformed cmdline id -> static id imposed' "${static_id}" "$(cat "${machine_id_file}")"

printf '%s\n' "" "$(basename -- "$0"): ${pass} pass, ${fail} fail"
[ "${fail}" -eq 0 ] || exit 1
exit 0
