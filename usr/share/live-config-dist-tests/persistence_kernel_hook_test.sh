#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## persistence-boot-sync: under a persistent live overlay, copies the
## just-installed kernel+initrd onto the unencrypted persistbootx boot area and
## rewrites its grub.cfg. The kernel postinst.d hook zz-live-persistence-boot-sync
## is a thin strict-mode wrapper that delegates to it, so this drives the REAL
## persistence-boot-sync + REAL persistent-boot.sh helper directly (where the logic
## and all the env seams live) and separately asserts the hook delegates to it. It
## gates on the overlay token on the kernel cmdline and resolves the boot device
## via a seam, so the only stubs needed are the root mount/umount/mountpoint
## commands (pure isolation). No root, no device, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v LIVE_CONFIG_DIST_REPO ] || LIVE_CONFIG_DIST_REPO=""
if [ -n "${LIVE_CONFIG_DIST_REPO}" ]; then
   hook="${LIVE_CONFIG_DIST_REPO}/etc/kernel/postinst.d/zz-live-persistence-boot-sync"
   subject="${LIVE_CONFIG_DIST_REPO}/usr/bin/persistence-boot-sync"
else
   hook='/etc/kernel/postinst.d/zz-live-persistence-boot-sync'
   subject='/usr/bin/persistence-boot-sync'
fi
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: persistence-boot-sync not readable: ${subject}" >&2
   exit 1
fi
## The hook invokes /usr/bin/persistence-boot-sync DIRECTLY (not `bash <path>`), so a
## lost +x bit makes the real hook exit 126 and ABORT the kernel upgrade. run_hook
## drives the subject by direct exec for that exact fidelity; assert +x up front too
## so the regression fails with a clear message instead of a bare 126.
if [ ! -x "${subject}" ]; then
   printf '%s\n' "FATAL: persistence-boot-sync not executable: ${subject}" >&2
   exit 1
fi
## The hook must stay a THIN delegate to persistence-boot-sync: this suite only runs
## the subject (where the behaviour lives), so the hook itself is covered ONLY here.
## Guard the contract STRUCTURALLY -- after dropping the shebang, comments, blank lines
## and the strict-mode preamble, exactly one effective line must remain AND it must
## invoke persistence-boot-sync. A bare substring match would green-light a hook that
## merely NAMES it in a comment and then exits nonzero (aborting the kernel upgrade) or
## does its own unsafe copy.
if [ ! -r "${hook}" ]; then
   printf '%s\n' "FATAL: hook not readable: ${hook}" >&2
   exit 1
fi
hook_effective="$( grep -vE '^#!|^[[:space:]]*(#|$|set[[:space:]]|shopt[[:space:]]|export[[:space:]])' -- "${hook}" || true )"
hook_effective_count="$( printf '%s\n' "${hook_effective}" | grep -c '[^[:space:]]' || true )"
## The sole effective line must INVOKE persistence-boot-sync as its command, not merely
## CONTAIN the name: a trailing comment ('exit 1 # persistence-boot-sync') must NOT pass. Drop
## a trailing comment, tokenise on whitespace (so any run of spaces/tabs after an optional
## 'exec' is handled -- read collapses IFS whitespace), drop a leading path, and require the
## command word to be persistence-boot-sync.
## SCOPE: catches a hook that stops delegating or names the binary only in a comment -- a
## realistic maintainer refactor. NOT a shell parser: it does not defend against a DELIBERATELY
## crafted hook (a command substitution, a trailing ';cmd', a control char). The hook is a
## reviewed in-repo file, not adversarial input.
hook_cmd_line="${hook_effective%%[[:space:]]#*}"
read -r hook_w1 hook_w2 _ <<< "${hook_cmd_line}" || true
if [ "${hook_w1}" = 'exec' ]; then
   hook_w1="${hook_w2}"
fi
hook_cmd="${hook_w1##*/}"
if [ "${hook_effective_count}" -ne 1 ] || [ "${hook_cmd}" != 'persistence-boot-sync' ]; then
   printf '%s\n' "FATAL: hook '${hook}' is not a thin delegate to persistence-boot-sync" >&2
   exit 1
fi

[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""
if [ -z "${HELPER_SCRIPTS_PATH}" ] && [ -n "${LIVE_CONFIG_DIST_REPO}" ]; then
   HELPER_SCRIPTS_PATH="$(dirname -- "${LIVE_CONFIG_DIST_REPO}")/helper-scripts"
fi
if [ ! -r "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/persistent-boot.sh" ]; then
   printf '%s\n' "FATAL: persistent-boot.sh not under HELPER_SCRIPTS_PATH='${HELPER_SCRIPTS_PATH}'" >&2
   exit 1
fi

pass_count=0
fail_count=0
pass() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $1"; }
fail() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $1"; }

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## Stub the root-only commands. mount records its target and no-ops (the hook then
## writes into that real dir); mountpoint is always false so the hook's EXIT trap
## leaves the populated dir for inspection.
sb="${work}/bin"
mkdir --parents -- "${sb}"
printf '%s\n' '#!/bin/bash' "printf '%s\\n' \"\${!#}\" > \"${work}/mountdir\"" "printf '%s\\n' \"\$*\" > \"${work}/mountargs\"" 'exit 0' > "${sb}/mount"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${sb}/mountpoint"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${sb}/umount"
chmod +x "${sb}/mount" "${sb}/mountpoint" "${sb}/umount"

srcboot="${work}/srcboot"
mkdir --parents -- "${srcboot}"
printf '%s' 'KERNEL' > "${srcboot}/vmlinuz-9.9.9"
printf '%s' 'INITRD' > "${srcboot}/initrd.img-9.9.9"

## The hook takes the kernel options from here. Not from the host: it can have none.
grub_default="${work}/grub"
printf '%s\n' 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"' > "${grub_default}"

cmd_plain="${work}/cmd_plain"
printf '%s\n' 'BOOT_IMAGE=/live/vmlinuz root=live:CDLABEL=DM_LIVE rd.live.overlay.overlayfs=1 rd.live.overlay=LABEL=persistence:/live/overlay quiet' > "${cmd_plain}"
cmd_enc="${work}/cmd_enc"
printf '%s\n' 'BOOT_IMAGE=/live/vmlinuz root=live:CDLABEL=DM_LIVE rd.live.overlay.overlayfs=1 rd.live.overlay=LABEL=persistence:/live/overlay rd.luks.uuid=40e273d7-4e63-4459-b16f-ba3df4374905 quiet' > "${cmd_enc}"
cmd_notlive="${work}/cmd_notlive"
printf '%s\n' 'BOOT_IMAGE=/vmlinuz root=/dev/sda2 ro quiet' > "${cmd_notlive}"
## dracut allows the overlay label WITHOUT a subpath -- the gate must still fire
## AND fully sync. A real live cmdline always carries root=live:CDLABEL=<vol> (how
## persistent_boot_cmdline derives the ISO volume label); only the OVERLAY token is
## pathless here.
cmd_pathless="${work}/cmd_pathless"
printf '%s\n' 'BOOT_IMAGE=/live/vmlinuz root=live:CDLABEL=DM_LIVE rd.live.image rd.live.overlay=LABEL=persistence rd.live.overlay.overlayfs=1 quiet' > "${cmd_pathless}"
## A different label that merely has 'persistence' as a prefix must NOT match.
cmd_substr="${work}/cmd_substr"
printf '%s\n' 'BOOT_IMAGE=/live/vmlinuz rd.live.image rd.live.overlay=LABEL=persistence-old:/x rd.live.overlay.overlayfs=1 quiet' > "${cmd_substr}"
## A different label that merely ENDS with 'persistence' (get-kernel-param returns
## 'LABEL=mypersistence:/x') must NOT match either -- the SUFFIX case. An unanchored
## '=~ persistence(:|...)' false-matches this (persistence is at the tail before ':'),
## which is why the gate anchors on '^LABEL=persistence'. This canary fails on the
## unanchored regex (hook would mount+sync) and passes on the anchored one.
cmd_suffix="${work}/cmd_suffix"
printf '%s\n' 'BOOT_IMAGE=/live/vmlinuz rd.live.image rd.live.overlay=LABEL=mypersistence:/x rd.live.overlay.overlayfs=1 quiet' > "${cmd_suffix}"

## Run the hook with the mount stubs on PATH, the boot device forced via the seam,
## the cmdline and kernel source pointed at the fixtures. TMPDIR stays in the
## workdir so the hook's own mktemp mount_dir is cleaned up with it.
## HOOK_RC carries the hook's exit code out of run_hook (its own subshell would
## otherwise lose it). A kernel postinst.d hook MUST exit 0 on EVERY path -- a
## nonzero return aborts the kernel upgrade (half-configured dpkg). This is the
## hook's whole best-effort contract, so assert_rc0 is checked after every
## scenario, not only the sync ones.
HOOK_RC=0
run_hook() {
   HOOK_RC=0
   safe-rm --force -- "${work}/mountdir"
   ## Drive the CHECKOUT's get-kernel-param: the subject invokes it as a bare /usr/bin
   ## binary via PATH (production installs it from helper-scripts), with its kernel_cmdline
   ## module on PYTHONPATH. Wire both from HELPER_SCRIPTS_PATH so the suite tests the source
   ## under test, never a system install that may be absent or drifted.
   ## $3 overrides the mount-stub sandbox dir (default ${sb}); the planted-symlink case
   ## passes ${sb_evil} so it STILL wires the checkout get-kernel-param + PYTHONPATH and
   ## so reaches the mount/symlink logic -- otherwise the gate at line 1 of the subject
   ## finds no get-kernel-param, exits 0, and the "no escape" assert passes vacuously.
   PATH="${3:-${sb}}:${2}/usr/bin:${PATH}" \
      PYTHONPATH="${2}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}" \
      TMPDIR="${work}" \
      HELPER_SCRIPTS_PATH="${2}" \
      LIVE_PERSISTENCE_KERNEL_SRC="${srcboot}" \
      PERSISTENT_BOOT_CMDLINE_FILE="${1}" \
      PERSISTENT_BOOT_GRUB_DEFAULT="${grub_default}" \
      PERSISTENT_BOOT_DEVICE=/dev/fake-persistbootx \
      "${subject}" 9.9.9 > "${work}/hook.log" 2>&1 || HOOK_RC=$?
}
assert_rc0() {
   if [ "${HOOK_RC}" -eq 0 ]; then
      pass "$1: hook exited 0 (never aborts the kernel upgrade)"
   else
      fail "$1: hook exited ${HOOK_RC} (would abort dpkg)"
   fi
}

LAST_CFG=''
assert_synced() {
   local label mount_dir cfg
   label="$1"
   LAST_CFG=''
   if [ ! -r "${work}/mountdir" ]; then
      fail "${label}: hook did not mount a boot device"
      return
   fi
   mount_dir="$(cat -- "${work}/mountdir")"
   if [ -e "${mount_dir}/boot/vmlinuz-9.9.9" ] && [ -e "${mount_dir}/boot/initrd.img-9.9.9" ]; then
      pass "${label}: kernel+initrd copied into the boot area"
   else
      fail "${label}: kernel+initrd not copied"
   fi
   cfg="${mount_dir}/boot/grub/grub.cfg"
   if [ -r "${cfg}" ] && grep --quiet 'vmlinuz-9.9.9' "${cfg}" \
      && grep --quiet 'rd.live.overlay=LABEL=persistence:/live/overlay' "${cfg}"; then
      pass "${label}: grub.cfg written for the new kernel"
      LAST_CFG="${cfg}"
   else
      fail "${label}: grub.cfg missing or wrong"
      cat -- "${work}/hook.log"
   fi
}

## --- plaintext: no rd.luks.uuid ---------------------------------------------
run_hook "${cmd_plain}" "${HELPER_SCRIPTS_PATH}"
assert_rc0 'plaintext'
assert_synced 'plaintext'
if [ -n "${LAST_CFG}" ] && ! grep --quiet 'rd.luks.uuid=' "${LAST_CFG}"; then
   pass "plaintext: no rd.luks.uuid in the boot cmdline"
else
   fail "plaintext: unexpected rd.luks.uuid (or no cfg)"
fi

if grep --quiet --regexp='^--types ext4 --options nodev,nosuid,noexec,nosymfollow -- ' "${work}/mountargs"; then
   pass "plaintext: boot partition mounted with restrictive options"
else
   fail "plaintext: boot partition mounted without restrictive options"
fi

## --- encrypted: rd.luks.uuid carried from the cmdline -----------------------
run_hook "${cmd_enc}" "${HELPER_SCRIPTS_PATH}"
assert_rc0 'encrypted'
assert_synced 'encrypted'
if [ -n "${LAST_CFG}" ] && grep --quiet 'rd.luks.uuid=40e273d7-4e63-4459-b16f-ba3df4374905' "${LAST_CFG}"; then
   pass "encrypted: rd.luks.uuid carried into the boot cmdline"
else
   fail "encrypted: rd.luks.uuid not carried"
fi

## --- gate: a non-persistent (installed/amnesic) cmdline is a no-op ----------
run_hook "${cmd_notlive}" "${HELPER_SCRIPTS_PATH}"
assert_rc0 'gate-notlive'
if [ ! -r "${work}/mountdir" ]; then
   pass "gate: no overlay token on the cmdline -> hook does nothing"
else
   fail "gate: hook acted without the overlay token"
fi

## --- gate: pathless overlay token still fires -------------------------------
run_hook "${cmd_pathless}" "${HELPER_SCRIPTS_PATH}"
assert_rc0 'gate-pathless'
if [ -r "${work}/mountdir" ]; then
   pass "gate: pathless 'LABEL=persistence' (no subpath) still syncs"
else
   fail "gate: pathless overlay token wrongly skipped"
fi
## The pathless gate must not just MOUNT -- it must fully sync (copy + grub.cfg).
assert_synced 'pathless'

## --- gate: a prefix-only label (persistence-old) is NOT matched -------------
run_hook "${cmd_substr}" "${HELPER_SCRIPTS_PATH}"
assert_rc0 'gate-substr'
if [ ! -r "${work}/mountdir" ]; then
   pass "gate: 'persistence-old' does not match the exact label"
else
   fail "gate: prefix label wrongly matched"
fi

## --- gate: a suffix label (mypersistence) is NOT matched (anchor regression) -
run_hook "${cmd_suffix}" "${HELPER_SCRIPTS_PATH}"
assert_rc0 'gate-suffix'
if [ ! -r "${work}/mountdir" ]; then
   pass "gate: 'mypersistence' does not match the exact label"
else
   fail "gate: suffix label wrongly matched (unanchored regex?)"
fi

## --- best-effort: a missing helper never aborts (and does not mount) --------
run_hook "${cmd_plain}" "${work}/no-helper-here"
assert_rc0 'missing-helper'
if [ ! -r "${work}/mountdir" ]; then
   pass "missing helper: hook exits without syncing (dpkg not aborted)"
else
   fail "missing helper: hook proceeded"
fi

## --- REGRESSION: a planted 'boot' symlink must not redirect the copies -------
## The persistbootx fs is unencrypted (offline-attacker-writable). A 'boot -> /etc'
## symlink there would, on the pre-fix code, let 'mkdir --parents' succeed on the
## link and every copy (vmlinuz/initrd/grub.cfg) resolve THROUGH it onto the live
## root fs -- a root arbitrary-write at kernel-upgrade time. A dedicated mount stub
## plants that symlink into the hook's mount target; the hook must refuse it, write
## NOTHING into the evil target, and still exit 0 (best-effort, never abort dpkg).
evil_target="${work}/evil-target"
mkdir --parents -- "${evil_target}"
sb_evil="${work}/bin-evil"
mkdir --parents -- "${sb_evil}"
cp -- "${sb}/mountpoint" "${sb_evil}/mountpoint"
cp -- "${sb}/umount" "${sb_evil}/umount"
## This mount records the target AND plants 'boot -> <evil_target>' in it, exactly
## as a tampered persistbootx fs would carry it.
printf '%s\n' '#!/bin/bash' \
   "printf '%s\\n' \"\${!#}\" > \"${work}/mountdir\"" "printf '%s\\n' \"\$*\" > \"${work}/mountargs\"" \
   "ln --symbolic -- \"${evil_target}\" \"\${!#}/boot\"" \
   'exit 0' > "${sb_evil}/mount"
chmod +x "${sb_evil}/mount"
run_hook "${cmd_plain}" "${HELPER_SCRIPTS_PATH}" "${sb_evil}"
assert_rc0 'planted-symlink'
if [ ! -e "${evil_target}/vmlinuz-9.9.9" ] \
   && [ ! -e "${evil_target}/initrd.img-9.9.9" ] \
   && [ ! -e "${evil_target}/grub/grub.cfg" ]; then
   pass "planted symlink: no write escaped onto the symlink target"
else
   fail "planted symlink: a write escaped through 'boot -> evil'"
fi

printf '%s\n' ""
printf '%s\n' "===== persistence kernel hook: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
