#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dist-ai end-to-end test for the libvirt-dist shared folder, HOST install +
## GUEST mount: the heavy, root, disposable lane. It runs the REAL root install,
## boots a real Whonix-Workstation disk image, and confirms the 9p share mounts
## inside the guest, each account reaches its OWN per-account subdir, the accounts
## are ISOLATED from one another, and files round-trip host<->guest. The
## non-invasive sibling shared_folder_test.sh covers only the host-side attach; this
## lane closes the loop by installing for real + booting.
##
## Per-vm + per-account isolation model: the root libvirt-dist install creates the
## shared ROOT (${LIBVIRT_DIST_SHARED_DIR:-/mnt/shared}) owned user:user mode 0700
## and hands it to the desktop user. user-setup creates a PER-VM subtree
## ${shared_dir}/<domain> and attaches ONLY that as the domain's 9p source
## (accessmode='mapped,fmode=0640,dmode=0750'). The per-vm mount root is traversable
## (0711) so each guest account can reach its own subdir; inside the guest,
## mount-shared creates /mnt/shared/<account> (0700, owned by that account) for each
## account -- no shared group. So this test:
##   - runs the real install and asserts the shared root is owner user, mode 0700
##     (NOT the old root:kvmsf 2770, NOT a world-exposed 0777);
##   - injects the checkout's mount-shared (VM_CONFIG_DIST_REPO, else the installed
##     /usr copy) into the boot overlay, testing THAT code, not the release image's;
##   - boots with the per-vm dir as the 9p source and asserts, for EACH account
##     (user, sysmaint): its /mnt/shared/<account> subdir is owner-<account> 0700,
##     the account can read a host-staged file in it and write one back;
##   - asserts CROSS-ACCOUNT isolation: "user" CANNOT read into "sysmaint"'s subdir
##     (the 0700 per-account dirs isolate the accounts), a real denied access;
##   - asserts the share is mounted nosuid,nodev,noexec,nosymfollow, that a setuid
##     binary placed in it cannot execute, and that a planted symlink is not followed;
##   - asserts the bare mountpoint UNDER the mount is root:root 0755 and a member
##     cannot create a file on it (no setuid drop when NO share mounts);
##   - asserts the HOST backing inode of a guest-written file is mode 0640 (host
##     hardening: fmode forces guest-created host inodes to 0640, so the guest cannot
##     create suid/executable files on the host);
##   - asserts the host<->guest canary round-trips.
##
## Mechanics: a one-shot observer unit, seeded into the throwaway OVERLAY (the
## backing image is never written), gathers the evidence into /mnt/shared and powers
## the guest off, so the lane is deterministic with no console scripting. The boot
## runs the overlay under a direct qemu whose 9p device reproduces what libvirt
## attaches (security_model=mapped, mount_tag=shared), so the guest exercises the
## identical mnt-shared-kvm.service mount path. qemu runs as root (the overlay seed
## needs qemu-nbd); under 9p accessmode=mapped that matches production (mapped is
## owner-independent: the guest-side chown is recorded in host xattrs).
##
## Heavy and privileged: needs KVM/qemu, qemu-nbd (root) to seed the overlay, and
## a Whonix-Workstation qcow2 pointed to by LIBVIRT_DIST_WS_QCOW2. Any of these
## absent -> exit 77 (SKIP), never a failure.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Shared boot plumbing (nbd overlay seed, direct-qemu boot, evidence helpers),
## factored out so this lane and transfer_matrix_test.sh share ONE implementation.
boot_lib="$(dirname -- "$(readlink --canonicalize -- "$0")")/../dist-ai-tests-common/boot-lib.bash"
[ -r "${boot_lib}" ] || boot_lib='/usr/share/dist-ai-tests-common/boot-lib.bash'
if [ ! -r "${boot_lib}" ]; then
  printf '%s\n' "FATAL: boot-lib.bash not found (looked beside the test and in /usr/share)" >&2
  exit 1
fi
# shellcheck source=../dist-ai-tests-common/boot-lib.bash
source "${boot_lib}"

## Resolve the shipped user-setup: a checkout via LIBVIRT_DIST_REPO, else the
## installed package. user-setup honours LIBVIRT_DIST_REPO for its own XML too.
if [ -n "${LIBVIRT_DIST_REPO:-}" ] && [ -x "${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/user-setup" ]; then
  user_setup="${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/user-setup"
elif [ -n "${LIBVIRT_DIST_REPO:-}" ]; then
  ## An explicit LIBVIRT_DIST_REPO is authoritative and REQUIRED (the wire always
  ## sets it): absent user-setup is a broken/stale checkout, not an optional
  ## target -> FAIL loud. A skip would silently pass the gate, and the host-tree
  ## fallthrough would test a different subject (a false green).
  printf '%s\n' "FATAL: LIBVIRT_DIST_REPO set but user-setup absent/non-executable there (broken or stale checkout)." >&2
  exit 1
elif [ -x /usr/libexec/libvirt-dist/user-setup ]; then
  user_setup='/usr/libexec/libvirt-dist/user-setup'
else
  printf '%s\n' "SKIP: libvirt-dist user-setup not found (set LIBVIRT_DIST_REPO or install libvirt-dist)" >&2
  exit 77  ## style-ok: allow-skip: libvirt/qemu stack is an opt-in apt set, absent in the core lane
fi

## Resolve the ROOT install from the same base: it creates the shared root
## (user:user 0700) and hands it to the desktop user. This heavy root lane runs it
## for real.
if [ -n "${LIBVIRT_DIST_REPO:-}" ] && [ -x "${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/install" ]; then
  install_script="${LIBVIRT_DIST_REPO}/usr/libexec/libvirt-dist/install"
elif [ -n "${LIBVIRT_DIST_REPO:-}" ]; then
  ## An explicit LIBVIRT_DIST_REPO is authoritative and REQUIRED (the wire always
  ## sets it): absent install is a broken/stale checkout, not an optional target
  ## -> FAIL loud. A skip would silently pass the gate, and the host-tree
  ## fallthrough would test a different subject (a false green).
  printf '%s\n' "FATAL: LIBVIRT_DIST_REPO set but install absent/non-executable there (broken or stale checkout)." >&2
  exit 1
elif [ -x /usr/libexec/libvirt-dist/install ]; then
  install_script='/usr/libexec/libvirt-dist/install'
else
  printf '%s\n' "SKIP: libvirt-dist install not found (set LIBVIRT_DIST_REPO or install libvirt-dist)" >&2
  exit 77  ## style-ok: allow-skip: libvirt/qemu stack is an opt-in apt set, absent in the core lane
fi

## The boot seeds THIS file into the overlay (overriding the release image's), so
## a fix under test is exercised without rebuilding or reinstalling the package.
if [ -n "${VM_CONFIG_DIST_REPO:-}" ] && [ -r "${VM_CONFIG_DIST_REPO}/usr/libexec/vm-config-dist/mount-shared" ]; then
  mount_shared_src="${VM_CONFIG_DIST_REPO}/usr/libexec/vm-config-dist/mount-shared"
elif [ -r /usr/libexec/vm-config-dist/mount-shared ]; then
  mount_shared_src='/usr/libexec/vm-config-dist/mount-shared'
else
  printf '%s\n' "SKIP: vm-config-dist mount-shared not found (set VM_CONFIG_DIST_REPO or install vm-config-dist)" >&2
  exit 77  ## style-ok: allow-skip: vm-config-dist is an opt-in component, absent in the core lane
fi

## A Whonix-Workstation qcow2 is required; without it there is nothing to boot.
ws_qcow2="${LIBVIRT_DIST_WS_QCOW2:-}"
if [ -z "${ws_qcow2}" ] || [ ! -r "${ws_qcow2}" ]; then
  printf '%s\n' "SKIP: no readable Whonix-Workstation qcow2 (set LIBVIRT_DIST_WS_QCOW2)" >&2
  exit 77  ## style-ok: allow-skip: the Whonix-Workstation disk image is a multi-GB out-of-band asset, absent in CI
fi

## The libvirt/qemu stack is an opt-in apt set; a lane without it SKIPs (77),
## never fails. Self-contained -- sources no helper-scripts, so it detects tools
## with command -v rather than has():
## style-ok: no-has
missing=''
for cmd in virsh virt-xml qemu-img qemu-system-x86_64 qemu-nbd blkid runuser safe-rm; do
  command -v "${cmd}" >/dev/null 2>&1 || missing="${missing} ${cmd}"
done
if [ -n "${missing}" ]; then
  printf '%s\n' "SKIP: missing required command(s):${missing}" >&2
  exit 77  ## style-ok: allow-skip: libvirt/qemu stack is an opt-in apt set, absent in the core lane
fi

## Seeding the overlay (qemu-nbd attach + partition mount) needs root.
if [ "$(id -u)" -ne 0 ]; then
  printf '%s\n' "SKIP: boot lane needs root to seed the disk image via qemu-nbd" >&2
  exit 77  ## style-ok: allow-skip: a boot+nbd lane cannot run in an unprivileged lane
fi

## Generous TCG budget; a KVM host finishes in a fraction of this.
boot_timeout="${LIBVIRT_DIST_BOOT_TIMEOUT:-1200}"
guest_mem_mib="${LIBVIRT_DIST_BOOT_MEM_MIB:-1536}"

## user-setup defines all three; Whonix-Workstation is the one we boot.
domain_list=(Whonix-Gateway Whonix-Workstation Kicksecure)
domain='Whonix-Workstation'
## The guest accounts that mount-shared gives per-account subdirs; both are driven.
accounts='user sysmaint'
test_home=''
share_base=''
overlay=''
test_failures=0
pass_count=0

pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}
fail() {
  test_failures=$(( test_failures + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}
note() {
  printf '%s\n' "NOTE: $*"
}

cleanup() {
  local dom
  for dom in "${domain_list[@]}"; do
    virsh -c qemu:///session undefine "${dom}" &>/dev/null || true
  done
  bl_cleanup
  ## Preserve test_home (which holds the overlay) when an nbd handle SURVIVED teardown --
  ## removing it would unlink an overlay the kernel still has attached/mounted. bl_cleanup
  ## is best-effort and KEEPS its handles on a failed detach, so a surviving handle here
  ## means the release did not complete.
  if [ -n "${bl_nbd_dev}" ] || [ -n "${bl_nbd_mnt}" ]; then
    printf '%s\n' "WARNING: nbd overlay still attached (dev='${bl_nbd_dev}' mnt='${bl_nbd_mnt}') -- preserving ${test_home}" >&2
  elif [ -n "${test_home}" ]; then
    safe-rm --recursive --force -- "${test_home}"
  fi
  [ -z "${share_base}" ] || safe-rm --recursive --force -- "${share_base}"
}

## Seed the overlay: inject the mount-shared under test, plus a one-shot observer
## that records the mounted-root perms, exercises per-account access + cross-account
## isolation, round-trips a canary, then powers off -- deterministic, no console
## scripting.
seed_overlay() {
  local probe_sh attach_rc=0
  ## Attach the overlay's ext4 root over nbd (sets bl_nbd_mnt). Grade the result:
  ## an environment gap (no free nbd / no ext4) SKIPs; an operational nbd/mount
  ## failure FAILs loud (never masquerades as a skip).
  bl_nbd_attach_rootfs "${overlay}" >/dev/null || attach_rc="$?"
  if [ "${attach_rc}" -eq 1 ]; then
    printf '%s\n' "SKIP: could not attach the overlay rootfs via nbd (no free nbd device / no ext4 root)" >&2
    exit 77  ## style-ok: allow-skip: nbd devices may be exhausted on a shared host or the image layout is unexpected, not a vm-config-dist defect
  elif [ "${attach_rc}" -ne 0 ]; then
    printf '%s\n' "FAIL: nbd attach failed unexpectedly (operational error)" >&2
    exit 1
  fi

  ## Inject the mount-shared under test into the GUEST overlay, overriding the
  ## release image's copy so the boot exercises the checkout's code. This is not
  ## the "no synthetic copy" anti-pattern: the subject runs inside a booted guest
  ## (a separate kernel + filesystem) whose mnt-shared-kvm.service cannot be
  ## redirected to a host checkout via an env base, so the REAL file (resolved
  ## from VM_CONFIG_DIST_REPO, byte-identical, no re-embedded body) is placed on
  ## the guest rootfs -- the only way to run the checkout's code end to end.
  install -m 0755 -- "${mount_shared_src}" "${bl_nbd_mnt}/usr/libexec/vm-config-dist/mount-shared"

  ## Write the observer onto the host, substitute the account list, then seed it +
  ## its one-shot unit into the overlay via the shared boot-lib.
  probe_sh="${test_home}/libvirt-dist-shared-probe.sh"
  cat > "${probe_sh}" <<'PROBE'
#!/bin/bash
## Test observer: drive the REAL mount-shared, then record the mounted-root perms +
## hardening, and per account (dropped via runuser) exercise its OWN per-account
## subdir plus a cross-account denial, round-trip a canary, and power off. The
## account list is substituted in.
exec >/dev/console 2>&1
mp=/mnt/shared
res="${mp}/PROBE-RESULT.txt"
accounts='@ACCOUNTS@'
mountshared='/usr/libexec/vm-config-dist/mount-shared'
printf 'PROBE-BEGIN\n'
"${mountshared}" kvm || printf 'mount-shared rc=%s\n' "$?"
{
  printf 'FINDMNT: '
  findmnt --noheadings --output SOURCE,FSTYPE,OPTIONS "${mp}" 2>&1 \
    || printf '%s is not a mountpoint\n' "${mp}"
  ## Mount hardening: the share must carry nosuid,nodev,noexec,nosymfollow.
  printf 'MOUNTOPTS: '
  findmnt --noheadings --output OPTIONS "${mp}" 2>&1 || printf 'none\n'
  ## noexec/nosuid effective: a setuid-root binary dropped in the share must NOT
  ## execute (so it cannot escalate). cp a tiny real binary, setuid it, run it.
  cp /bin/true "${mp}/suidprobe" 2>/dev/null \
    && chmod 4755 "${mp}/suidprobe" 2>/dev/null
  printf 'SUIDPROBE-STAT: '; stat -c 'mode=%a' "${mp}/suidprobe" 2>&1
  if "${mp}/suidprobe" 2>/dev/null; then
    printf 'SUIDPROBE-EXEC: ran-BAD\n'
  else
    printf 'SUIDPROBE-EXEC: blocked-good\n'
  fi
  ## nosymfollow effective: a symlink planted in the share must NOT be followed.
  ## Gate on ln SUCCESS: if the symlink was not created, the cat below would also
  ## fail and falsely record "not followed". A distinct ln-failed value fails the
  ## assertion instead of masking as a pass.
  if ln --symbolic /etc/hostname "${mp}/symlink-probe" 2>/dev/null; then
    if cat "${mp}/symlink-probe" >/dev/null 2>&1; then
      printf 'SYMLINK-FOLLOWED: yes-BAD\n'
    else
      printf 'SYMLINK-FOLLOWED: no-good\n'
    fi
  else
    printf 'SYMLINK-FOLLOWED: ln-failed\n'
  fi
  ## Bare-mountpoint hardening: reveal the dir UNDER the 9p mount (a plain bind of /
  ## does not carry the submount) -- the mountpoint mount-shared created before
  ## mounting. It must be root:root 0755, so when NO share mounts a member cannot
  ## drop a setuid binary on the suid rootfs.
  mkdir --parents /mnt/bind-probe 2>/dev/null
  if mount --bind / /mnt/bind-probe 2>/dev/null; then
    printf 'BARE-MOUNTPOINT-STAT: '
    stat -c 'owner=%U group=%G mode=%a' /mnt/bind-probe/mnt/shared 2>&1
    if runuser -u user -- touch /mnt/bind-probe/mnt/shared/member-drop 2>/dev/null; then
      printf 'BARE-MEMBER-CREATE: yes-BAD\n'
      rm -f /mnt/bind-probe/mnt/shared/member-drop 2>/dev/null
    else
      printf 'BARE-MEMBER-CREATE: no-good\n'
    fi
    umount /mnt/bind-probe 2>/dev/null || umount -l /mnt/bind-probe 2>/dev/null
  else
    printf 'BARE-MOUNTPOINT-STAT: bind-failed\n'
    printf 'BARE-MEMBER-CREATE: bind-failed\n'
  fi
  ## Host->guest canary lives in the "user" subdir; prove it is readable there.
  if runuser -u user -- test -r "${mp}/user/HOST-CANARY.txt" 2>/dev/null; then
    printf 'HOST-CANARY-READABLE\n'
  else
    printf 'HOST-CANARY-MISSING\n'
  fi
  ## Per-account: for each account, record its subdir owner/mode, whether it can
  ## READ its host-staged h2g canary and WRITE a g2h canary -- all AS the account.
  for acct in ${accounts}; do
    if ! getent passwd "${acct}" >/dev/null 2>&1; then
      printf 'ACCTDIR %s SKIP account-absent\n' "${acct}"
      continue
    fi
    printf 'ACCTDIR %s ' "${acct}"; stat -c 'owner=%U mode=%a' "${mp}/${acct}" 2>&1
    if runuser -u "${acct}" -- test -r "${mp}/${acct}/h2g-canary.txt" 2>/dev/null; then
      printf 'ACCTREAD %s yes\n' "${acct}"
    else
      printf 'ACCTREAD %s no\n' "${acct}"
    fi
    if runuser -u "${acct}" -- bash -c "printf 'g2h\n' > ${mp}/${acct}/g2h-canary.txt" 2>/dev/null; then
      printf 'ACCTWRITE %s yes\n' "${acct}"
    else
      printf 'ACCTWRITE %s no\n' "${acct}"
    fi
  done
  ## Cross-account isolation: "user" must NOT be able to read into "sysmaint"'s
  ## 0700 subdir. A denied read (non-zero) is the GOOD outcome.
  if getent passwd sysmaint >/dev/null 2>&1; then
    if runuser -u user -- cat "${mp}/sysmaint/g2h-canary.txt" >/dev/null 2>&1; then
      printf 'XACCT-USER-READ-SYSMAINT: yes-BAD\n'
    else
      printf 'XACCT-USER-READ-SYSMAINT: no-good\n'
    fi
  else
    printf 'XACCT-USER-READ-SYSMAINT: sysmaint-absent\n'
  fi
  ## Mount-ROOT ownership + the rename vector: the root must be root-owned, else a
  ## non-owner account can rename/replace a SIBLING's 0700 subdir (write is on the
  ## PARENT, not the sibling, so the 0700 mode does not stop it). Record the root
  ## owner; as "user" attempt to rename "sysmaint"'s subdir -- a DENIED rename
  ## (non-zero) is the GOOD outcome. Restore on the bad path so later checks stand.
  printf 'MOUNTROOT-STAT: '; stat -c 'owner=%U mode=%a' "${mp}" 2>&1
  if getent passwd sysmaint >/dev/null 2>&1; then
    if runuser -u user -- mv "${mp}/sysmaint" "${mp}/sysmaint.stolen" 2>/dev/null; then
      printf 'XACCT-USER-RENAME-SYSMAINT: yes-BAD\n'
      runuser -u user -- mv "${mp}/sysmaint.stolen" "${mp}/sysmaint" 2>/dev/null || true
    else
      printf 'XACCT-USER-RENAME-SYSMAINT: no-good\n'
    fi
  else
    printf 'XACCT-USER-RENAME-SYSMAINT: sysmaint-absent\n'
  fi
  ## finding (fmode host-hardening) probe: "user" creates a file it intends
  ## group-WRITABLE (umask 0002 -> 0664) in its own subdir, so the host backing mode
  ## is decided by fmode, not masked. fmode=0640 -> host 0640 (guest cannot create a
  ## suid/executable file on the host); a regression to a wider fmode would show.
  runuser -u user -- bash -c "umask 0002; printf 'fmode-probe\n' > ${mp}/user/FMODE-PROBE.txt" 2>/dev/null
  printf 'FMODE-PROBE-GUEST-MODE: '
  stat -c '%a' "${mp}/user/FMODE-PROBE.txt" 2>&1
} > "${res}" 2>&1
cat "${res}"
printf 'PROBE-END\n'
sync
sleep 1
systemctl poweroff --no-block 2>/dev/null || poweroff -f
PROBE
  ## Substitute the account list chosen host-side.
  sed -i "s|@ACCOUNTS@|${accounts}|g" "${probe_sh}"

  ## Seed the observer + its one-shot unit into the overlay, then detach the nbd
  ## (a mounted overlay cannot also back the guest disk at boot).
  bl_seed_observer_unit "${bl_nbd_mnt}" "${probe_sh}" libvirt-dist-shared-probe
  ## Fail-closed: the seeded overlay must be fully detached before boot (a still-mounted
  ## overlay cannot also back the guest disk). A genuine detach failure is operational
  ## -- FAIL loud, never boot over it; bl_cleanup retries the teardown.
  if ! bl_nbd_detach; then
    printf '%s\n' "FAIL: could not detach the seeded overlay before boot" >&2
    exit 1
  fi
}

main() {
  ## Refuse to touch a real Whonix / Kicksecure host's domains.
  local dom
  for dom in "${domain_list[@]}"; do
    if virsh -c qemu:///session dominfo "${dom}" &>/dev/null; then
      printf '%s\n' "FAIL: refusing to overwrite existing qemu:///session domain '${dom}'" >&2
      exit 1
    fi
  done

  trap cleanup EXIT
  test_home="$(mktemp --directory)"
  ## The share must sit on a world-traversable path so a dropped account reaches it
  ## by the share's OWN perms rather than being blocked by an ancestor. Under
  ## libpam-tmpdir the default mktemp base is root's 0700 /tmp/user/0. /run is
  ## world-traversable (0755); the heavy overlay stays under test_home. Mirrors
  ## production /mnt/shared, whose ancestors (/, /mnt) are traversable.
  share_base="$(mktemp --directory --tmpdir=/run libvirt-dist-share.XXXXXX)"
  chmod 0711 -- "${share_base}"
  local shared_dir="${share_base}/shared"
  local serial_log="${test_home}/serial.log"
  overlay="${test_home}/overlay.qcow2"
  ## The root install and user-setup both honour this; keep it off the real
  ## /mnt/shared so the lane is self-contained.
  export LIBVIRT_DIST_SHARED_DIR="${shared_dir}"

  ## 1. Run the REAL root install: it creates the shared ROOT user:user 0700 and
  ##    hands it to the desktop user. The sandbox/CI has a real 'user' account.
  "${install_script}"

  ## 1a. Host-side: the install made the shared root owner USER, mode 0700 (no
  ##     shared group, no world). NOT the old root:kvmsf 2770, NOT a world 0777.
  local host_owner host_mode
  host_owner="$(stat --format='%U' -- "${shared_dir}")"
  host_mode="$(stat --format='%a' -- "${shared_dir}")"
  if [ "${host_owner}" = "user" ] && [ "${host_mode}" = "700" ]; then
    pass "install created ${shared_dir} owner user mode 0700 (no world, no shared group)"
  else
    fail "install left ${shared_dir} owner=${host_owner} mode=${host_mode} (want user 700)"
  fi

  ## 2. Drive the REAL user-setup: define the domains + attach each domain's OWN
  ##    per-vm 9p source ${shared_dir}/<domain>. It requires the root the install
  ##    created and fails loud otherwise.
  HOME="${test_home}" XDG_STATE_HOME="${test_home}/.local/state" "${user_setup}"

  ## The per-vm mount root this domain boots from. Re-check the host-side attach so a
  ## later boot failure is never misattributed to a bad device.
  local boot_src="${shared_dir}/${domain}"
  local xml
  xml="$(virsh -c qemu:///session dumpxml --inactive "${domain}")"
  if grep --quiet --fixed-strings "dir='${boot_src}'" <<< "${xml}" \
    && grep --quiet --fixed-strings "accessmode='mapped'" <<< "${xml}"; then
    pass "user-setup attached a mapped 9p share on the per-vm source ${boot_src}"
  else
    fail "user-setup did not attach a mapped 9p share on ${boot_src}"
    exit 1
  fi

  ## The per-vm mount root must be TRAVERSABLE (0711) by every guest account so each
  ## reaches its own 0700 subdir; the isolation is at the 0700 leaf, not here. Staged
  ## host-side here, but under 9p accessmode=mapped the guest-presented root mode comes
  ## from the virtfs xattr, not this host chmod -- so the traversable root must be set
  ## GUEST-side by mount-shared (chmod 0711 the mounted share root after a successful
  ## mount, honored under both 9p-mapped and virtiofs-passthrough). That source fix is
  ## not yet landed (see the report note); until it is, the sysmaint traversal cell
  ## below drives it.
  chmod 0711 -- "${boot_src}"

  ## Stage each account's host->guest canary inside its OWN per-account subdir, plus
  ## the host canary in "user"'s subdir. mount-shared creates + chowns these dirs
  ## guest-side (idempotent over what is staged here). 0644 files present readable
  ## to the dropped account under 9p mapped.
  local acct
  for acct in ${accounts}; do
    install -d -m 0700 -- "${boot_src}/${acct}"
    printf '%s\n' "h2g-${acct}" > "${boot_src}/${acct}/h2g-canary.txt"
    chmod 0644 -- "${boot_src}/${acct}/h2g-canary.txt"
  done
  printf '%s\n' 'host-canary' > "${boot_src}/user/HOST-CANARY.txt"
  chmod 0644 -- "${boot_src}/user/HOST-CANARY.txt"

  ## 3. Writable overlay (backing image stays pristine); inject mount-shared +
  ##    observer, then boot. The 9p device reproduces the attached one (mapped /
  ##    mount_tag=shared / path=the per-vm dir / fmode=0640,dmode=0750) so the guest
  ##    runs the identical mnt-shared-kvm.service mount path AND the host-side inode
  ##    perms of guest-created files match production. qemu's own rc is ignored: a
  ##    boot failure is detected by a missing observer result.
  qemu-img create -f qcow2 -F qcow2 -b "$(readlink --canonicalize -- "${ws_qcow2}")" "${overlay}" >/dev/null
  seed_overlay
  bl_boot_direct_qemu "${overlay}" "${serial_log}" "${boot_timeout}" "${guest_mem_mib}" \
    9p "${boot_src}" 0640 0750 || true

  ## 4. Evidence. The observer wrote PROBE-RESULT.txt into the share, so its mere
  ##    presence host-side already proves guest->host write works.
  local result="${boot_src}/PROBE-RESULT.txt"
  if [ ! -f "${result}" ]; then
    fail "guest produced no PROBE-RESULT.txt in the share (boot or mount failed)"
    note "serial tail:"
    tail -n 25 "${serial_log}" 2>/dev/null | sed 's/^/  | /' || true
    exit 1
  fi
  note "guest probe result:"
  sed 's/^/  | /' "${result}"

  ## 4a. Mounted over 9p (trans=virtio).
  if grep --quiet --extended-regexp 'FINDMNT:.*9p' "${result}" \
    && grep --quiet 'trans=virtio' "${result}"; then
    pass "/mnt/shared is mounted over 9p (trans=virtio) in the guest"
  else
    fail "/mnt/shared is not a 9p (trans=virtio) mount in the guest"
  fi

  ## 4b. Per-account: each account's subdir is owner-<account> 0700, and the account
  ##     can READ its host-staged canary and WRITE one back.
  for acct in ${accounts}; do
    local acctdir acctread acctwrite
    acctdir="$(sed -n "s/^ACCTDIR ${acct} //p" "${result}" | head -n 1)"
    acctread="$(sed -n "s/^ACCTREAD ${acct} //p" "${result}" | head -n 1)"
    acctwrite="$(sed -n "s/^ACCTWRITE ${acct} //p" "${result}" | head -n 1)"
    if [ "${acctdir}" = 'SKIP account-absent' ]; then
      note "${acct}: absent in the guest; per-account checks skipped"
      continue
    fi
    if [ "${acctdir}" = "owner=${acct} mode=700" ]; then
      pass "${acct}: /mnt/shared/${acct} is owner ${acct}, mode 0700 (isolated)"
    else
      fail "${acct}: /mnt/shared/${acct} is '${acctdir}', want owner=${acct} mode=700"
    fi
    if [ "${acctread}" = 'yes' ]; then
      pass "${acct}: can read its host-staged file in /mnt/shared/${acct}"
    else
      fail "${acct}: cannot read its host-staged file in /mnt/shared/${acct}"
    fi
    if [ "${acctwrite}" = 'yes' ] && [ -f "${boot_src}/${acct}/g2h-canary.txt" ]; then
      pass "${acct}: can write a file into /mnt/shared/${acct} (reached host side)"
    else
      fail "${acct}: cannot write into /mnt/shared/${acct} (write=${acctwrite})"
    fi
  done

  ## 4c. CROSS-ACCOUNT isolation: 'user' must NOT read into 'sysmaint'-s subdir.
  local xacct
  xacct="$(bl_probe_field XACCT-USER-READ-SYSMAINT "${result}")"
  case "${xacct}" in
    no-good)
      pass "cross-account isolation: 'user' is DENIED reading into 'sysmaint' subdir"
      ;;
    sysmaint-absent)
      note "cross-account isolation: 'sysmaint' absent in the guest; check skipped"
      ;;
    *)
      fail "cross-account isolation BROKEN: 'user' read into 'sysmaint' subdir (${xacct})"
      ;;
  esac

  ## 4c-bis. Mount ROOT must be root-owned so a non-owner account cannot rename/replace
  ## a sibling's 0700 subdir (write on the parent). Owner + the rename attempt.
  local mountroot_owner xrename
  mountroot_owner="$(bl_probe_field MOUNTROOT-STAT "${result}")"
  case "${mountroot_owner}" in
    owner=root\ *)
      pass "mount root is root-owned (${mountroot_owner}); no account can manipulate a sibling subdir"
      ;;
    *)
      fail "mount root NOT root-owned (${mountroot_owner}); a guest account may rename/replace a sibling's subdir"
      ;;
  esac
  xrename="$(bl_probe_field XACCT-USER-RENAME-SYSMAINT "${result}")"
  case "${xrename}" in
    no-good)
      pass "cross-account isolation: 'user' is DENIED renaming 'sysmaint' subdir"
      ;;
    sysmaint-absent)
      note "cross-account rename: 'sysmaint' absent in the guest; check skipped"
      ;;
    *)
      fail "cross-account isolation BROKEN: 'user' renamed 'sysmaint' subdir (${xrename})"
      ;;
  esac

  ## 4d. Mount hardening: nosuid, nodev, noexec AND nosymfollow.
  local mountopts opt missing_opt=''
  mountopts="$(bl_probe_field MOUNTOPTS "${result}")"
  for opt in nosuid nodev noexec nosymfollow; do
    grep --quiet --extended-regexp "(^|,)${opt}(,|$)" <<< "${mountopts}" \
      || missing_opt="${missing_opt} ${opt}"
  done
  if [ -z "${missing_opt}" ]; then
    pass "share is mounted nosuid,nodev,noexec,nosymfollow (opts: ${mountopts})"
  else
    fail "share mount is missing option(s):${missing_opt} (opts: ${mountopts})"
  fi

  ## 4e. noexec/nosuid effective: a setuid-root binary in the share cannot execute.
  if [ "$(bl_probe_field SUIDPROBE-EXEC "${result}")" = 'blocked-good' ]; then
    pass "a setuid binary in the share cannot execute (noexec/nosuid effective)"
  else
    fail "a setuid binary in the share executed (noexec/nosuid NOT effective)"
  fi

  ## 4f. nosymfollow effective: a symlink planted in the share is not followed.
  if [ "$(bl_probe_field SYMLINK-FOLLOWED "${result}")" = 'no-good' ]; then
    pass "a symlink in the share is not followed (nosymfollow effective)"
  else
    fail "a symlink in the share WAS followed (nosymfollow NOT effective)"
  fi

  ## 4g. Bare-mountpoint hardening: the dir UNDER the mount is root:root 0755 and a
  ##     non-root member cannot create a file in it (no setuid-drop path when NO
  ##     share mounts).
  local barestat
  barestat="$(bl_probe_field BARE-MOUNTPOINT-STAT "${result}")"
  if [ "${barestat}" = 'owner=root group=root mode=755' ]; then
    pass "bare mountpoint under the share is root:root 0755 (not group-writable)"
  else
    fail "bare mountpoint is not root:root 0755: ${barestat}"
  fi
  if [ "$(bl_probe_field BARE-MEMBER-CREATE "${result}")" = 'no-good' ]; then
    pass "a non-root member cannot create a file on the bare mountpoint (no setuid drop)"
  else
    fail "a non-root member could create a file on the bare mountpoint (setuid-drop path open)"
  fi

  ## 4h. Host->guest direction: the host canary is readable inside the guest.
  if grep --quiet --fixed-strings 'HOST-CANARY-READABLE' "${result}"; then
    pass "host canary is readable at /mnt/shared/user inside the guest"
  else
    fail "host canary was not readable inside the guest"
  fi

  ## 4i. fmode host-hardening: under mapped, QEMU would create the host backing inode
  ##     for a guest-written file at 0600/0700 by default; fmode=0640 on the attach
  ##     caps it at 0640, so the guest CANNOT create a suid/executable file on the
  ##     host. The guest wrote FMODE-PROBE.txt group-writable (umask 0002 -> 0664),
  ##     so the host mode reflects fmode and NOT a mask: 0640 expected, a wider fmode
  ##     would show. qemu ran under umask 0002 (like libvirtd), matching production.
  local fprobe hinode_mode
  fprobe="${boot_src}/user/FMODE-PROBE.txt"
  if [ -f "${fprobe}" ]; then
    hinode_mode="$(stat --format='%a' -- "${fprobe}")"
    note "fmode host inode of guest-written file: $(stat --format='mode=%a' -- "${fprobe}")"
    if [ "${hinode_mode}" = '640' ]; then
      pass "guest-written host inode is mode 0640 (fmode host-hardening: no suid/exec on host)"
    else
      fail "fmode host inode wrong: mode=${hinode_mode} (want 640)"
    fi
  else
    fail "no guest-written host inode to check for fmode host-hardening"
  fi

  if [ "${test_failures}" -ne 0 ]; then
    printf '%s\n' "FAILED: ${test_failures} assertion(s) (${pass_count} passed)." >&2
    exit 1
  fi
  printf '%s\n' "OK: guest-side per-account shared-folder access (${pass_count} assertions)."
}

main "$@"
