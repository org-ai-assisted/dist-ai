#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dist-ai bidirectional shared-folder TRANSFER matrix: prove a file crosses the
## share intact, in BOTH directions, AS each account, over each transport -- with
## independent host+guest sha256 integrity, not just "a file appeared".
##
## Per-vm + per-account isolation model: mount-shared gives each guest account its
## OWN /mnt/shared/<account> subdir (0700, owned by that account), no shared group.
## So every account reads/writes its own subdir, and NO account can reach another's.
##
## Matrix: transport{9p, virtiofs} x account{user, sysmaint} x direction{h2g, g2h}
## = 8 KVM cells, plus the 4 vbox cells (vboxsf) to the single-mount contract, plus a
## per-transport CROSS-ACCOUNT isolation check. Each KVM cell:
##   - a DISTINCT random payload (cross-cell distinctness asserted);
##   - absent-before / present + sha-MATCHING-after;
##   - independent sha256 BOTH sides (host computes its own; the guest computes its
##     own IN-GUEST);
##   - PER-ACCOUNT GUARDRAIL: the read/write AND its sha run UNDER runuser -u
##     <account> against the REAL /mnt/shared/<account>; the observer records the id
##     it acted as, and the cell FAILS unless it ran as the expected non-root account.
##     Root's own access never substitutes -- a broken per-account 0700 perm goes RED.
##   - a host-side byte-flip NEGATIVE CONTROL + guest sha discriminator (different
##     bytes -> different digest, so a corruption WOULD be caught; not a tautology);
##   - an OBSERVER-COMPLETE sentinel whose ABSENCE is a HARD FAIL (so a crashed
##     observer that evaluated no cells can never read as a green pass);
##   - a CLEAN host share dir per run (no stale / other-transport file masquerades).
## CROSS-ACCOUNT isolation (9p): "user" attempting to read "sysmaint"'s subdir MUST be
## DENIED -- the per-account 0700 dirs provide the isolation, proven as a real access
## failure (not just an assumed perm).
##
## Mechanism: like boot_shared_mount_test.sh, a throwaway qcow2 OVERLAY over a
## Kicksecure/Whonix base image (LIBVIRT_DIST_GENERIC_QCOW2, else
## LIBVIRT_DIST_WS_QCOW2) is seeded with the REAL mount-shared under test
## (VM_CONFIG_DIST_REPO) plus a one-shot OBSERVER unit, booted headless under a
## direct qemu whose 9p/virtiofs device is assembled by the shared boot-lib, and the
## observer records every cell's evidence into the share + powers off. The observer
## drives mount-shared itself, so the lane does not depend on the image's
## mnt-shared-kvm.service wiring.
##
## IMPORTANT -- this harness boots as ROOT (the overlay seed needs qemu-nbd), so qemu
## and virtiofsd run as ROOT. That matches production for 9p (accessmode=mapped is
## owner-independent: guest-side chown is stored in xattrs). It does NOT match
## production for virtiofs: production uses qemu:///session with an UNPRIVILEGED
## virtiofsd that presents every inode as the one session uid, so only "user" reaches
## its subdir and "sysmaint" needs virtiofsd idmap. Therefore virtiofs here tests
## ONLY the "user" account; the virtiofs sysmaint cells SKIP (env-unmet) with the
## session-mode-idmap waiver -- a root-virtiofsd PASS would NOT prove the production
## session-mode contract, so it is never claimed. The whole virtiofs lane SKIPs when
## no virtiofsd is installed. The vbox cells need a real VirtualBox guest (vboxsf
## cannot mount under nested KVM), so they SKIP here (env-unmet) and ride the OVH VBox
## lane; the single-vboxsf+nosymfollow contract discriminator is still exercised
## host-side with canned findmnt inputs below.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Shared boot plumbing + the canonical suite result vocabulary.
common_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")/../dist-ai-tests-common"
[ -d "${common_dir}" ] || common_dir='/usr/share/dist-ai-tests-common'
for frag in boot-lib.bash suite-exit.bash; do
  if [ ! -r "${common_dir}/${frag}" ]; then
    printf '%s\n' "FATAL: ${frag} not found (looked in ${common_dir} and /usr/share)" >&2
    exit 1
  fi
done
# shellcheck source=../dist-ai-tests-common/boot-lib.bash
source "${common_dir}/boot-lib.bash"
# shellcheck source=../dist-ai-tests-common/suite-exit.bash
source "${common_dir}/suite-exit.bash"

## The corrected vbox mount contract: exactly ONE vboxsf row whose options CONTAIN
## nosymfollow. The degraded best-effort fallback (vboxsf WITHOUT nosymfollow) and
## the old peelable 2-mount stack both FAIL -- never pass on "a mount exists".
## Returns 0 iff hardened. Exercised host-side with canned inputs (the false-green
## guard) and, on the OVH VBox lane, against the booted guest's real findmnt.
vbox_contract_ok() {
  local nrows="$1" fstype="$2" options="$3"
  [ "${nrows}" = '1' ] || return 1
  [ "${fstype}" = 'vboxsf' ] || return 1
  case ",${options}," in
    *,nosymfollow,*)
      return 0
      ;;
  esac
  return 1
}

## Host-only false-green guard for the vbox contract discriminator: it must ACCEPT
## the single hardened vboxsf mount and REJECT every weaker shape. Self-contained
## (prints its own PASS/FAIL, returns non-zero on any fault) and run BEFORE the opt-in
## image/qemu/root gates so the predicate is gated even in the no-image CI path -- where
## the OVH vbox cells do NOT run, so this is the ONLY thing catching a predicate
## regression. A fault here is a hard test-correctness FATAL, independent of the image.
vbox_contract_selftest() {
  local rc=0
  if vbox_contract_ok 1 vboxsf 'rw,nosuid,nodev,noexec,relatime,nosymfollow'; then
    printf '%s\n' "PASS: vbox contract: a single vboxsf mount WITH nosymfollow is accepted"
  else
    printf '%s\n' "FAIL: vbox contract: rejected the hardened single vboxsf+nosymfollow mount" >&2
    rc=1
  fi
  if vbox_contract_ok 1 vboxsf 'rw,nosuid,nodev,noexec,relatime'; then
    printf '%s\n' "FAIL: vbox contract: a single vboxsf mount WITHOUT nosymfollow passed (best-effort fallback must FAIL)" >&2
    rc=1
  else
    printf '%s\n' "PASS: vbox contract: the degraded vboxsf-without-nosymfollow fallback is rejected"
  fi
  if vbox_contract_ok 2 vboxsf 'rw,nosuid,nodev,noexec,relatime,nosymfollow'; then
    printf '%s\n' "FAIL: vbox contract: a 2-row vboxsf stack passed (the peelable old stack must FAIL)" >&2
    rc=1
  else
    printf '%s\n' "PASS: vbox contract: a 2-row vboxsf mount stack is rejected (single-mount contract)"
  fi
  if vbox_contract_ok 1 9p 'rw,nosuid,nodev,noexec,nosymfollow'; then
    printf '%s\n' "FAIL: vbox contract: a 9p mount was accepted as vboxsf (fstype not checked)" >&2
    rc=1
  else
    printf '%s\n' "PASS: vbox contract: a non-vboxsf fstype is rejected"
  fi
  return "${rc}"
}

## Gate the vbox predicate up front -- a fault here is FATAL regardless of whether the
## boot-lane image/qemu/root env below is present (the guard needs none of it).
vbox_contract_selftest || exit 1

## Resolve the mount-shared under test: a vm-config-dist checkout, else installed.
## It is the SUBJECT, so its absence is target-absent (77), not an env gap.
if [ -n "${VM_CONFIG_DIST_REPO:-}" ] && [ -r "${VM_CONFIG_DIST_REPO}/usr/libexec/vm-config-dist/mount-shared" ]; then
  mount_shared_src="${VM_CONFIG_DIST_REPO}/usr/libexec/vm-config-dist/mount-shared"
elif [ -r /usr/libexec/vm-config-dist/mount-shared ]; then
  mount_shared_src='/usr/libexec/vm-config-dist/mount-shared'
else
  printf '%s\n' "SKIP: vm-config-dist mount-shared not found (set VM_CONFIG_DIST_REPO or install vm-config-dist)" >&2
  exit 77  ## style-ok: allow-skip: vm-config-dist is an opt-in component, absent in the core lane
fi

## A Kicksecure/Whonix base image is required to boot; without it there is nothing
## to transfer through. It carries helper-scripts + the user/sysmaint accounts the
## matrix drives (the matrix is NOT Whonix-specific -- a plain Kicksecure guest is
## the generic case). A multi-GB out-of-band asset, absent in CI -> env-unmet skip.
base_qcow2="${LIBVIRT_DIST_GENERIC_QCOW2:-${LIBVIRT_DIST_WS_QCOW2:-}}"
if [ -z "${base_qcow2}" ] || [ ! -r "${base_qcow2}" ]; then
  printf '%s\n' "SKIP: no readable guest qcow2 (set LIBVIRT_DIST_GENERIC_QCOW2 or LIBVIRT_DIST_WS_QCOW2)" >&2
  exit 78  ## style-ok: allow-skip: the guest disk image is a multi-GB out-of-band asset, absent in CI
fi

## Base tools are ALWAYS present; their absence is an ENVIRONMENT BUG, not an
## optional-component skip (dist-ai: a required dep missing -> exit 1 FATAL, never a
## skip). Detected with command -v, not helper-scripts has():
## style-ok: no-has
missing_base=''
for cmd in blkid runuser safe-rm sha256sum install; do
  command -v "${cmd}" >/dev/null 2>&1 || missing_base="${missing_base} ${cmd}"
done
if [ -n "${missing_base}" ]; then
  printf '%s\n' "FATAL: required base command(s) missing:${missing_base}" >&2
  exit 1
fi
## The qemu/libvirt stack is the genuinely OPTIONAL opt-in apt set; absent -> skip.
## style-ok: no-has
missing_qemu=''
for cmd in qemu-system-x86_64 qemu-img qemu-nbd; do
  command -v "${cmd}" >/dev/null 2>&1 || missing_qemu="${missing_qemu} ${cmd}"
done
if [ -n "${missing_qemu}" ]; then
  printf '%s\n' "SKIP: qemu stack not installed:${missing_qemu}" >&2
  exit 78  ## style-ok: allow-skip: the qemu/libvirt stack is an opt-in apt set, absent in the core lane
fi

## Seeding the overlay (qemu-nbd attach + partition mount) needs root; running as
## root also makes user/sysmaint genuine NON-owner kvmsf members (group access).
if [ "$(id -u)" -ne 0 ]; then
  printf '%s\n' "SKIP: the transfer matrix needs root to seed the disk image via qemu-nbd" >&2
  exit 78  ## style-ok: allow-skip: a boot+nbd lane cannot run unprivileged
fi

boot_timeout="${LIBVIRT_DIST_BOOT_TIMEOUT:-1200}"
guest_mem_mib="${LIBVIRT_DIST_BOOT_MEM_MIB:-1536}"
negacct='user'
test_home=''
share_base=''
overlay=''
## Set by seed_matrix_overlay when the pre-boot nbd detach fails; the caller fails the
## cell and refuses to boot over a still-attached overlay (signalled via this flag, not
## a return code, so seed_matrix_overlay keeps its own errexit when called plainly).
seed_detach_failed=0

## Suite aggregate counts (precedence fail > target-absent > env-unmet > pass).
fail_count=0
target_absent_count=0
env_unmet_count=0
## All authoritative per-cell content shas, for the cross-cell distinctness check.
all_cell_shas=()

note() {
  printf '%s\n' "NOTE: $*"
}
pass() {
  printf '%s\n' "PASS: $*"
}
fail() {
  fail_count=$(( fail_count + 1 ))
  printf '%s\n' "FAIL: $*" >&2
}
skip_env() {
  env_unmet_count=$(( env_unmet_count + 1 ))
  printf '%s\n' "SKIP (env-unmet): $*"
}

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup() {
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

## Generate a DISTINCT random payload of <size> bytes at <path>.
gen_payload() {
  head -c "$2" /dev/urandom > "$1"
}

## Copy <src> to <dst> and change exactly ONE byte (so the sha differs) -- the host
## side of the negative control. Done by overwriting byte 0 of the copy with
## another src byte that DIFFERS from it (a raw byte-for-byte dd copy), so no
## computed byte is emitted via printf (R-030 forbids a non-%s format).
flip_byte() {
  local src="$1" dst="$2" b0 bj j=1
  cp -- "${src}" "${dst}"
  b0="$(od -An -tu1 -N1 -j0 -- "${src}" | tr -d ' ')"
  while :; do
    bj="$(od -An -tu1 -N1 -j"${j}" -- "${src}" | tr -d ' ')"
    if [ -z "${bj}" ]; then
      j=0
      break
    fi
    if [ "${bj}" != "${b0}" ]; then
      break
    fi
    j=$(( j + 1 ))
  done
  if [ "${j}" -eq 0 ]; then
    ## Every byte equalled byte 0 (impossible for random data): truncate one byte so
    ## the copy still differs.
    truncate --size=-1 -- "${dst}"
  else
    dd if="${src}" of="${dst}" bs=1 count=1 skip="${j}" seek=0 conv=notrunc status=none
  fi
}

## Extract a 'CELL <id> ...' payload (everything after the id) from the result.
cell_line() {
  sed -n "s/^CELL $1 //p" "$2" | head -n 1
}
## Extract a 'key=value' field from a CELL payload string.
field() {
  sed -n "s/.*${1}=\([^ ]*\).*/\1/p" <<< "$2" | head -n 1
}

## Reconcile ONE guest cell against the host. Args: transport, account, direction,
## result_file, share_dir, host_sha (the sha the host knows for an h2g cell; empty
## for g2h, where the host reads the landed file itself). Updates counts and
## collects the authoritative content sha for the distinctness check.
reconcile_cell() {
  local transport="$1" acct="$2" dir="$3" result="$4" share="$5" host_sha="$6"
  local id="${transport}-${acct}-${dir}" payload name euid gsha content_sha
  payload="$(cell_line "${id}" "${result}")"
  if [ -z "${payload}" ]; then
    fail "${id}: no CELL line in the observer result"
    return
  fi
  if [ "${payload}" = 'SKIP account-absent' ]; then
    skip_env "${id}: guest account '${acct}' absent"
    return
  fi
  case "${payload}" in
    READFAIL*|WRITEFAIL*)
      fail "${id}: the dropped account could not access the share (${payload})"
      return
      ;;
  esac
  name="$(field name "${payload}")"
  euid="$(field euid "${payload}")"
  gsha="$(field sha "${payload}")"
  ## PER-ACCOUNT GUARDRAIL: the cell must have run AS the expected non-root account.
  if [ "${name}" != "${acct}" ] || [ "${euid}" = '0' ] || [ -z "${euid}" ]; then
    fail "${id}: guardrail -- ran as name='${name}' euid='${euid}', expected account '${acct}' non-root (root access must not substitute)"
    return
  fi
  if [ -z "${gsha}" ]; then
    fail "${id}: empty guest sha256 (transfer or read/write failed under the account)"
    return
  fi
  if [ "${dir}" = 'h2g' ]; then
    ## Host wrote the payload; the guest (as the account) read + sha'd it. Integrity
    ## = guest sha equals the host's own independent sha of what it staged.
    if [ "${gsha}" = "${host_sha}" ]; then
      pass "${id}: host->guest payload intact (independent sha256 match, read as '${acct}')"
    else
      fail "${id}: host->guest sha mismatch guest=${gsha} host=${host_sha}"
    fi
    content_sha="${host_sha}"
  else
    ## Guest (as the account) wrote the payload; it must now be present host-side
    ## (absent-before guaranteed by the clean dir) and the host's independent sha
    ## must equal the guest's.
    local landed="${share}/${acct}/g2h.bin"
    if [ ! -f "${landed}" ]; then
      fail "${id}: guest->host file did not land host-side (${landed} absent)"
      return
    fi
    local hsha
    hsha="$(bl_sha256 "${landed}")"
    if [ "${hsha}" = "${gsha}" ]; then
      pass "${id}: guest->host payload intact (independent sha256 match, written as '${acct}')"
    else
      fail "${id}: guest->host sha mismatch host=${hsha} guest=${gsha}"
    fi
    content_sha="${gsha}"
  fi
  all_cell_shas+=( "${content_sha}" )
}

## Run one KVM transport end to end: clean share, stage payloads, seed + boot, then
## reconcile every cell for that transport.
run_kvm_transport() {
  local transport="$1"
  local -a accounts
  if [ "${transport}" = 'virtiofs' ]; then
    ## No virtiofsd -> the whole virtiofs lane is env-unmet.
    if ! bl_virtiofsd_locate >/dev/null 2>&1; then
      skip_env "virtiofs-user-h2g: virtiofsd not installed"
      skip_env "virtiofs-user-g2h: virtiofsd not installed"
      skip_env "virtiofs-sysmaint-h2g: virtiofsd not installed"
      skip_env "virtiofs-sysmaint-g2h: virtiofsd not installed"
      return
    fi
    ## This harness runs virtiofsd as ROOT; production uses an unprivileged
    ## qemu:///session virtiofsd presenting every inode as the one session uid, so
    ## only "user" reaches its subdir and "sysmaint" needs virtiofsd idmap. A
    ## root-virtiofsd PASS would NOT prove the production session-mode contract, so the
    ## sysmaint cells are waived here rather than falsely claimed.
    skip_env "virtiofs-sysmaint-h2g: needs virtiofsd idmap under qemu:///session (unverified by this root-virtiofsd harness)"
    skip_env "virtiofs-sysmaint-g2h: needs virtiofsd idmap under qemu:///session (unverified by this root-virtiofsd harness)"
    accounts=( user )
  else
    accounts=( user sysmaint )
  fi

  ## R2: a CLEAN host share dir per run -- no stale or other-transport file can
  ## masquerade as this run's transfer. The share IS the guest's /mnt/shared mount
  ## root; 0711 so EACH account can TRAVERSE into its own 0700 per-account subdir (the
  ## isolation is at the 0700 leaf, not the shared parent). Mirrors the per-vm mount
  ## root user-setup hands the guest; mount-shared then creates + chowns the
  ## per-account subdirs inside.
  local share="${share_base}/${transport}"
  safe-rm --recursive --force -- "${share}"
  install -d -m 0711 -- "${share}"

  ## Stage each account's host->guest payload inside its OWN per-account subdir
  ## (/mnt/shared/<account>/h2g.bin in the guest), plus the negative-control pair in
  ## the negacct subdir. 0644 so an xattr-less host file presents readable to the
  ## dropped account under 9p mapped (whether qemu honors the host mode or falls back
  ## to fmode/root for an xattr-less file is version-dependent, so the real OVH boot
  ## settles it -- cell_read emits the in-guest stat on a read failure to make the
  ## presented owner/group/mode conclusive rather than a bare READFAIL). mount-shared
  ## chowns the per-account DIR to the account 0700 guest-side (mapped xattrs).
  local acct h2g_sha_user='' h2g_sha_sysmaint='' neg_clean_sha neg_flip_sha
  for acct in "${accounts[@]}"; do
    install -d -m 0700 -- "${share}/${acct}"
    gen_payload "${share}/${acct}/h2g.bin" 4096
    chmod 0644 -- "${share}/${acct}/h2g.bin"
    if [ "${acct}" = 'user' ]; then
      h2g_sha_user="$(bl_sha256 "${share}/${acct}/h2g.bin")"
    else
      h2g_sha_sysmaint="$(bl_sha256 "${share}/${acct}/h2g.bin")"
    fi
  done
  gen_payload "${share}/${negacct}/neg-clean.bin" 4096
  chmod 0644 -- "${share}/${negacct}/neg-clean.bin"
  flip_byte "${share}/${negacct}/neg-clean.bin" "${share}/${negacct}/neg-flip.bin"
  chmod 0644 -- "${share}/${negacct}/neg-flip.bin"
  neg_clean_sha="$(bl_sha256 "${share}/${negacct}/neg-clean.bin")"
  neg_flip_sha="$(bl_sha256 "${share}/${negacct}/neg-flip.bin")"

  ## Fresh overlay (backing base stays pristine), then attach its rootfs. The attach is
  ## graded (bl_nbd_attach_rootfs, mirroring boot_shared_mount_test): rc 1 = env gap (no
  ## free nbd device or non-ext4 root) -> env-unmet SKIP; rc 2 = operational -> FAIL.
  ## Grading here (not via a bare non-zero return) avoids an errexit abort that would
  ## misreport an env gap as a red FAIL instead of the SKIP 78 the vocabulary reserves.
  overlay="${test_home}/overlay-${transport}.qcow2"
  qemu-img create -f qcow2 -F qcow2 -b "$(readlink --canonicalize -- "${base_qcow2}")" "${overlay}" >/dev/null
  local attach_rc=0
  bl_nbd_attach_rootfs "${overlay}" >/dev/null || attach_rc="$?"
  if [ "${attach_rc}" -eq 1 ]; then
    skip_env "${transport}: boot lane env-unmet -- no free nbd device or non-ext4 root in the image"
  elif [ "${attach_rc}" -ne 0 ]; then
    fail "${transport}: nbd attach operational failure (rc=${attach_rc})"
  fi
  if [ "${attach_rc}" -ne 0 ]; then
    ## Remove the overlay ONLY when no nbd handle survived the failed attach -- a retained
    ## handle means the device is still attached to this overlay, so leave it for the EXIT
    ## trap (bl_cleanup disconnects first, then test_home with this overlay is removed).
    if [ -z "${bl_nbd_dev}" ] && [ -z "${bl_nbd_mnt}" ]; then
      safe-rm --force -- "${overlay}"
      overlay=''
    fi
    return 0
  fi
  ## Seed mount-shared + the observer into the attached rootfs (detaches when done).
  seed_matrix_overlay "${transport}" "${accounts[*]}"
  ## Fail-closed: a pre-boot detach failure means the overlay is still attached -- FAIL
  ## the cell and never boot over it. Do NOT remove the overlay here while nbd still
  ## holds it, and do NOT clear the handles: the EXIT trap's bl_cleanup disconnects the
  ## device first, then test_home (with this overlay) is removed. The next transport's
  ## bl_nbd_attach_rootfs also releases the retained handle before its own claim.
  if [ "${seed_detach_failed}" -ne 0 ]; then
    fail "${transport}: could not detach the seeded overlay before boot"
    return 0
  fi

  ## Boot headless; the observer records evidence into the share and powers off.
  local serial_log="${test_home}/serial-${transport}.log"
  bl_boot_direct_qemu "${overlay}" "${serial_log}" "${boot_timeout}" "${guest_mem_mib}" \
    "${transport}" "${share}" 0640 0750 || true
  bl_virtiofsd_stop

  ## R1: the OBSERVER-COMPLETE sentinel. Its ABSENCE is a HARD FAIL -- a crashed
  ## observer that evaluated no cells must never read as a green pass.
  local result="${share}/MATRIX-RESULT.txt"
  if ! bl_sentinel_present "${result}" 'OBSERVER-COMPLETE'; then
    fail "${transport}: observer did not complete (no OBSERVER-COMPLETE sentinel; boot or mount failed)"
    note "serial tail:"
    tail -n 25 "${serial_log}" 2>/dev/null | sed 's/^/  | /' || true
    return
  fi
  note "${transport} observer result:"
  sed 's/^/  | /' "${result}"

  ## The guest must have mounted the EXPECTED transport (fstype discriminates it).
  local mountline fstype
  mountline="$(sed -n 's/^MOUNT //p' "${result}" | head -n 1)"
  fstype="$(awk '{print $1}' <<< "${mountline}")"
  if [ "${fstype}" = "${transport}" ]; then
    pass "${transport}: /mnt/shared mounted as ${fstype} (${mountline})"
  else
    fail "${transport}: /mnt/shared mounted as '${fstype}', expected ${transport} (${mountline})"
  fi

  ## Reconcile each cell for this transport.
  for acct in "${accounts[@]}"; do
    local hsha=''
    [ "${acct}" = 'user' ] && hsha="${h2g_sha_user}"
    [ "${acct}" = 'sysmaint' ] && hsha="${h2g_sha_sysmaint}"
    reconcile_cell "${transport}" "${acct}" h2g "${result}" "${share}" "${hsha}"
    reconcile_cell "${transport}" "${acct}" g2h "${result}" "${share}" ''
  done

  ## Negative control: the guest sha of the flipped payload must equal the host's
  ## flipped sha and DIFFER from the clean sha -- proving the guest sha reflects the
  ## actual bytes (a corruption would be caught, not masked).
  local neg g_clean g_flip
  neg="$(sed -n 's/^NEG '"${transport}"' //p' "${result}" | head -n 1)"
  if [ "${neg}" = 'SKIP account-absent' ]; then
    skip_env "${transport}: negative control -- account '${negacct}' absent in the guest"
  else
    g_clean="$(field clean "${neg}")"
    g_flip="$(field flip "${neg}")"
    if [ -z "${g_clean}" ] || [ -z "${g_flip}" ]; then
      fail "${transport}: negative control -- account '${negacct}' could not read a fixture (empty guest sha; see the cell READFAIL present= stat)"
    elif [ "${g_clean}" = "${neg_clean_sha}" ] && [ "${g_flip}" = "${neg_flip_sha}" ] \
      && [ "${g_clean}" != "${g_flip}" ]; then
      pass "${transport}: negative control -- guest sha matches host for clean AND flipped, and the two differ (corruption would be caught)"
    else
      fail "${transport}: negative control broken guest(clean=${g_clean} flip=${g_flip}) host(clean=${neg_clean_sha} flip=${neg_flip_sha})"
    fi
  fi

  ## Cross-account isolation (9p): "user" reading "sysmaint"'s per-account subdir MUST
  ## be DENIED -- a READFAIL is the PASS. A successful read (a sha) means the 0700
  ## per-account isolation leaked. Absent when both accounts are not present.
  if [ "${transport}" = '9p' ]; then
    local xacct
    xacct="$(sed -n 's/^XACCT '"${transport}"' //p' "${result}" | head -n 1)"
    case "${xacct}" in
      '')
        skip_env "${transport}: cross-account isolation -- both accounts not present in the guest"
        ;;
      READFAIL*)
        pass "${transport}: cross-account isolation -- 'user' is DENIED reading 'sysmaint' subdir (${xacct})"
        ;;
      *)
        fail "${transport}: cross-account isolation BROKEN -- 'user' read into 'sysmaint' subdir (${xacct})"
        ;;
    esac
  fi

  ## Each transport's overlay is single-use; drop it before the next transport.
  safe-rm --force -- "${overlay}"
  overlay=''
}

## Seed the overlay for <transport> with accounts <accts>: inject the REAL
## mount-shared and a one-shot observer that drives it, then transfers per account
## per direction. The observer is written on the host, substituted, and installed
## into the overlay by the shared boot-lib.
seed_matrix_overlay() {
  local transport="$1" accts="$2" observer
  ## The overlay rootfs is already attached by the caller (bl_nbd_mnt set); the caller
  ## graded the attach so an env gap SKIPs rather than aborting the suite here.

  ## Inject the mount-shared under test (sanctioned: the subject runs in a separate
  ## guest kernel whose mount path cannot be redirected to a host checkout).
  install -m 0755 -- "${mount_shared_src}" "${bl_nbd_mnt}/usr/libexec/vm-config-dist/mount-shared"

  observer="${test_home}/matrix-observer.sh"
  cat > "${observer}" <<'OBSERVER'
#!/bin/bash
## Transfer-matrix observer: drive the REAL mount-shared, then per account (dropped
## via runuser) per direction move a payload through the share and record the
## sha256 computed UNDER THE DROPPED ID, plus the id it ran as. The sentinel is
## written LAST so the host can tell a complete run from a crashed one.
exec >/dev/console 2>&1
set +e
mp=/mnt/shared
res="${mp}/MATRIX-RESULT.txt"
transport='@TRANSPORT@'
accounts='@ACCOUNTS@'
negacct='@NEGACCT@'
mountshared='/usr/libexec/vm-config-dist/mount-shared'

printf 'MATRIX-OBSERVER-BEGIN transport=%s\n' "${transport}"
"${mountshared}" kvm || printf 'mount-shared rc=%s\n' "$?"

: > "${res}" 2>/dev/null || printf 'cannot create result in share\n'
printf 'MOUNT %s\n' "$(findmnt --noheadings --output FSTYPE,OPTIONS "${mp}" 2>&1 | tr '\n' ' ')" >> "${res}"

## Read AS the account ($1): print "name=.. euid=.. sha=.." or READFAIL; the sha is
## computed under the dropped id so root can never substitute for it.
cell_read() {
  runuser -u "$1" -- bash -c '
    f="$1"; name="$(id -un)"; euid="$(id -u)"
    if [ ! -r "$f" ]; then st="$(stat -c "present=%U:%u/%G:%g/%a" "$f" 2>/dev/null)"; printf "READFAIL name=%s euid=%s %s" "$name" "$euid" "${st:-present=unstatable}"; exit 0; fi
    printf "name=%s euid=%s sha=%s" "$name" "$euid" "$(sha256sum < "$f" | cut -d" " -f1)"
  ' _ "$2" 2>/dev/null
}
## Write a DISTINCT random payload AS the account ($1) into the share, sha it.
cell_write() {
  runuser -u "$1" -- bash -c '
    f="$1"; name="$(id -un)"; euid="$(id -u)"
    ## Generate + sha the payload in guest-LOCAL storage, THEN copy it to the share,
    ## and report the source sha. The host compares the landed file to this source
    ## sha, so a write-path corruption on the share is caught (hashing the share copy
    ## both sides would miss it -- the negative control only covers the read path).
    src="$(mktemp 2>/dev/null)" || { printf "WRITEFAIL name=%s euid=%s" "$name" "$euid"; exit 0; }
    if ! head -c 4096 /dev/urandom > "$src" 2>/dev/null; then printf "WRITEFAIL name=%s euid=%s" "$name" "$euid"; exit 0; fi
    sha="$(sha256sum < "$src" | cut -d" " -f1)"
    if ! cp -- "$src" "$f" 2>/dev/null; then printf "WRITEFAIL name=%s euid=%s" "$name" "$euid"; exit 0; fi
    printf "name=%s euid=%s sha=%s" "$name" "$euid" "$sha"
  ' _ "$2" 2>/dev/null
}

for acct in ${accounts}; do
  if ! getent passwd "${acct}" >/dev/null 2>&1; then
    printf 'CELL %s-%s-h2g SKIP account-absent\n' "${transport}" "${acct}" >> "${res}"
    printf 'CELL %s-%s-g2h SKIP account-absent\n' "${transport}" "${acct}" >> "${res}"
    continue
  fi
  printf 'CELL %s-%s-h2g %s\n' "${transport}" "${acct}" "$(cell_read "${acct}" "${mp}/${acct}/h2g.bin")" >> "${res}"
  printf 'CELL %s-%s-g2h %s\n' "${transport}" "${acct}" "$(cell_write "${acct}" "${mp}/${acct}/g2h.bin")" >> "${res}"
done

## Negative control: only an ABSENT account is a skip; a present account that cannot
## read a fixture leaves an empty sha the host treats as a FAILURE, not a skip.
if getent passwd "${negacct}" >/dev/null 2>&1; then
  printf 'NEG %s clean=%s flip=%s\n' "${transport}" \
    "$(cell_read "${negacct}" "${mp}/${negacct}/neg-clean.bin" | sed -n 's/.*sha=//p')" \
    "$(cell_read "${negacct}" "${mp}/${negacct}/neg-flip.bin" | sed -n 's/.*sha=//p')" >> "${res}"
else
  printf 'NEG %s SKIP account-absent\n' "${transport}" >> "${res}"
fi

## Cross-account isolation (9p, both accounts present): "user" reading "sysmaint"'s
## subdir MUST be DENIED. Recorded as XACCT; a READFAIL is the PASS condition host-side
## (the 0700 per-account dirs isolate the accounts). Only 9p: the virtiofs lane runs
## "user" alone, so there is no sysmaint subdir to probe.
## Probe h2g.bin, NOT g2h.bin: the probe must be sensitive to the DIR mode alone. h2g.bin is
## staged 0644 (world-readable), so a correct 0700 dir denies "user" by traversal (READFAIL =
## pass) while a regressed 0755 dir exposes the file (read succeeds = correctly fails). g2h.bin
## is 0600 (cell_write cp's a 0600 mktemp source), so "user" is denied by FILE mode regardless
## of the dir -- READFAIL always, a silent green that misses a 0700->0755 regression.
if [ "${transport}" = '9p' ] \
  && getent passwd user >/dev/null 2>&1 \
  && getent passwd sysmaint >/dev/null 2>&1; then
  printf 'XACCT %s %s\n' "${transport}" "$(cell_read user "${mp}/sysmaint/h2g.bin")" >> "${res}"
fi

sync
printf 'OBSERVER-COMPLETE\n' >> "${res}"
sync
sleep 1
systemctl poweroff --no-block 2>/dev/null || poweroff -f
OBSERVER
  sed -i \
    -e "s|@TRANSPORT@|${transport}|g" \
    -e "s|@ACCOUNTS@|${accts}|g" \
    -e "s|@NEGACCT@|${negacct}|g" \
    "${observer}"

  bl_seed_observer_unit "${bl_nbd_mnt}" "${observer}" libvirt-dist-transfer-matrix
  ## Fail-closed: the seeded overlay must be fully detached before boot. Signal a
  ## genuine detach failure via the flag (the caller refuses to boot over it); keep
  ## this function's own errexit intact by not returning into an || / if condition.
  seed_detach_failed=0
  if ! bl_nbd_detach; then
    seed_detach_failed=1
  fi
}

main() {
  trap cleanup EXIT
  test_home="$(mktemp --directory)"
  ## The guest reaches the share through the 9p/virtiofs MOUNT, and every host-side
  ## accessor (the root-run qemu/virtiofsd, the reconcile) is root -- so the share
  ## needs NO world-traversable ancestor. A root-only base (default mktemp) stops
  ## another local account reaching, and tampering with, the evidence share.
  share_base="$(mktemp --directory)"

  ## The 8 KVM cells, two boots (one per transport).
  run_kvm_transport 9p
  run_kvm_transport virtiofs

  ## The 4 vbox cells need a real VirtualBox guest (vboxsf cannot mount under nested
  ## KVM); they ride the OVH VBox lane. The single-vboxsf+nosymfollow contract above
  ## is the reusable false-green guard the live run applies to the booted findmnt.
  local vacct vdir
  for vacct in user sysmaint; do
    for vdir in h2g g2h; do
      skip_env "vbox-${vacct}-${vdir}: vboxsf needs a real VirtualBox guest (OVH VBox lane)"
    done
  done

  ## Cross-cell distinctness: every executed cell carried a DISTINCT payload (guards
  ## a bug that reuses one cell's bytes for another).
  if [ "${#all_cell_shas[@]}" -lt 2 ]; then
    note "cross-cell distinctness: fewer than 2 cells ran; nothing to compare"
  elif bl_all_distinct "${all_cell_shas[@]}"; then
    pass "cross-cell distinctness: all ${#all_cell_shas[@]} executed cells carried distinct payloads"
  else
    fail "cross-cell distinctness: two executed cells shared a payload sha (payload-reuse bug)"
  fi

  if [ "${fail_count}" -ne 0 ]; then
    printf '%s\n' "FAILED: ${fail_count} assertion(s); ${env_unmet_count} env-unmet skip(s)." >&2
  else
    printf '%s\n' "OK: transfer matrix (${#all_cell_shas[@]} cells transferred, ${env_unmet_count} env-unmet skip(s))."
  fi
  suite_exit "${fail_count}" "${target_absent_count}" "${env_unmet_count}"
}

main "$@"
