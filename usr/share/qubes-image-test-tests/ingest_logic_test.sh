#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the pure decision logic of qubes-template-ingest.bsh (the RPM -> standalone-bootable qcow2
## transform's testable building blocks), sourced define-only. No loop device, no chroot, no root:
##   - qubes_ingest_image_kind: classifies the reassembled payload (GNU-tar-wrapped vs bare disk).
##   - qubes_ingest_mask_units: carries the Xen/dom0 units that MUST be masked (coupling 4).
##   - qubes_ingest_initramfs_hook_paths: the Xen-wait hooks to REMOVE (coupling 2).
##   - qubes_ingest_apt_sources_content: the local file:// mirror sources body.
##   - qubes_ingest_fstab_repoint: dmroot -> UUID + /dev/xvd* commented (coupling 3).
##   - qubes_ingest_grub_root_content: root=UUID appended LAST (coupling 3).
##   - qubes_ingest_resolve_root_uuid: blkid retry (happy + the no-UUID failure).
##   - qubes_ingest_verdict_script / _inject_verdict: the end-of-boot systemcheck verdict injected
##     into the image (flags, allowlist, linger, serial-console oneshot).

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/../../libexec/image-test/qubes-template-ingest.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FAIL: qubes-template-ingest.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck source=../../libexec/image-test/qubes-template-ingest.bsh
source "${lib}"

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

work="$(mktemp --directory --tmpdir qit-ingest.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## --- qubes_ingest_image_kind ---
assert "image_kind: a GNU tar payload -> tar" \
   test "$(qubes_ingest_image_kind 'POSIX tar archive (GNU)')" = tar
assert "image_kind: a DOS/MBR boot sector -> raw" \
   test "$(qubes_ingest_image_kind 'DOS/MBR boot sector; partition 1 ...')" = raw
assert "image_kind: filesystem data -> raw" \
   test "$(qubes_ingest_image_kind 'Linux rev 1.0 ext4 filesystem data')" = raw
ik_rc=0
qubes_ingest_image_kind 'something unknown' >/dev/null 2>&1 || ik_rc=$?
assert "image_kind: an unrecognised type fails (rc 2)" test "${ik_rc}" -eq 2

## --- qubes_ingest_mask_units: the KNOWN-FATAL standalone units must be masked ---
mask="$(qubes_ingest_mask_units)"
assert "mask_units: masks qubes-db.service" grep --quiet --fixed-strings -- 'qubes-db.service' <<< "${mask}"
assert "mask_units: masks qubes-qrexec-agent.service" \
   grep --quiet --fixed-strings -- 'qubes-qrexec-agent.service' <<< "${mask}"
assert "mask_units: masks xen.service" grep --quiet --fixed-strings -- 'xen.service' <<< "${mask}"
assert "mask_units: masks qubes-mount-dirs.service (/rw out of scope)" \
   grep --quiet --fixed-strings -- 'qubes-mount-dirs.service' <<< "${mask}"
## it must NOT mask a security-misc / stock unit (those are what the test EXERCISES).
assert "mask_units: does NOT mask remount-secure.service" \
   test -z "$(grep --fixed-strings -- 'remount-secure' <<< "${mask}" || true)"

## --- qubes_ingest_initramfs_hook_paths: the Xen-wait hooks to remove ---
hooks="$(qubes_ingest_initramfs_hook_paths)"
assert "hook_paths: lists the qubes_cow_setup local-top" \
   grep --quiet --fixed-strings -- 'scripts/local-top/qubes_cow_setup' <<< "${hooks}"
assert "hook_paths: lists the qubes_vm hook" grep --quiet --fixed-strings -- 'hooks/qubes_vm' <<< "${hooks}"
assert "hook_paths: lists conf.d/qubes.conf" grep --quiet --fixed-strings -- 'conf.d/qubes.conf' <<< "${hooks}"

## --- qubes_ingest_apt_sources_content: local mirror, Trusted (unsigned by design) ---
src="$(qubes_ingest_apt_sources_content trixie)"
assert "apt_sources: points at the file:// local mirror" \
   grep --quiet --fixed-strings -- 'file:///srv/debian-mirror/debian' <<< "${src}"
assert "apt_sources: threads the suite" grep --quiet --fixed-strings -- 'Suites: trixie trixie-updates' <<< "${src}"
assert "apt_sources: the security suite" grep --quiet --fixed-strings -- 'Suites: trixie-security' <<< "${src}"
assert "apt_sources: Trusted: yes (unsigned local mirror)" \
   grep --quiet --fixed-strings -- 'Trusted: yes' <<< "${src}"

## --- qubes_ingest_fstab_repoint: dmroot -> UUID, /dev/xvd* commented ---
fstab="${work}/fstab"
printf '%s\n' \
   '/dev/mapper/dmroot / ext4 defaults 0 1' \
   '/dev/xvdb1 /rw ext4 defaults 0 2' \
   'proc /proc proc defaults 0 0' > "${fstab}"
qubes_ingest_fstab_repoint "${fstab}" 'DEAD-BEEF'
assert "fstab_repoint: dmroot rewritten to UUID=" \
   grep --quiet --fixed-strings -- 'UUID=DEAD-BEEF / ext4 defaults,noatime 0 1' "${fstab}"
assert "fstab_repoint: no live /dev/mapper/dmroot line remains" \
   test -z "$(grep --extended-regexp -- '^/dev/mapper/dmroot' "${fstab}" || true)"
assert "fstab_repoint: /dev/xvd* line commented out (boottest-disabled)" \
   grep --quiet --fixed-strings -- '# boottest-disabled: /dev/xvdb1' "${fstab}"
assert "fstab_repoint: unrelated proc line untouched" \
   grep --quiet --fixed-strings -- 'proc /proc proc defaults 0 0' "${fstab}"

## --- qubes_ingest_grub_root_content: root=UUID appended LAST on the linux line ---
grub_root="$(qubes_ingest_grub_root_content ABCD-1234)"
# shellcheck disable=SC2016  # the literal $GRUB_CMDLINE_LINUX is the EXPECTED grub.d content (fixed-strings match), not an expansion
assert "grub_root: appends root=UUID to GRUB_CMDLINE_LINUX" \
   grep --quiet --fixed-strings -- 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX root=UUID=ABCD-1234"' <<< "${grub_root}"

## --- qubes_ingest_resolve_root_uuid: blkid retry ---
stub_dir="${work}/bin"
install -d -- "${stub_dir}"
cat > "${stub_dir}/blkid-ok" <<'EOF'
#!/bin/bash
printf '%s\n' 'FEED-FACE'
EOF
cat > "${stub_dir}/blkid-empty" <<'EOF'
#!/bin/bash
exit 0
EOF
## no-op sleep + udevadm so the retry path does not actually wait.
cat > "${stub_dir}/sleep" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "${stub_dir}/udevadm" <<'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "${stub_dir}"/*
export PATH="${stub_dir}:${PATH}"
assert "resolve_root_uuid: returns the blkid UUID (happy path)" \
   test "$(BLKID="${stub_dir}/blkid-ok" qubes_ingest_resolve_root_uuid /dev/loop0p3)" = 'FEED-FACE'
ru_rc=0
BLKID="${stub_dir}/blkid-empty" QUBES_INGEST_UUID_RETRIES=2 UDEVADM="${stub_dir}/udevadm" \
   qubes_ingest_resolve_root_uuid /dev/loop0p3 >/dev/null 2>&1 || ru_rc=$?
assert "resolve_root_uuid: fails when blkid never yields a UUID" test "${ru_rc}" -ne 0

## --- qubes_ingest_finalize: hands ONLY the qcow2 to the VM account, never the (root-owned) run dir.
## REGRESSION for the symlink-TOCTOU: chowning the whole dir recursively would let the unprivileged
## account plant a symlink there during boot and redirect a later root write (LPE).
fin_dir="${work}/run"
install -d -- "${fin_dir}"
printf '%s\n' raw-bytes > "${fin_dir}/disk.raw"
cat > "${stub_dir}/qemu-img-rec" <<'EOF'
#!/bin/bash
## convert -f raw -O qcow2 RAW OUT -> just create OUT (the last arg).
true > "${@: -1}"
EOF
cat > "${stub_dir}/chown-rec" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >> "${work}/chown.args"
EOF
chmod +x "${stub_dir}/qemu-img-rec" "${stub_dir}/chown-rec"
true > "${work}/chown.args"
QEMU_IMG="${stub_dir}/qemu-img-rec" CHOWN="${stub_dir}/chown-rec" \
   qubes_ingest_finalize "${fin_dir}/disk.raw" "${fin_dir}/template-boot.qcow2" testuser
assert "finalize: chowns the qcow2 FILE to the VM user" \
   grep --quiet --fixed-strings -- "testuser:testuser ${fin_dir}/template-boot.qcow2" "${work}/chown.args"
assert "finalize: NO recursive chown (the run dir is not handed to the account -- TOCTOU closed)" \
   test -z "$(grep --fixed-strings -- 'recursive' "${work}/chown.args" || true)"
assert "finalize: does NOT chown the run dir itself" \
   test -z "$(grep --extended-regexp -- "testuser:testuser ${fin_dir}\$" "${work}/chown.args" || true)"
## --- qubes_ingest_add_local_repo_source: REUSE the shipped deb822 generator, host-side ---
## Source the canonical local_apt_repo_sources_stanza (its charset guard + non-empty .gz/.xz detection)
## rather than hand-roll it; host-side means the template's own (possibly old) helper-scripts is never
## sourced into the root shell. Point the loader at the helper-scripts checkout.
## Honor a caller-provided override first (the loader's top-priority seam), then HELPER_SCRIPTS_PATH
## (wired by dist-ai-tests-all), then the dev checkout.
lr_gen="${QUBES_INGEST_LOCAL_REPO_SOURCES_LIB:-}"
[ -r "${lr_gen}" ] || lr_gen="${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/local-apt-repo-sources.bsh"
[ -r "${lr_gen}" ] || lr_gen="/home/user/derivative-maker/packages/kicksecure/helper-scripts/usr/libexec/helper-scripts/local-apt-repo-sources.bsh"
[ -r "${lr_gen}" ] || { printf '%s\n' "FATAL: local-apt-repo-sources.bsh not found (set HELPER_SCRIPTS_PATH or QUBES_INGEST_LOCAL_REPO_SOURCES_LIB)" >&2; exit 1; }
export QUBES_INGEST_LOCAL_REPO_SOURCES_LIB="${lr_gen}"
lr_mnt="${work}/lr-mnt"
install -d -- "${lr_mnt}/etc/apt/sources.list.d"
lr_repo0="${work}/lrepo0"
lr_repo1="${work}/lrepo1"
install -d -- "${lr_repo0}/dists/local/main/binary-amd64" \
   "${lr_repo1}/dists/local/main/binary-amd64" "${lr_repo1}/dists/local/contrib/binary-amd64"
## Non-empty indices: the generator uses `[ -s ]`, so an empty Packages must NOT register a component.
printf '%s\n' 'Package: p0' 'Version: 1' > "${lr_repo0}/dists/local/main/binary-amd64/Packages"
printf '%s\n' 'Package: p1' 'Version: 1' > "${lr_repo1}/dists/local/main/binary-amd64/Packages"
## contrib carries ONLY a non-empty Packages.xz (no plain Packages) -- it must still be detected.
printf '%s\n' 'Package: pc' 'Version: 1' | xz -c > "${lr_repo1}/dists/local/contrib/binary-amd64/Packages.xz"
qubes_ingest_add_local_repo_source "${lr_mnt}" "${lr_repo0}" "${lr_repo1}"
assert "add_local_repo_source: repo 0 stanza points at its numbered mount, file: URI" \
   grep --quiet --line-regexp -- 'URIs: file:/srv/derivative-local/0' "${lr_mnt}/etc/apt/sources.list.d/zz-boottest-derivative-local-0.sources"
assert "add_local_repo_source: suite is local (so apt-get -t local targets the chain)" \
   grep --quiet --line-regexp -- 'Suites: local' "${lr_mnt}/etc/apt/sources.list.d/zz-boottest-derivative-local-0.sources"
assert "add_local_repo_source: components auto-detect (repo 0 = main only)" \
   grep --quiet --line-regexp -- 'Components: main' "${lr_mnt}/etc/apt/sources.list.d/zz-boottest-derivative-local-0.sources"
assert "add_local_repo_source: repo 1 stanza points at its own numbered mount (the CHAIN)" \
   grep --quiet --line-regexp -- 'URIs: file:/srv/derivative-local/1' "${lr_mnt}/etc/apt/sources.list.d/zz-boottest-derivative-local-1.sources"
## REGRESSION (codex/grok): a .xz-only component (contrib) must appear -- the dropped hand-roll checked
## only Packages/.gz, so a reprepro repo configured for .xz indices silently lost components.
assert "add_local_repo_source: multi-component auto-detect incl a .xz-only component (main + contrib)" \
   grep --quiet --extended-regexp -- '^Components: (contrib main|main contrib)$' "${lr_mnt}/etc/apt/sources.list.d/zz-boottest-derivative-local-1.sources"
assert "add_local_repo_source: Trusted: yes (local file repo unsigned by design)" \
   grep --quiet --line-regexp -- 'Trusted: yes' "${lr_mnt}/etc/apt/sources.list.d/zz-boottest-derivative-local-0.sources"
## REGRESSION: the generator is sourced HOST-SIDE, never from the template rootfs (an old template's
## pinned copy must never be read into the root shell, nor block the stanza when absent).
assert "add_local_repo_source: needs no helper-scripts generator inside the rootfs (host-side reuse)" \
   test ! -e "${lr_mnt}/usr/libexec/helper-scripts/local-apt-repo-sources.bsh" -a \
      -s "${lr_mnt}/etc/apt/sources.list.d/zz-boottest-derivative-local-0.sources"
## --- qubes_ingest_upgrade_from_local: full-upgrade THEN force the EXACT local versions in ---
## Stub chroot: records every invocation; answers dpkg-query so only 'systemcheck' reads as installed.
export UP_ARGS="${work}/up.args"
true > "${UP_ARGS}"
cat > "${stub_dir}/chroot-up" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${UP_ARGS}"
shift                              # mnt
[ "$1" = env ] && shift           # env
while [ "$#" -gt 0 ]; do case "$1" in *=*) shift ;; *) break ;; esac; done
if [ "${1:-}" = dpkg-query ]; then
   name="${*: -1}"
   case "$*" in
      *Status-Status*)
         ## db:Status-Status field: 'installed' for a normal OR held package, 'not-installed' otherwise.
         case "${name}" in
            systemcheck|security-misc) echo installed ;;
            *) echo not-installed ;;
         esac
         ;;
      *)
         ## ${Version} verification query: the installed version MATCHES the pinned local build.
         case "${name}" in
            systemcheck) echo 1.0-1 ;;
            security-misc) echo 2.3-1 ;;
         esac
         ;;
   esac
   exit 0
fi
if [ "${1:-}" = dpkg ] && [ "${2:-}" = --compare-versions ]; then
   ## dpkg --compare-versions GOT eq WANT -- string-equal suffices for the stub
   [ "$3" = "$5" ] && exit 0
   exit 1
fi
exit 0
EOF
chmod +x "${stub_dir}/chroot-up"
## specs: equal/lower rebuild (systemcheck, installed), a HELD package (security-misc, still installed),
## a dkms (skipped), one not installed.
CHROOT="${stub_dir}/chroot-up" qubes_ingest_upgrade_from_local "${lr_mnt}" \
   'systemcheck=1.0-1' 'security-misc=2.3-1' 'tirdad-dkms=0.3.5-1' 'not-installed=9'
assert "upgrade_from_local: runs apt-get update first" \
   grep --quiet --fixed-strings -- 'apt-get -o Dpkg::Options::=--force-confold update' "${UP_ARGS}"
assert "upgrade_from_local: runs a COHERENT full-upgrade (resolves Pre-Depends), not dpkg --install" \
   grep --quiet --fixed-strings -- '--no-install-recommends full-upgrade' "${UP_ARGS}"
## REGRESSION (codex/agy): a bare apt PATTERN does not pin a version -- it no-ops a same-version rebuild
## and cannot force a lower fork version (target-release priority 990 never downgrades). Force the EXACT
## local version per installed package, pinned name=version, exactly like the vbox lane.
assert "upgrade_from_local: force-reinstalls the installed package pinned name=version (equal+lower+higher)" \
   grep --quiet --fixed-strings -- '--reinstall --allow-downgrades --allow-change-held-packages --target-release local install -- systemcheck=1.0-1' "${UP_ARGS}"
## REGRESSION (coderabbit): a HELD package reads 'hold ok installed'; matching db:Status-Status=installed
## includes it, so its same-version rebuild is still forced in (a 'install ok installed' match dropped it).
assert "upgrade_from_local: a HELD-but-installed package is still force-reinstalled" \
   grep --quiet --fixed-strings -- 'security-misc=2.3-1' "${UP_ARGS}"
## REGRESSION (agy): held packages are in the reinstall set, so the force-reinstall MUST carry
## --allow-change-held-packages -- without it `apt-get -y` exits 100 on a held pkg pinned to a version
## other than the one held, aborting the whole ingest.
assert "upgrade_from_local: the force-reinstall passes --allow-change-held-packages (held pkgs in the set)" \
   grep --quiet --fixed-strings -- '--allow-change-held-packages' "${UP_ARGS}"
assert "upgrade_from_local: no longer uses the version-blind apt pattern" \
   test -z "$(grep --fixed-strings -- '?and(?archive(local),?installed)' "${UP_ARGS}" || true)"
assert "upgrade_from_local: SKIPS a *-dkms package (offline module rebuild would fail unrelated)" \
   test -z "$(grep --fixed-strings -- 'tirdad-dkms' "${UP_ARGS}" | grep --fixed-strings -- 'install ' || true)"
## The reinstall is `install -- <spec> <spec> ...` with other specs first, so a bare 'install not-installed'
## search would MISS an incorrect `install -- systemcheck=1.0-1 not-installed=9`. Assert the spec FORM
## (not-installed=9) is absent from every recorded arg line -- the status check passes only the bare name.
assert "upgrade_from_local: SKIPS a spec that is not installed in the template" \
   test -z "$(grep --fixed-strings -- 'not-installed=9' "${UP_ARGS}" || true)"
assert "upgrade_from_local: never shells out to dpkg --install (the flag-day-skew anti-pattern)" \
   test -z "$(grep --fixed-strings -- 'dpkg --install' "${UP_ARGS}" || true)"
## REGRESSION (codex): apt-get --reinstall exits 0 even when it does NOT reinstall ("cannot be
## downloaded" on a stale Release). A post-reinstall version check must catch the OLD payload: a stub
## whose ${Version} query returns a version != the pinned spec makes the function return non-zero.
cat > "${stub_dir}/chroot-noop" <<'EOF'
#!/bin/bash
shift
[ "$1" = env ] && shift
while [ "$#" -gt 0 ]; do case "$1" in *=*) shift ;; *) break ;; esac; done
if [ "${1:-}" = dpkg-query ]; then
   case "$*" in
      *Status-Status*) echo installed ;;
      *) echo 0.0-OLD ;;              # installed version does NOT match the pinned 1.0-1 (silent no-op)
   esac
   exit 0
fi
if [ "${1:-}" = dpkg ] && [ "${2:-}" = --compare-versions ]; then
   [ "$3" = "$5" ] && exit 0
   exit 1
fi
exit 0
EOF
chmod +x "${stub_dir}/chroot-noop"
noop_rc=0
CHROOT="${stub_dir}/chroot-noop" qubes_ingest_upgrade_from_local "${lr_mnt}" 'systemcheck=1.0-1' \
   >/dev/null 2>&1 || noop_rc=$?
assert "upgrade_from_local: a silent apt no-op (installed version != pinned) returns non-zero (INCONCLUSIVE, not a false pass)" \
   test "${noop_rc}" -ne 0
## REGRESSION (agy): the version-eq check CANNOT catch a SAME-version silent no-op -- a rebuild whose
## pinned version already equals the installed one (different build content, pin absent from apt's lists)
## makes apt-get --reinstall print "Reinstallation of X is not possible, it cannot be downloaded." and
## exit 0, leaving the OLD payload under a local-repo PASS. The function must inspect apt's output, not
## only versions. Stub: reinstall prints the skip message + exits 0; ${Version} == the pin; eq passes.
cat > "${stub_dir}/chroot-skip" <<'EOF'
#!/bin/bash
shift                              # mnt
[ "$1" = env ] && shift           # env
while [ "$#" -gt 0 ]; do case "$1" in *=*) shift ;; *) break ;; esac; done
if [ "${1:-}" = dpkg-query ]; then
   case "$*" in
      *Status-Status*) echo installed ;;
      *) echo 1.0-1 ;;             # installed version EQUALS the pin (same-version/different-content skew)
   esac
   exit 0
fi
if [ "${1:-}" = dpkg ] && [ "${2:-}" = --compare-versions ]; then
   [ "$3" = "$5" ] && exit 0
   exit 1
fi
case "$*" in
   *--reinstall*)
      ## apt-get skipped the reinstall but still exits 0 -- the exact false-PASS the output check guards.
      printf '%s\n' 'Reinstallation of systemcheck is not possible, it cannot be downloaded.'
      exit 0
      ;;
esac
exit 0
EOF
chmod +x "${stub_dir}/chroot-skip"
skip_rc=0
CHROOT="${stub_dir}/chroot-skip" qubes_ingest_upgrade_from_local "${lr_mnt}" 'systemcheck=1.0-1' \
   >/dev/null 2>&1 || skip_rc=$?
assert "upgrade_from_local: a same-version apt skip ('is not possible', exit 0, version matches) returns non-zero (no false PASS)" \
   test "${skip_rc}" -ne 0
## REGRESSION (codex/agy): reinstall_out is merged stdout+stderr incl maintainer-script output, so a
## BENIGN line containing the bare words 'is not possible' (NOT apt's full "... it cannot be downloaded")
## on a SUCCESSFUL reinstall must NOT false-fail the run. Stub: a postinst-style notice + exit 0, version
## matches the pin. RED pre-fix (the broad *'is not possible'* substring returned non-zero).
cat > "${stub_dir}/chroot-benign" <<'EOF'
#!/bin/bash
shift                              # mnt
[ "$1" = env ] && shift           # env
while [ "$#" -gt 0 ]; do case "$1" in *=*) shift ;; *) break ;; esac; done
if [ "${1:-}" = dpkg-query ]; then
   case "$*" in
      *Status-Status*) echo installed ;;
      *) echo 1.0-1 ;;             # version EQUALS the pin (a clean reinstall)
   esac
   exit 0
fi
if [ "${1:-}" = dpkg ] && [ "${2:-}" = --compare-versions ]; then
   [ "$3" = "$5" ] && exit 0
   exit 1
fi
case "$*" in
   *--reinstall*)
      ## A maintainer script prints an informational notice -- it must NOT be read as apt's reinstall-skip.
      printf '%s\n' 'Notice: restarting the daemon is not possible inside a chroot, skipping.'
      exit 0
      ;;
esac
exit 0
EOF
chmod +x "${stub_dir}/chroot-benign"
benign_rc=0
CHROOT="${stub_dir}/chroot-benign" qubes_ingest_upgrade_from_local "${lr_mnt}" 'systemcheck=1.0-1' \
   >/dev/null 2>&1 || benign_rc=$?
assert "upgrade_from_local: a benign 'is not possible' in maintainer output (not apt's skip) does NOT false-fail (rc 0)" \
   test "${benign_rc}" -eq 0
## REGRESSION (grok): "nothing testable" (every spec dkms-skipped or not installed) returns non-zero so
## the runner maps it to INCONCLUSIVE (SETUP_RC), never a product FAIL or a pristine-looking pass.
empty_rc=0
CHROOT="${stub_dir}/chroot-up" qubes_ingest_upgrade_from_local "${lr_mnt}" 'not-installed=9' 'tirdad-dkms=0.3.5-1' \
   >/dev/null 2>&1 || empty_rc=$?
assert "upgrade_from_local: no installed local-repo package returns non-zero (nothing testable)" \
   test "${empty_rc}" -ne 0
## REGRESSION (coderabbit): the caller invokes this on the LHS of `||`, so errexit is OFF inside the body.
## A failing apt step (here full-upgrade) MUST still return non-zero -- otherwise a stale/unreachable repo
## could leave already-matching versions, the verify loop would return 0, and an unexercised payload would
## boot under a local-repo verdict. Stub a chroot whose full-upgrade exits non-zero; expect a non-zero return.
cat > "${stub_dir}/chroot-aptfail" <<'EOF'
#!/bin/bash
shift                                   # drop the mount path
[ "$1" = env ] && shift                 # drop the env prefix
while [ "$#" -gt 0 ]; do case "$1" in *=*) shift ;; *) break ;; esac; done
case "$*" in
   *full-upgrade*) exit 100 ;;          # apt failure (stale/unreachable local repo)
esac
exit 0
EOF
chmod +x "${stub_dir}/chroot-aptfail"
aptfail_rc=0
CHROOT="${stub_dir}/chroot-aptfail" qubes_ingest_upgrade_from_local "${lr_mnt}" 'systemcheck=1.0-1' \
   >/dev/null 2>&1 || aptfail_rc=$?
assert "upgrade_from_local: a failing apt step (full-upgrade) returns non-zero despite errexit being off on the LHS of ||" \
   test "${aptfail_rc}" -ne 0
## --- qubes_ingest_mount: derivative-local binds are OPT-IN + a numbered CHAIN ---
cat > "${stub_dir}/mount-rec" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >> "${work}/mount.args"
EOF
chmod +x "${stub_dir}/mount-rec"
mnt_a="${work}/mnt-norepo"
install -d -- "${mnt_a}"
true > "${work}/mount.args"
MOUNT="${stub_dir}/mount-rec" qubes_ingest_mount /dev/fake-root "${mnt_a}" "" bios "${work}/mirror"
assert "mount: the Debian mirror is always bound" \
   grep --quiet --fixed-strings -- "${work}/mirror ${mnt_a}/srv/debian-mirror" "${work}/mount.args"
assert "mount: NO derivative-local bind when --local-repo is absent (opt-in)" \
   test -z "$(grep --fixed-strings -- "${mnt_a}/srv/derivative-local" "${work}/mount.args" || true)"
mnt_b="${work}/mnt-repo"
install -d -- "${mnt_b}"
true > "${work}/mount.args"
## A chain of two repos -> numbered binds /0 and /1.
MOUNT="${stub_dir}/mount-rec" qubes_ingest_mount /dev/fake-root "${mnt_b}" "" bios "${work}/mirror" "${work}/aptrepo-ks" "${work}/aptrepo-ws"
assert "mount: chain repo 0 bound at /srv/derivative-local/0" \
   grep --quiet --fixed-strings -- "${work}/aptrepo-ks ${mnt_b}/srv/derivative-local/0" "${work}/mount.args"
assert "mount: chain repo 1 bound at /srv/derivative-local/1" \
   grep --quiet --fixed-strings -- "${work}/aptrepo-ws ${mnt_b}/srv/derivative-local/1" "${work}/mount.args"

## --- qubes-local-repo-provenance: the localRepo provenance JSON (honest attribution of a patched run) ---
prov_bin="${here}/../../libexec/image-test/qubes-local-repo-provenance"
pr_ks="${work}/prov-ks"
pr_ws="${work}/prov-ws"
install -d -- "${pr_ks}/dists/local/main/binary-amd64" "${pr_ws}/dists/local/main/binary-amd64"
printf '%s\n' 'Package: security-misc' 'Version: 2.3-1' '' 'Package: systemcheck' 'Version: 1.0-1' \
   > "${pr_ks}/dists/local/main/binary-amd64/Packages"
printf '%s\n' 'Package: tb-updater' 'Version: 9' > "${pr_ws}/dists/local/main/binary-amd64/Packages"
prov_json="$("${prov_bin}" "${pr_ks}" "${pr_ws}")"
## Compact json.dump output; assert on the JSON text (no inline python -c, R-193).
assert "provenance: a block per repo keyed by its basename (the chain = 2 derivative entries)" \
   test "$(printf '%s' "${prov_json}" | grep --only-matching --fixed-strings '"derivative"' | wc --lines)" = 2
assert "provenance: records the delivered name=version set (so a patched boot is not mis-attributed)" \
   grep --quiet --fixed-strings -- '"systemcheck=1.0-1"' <<< "${prov_json}"
assert "provenance: carries the FIRST repo's second package (security-misc from the ks repo)" \
   grep --quiet --fixed-strings -- '"security-misc=2.3-1"' <<< "${prov_json}"
## The SECOND repo's OWN package must appear, or a regression emitting an empty pr_ws block (its
## "derivative" entry + repoPath still present) slips past every other JSON assertion here.
assert "provenance: carries the SECOND repo's payload (tb-updater from the ws repo)" \
   grep --quiet --fixed-strings -- '"tb-updater=9"' <<< "${prov_json}"
assert "provenance: records each repo's host repoPath" \
   grep --quiet --fixed-strings -- "\"repoPath\": \"${pr_ws}\"" <<< "${prov_json}"
## --specs: the flat force-reinstall set upgrade_from_local pins -- sorted, de-duplicated, name=version.
prov_specs="$("${prov_bin}" --specs "${pr_ks}" "${pr_ws}")"
assert "provenance --specs: emits each delivered package as a name=version line" \
   test "$(printf '%s\n' "${prov_specs}" | grep --count --extended-regexp '^(security-misc=2.3-1|systemcheck=1.0-1|tb-updater=9)$')" = 3
## REGRESSION (codex/grok): an .xz-only index must be READ (apt_pkg), not skipped -- else a patched
## package is installed but recorded as absent (false attribution of a pristine run).
pr_xz="${work}/prov-xz"
install -d -- "${pr_xz}/dists/local/main/binary-amd64"
printf '%s\n' 'Package: fromxz' 'Version: 7' | xz -c > "${pr_xz}/dists/local/main/binary-amd64/Packages.xz"
assert "provenance: reads a .xz-only index" \
   grep --quiet --fixed-strings -- '"fromxz=7"' <<< "$("${prov_bin}" "${pr_xz}")"
## REGRESSION (grok): a 0-byte Packages must not HIDE a populated Packages.gz (first NON-EMPTY wins).
pr_empty="${work}/prov-empty"
install -d -- "${pr_empty}/dists/local/main/binary-amd64"
true > "${pr_empty}/dists/local/main/binary-amd64/Packages"
printf '%s\n' 'Package: fromgz' 'Version: 8' | gzip -c > "${pr_empty}/dists/local/main/binary-amd64/Packages.gz"
assert "provenance: a 0-byte Packages does not mask a populated Packages.gz" \
   grep --quiet --fixed-strings -- '"fromgz=8"' <<< "$("${prov_bin}" "${pr_empty}")"
## REGRESSION (agy): a .xz that decompresses cleanly but holds VALID-then-CORRUPT deb822 (a stanza with
## an invalid UTF-8 byte) made the streaming parse COMMIT the partial list of earlier stanzas, so the
## healthy sibling Packages was never read -- every package after the corrupt stanza silently dropped.
## The buffered enumerator discards the partial and falls through to the sibling.
pr_partial="${work}/prov-partial"
install -d -- "${pr_partial}/dists/local/main/binary-amd64"
pp_dir="${pr_partial}/dists/local/main/binary-amd64"
## Valid stanza, then one carrying a raw 0xff (invalid UTF-8 -> apt_pkg raises mid-parse), then a stanza
## a streamed parse would DROP. $'\xff' embeds the byte in the DATA (R-030: format stays '%s\n').
printf '%s\n' 'Package: good' 'Version: 1.0' '' "Package: "$'\xff'"bad" 'Version: 2.0' '' 'Package: dropped' 'Version: 3.0' \
   | xz -c > "${pp_dir}/Packages.xz"
## Healthy sibling listing BOTH packages -- the fall-through target; the drop shows as a missing 'dropped'.
printf '%s\n' 'Package: good' 'Version: 1.0' '' 'Package: dropped' 'Version: 3.0' > "${pp_dir}/Packages"
partial_specs="$("${prov_bin}" --specs "${pr_partial}")"
assert "provenance --specs: a valid-then-corrupt .xz falls through to the healthy sibling Packages (no truncated commit)" \
   grep --quiet --line-regexp -- 'dropped=3.0' <<< "${partial_specs}"
## REGRESSION (codex/agy): a repo path with a glob metacharacter must match the LITERAL dir, not read
## a sibling (glob.escape). repo 'g[1]' alongside 'g1' must report its OWN package, never g1's.
pr_glob="${work}/g[1]"
pr_sib="${work}/g1"
install -d -- "${pr_glob}/dists/local/main/binary-amd64" "${pr_sib}/dists/local/main/binary-amd64"
printf '%s\n' 'Package: mine' 'Version: 1' > "${pr_glob}/dists/local/main/binary-amd64/Packages"
printf '%s\n' 'Package: sibling' 'Version: 9' > "${pr_sib}/dists/local/main/binary-amd64/Packages"
glob_json="$("${prov_bin}" "${pr_glob}")"
assert "provenance: a glob-metachar repo path reads its own index" \
   grep --quiet --fixed-strings -- '"mine=1"' <<< "${glob_json}"
assert "provenance: a glob-metachar repo path does NOT leak a sibling dir's package" \
   test -z "$(grep --fixed-strings -- '"sibling=9"' <<< "${glob_json}" || true)"
## REGRESSION (agy/claude): the same package across components/repos at different versions must collapse
## to the HIGHEST version in --specs -- apt lets the LAST `pkg=ver` arg win, so emitting both silently
## DOWNGRADES (10.0-1 sorts lexicographically before 9.0-1). Two components, one repo.
pr_dup="${work}/prov-dup"
install -d -- "${pr_dup}/dists/local/main/binary-amd64" "${pr_dup}/dists/local/contrib/binary-amd64"
printf '%s\n' 'Package: demo-pkg' 'Version: 10.0-1' > "${pr_dup}/dists/local/main/binary-amd64/Packages"
printf '%s\n' 'Package: demo-pkg' 'Version: 9.0-1' > "${pr_dup}/dists/local/contrib/binary-amd64/Packages"
dup_specs="$("${prov_bin}" --specs "${pr_dup}")"
assert "provenance --specs: a duplicated package collapses to the HIGHEST version (no silent downgrade)" \
   test "${dup_specs}" = 'demo-pkg=10.0-1'
## REGRESSION (agy): a component the shipped generator charset-filters out must ALSO be dropped from
## provenance/specs -- else the forced reinstall pins a package apt was never shown.
pr_badcomp="${work}/prov-badcomp"
install -d -- "${pr_badcomp}/dists/local/main/binary-amd64" "${pr_badcomp}/dists/local/bad comp/binary-amd64"
printf '%s\n' 'Package: goodpkg' 'Version: 1.0' > "${pr_badcomp}/dists/local/main/binary-amd64/Packages"
printf '%s\n' 'Package: skippedpkg' 'Version: 2.0' > "${pr_badcomp}/dists/local/bad comp/binary-amd64/Packages"
badcomp_specs="$("${prov_bin}" --specs "${pr_badcomp}")"
assert "provenance --specs: a package under a charset-filtered component is dropped (matches the stanza)" \
   test -z "$(grep --fixed-strings -- 'skippedpkg' <<< "${badcomp_specs}" || true)"
assert "provenance --specs: a package under a valid component is still enumerated" \
   grep --quiet --line-regexp -- 'goodpkg=1.0' <<< "${badcomp_specs}"
## REGRESSION (agy): a component dir name with a TRAILING NEWLINE ("main\n") is accepted by `$` (which
## matches before a trailing newline) but rejected by local_apt_repo_sources_stanza's charset glob; the
## \Z anchor drops it too, so provenance stays in lockstep with apt. The valid 'main' beside it survives.
pr_nl="${work}/prov-nlcomp"
nlcomp=$'main\n'
install -d -- "${pr_nl}/dists/local/main/binary-amd64" "${pr_nl}/dists/local/${nlcomp}/binary-amd64"
printf '%s\n' 'Package: goodnl' 'Version: 1.0' > "${pr_nl}/dists/local/main/binary-amd64/Packages"
printf '%s\n' 'Package: nlpkg' 'Version: 2.0' > "${pr_nl}/dists/local/${nlcomp}/binary-amd64/Packages"
nl_specs="$("${prov_bin}" --specs "${pr_nl}")"
assert "provenance --specs: a component dir name with a TRAILING NEWLINE is dropped (\\Z anchor, not \$)" \
   test -z "$(grep --fixed-strings -- 'nlpkg' <<< "${nl_specs}" || true)"
assert "provenance --specs: the valid 'main' component beside a newline-named dir is still enumerated" \
   grep --quiet --line-regexp -- 'goodnl=1.0' <<< "${nl_specs}"
## REGRESSION (agy): a malformed Package/Version (leading dash, glob, newline) must be SKIPPED, so no
## option/glob/line-split injection reaches dpkg-query / apt-get.
pr_inj="${work}/prov-inj"
install -d -- "${pr_inj}/dists/local/main/binary-amd64"
printf '%s\n' 'Package: -finstall' 'Version: 1' '' 'Package: real-pkg' 'Version: 1.0-1' \
   > "${pr_inj}/dists/local/main/binary-amd64/Packages"
inj_specs="$("${prov_bin}" --specs "${pr_inj}")"
assert "provenance --specs: a leading-dash package name is skipped (no option injection)" \
   test -z "$(grep -- '^-' <<< "${inj_specs}" || true)"
assert "provenance --specs: the valid package beside it is still enumerated" \
   grep --quiet --line-regexp -- 'real-pkg=1.0-1' <<< "${inj_specs}"
## REGRESSION (agy): a corrupt DEFLATE stream in a .gz (valid header, bad body) raises zlib.error (not
## OSError) -- the helper must still degrade.
pr_badz="${work}/prov-badz"
install -d -- "${pr_badz}/dists/local/main/binary-amd64"
{ printf '%s\n' 'Package: z' 'Version: 1' | gzip -c | head --bytes 10; printf '%s' 'garbage'; } \
   > "${pr_badz}/dists/local/main/binary-amd64/Packages.gz"
badz_rc=0; "${prov_bin}" "${pr_badz}" >/dev/null || badz_rc=$?
assert "provenance: a corrupt deflate body (zlib.error) degrades (exit 0), never crashes" \
   test "${badz_rc}" -eq 0
## REGRESSION: a truncated/corrupt index (the dev's reprepro mid-rewrite during the boot window) must
## NOT crash the helper -- a crash would abort a FINISHED run and lose its verdict. Degrade to a block.
pr_bad="${work}/prov-bad"
install -d -- "${pr_bad}/dists/local/main/binary-amd64"
printf '%s' 'not a valid gzip stream' > "${pr_bad}/dists/local/main/binary-amd64/Packages.gz"
bad_rc=0
bad_json="$("${prov_bin}" "${pr_bad}")" || bad_rc=$?
assert "provenance: a corrupt Packages.gz degrades (exit 0), never crashes the finished run" \
   test "${bad_rc}" -eq 0
assert "provenance: still emits the repo block on a corrupt index (partial, never a hard failure)" \
   grep --quiet --fixed-strings -- '"repoPath"' <<< "${bad_json}"
## REGRESSION (claude): a corrupt or TRUNCATED .xz raises lzma.LZMAError / EOFError (neither an
## OSError) -- the helper must still degrade, not crash. A crash in --specs mode aborts the ingest.
pr_badxz="${work}/prov-badxz"
install -d -- "${pr_badxz}/dists/local/main/binary-amd64"
printf '%s' 'not a valid xz stream' > "${pr_badxz}/dists/local/main/binary-amd64/Packages.xz"
badxz_rc=0; "${prov_bin}" "${pr_badxz}" >/dev/null || badxz_rc=$?
assert "provenance: a corrupt Packages.xz degrades (exit 0), never crashes" \
   test "${badxz_rc}" -eq 0
badxz_specs_rc=0; "${prov_bin}" --specs "${pr_badxz}" >/dev/null || badxz_specs_rc=$?
assert "provenance --specs: a corrupt Packages.xz degrades (exit 0), never aborts the ingest" \
   test "${badxz_specs_rc}" -eq 0
pr_truncxz="${work}/prov-truncxz"
install -d -- "${pr_truncxz}/dists/local/main/binary-amd64"
printf '%s\n' 'Package: foo' 'Version: 1' | xz -c | head --bytes 24 \
   > "${pr_truncxz}/dists/local/main/binary-amd64/Packages.xz"
truncxz_rc=0; "${prov_bin}" "${pr_truncxz}" >/dev/null || truncxz_rc=$?
assert "provenance: a TRUNCATED Packages.xz (reprepro mid-write) degrades (exit 0), never crashes" \
   test "${truncxz_rc}" -eq 0

## --- qubes_ingest_teardown: its RETURN CODE gates the raw->qcow2 convert ---
## REGRESSION: teardown MUST return non-zero while the top mount OR the loop is still present, so
## qit_ingest aborts -- a `return 0` there lets the caller qemu-img convert a BUSY/inconsistent
## backing file.
td_dir="${work}/td"
install -d -- "${td_dir}"
cat > "${stub_dir}/mountpoint-clean" <<'EOF'
#!/bin/bash
## util-linux mountpoint(1): 32 = "not a mountpoint" (the real clean signal); teardown treats any
## non-zero as unmounted. Use 32, not 1 (which is mountpoint's error code), so the stub is faithful.
exit 32
EOF
cat > "${stub_dir}/mountpoint-dirty" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "${stub_dir}/umount-noop" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "${stub_dir}/losetup-td" <<'EOF'
#!/bin/bash
## `-d LOOP` detach -> ok; a bare `LOOP` query -> attached iff LOSETUP_ATTACHED=0.
case "$1" in
   -d) exit 0 ;;
   *) exit "${LOSETUP_ATTACHED:-1}" ;;
esac
EOF
printf '%s\n' '#!/bin/bash' 'exit 0' > "${stub_dir}/sleep-noop"
## Stateful losetup: a lazy umount releases the backing ASYNC, so `-d` succeeds but the LOOP stays
## attached for a few polls, then detaches. Flips to "detached" (exit 1) on the LOSETUP_FLIP-th query.
cat > "${stub_dir}/losetup-flaky" <<'EOF'
#!/bin/bash
case "$1" in
   -d) exit 0 ;;
   *)
      n=$(cat "${LOSETUP_CTR}" 2>/dev/null || printf 0)
      n=$(( n + 1 ))
      printf '%s' "${n}" > "${LOSETUP_CTR}"
      [ "${n}" -ge "${LOSETUP_FLIP:-3}" ] && exit 1
      exit 0
      ;;
esac
EOF
chmod +x "${stub_dir}/mountpoint-clean" "${stub_dir}/mountpoint-dirty" \
   "${stub_dir}/umount-noop" "${stub_dir}/losetup-td" "${stub_dir}/sleep-noop" "${stub_dir}/losetup-flaky"
## Stub the holder scan (empty /proc fixture) + fuser diagnostic so teardown's rc logic is tested
## without scanning the real host /proc or running real fuser (kill_mnt_holders is tested separately).
install -d -- "${stub_dir}/empty-proc"

## Safe-by-default device-op seams for EVERY teardown case: a case that keeps the loop "attached"
## drives the detach loop (udevadm settle / partx --delete / blockdev --flushbufs). Leaving any of
## these unset would run the REAL tool on the host/CI loop device (e.g. `partx --delete /dev/loop9`).
## Export noops so no case -- present or future -- can mutate a real device; cases that ASSERT on a
## call override locally with a recording stub.
export PARTX=true BLOCKDEV=true UDEVADM="${stub_dir}/udevadm" SLEEP="${stub_dir}/sleep-noop"

td_clean=0
PROC="${stub_dir}/empty-proc" FUSER=true \
   MOUNTPOINT="${stub_dir}/mountpoint-clean" UMOUNT="${stub_dir}/umount-noop" LOSETUP="${stub_dir}/losetup-td" \
   qubes_ingest_teardown "${td_dir}" /dev/loop9 "" || td_clean=$?
assert "teardown: fully unwound (mnt gone + loop detached) -> rc 0" test "${td_clean}" -eq 0

td_mnt=0
PROC="${stub_dir}/empty-proc" FUSER=true \
   MOUNTPOINT="${stub_dir}/mountpoint-dirty" UMOUNT="${stub_dir}/umount-noop" LOSETUP="${stub_dir}/losetup-td" \
   qubes_ingest_teardown "${td_dir}" "" "" || td_mnt=$?
assert "teardown: top MNT still mounted -> rc nonzero (convert refused)" test "${td_mnt}" -ne 0

td_loop=0
PROC="${stub_dir}/empty-proc" FUSER=true \
   MOUNTPOINT="${stub_dir}/mountpoint-clean" UMOUNT="${stub_dir}/umount-noop" LOSETUP="${stub_dir}/losetup-td" \
   SLEEP="${stub_dir}/sleep-noop" LOSETUP_ATTACHED=0 \
   qubes_ingest_teardown "${td_dir}" /dev/loop9 "" || td_loop=$?
assert "teardown: LOOP still attached -> rc nonzero (convert refused)" test "${td_loop}" -ne 0

## REGRESSION: a single losetup -d with no retry left the loop attached when the async backing-release
## lost a race (contended host) -> convert refused on a perfectly good image. Teardown must retry.
td_retry=0
PROC="${stub_dir}/empty-proc" FUSER=true \
   LOSETUP_CTR="${td_dir}/losetup.ctr" LOSETUP_FLIP=3 \
   MOUNTPOINT="${stub_dir}/mountpoint-clean" UMOUNT="${stub_dir}/umount-noop" \
   LOSETUP="${stub_dir}/losetup-flaky" SLEEP="${stub_dir}/sleep-noop" \
   qubes_ingest_teardown "${td_dir}" /dev/loop9 "" || td_retry=$?
assert "teardown: retries loop detach through a transient EBUSY -> rc 0" test "${td_retry}" -eq 0

## REGRESSION: a loop attached with -P leaves pN partition bdevs that a lingering udev/blkid probe
## holds, keeping the loop EBUSY with NO fs holder + NO mount -- `losetup -d` alone loses that race
## (the chroot-holder fix does not cover it). Teardown must `partx --delete` the partition bdevs
## before each detach attempt. A recording stub proves the call happens.
td_partx="${td_dir}/partx.calls"
true > "${td_partx}"
cat > "${stub_dir}/partx-rec" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >> "${td_partx}"
EOF
chmod +x "${stub_dir}/partx-rec"
PROC="${stub_dir}/empty-proc" FUSER=true \
   LOSETUP_CTR="${td_dir}/losetup-px.ctr" LOSETUP_FLIP=3 \
   MOUNTPOINT="${stub_dir}/mountpoint-clean" UMOUNT="${stub_dir}/umount-noop" \
   LOSETUP="${stub_dir}/losetup-flaky" SLEEP="${stub_dir}/sleep-noop" \
   PARTX="${stub_dir}/partx-rec" UDEVADM="${stub_dir}/udevadm" \
   qubes_ingest_teardown "${td_dir}" /dev/loop9 "" || true
assert "teardown: tears down partition bdevs (partx --delete LOOP) before detach" \
   grep --quiet --fixed-strings -- '--delete /dev/loop9' "${td_partx}"

## REGRESSION: `partx --delete` itself emits a REMOVE uevent per partition; the detach must be SETTLED
## AFTER it, else `losetup -d` races those in-flight removes and loses with EBUSY ("still attached
## after retries") under host load. The pre-partx settle only drained the PREVIOUS pass. Prove a
## settle lands BETWEEN the partx --delete and the detach via a shared call-order log.
td_order="${td_dir}/teardown.order"
true > "${td_order}"
cat > "${stub_dir}/udevadm-ord" <<EOF
#!/bin/bash
[ "\$1" = settle ] && printf '%s\n' settle >> "${td_order}"
exit 0
EOF
cat > "${stub_dir}/partx-ord" <<EOF
#!/bin/bash
printf '%s\n' partx-delete >> "${td_order}"
EOF
## Flip to detached on the 2nd query so teardown completes in one detach pass (rc 0).
cat > "${stub_dir}/losetup-ord" <<EOF
#!/bin/bash
case "\$1" in
   -d) printf '%s\n' losetup-d >> "${td_order}"; exit 0 ;;
   *)
      printf '%s\n' losetup-q >> "${td_order}"
      n=\$(cat "${td_dir}/losetup-ord.ctr" 2>/dev/null || printf 0)
      n=\$(( n + 1 ))
      printf '%s' "\${n}" > "${td_dir}/losetup-ord.ctr"
      [ "\${n}" -ge 2 ] && exit 1
      exit 0
      ;;
esac
EOF
chmod +x "${stub_dir}/udevadm-ord" "${stub_dir}/partx-ord" "${stub_dir}/losetup-ord"
td_ord_rc=0
PROC="${stub_dir}/empty-proc" FUSER=true \
   MOUNTPOINT="${stub_dir}/mountpoint-clean" UMOUNT="${stub_dir}/umount-noop" \
   LOSETUP="${stub_dir}/losetup-ord" SLEEP="${stub_dir}/sleep-noop" BLOCKDEV=true \
   PARTX="${stub_dir}/partx-ord" UDEVADM="${stub_dir}/udevadm-ord" \
   qubes_ingest_teardown "${td_dir}" /dev/loop9 "" || td_ord_rc=$?
assert "teardown: detach completes once the partx removes are settled -> rc 0" test "${td_ord_rc}" -eq 0
tr '\n' ',' < "${td_order}" > "${td_order}.joined"
assert "teardown: a settle lands BETWEEN partx --delete and losetup -d (race fix)" \
   grep --quiet --fixed-strings -- 'partx-delete,settle,losetup-d' "${td_order}.joined"

## --- qubes_ingest_kill_mnt_holders: remove fs holders so teardown is deterministic.
## REGRESSION: a dpkg trigger (man-db) / an apt-spawned gpg-agent kept the loop busy. The first fix
## killed only chroot ROOTS and swept ONCE, so a NON-chroot holder (cwd / open fd under MNT) or a
## holder that RESPAWNED after the sweep still refused a good image ('busy image'). It must KILL any
## process with root, cwd, OR an fd under MNT, and SPARE our own shell (self-kill guard) and anything
## on the host fs. PROC is a fixture dir; a shadowed `kill` records the signalled PIDs.
kc_mnt="${work}/kc-mnt"
kc_proc="${work}/kc-proc"
## Fixture PIDs offset from the shell's own $$ so none can collide with it (the self-kill fixture),
## even in a fresh PID namespace where $$ is small (--force guards the residual).
kc_self=$$
p_at=$(( kc_self + 100001 )); p_under=$(( kc_self + 100002 )); p_host=$(( kc_self + 100003 ))
p_cwd=$(( kc_self + 100004 )); p_fd=$(( kc_self + 100005 ))
install -d -- "${kc_mnt}/usr/lib" "${kc_mnt}/var" "${kc_mnt}/work" \
   "${kc_proc}/${p_at}" "${kc_proc}/${p_under}" "${kc_proc}/${p_host}" "${kc_proc}/${p_cwd}" \
   "${kc_proc}/${p_fd}/fd" "${kc_proc}/${kc_self}"
ln --symbolic --force -- "${kc_mnt}"         "${kc_proc}/${p_at}/root"     ## root exactly AT mnt -> kill
ln --symbolic --force -- "${kc_mnt}/usr/lib" "${kc_proc}/${p_under}/root"  ## root UNDER mnt -> kill
ln --symbolic --force -- /                   "${kc_proc}/${p_host}/root"   ## root=/ (host) -> spare
ln --symbolic --force -- /                   "${kc_proc}/${p_cwd}/root"    ## root=/ but ...
ln --symbolic --force -- "${kc_mnt}/work"    "${kc_proc}/${p_cwd}/cwd"     ## ... cwd UNDER mnt -> kill
ln --symbolic --force -- /                   "${kc_proc}/${p_fd}/root"     ## root=/ but ...
ln --symbolic --force -- "${kc_mnt}/var/x"   "${kc_proc}/${p_fd}/fd/3"     ## ... an open fd UNDER mnt -> kill
ln --symbolic --force -- "${kc_mnt}"         "${kc_proc}/${kc_self}/root"  ## OUR OWN shell rooted at MNT -> spare (self-kill guard)
kc_killed="${work}/kc.killed"
true > "${kc_killed}"
kill() { printf '%s\n' "$*" >> "${kc_killed}"; }
PROC="${kc_proc}" qubes_ingest_kill_mnt_holders "${kc_mnt}" || true
unset -f kill
assert "kill_mnt_holders: kills a process rooted AT MNT" \
   grep --quiet --extended-regexp -- "(^| )${p_at}( |$)" "${kc_killed}"
assert "kill_mnt_holders: kills a process rooted UNDER MNT" \
   grep --quiet --extended-regexp -- "(^| )${p_under}( |$)" "${kc_killed}"
assert "kill_mnt_holders: kills a NON-chroot holder with cwd UNDER MNT" \
   grep --quiet --extended-regexp -- "(^| )${p_cwd}( |$)" "${kc_killed}"
assert "kill_mnt_holders: kills a NON-chroot holder with an open fd UNDER MNT" \
   grep --quiet --extended-regexp -- "(^| )${p_fd}( |$)" "${kc_killed}"
assert "kill_mnt_holders: spares a process on the host fs" \
   test -z "$(grep --extended-regexp -- "(^| )${p_host}( |$)" "${kc_killed}" || true)"
assert "kill_mnt_holders: spares our OWN shell even rooted at MNT (self-kill guard)" \
   test -z "$(grep --extended-regexp -- "(^| )${kc_self}( |$)" "${kc_killed}" || true)"

## REGRESSION (grok/agy): the /proc/PID/* readlink targets are canonical, so a NON-canonical MNT
## (trailing slash, //) must be canonicalized or it misses every holder; and a base that
## canonicalizes to "/" (or empty) must kill NOTHING -- otherwise `/*` matches every absolute path
## and SIGKILLs the host.
true > "${kc_killed}"
kill() { printf '%s\n' "$*" >> "${kc_killed}"; }
PROC="${kc_proc}" qubes_ingest_kill_mnt_holders "${kc_mnt}//" || true
unset -f kill
assert "kill_mnt_holders: canonicalizes a non-canonical MNT (trailing //) and still kills a holder" \
   grep --quiet --extended-regexp -- "(^| )${p_at}( |$)" "${kc_killed}"
true > "${kc_killed}"
kill() { printf '%s\n' "$*" >> "${kc_killed}"; }
PROC="${kc_proc}" qubes_ingest_kill_mnt_holders / || true
unset -f kill
assert "kill_mnt_holders: REFUSES mnt=/ -- kills NOTHING (never SIGKILLs the host)" \
   test ! -s "${kc_killed}"
if qubes_ingest_path_under "" "/usr/bin/foo"; then pu_empty=matched; else pu_empty=nomatch; fi
assert "path_under: an empty base never matches (guards the kill-the-host case)" \
   test "${pu_empty}" = nomatch

## --- qubes_ingest_extract_rpm: a FAILED extraction returns non-zero, never a partial root.img
## (PR #1041 :200). errexit is OFF in the function (caller runs it on the LHS of ||), so a tar that
## leaves a partial inner root.img and then fails must NOT let `find` pick up the stray file and
## `mv` it into place with a 0 exit. FIND + cat stay real; only rpm2cpio/cpio/file/tar are stubs.
ex_dir="${work}/ex-extract"
ex_wd="${work}/ex-wd"
install -d -- "${ex_dir}" "${ex_wd}"
ex_raw="${ex_wd}/disk.raw"
true > "${work}/dummy.rpm"
cat > "${stub_dir}/rpm2cpio-noop" <<'EOF'
#!/bin/bash
exit 0
EOF
cat > "${stub_dir}/cpio-mkpart" <<'EOF'
#!/bin/bash
## emulate cpio extracting the payload: drop a root.img.part.00 in the cwd (the subshell cd'd into
## the extract dir). Drains stdin so the rpm2cpio | cpio pipe does not SIGPIPE.
cat >/dev/null 2>&1 || true
: > root.img.part.00
exit 0
EOF
cat > "${stub_dir}/file-tar" <<'EOF'
#!/bin/bash
printf '%s\n' 'POSIX tar archive (GNU)'
EOF
cat > "${stub_dir}/tar-fail-partial" <<'EOF'
#!/bin/bash
## a tar that leaves a PARTIAL inner root.img under the -C dir, then FAILS.
cdir=""
while [ "$#" -gt 0 ]; do
   case "$1" in
      -C) cdir="$2"; shift 2 ;;
      *) shift ;;
   esac
done
mkdir --parents -- "${cdir}/qubeized_images"
: > "${cdir}/qubeized_images/root.img"
exit 1
EOF
chmod +x "${stub_dir}/rpm2cpio-noop" "${stub_dir}/cpio-mkpart" "${stub_dir}/file-tar" "${stub_dir}/tar-fail-partial"
ex_rc=0
RPM2CPIO="${stub_dir}/rpm2cpio-noop" CPIO="${stub_dir}/cpio-mkpart" \
   FILE="${stub_dir}/file-tar" TAR="${stub_dir}/tar-fail-partial" \
   qubes_ingest_extract_rpm "${work}/dummy.rpm" "${ex_dir}" "${ex_wd}" "${ex_raw}" >/dev/null 2>&1 || ex_rc=$?
assert "extract_rpm: a failed tar extraction returns non-zero (:200)" test "${ex_rc}" -ne 0
assert "extract_rpm: no raw output produced from a failed extraction (:200)" test ! -e "${ex_raw}"

## --- qubes_ingest_wait_for_partitions: pick the GPT ROOT (p3), never the ESP (p1), under the race.
## REGRESSION (grok): the pN nodes appear ASYNC; udev can surface the ESP (p1) a beat before the root
## (p3). The old loop broke as soon as EITHER appeared and then fell through to 'elif p1', mounting
## the FAT32 ESP as root. Race stub: p1 ready immediately, p3 only from the 3rd query -- the fixed
## loop waits for p3, so root MUST resolve to p3. (Reverting the loop to break-on-p1 reds this.)
cat > "${stub_dir}/blockdev-race" <<EOF
#!/bin/bash
case "\$1" in
   *p1) exit 0 ;;
   *p3)
      cf="${work}/p3.n"
      n="\$(cat "\${cf}" 2>/dev/null)"; [ -n "\${n}" ] || n=0
      n=\$(( n + 1 )); printf '%s' "\${n}" > "\${cf}"
      [ "\${n}" -ge 3 ] && exit 0 || exit 1 ;;
   *) exit 1 ;;
esac
EOF
chmod +x "${stub_dir}/blockdev-race"
printf '%s' 0 > "${work}/p3.n"
parts="$(PARTPROBE="${stub_dir}/sleep" UDEVADM="${stub_dir}/udevadm" SLEEP="${stub_dir}/sleep" \
   QUBES_INGEST_BLOCKDEV_READY_CMD="${stub_dir}/blockdev-race" \
   qubes_ingest_wait_for_partitions /dev/loopR)"
assert "wait_for_partitions: selects p3 as ROOT even when the ESP (p1) appears first (race)" \
   test "${parts}" = '/dev/loopRp3 /dev/loopRp1'

## --- qubes_ingest_verdict_script: the in-guest verdict body ---
vscript="$(qubes_ingest_verdict_script)"
assert "verdict_script: runs systemcheck --cli (flags in sc_args)" \
   grep --quiet --fixed-strings -- 'sc_args="--cli' <<<"${vscript}"
assert "verdict_script: passes ONLY universally-supported systemcheck flags (no fork-only --boot-test)" \
   test -z "$(grep --fixed-strings -- '--boot-test' <<<"${vscript}" || true)"
# shellcheck disable=SC2016  ## matching the literal '${sc_args}' as it appears in the emitted script
## su --login (NOT runuser -l): /etc/pam.d/su includes common-session, so pam_tmpdir sets $TMPDIR
## and check_tempdir passes; runuser omits common-session and leaves $TMPDIR unset.
assert "verdict_script: runs it as the unprivileged guest user via su --login" \
   grep --quiet --fixed-strings -- 'su -l user -c "systemcheck ${sc_args}"' <<<"${vscript}"
assert "verdict_script: does NOT use runuser -l (would skip pam_tmpdir -> check_tempdir fails)" \
   test -z "$(grep --fixed-strings -- 'runuser -l' <<<"${vscript}" || true)"
## systemcheck output under 'su -l' does not reliably reach serial; capture it to a file and echo the
## full block via the script's OWN stdout so ONE boot shows every failing check (not one per boot).
assert "verdict_script: captures systemcheck stdout+stderr to a persistent file" \
   grep --quiet --extended-regexp -- 'su -l[^|]*systemcheck[^|]*" >"\$\{sc_log\}" 2>&1' <<<"${vscript}"
assert "verdict_script: echoes the full captured output between fences (one-boot diagnostics)" \
   grep --quiet --fixed-strings -- 'QUBES_BOOTTEST_SYSTEMCHECK_OUTPUT_BEGIN' <<<"${vscript}"
## failed_units: a FAILED / timed-out systemctl query must NOT be reported as 'none' (a false PASS --
## query failure read as "no failed units"). Capture the query STATUS and emit 'query-error' on failure
## (a token the host gate cannot allowlist -> fail closed). CANARY: the pre-fix pipeline ended '|| true'
## then '[ -n ] || failed_units=none', so a failed query silently produced none.
assert "verdict_script: captures the systemctl list-units query STATUS (if-guard, not '|| true')" \
   grep --quiet --fixed-strings -- 'if failed_units_raw=' <<<"${vscript}"
assert "verdict_script: a FAILED failed-unit query emits query-error (fail closed, never a false none)" \
   grep --quiet --fixed-strings -- 'failed_units=query-error' <<<"${vscript}"
## Checks skipped as environmental --network none / verdict-oneshot failures: network-coupled
## checks, the self-referential check_system_ready, check_services_do (failed units all
## environmental incl. our own oneshot), check_qubes_update_proxy_reachability (needs the LIVE
## Qubes UpdatesProxy -- the one template check the marker makes stricter, not greener), and
## check_pvclock (Whonix-Workstation under KVM sees kvm-clock -> EXIT_CODE=1; the real platform is
## Xen, where the check returns 0 -- a boot-test artifact, gateway/kicksecure skip it internally).
for sk in check_network_interfaces check_tor_bootstrap check_operating_system check_system_ready \
          check_services_do check_qubes_update_proxy_reachability check_pvclock; do
   assert "verdict_script: skips ${sk} (environmental --network none / KVM / oneshot failure)" \
      grep --quiet --fixed-strings -- "--skip ${sk}" <<<"${vscript}"
done
## The template-aware Qubes/tor checks are NOT skipped: qubes_ingest_mark_template creates the
## TemplateVM marker so each takes its own template short-circuit (the image IS the template).
for ns in check_tor_config check_tor_running check_control_port_filter_running \
          check_qubes_update_proxy_daemon check_qubes_settings check_qubes_network_interface; do
   assert "verdict_script: does NOT skip ${ns} (template marker short-circuits it, not --skip)" \
      test -z "$(grep --fixed-strings -- "--skip ${ns}" <<<"${vscript}" || true)"
done
## check_tempdir is a real hardening check (tmpdir polyinstantiation) -- it MUST pass, never be
## skipped; the verdict session is set up so $TMPDIR holds.
assert "verdict_script: does NOT skip check_tempdir (must PASS, not be skipped)" \
   test -z "$(grep --fixed-strings -- '--skip check_tempdir' <<<"${vscript}" || true)"
for ig in var-cache.mount var-log.mount var-tmp.mount tor@default.service; do
   assert "verdict_script: allowlists expected-failed ${ig}" \
      grep --quiet --fixed-strings -- "--ignore-failed-unit ${ig}" <<<"${vscript}"
done
# shellcheck disable=SC2016  ## matching the literal '${rs_level}' as it appears in the emitted script
assert "verdict_script: a remount-secure level other than 0 to 3 is unknown, not ok" \
   grep --quiet --fixed-strings -- 'elif [ "${rs_level}" != 1 ] && [ "${rs_level}" != 2 ] && [ "${rs_level}" != 3 ]; then' <<<"${vscript}"
assert "verdict_script: reads remount-secure Result" \
   grep --quiet --fixed-strings -- 'remount-secure.service' <<<"${vscript}"
assert "verdict_script: prints the sentinel the verifier reads" \
   grep --quiet --fixed-strings -- 'QUBES_BOOTTEST_VERDICT systemcheck=' <<<"${vscript}"
## #31: the verdict script captures the failed-unit set so the HOST does its OWN per-unit allowlist
## check, rather than trusting systemcheck's single exit code; the sentinel carries that set.
assert "verdict_script: captures the failed systemd units (list-units --state=failed)" \
   grep --quiet --fixed-strings -- 'systemctl list-units --state=failed' <<<"${vscript}"
assert "verdict_script: the sentinel carries the failed_units field" \
   grep --quiet --fixed-strings -- 'failed_units=%s' <<<"${vscript}"
## Run the emitted script with stubs: failed units of the system AND of the user manager are reported.
vstub="${work}/vstub"
mkdir --parents -- "${vstub}"
## Keep the guest's log out of the host's /var/log.
printf '%s\n' "${vscript//\/var\/log\//"${vstub}/"}" > "${vstub}/verdict"
assert "verdict run: the script under test writes no host log" \
   test "$(grep --count --fixed-strings -- '/var/log/' "${vstub}/verdict")" = 0
cat > "${vstub}/systemctl" <<'STUB'
#!/bin/bash
case "$*" in
   *'--user list-units'*)
      printf '%s' "${STUB_USER_FAILED:-}"
      exit "${STUB_USER_RC:-0}"
      ;;
   *'list-units'*) printf '%s' "${STUB_SYSTEM_FAILED:-}" ;;
esac
STUB
cat > "${vstub}/su" <<'STUB'
#!/bin/bash
## su -l USER -c COMMAND
exec bash -c "$4"
STUB
printf '%s\n' '#!/bin/bash' 'exit 0' > "${vstub}/systemcheck"
printf '%s\n' '#!/bin/bash' 'printf "%s\n" 1' > "${vstub}/remount-secure"
chmod +x -- "${vstub}/systemctl" "${vstub}/su" "${vstub}/systemcheck" "${vstub}/remount-secure"
verdict_failed_units() {
   env PATH="${vstub}:${PATH}" "$@" bash "${vstub}/verdict" 2>/dev/null \
      | sed --quiet 's/^QUBES_BOOTTEST_VERDICT .*failed_units=//p'
}
assert "verdict run: no failed unit -> none" test "$(verdict_failed_units)" = none
assert "verdict run: a failed system unit is reported" \
   test "$(verdict_failed_units STUB_SYSTEM_FAILED='a.service loaded failed failed A')" = a.service
assert "verdict run: a failed user unit is reported" \
   test "$(verdict_failed_units STUB_USER_FAILED='b.service loaded failed failed B')" = user:b.service
assert "verdict run: both are reported" \
   test "$(verdict_failed_units STUB_SYSTEM_FAILED='a.service x' STUB_USER_FAILED='b.service x')" = a.service,user:b.service
assert "verdict run: a failed user query is an error, not none" \
   test "$(verdict_failed_units STUB_USER_RC=1)" = query-error
## #23: the brittle pam_namespace JOURNAL GREP is gone -- merged systemcheck check_pam_namespace (not
## in the skip set) covers pam, so a pam failure reddens systemcheck=, no substring scan needed.
## Match the removed COMMAND (journalctl piped to a pam_namespace grep), not the word in a comment --
## the explanatory comment legitimately contains "journal-grepped" + "check_pam_namespace".
assert "verdict_script: no longer journal-greps pam_namespace (systemcheck covers it)" \
   test -z "$(grep --fixed-strings -- 'journalctl' <<<"${vscript}" | grep -- 'pam_namespace' || true)"
assert "verdict_script: does NOT skip check_pam_namespace (it must RUN to cover pam)" \
   test -z "$(grep --fixed-strings -- '--skip check_pam_namespace' <<<"${vscript}" || true)"
assert "verdict_script: caps systemcheck with timeout so the sentinel ALWAYS emits" \
   grep --quiet --fixed-strings -- 'timeout --signal=TERM --kill-after=15' <<<"${vscript}"
## overridable skip/ignore sets reach the emitted script
assert "verdict_script: QUBES_INGEST_VERDICT_SKIP_CHECKS override honored" \
   grep --quiet --fixed-strings -- '--skip check_custom' \
   <<<"$(QUBES_INGEST_VERDICT_SKIP_CHECKS=check_custom qubes_ingest_verdict_script)"

## --- qubes_ingest_mask_qubes: the TemplateVM marker exists before units that test for it ---
## Created late, it lets units with ConditionPathExists=!/run/qubes/this-is-templatevm run and fail.
marker_mnt="${work}/marker-mnt"
marker_units="${marker_mnt}/etc/systemd/system"
marker_unit="${marker_units}/qubes-sysinit.service"
marker_outside="${work}/marker-outside"
mkdir --parents -- "${marker_units}" "${marker_mnt}/usr/lib/systemd/system" "${marker_outside}"
ln --symbolic -- "${marker_outside}" "${marker_unit}"
pipewire_conf="${marker_mnt}/usr/share/pipewire/pipewire.conf.d"
mkdir --parents -- "${pipewire_conf}"
true > "${pipewire_conf}/30_qubes.conf"
true > "${pipewire_conf}/50_other.conf"
qubes_ingest_mask_qubes "${marker_mnt}"
assert "mask_qubes: removes only the Qubes module config of pipewire" \
   test "$(ls -- "${pipewire_conf}")" = 50_other.conf
assert "mask_qubes: qubes-sysinit.service is not masked or a symlink" \
   test ! -L "${marker_unit}"
assert "mask_qubes: does not write through an image symlink to a directory" \
   test -z "$(ls --almost-all -- "${marker_outside}")"
assert "mask_qubes: the unit creates the TemplateVM marker" \
   grep --quiet --line-regexp --fixed-strings -- \
   'ExecStart=/usr/bin/touch -- /run/qubes/this-is-templatevm' "${marker_unit}"
assert "mask_qubes: the marker comes before sysinit.target" \
   grep --quiet --line-regexp --fixed-strings -- 'Before=sysinit.target' "${marker_unit}"
assert "mask_qubes: the marker unit is started at boot" \
   test "${marker_units}/sysinit.target.wants/qubes-sysinit.service" -ef "${marker_unit}"
assert "mask_qubes: still masks qubes-db.service" \
   test "$(readlink -- "${marker_units}/qubes-db.service")" = /dev/null

## --- qubes_ingest_inject_verdict: files written into the image ---
mnt="${work}/vmnt"
mkdir --parents -- "${mnt}/etc"
## passwd fixture: systemcheck runs via `su --login`, so inject_verdict must create the user's HOME
## (Qubes /home is a separate, EMPTY volume standalone) from this entry. chown to a non-self uid needs
## root, so record its args with a stub instead.
cat > "${mnt}/etc/passwd" <<'PW'
root:x:0:0:root:/root:/bin/bash
user:x:1000:1000:user:/home/user:/bin/bash
PW
chown_args="${work}/chown.args"
cat > "${stub_dir}/chown" <<STUB
#!/bin/bash
printf '%s\n' "\$*" >> "${chown_args}"
STUB
chmod +x "${stub_dir}/chown"
CHOWN="${stub_dir}/chown" qubes_ingest_inject_verdict "${mnt}"
assert "inject_verdict: creates the guest user HOME (absent on a standalone Qubes template)" \
   test -d "${mnt}/home/user"
assert "inject_verdict: chowns the home to the image's uid:gid for that user" \
   grep --quiet --fixed-strings -- '1000:1000' "${chown_args}"
assert "inject_verdict: installs the verdict script executable" \
   test -x "${mnt}/usr/local/sbin/qubes-boottest-verdict"
assert "inject_verdict: enables linger for the guest user (user manager + PAM session at boot)" \
   test -f "${mnt}/var/lib/systemd/linger/user"
assert "inject_verdict: writes the oneshot unit" \
   test -f "${mnt}/etc/systemd/system/qubes-boottest-verdict.service"
assert "inject_verdict: the oneshot sends its output to the serial console" \
   grep --quiet --fixed-strings -- '/dev/ttyS0' "${mnt}/etc/systemd/system/qubes-boottest-verdict.service"
assert "inject_verdict: the oneshot is ordered late (after user sessions, no cycle-prone After=multi-user.target)" \
   grep --quiet --fixed-strings -- 'After=systemd-user-sessions.service' "${mnt}/etc/systemd/system/qubes-boottest-verdict.service"
assert "inject_verdict: orders the serial getty AFTER the oneshot (agetty must not garble the sentinel)" \
   grep --quiet --fixed-strings -- 'Before=serial-getty@ttyS0.service' "${mnt}/etc/systemd/system/qubes-boottest-verdict.service"
assert "inject_verdict: does NOT use the After=multi-user.target cycle anti-pattern" \
   bash -c '! grep -qE "^After=.*multi-user.target" "'"${mnt}"'/etc/systemd/system/qubes-boottest-verdict.service"'
## Without TimeoutStartSec=0 systemd SIGKILLs the oneshot at its default start-timeout (~90s) --
## before the in-guest systemcheck timeout and before the sentinel prints -> silent no-verdict.
assert "inject_verdict: disables the systemd start-timeout (in-guest timeout is the bound)" \
   grep --quiet --fixed-strings -- 'TimeoutStartSec=0' "${mnt}/etc/systemd/system/qubes-boottest-verdict.service"
assert "inject_verdict: enables the oneshot via multi-user.target.wants" \
   test -L "${mnt}/etc/systemd/system/multi-user.target.wants/qubes-boottest-verdict.service"

## --- qubes_ingest_inject_verdict: HOME containment (ai-review grok #1) ---
## HOME comes from the IMAGE's /etc/passwd; composing ${mnt}${home} + mkdir/chown/chmod as root must
## NOT follow '..' or a symlinked parent out of MNT onto the host. REGRESSION: pre-fix blindly did
## `mkdir --parents -- "${mnt}${home}"`, writing outside MNT on a crafted/symlinked home.
cmnt="${work}/cmnt-dotdot"
mkdir --parents -- "${cmnt}/etc"
cat > "${cmnt}/etc/passwd" <<'PW'
user:x:1000:1000:user:/../pwned:/bin/bash
PW
CHOWN=true CHMOD=true qubes_ingest_inject_verdict "${cmnt}"
assert "inject_verdict: REFUSES a '..' passwd home (no root write outside MNT)" \
   test ! -e "${work}/pwned"

cmnt2="${work}/cmnt-symlink"
mkdir --parents -- "${cmnt2}/etc"
cat > "${cmnt2}/etc/passwd" <<'PW'
user:x:1000:1000:user:/home/user:/bin/bash
PW
mkdir --parents -- "${work}/coutside"
ln --symbolic -- "${work}/coutside" "${cmnt2}/home"
CHOWN=true CHMOD=true qubes_ingest_inject_verdict "${cmnt2}"
assert "inject_verdict: REFUSES a symlinked /home resolving outside MNT (no host write)" \
   test ! -e "${work}/coutside/user"

## REGRESSION (codex b6027b05 #4): two adjacent dots INSIDE one component is not a '..' traversal
## and must NOT be over-rejected (which would leave the user without a home + degrade the verdict).
cmnt_dd="${work}/cmnt-dotdot-ok"
mkdir --parents -- "${cmnt_dd}/etc"
cat > "${cmnt_dd}/etc/passwd" <<'PW'
user:x:1000:1000:user:/home/release..bot:/bin/bash
PW
CHOWN=true CHMOD=true qubes_ingest_inject_verdict "${cmnt_dd}"
assert "inject_verdict: a home with '..' INSIDE a component is created (only a real '..' is refused)" \
   test -d "${cmnt_dd}/home/release..bot"

## REGRESSION (codex/grok b6027b05 #1): a home resolving onto a BIND-MOUNT subtree inside MNT passes
## the lexical under-MNT check but mkdir/chown land on the HOST path via the bind. qubes_ingest_mount
## bind-mounts host /run at ${mnt}/run, so an image passwd home '/run/pwned' escapes. The findmnt
## mount-boundary check must reject it. Stub findmnt: ${mnt}/run is its own mount, rootfs is ${mnt}.
cmnt3="${work}/cmnt-bind"
mkdir --parents -- "${cmnt3}/etc" "${cmnt3}/run"
cat > "${cmnt3}/etc/passwd" <<'PW'
user:x:1000:1000:user:/run/pwned:/bin/bash
PW
cat > "${stub_dir}/findmnt-bind" <<EOF
#!/bin/bash
## findmnt --target emulation: a path under /run is on its own (bind) mount; anything else is rootfs.
t="\${@: -1}"
case "\${t}" in
   */run|*/run/*)
      printf '%s\n' "\${t%/run*}/run"
      ;;
   *)
      printf '%s\n' "\${t}"
      ;;
esac
EOF
chmod +x "${stub_dir}/findmnt-bind"
FINDMNT="${stub_dir}/findmnt-bind" CHOWN=true CHMOD=true qubes_ingest_inject_verdict "${cmnt3}"
assert "inject_verdict: REFUSES a passwd home on a BIND-MOUNT subtree (no host write via the /run bind)" \
   test ! -e "${cmnt3}/run/pwned"

## REGRESSION (agy): a DANGLING symlink at ${mnt}${home} makes [ ! -e ] true (deref to a missing
## target), so without the [ ! -L ] guard the ancestor walk passes containment and `mkdir --parents`
## then hits EEXIST on the symlink and ABORTS inject_verdict under errexit -> spurious product FAIL.
## Run under errexit (as the real runner does) and assert a clean exit; pre-fix the mkdir aborts.
cmnt_dangle="${work}/cmnt-dangle"
mkdir --parents -- "${cmnt_dangle}/etc" "${cmnt_dangle}/home"
cat > "${cmnt_dangle}/etc/passwd" <<'PW'
user:x:1000:1000:user:/home/user:/bin/bash
PW
ln --symbolic -- /nonexistent-dangling-target "${cmnt_dangle}/home/user"
## Drive it in a CHILD bash so errexit propagates: the runner calls inject_verdict as a bare command
## under `set -o errexit`, but a `( ... ) || rc=$?` here would put the subshell on the LHS of `||` and
## DISABLE errexit for it (so the mkdir crash would be masked). The child process has its own errexit.
dangle_rc=0
# shellcheck disable=SC2016  ## $1/$2 are POSITIONAL params of the CHILD bash, expanded there, not here
CHOWN=true CHMOD=true "${BASH:-bash}" -c \
   'set -o errexit -o nounset; source -- "$1"; qubes_ingest_inject_verdict "$2"' \
   dangle-canary "${lib}" "${cmnt_dangle}" >/dev/null 2>&1 || dangle_rc=$?
assert "inject_verdict: a DANGLING home symlink does NOT abort inject_verdict under errexit (no mkdir EEXIST crash)" \
   test "${dangle_rc}" -eq 0
assert "inject_verdict: the dangling home symlink is left untouched (create block skipped)" \
   test -L "${cmnt_dangle}/home/user"

## REGRESSION (codex/agy/grok): the [ ! -L ] LEAF guard alone misses a dangling symlink ANCESTOR -- the
## walk treated it as missing ([ ! -e ]) and stepped PAST it to the mount root, so containment passed and
## `mkdir --parents` then traversed the symlink (EEXIST crash, or an absolute-target ESCAPE onto the host).
## The walk now STOPS at [ ! -L ] too, so realpath of the dangling ancestor is empty and containment fails
## closed. Ancestor symlink -> a nonexistent WORK path: pre-fix mkdir escapes there; post-fix skips.
cmnt_danc="${work}/cmnt-dangle-anc"
mkdir --parents -- "${cmnt_danc}/etc"
cat > "${cmnt_danc}/etc/passwd" <<'PW'
user:x:1000:1000:user:/home/user:/bin/bash
PW
ln --symbolic -- "${work}/danc-escape" "${cmnt_danc}/home"
danc_rc=0
# shellcheck disable=SC2016  ## $1/$2 are POSITIONAL params of the CHILD bash, expanded there, not here
CHOWN=true CHMOD=true "${BASH:-bash}" -c \
   'set -o errexit -o nounset; source -- "$1"; qubes_ingest_inject_verdict "$2"' \
   danc-canary "${lib}" "${cmnt_danc}" >/dev/null 2>&1 || danc_rc=$?
assert "inject_verdict: a DANGLING ANCESTOR symlink does NOT abort inject_verdict (walk stops at the symlink)" \
   test "${danc_rc}" -eq 0
assert "inject_verdict: a DANGLING ANCESTOR symlink does NOT escape -- nothing created through it" \
   test ! -e "${work}/danc-escape"

## REGRESSION (codex): a TRAILING SLASH on the passwd home ('/home/user/') makes `[ -L path/ ]` deref the
## final symlink, bypassing the leaf [ ! -L ] guard for a dangling '/home/user/'. The trailing-slash strip
## restores it. Leaf symlink -> a nonexistent WORK path: pre-fix escapes through it; post-fix skips.
cmnt_ts="${work}/cmnt-dangle-ts"
mkdir --parents -- "${cmnt_ts}/etc" "${cmnt_ts}/home"
cat > "${cmnt_ts}/etc/passwd" <<'PW'
user:x:1000:1000:user:/home/user/:/bin/bash
PW
ln --symbolic -- "${work}/ts-escape" "${cmnt_ts}/home/user"
ts_rc=0
# shellcheck disable=SC2016  ## $1/$2 are POSITIONAL params of the CHILD bash, expanded there, not here
CHOWN=true CHMOD=true "${BASH:-bash}" -c \
   'set -o errexit -o nounset; source -- "$1"; qubes_ingest_inject_verdict "$2"' \
   ts-canary "${lib}" "${cmnt_ts}" >/dev/null 2>&1 || ts_rc=$?
assert "inject_verdict: a trailing-slash dangling home ('/home/user/') does NOT abort (guard not bypassed)" \
   test "${ts_rc}" -eq 0
assert "inject_verdict: a trailing-slash dangling home does NOT escape -- nothing created through it" \
   test ! -e "${work}/ts-escape"

## REGRESSION (coderabbit): the caller runs add_local_repo_source on the LHS of `|| die`, which turns
## errexit OFF for the whole body -- so a stanza/redirect failure on an EARLY repo index is swallowed
## when a LATER index succeeds (the function returns only the last status), booting with an incomplete
## source set. Drive the REAL function in a CHILD bash (errexit on), call it on the LHS of `||` exactly
## like the caller, stub the stanza to FAIL on index 0 and SUCCEED on index 1: the function must return
## non-zero. RED pre-fix (returns 0 -> the swallowed failure).
adderr_mnt="${work}/adderr-mnt"
install -d -- "${adderr_mnt}/etc/apt/sources.list.d"
adderr_rc=0
# shellcheck disable=SC2016  ## $1/$2 are POSITIONAL params of the CHILD bash, expanded there, not here
"${BASH:-bash}" -c '
   set -o errexit -o nounset
   source -- "$1"
   qubes_ingest_load_local_repo_generator() { :; }
   local_apt_repo_sources_stanza() { case "$1" in */0) return 1 ;; esac; printf "x\n"; }
   rc=0
   qubes_ingest_add_local_repo_source "$2" repoA repoB || rc=$?
   exit "${rc}"
' adderr-canary "${lib}" "${adderr_mnt}" >/dev/null 2>&1 || adderr_rc=$?
assert "add_local_repo_source: a mid-loop stanza failure (early repo) is NOT swallowed -- returns non-zero" \
   test "${adderr_rc}" -ne 0

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
