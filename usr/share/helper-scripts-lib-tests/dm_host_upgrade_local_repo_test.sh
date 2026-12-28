#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Drives the REAL dm-host-upgrade-local-repo against a fake repo. Stubbed: id
## (root check) and what would change the host (apt-get, dpkg-query, btrfs).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject="${test_dir}/../../bin/dm-host-upgrade-local-repo"
## repo-add-local, which the subject runs, reads its library from there.
export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO:-}"

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT
mkdir --parents -- "${work}/bin" "${work}/snapshots" "${work}/boot" "${work}/sources.list.d" "${work}/repo/dists/local/main/binary-amd64"
printf '%s\n' 'Package: x' > "${work}/repo/dists/local/main/binary-amd64/Packages"

printf '%s\n' 'kernel' | tee -- "${work}/boot/vmlinuz-1" "${work}/boot/vmlinuz-2" "${work}/boot/initrd.img-1" "${work}/boot/initrd.img-2" > /dev/null
ln --symbolic -- "${work}/elsewhere.sources" "${work}/sources.list.d/linked.sources"
printf '%s\n' 'Types: deb' > "${work}/elsewhere.sources"

cat > "${work}/bin/id" <<'STUB'
#!/bin/bash
printf '%s\n' 0
STUB
cat > "${work}/bin/apt-get" <<'STUB'
#!/bin/bash
printf '%s\n' "apt-get $*" >> "${WORK}/calls"
for arg in "$@"; do
  case "${arg}" in
    Dir::Etc::sourceparts=*)
      ls -- "${arg#*=}" >> "${WORK}/sources"
      printf '%s\n' "${arg#*=}" > "${WORK}/sources_dir"
      ;;
    --simulate)
      printf '%s\n' "${PLAN}"
      ;;
    full-upgrade)
      [[ " $* " = *' --simulate '* ]] || [ -z "${LOSES_INITRD:-}" ] || safe-rm --force -- "${LOSES_INITRD}"
      [[ " $* " = *' --simulate '* ]] || [ -z "${APT_FAILS:-}" ] || exit 100
      ;;
  esac
done
STUB
cat > "${work}/bin/btrfs" <<'STUB'
#!/bin/bash
printf '%s\n' "btrfs $*" >> "${WORK}/calls"
case "$2" in
  snapshot)
    [ "${SNAPSHOT_FAILS:-}" != "yes" ] || exit 1
    mkdir -- "${!#}" || exit 1
    ;;
  delete)
    rmdir -- "${!#}"
    ;;
esac
STUB
cat > "${work}/bin/stat" <<'STUB'
#!/bin/bash
case "$*" in
  *%T*) printf '%s\n' btrfs ;;
  *" ${OTHER_SUBVOLUME:-none}") printf '%s\n' 2 ;;
  *) printf '%s\n' 1 ;;
esac
STUB
cat > "${work}/bin/dpkg-query" <<'STUB'
#!/bin/bash
printf '%s\n' 'installed ok bash' 'config-files ok old' 'not-installed ok gone' ${UNFINISHED:+"${UNFINISHED}"}
STUB
chmod 0755 -- "${work}/bin/"*

fail_count=0
check() {
  if [ "$2" = "$3" ]; then
    printf '%s\n' "PASS: $1"
  else
    fail_count=$(( fail_count + 1 ))
    printf '%s\n' "FAIL: $1: want '$2', got '$3'"
  fi
}
rc=0
run() {
  rc=0
  truncate --size=0 -- "${work}/calls" "${work}/sources"
  PLAN="$1" WORK="${work}" PATH="${work}/bin:${PATH}" DM_HOST_UPGRADE_SNAPSHOTS_DIR="${work}/snapshots" \
    DM_HOST_UPGRADE_BOOT_DIR="${work}/boot" \
    DM_HOST_UPGRADE_SOURCES_DIR="${work}/sources.list.d" \
    "${subject}" --repo-dir "${work}/repo" "${@:2}" > "${work}/out" 2>&1 || rc="$?"
}
count() { grep --count --extended-regexp -- "$1" "${work}/calls" || true; }

run 'Inst systemcheck [1] (2 local)'
check "upgrade succeeds" 0 "${rc}"
check "the last two steps are snapshot, then upgrade" "btrfs apt-get" \
  "$(tail --lines=2 -- "${work}/calls" | cut --delimiter=' ' --fields=1 | paste --serial --delimiters=' ')"
check "edited config files are kept, untouched ones updated" 1 \
  "$(count '--force-confdef.*--force-confold.*--yes --no-remove full-upgrade')"
check "config files are never replaced" 0 "$(count 'confnew')"
check "apt sees the local repo" 3 "$(grep --count 'local-apt-repo-srv.sources' "${work}/sources")"
leftover="$(cat -- "${work}/sources_dir")"
check "a symlinked source counts" 3 "$(grep --count 'linked.sources' "${work}/sources")"
check "the undo snapshot exists" "pre-local-repo-upgrade" "$(ls -- "${work}/snapshots")"
check "the repo is not left enabled" "" "$(find "${leftover}" 2>/dev/null || true)"

run 'Inst systemcheck [1] (2 local)' --dry-run
check "dry run succeeds" 0 "${rc}"
check "dry run changes nothing" 0 "$(count 'btrfs|--yes')"
check "a higher version gives no warning" 0 "$(grep --count 'WARNING' "${work}/out" || true)"

run $'Inst helper-scripts [3:55.8-1] (3:55.8-1 local [all])\nInst systemcheck [1] (2 local)\nInst genmkfile [2] (2 local)\nInst added (1 x [all])\nInst tirdad [0.3.5-1] (0:0.3.5-1 local [all])' --dry-run
check "another build of the same version is named" "helper-scripts genmkfile tirdad" \
  "$(sed --quiet 's/.*possibly an OLDER one: //p' "${work}/out")"

run $'Inst systemcheck [1] (2 local)\nRemv openssh-server [1]'
check "a removal is refused" 1 "${rc}"
check "a refused upgrade changes nothing" 0 "$(count 'btrfs|--yes')"

run $'Inst systemcheck [1] (2 local)\nPurg openssh-server [1]'
check "a purge is refused" 1 "${rc}"

run '' --repo-dir $'/srv\nURIs: http://example.invalid'
check "a path that would add a source is refused" 64 "${rc}"
check "a refused path never reaches apt" 0 "$(count 'apt-get')"

run ''
check "nothing to upgrade succeeds" 0 "${rc}"
check "nothing to upgrade keeps the old snapshot" 0 "$(count 'btrfs')"

UNFINISHED='half-configured ok openssh-server' run 'Inst systemcheck [1] (2 local)'
check "an unfinished earlier install is refused" 1 "${rc}"
check "an unfinished earlier install is named" 1 "$(grep --count 'half-configured ok openssh-server' "${work}/out")"
check "an unfinished earlier install keeps the snapshot" 0 "$(count 'btrfs|--yes')"

UNFINISHED='installed reinstreq openssh-server' run 'Inst systemcheck [1] (2 local)'
check "a package flagged for reinstallation is refused" 1 "${rc}"
check "a package flagged for reinstallation is named" 1 "$(grep --count 'reinstreq openssh-server' "${work}/out" || true)"

for dir in /usr /etc /var/lib/dpkg; do
  OTHER_SUBVOLUME="${dir}" run 'Inst systemcheck [1] (2 local)'
  check "no useless snapshot with ${dir} on another subvolume" 0 "$(count 'btrfs')"
  check "no way back is stated with ${dir} on another subvolume" 1 "$(grep --count 'no way back' "${work}/out" || true)"
done

LOSES_INITRD="${work}/boot/initrd.img-2" run 'Inst linux-image-2 (2 local)'
check "a new kernel without an initrd is an error" 1 "${rc}"
check "a new kernel without an initrd warns about the reboot" 1 "$(grep --count 'do NOT reboot' "${work}/out")"
printf '%s\n' 'initrd' > "${work}/boot/initrd.img-2"
APT_FAILS=yes LOSES_INITRD="${work}/boot/initrd.img-2" run 'Inst linux-image-2 (2 local)'
check "a failed upgrade is an error" 1 "${rc}"
check "a failed upgrade still warns about the reboot" 1 "$(grep --count 'do NOT reboot' "${work}/out" || true)"
run ''
check "a retry still reports the missing initrd" 1 "${rc}"
run 'Inst systemcheck [1] (2 local)'
check "a missing initrd keeps the good snapshot" 0 "$(count 'btrfs|--yes')"
printf '%s\n' 'initrd' > "${work}/boot/initrd.img-2"

mkdir -- "${work}/boot/vmlinuz-dir"
printf '%s\n' 'kernel' | tee -- "${work}/boot/vmlinuz-1.dpkg-bak" "${work}/boot/vmlinuz-1.sig" \
  "${work}/boot/vmlinuz-1.old" > /dev/null
run 'Inst systemcheck [1] (2 local)'
check "what GRUB skips or pairs with another initrd needs none" 0 "${rc}"
true > "${work}/boot/initrd.img-1.old"
run 'Inst systemcheck [1] (2 local)'
check "an empty initrd that GRUB prefers is reported" 1 \
  "$(grep --count --fixed-strings 'boot/initrd.img-1.old' "${work}/out" || true)"
safe-rm --force -- "${work}/boot/initrd.img-1.old"
for copy in '2.bak' '2~' '3.old'; do
  printf '%s\n' 'kernel' > "${work}/boot/vmlinuz-${copy}"
  run 'Inst systemcheck [1] (2 local)'
  check "a kernel copy that GRUB boots needs an initrd: ${copy}" 1 \
    "$(grep --count --fixed-strings "boot/initrd.img-${copy}" "${work}/out" || true)"
  safe-rm --force -- "${work}/boot/vmlinuz-${copy}"
done

mkdir -- "${work}/snapshots/pre-local-repo-upgrade.new"
run 'Inst systemcheck [1] (2 local)'
check "an interrupted run does not block the next" 0 "${rc}"
check "only one snapshot is left" "pre-local-repo-upgrade" "$(ls -- "${work}/snapshots")"

SNAPSHOT_FAILS=yes run 'Inst systemcheck [1] (2 local)'
check "a failed snapshot stops the upgrade" 1 "${rc}"
check "a failed snapshot names the swapfile" 1 "$(grep --count 'swapfile' "${work}/out" || true)"
check "a failed snapshot upgrades nothing" 0 "$(count '--yes')"
check "a failed snapshot keeps the old one" 0 "$(count 'btrfs subvolume delete')"

mv -- "${work}/snapshots/pre-local-repo-upgrade" "${work}/snapshots/pre-local-repo-upgrade.new"
SNAPSHOT_FAILS=yes run 'Inst systemcheck [1] (2 local)'
check "the only snapshot of an interrupted run survives a failed one" "pre-local-repo-upgrade" \
  "$(ls -- "${work}/snapshots")"

[ "${fail_count}" -eq 0 ] || exit 1
