#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs INSIDE a private mount namespace. Rebuilds the mounts of a Qubes
## Disposable at a remount-secure level, runs the real 'dispvm' and
## then starts a program from the Tor Browser folder.
## $2: folder with 'dispvm'.
## $3: folder with the helper-scripts libraries.
## $4: remount-secure level, 2 or 3.
## $5: 'unreadable' lets 'findmnt' fail for the home folder, 'cache-exec'
##     leaves /var/cache exec, 'stacked' hides a noexec mount below /home,
##     'moved' hides an exec mount below a noexec /home.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

tb_updater_dir="$2"
helper_scripts_dir="$3"
level="$4"
variant="$5"

## '/tmp' may be noexec, therefore a tmpfs for everything that has to run.
mount -t tmpfs tmpfs /mnt
## The mounts below may hide the originals, also the target of a symlink.
mkdir --parents -- /mnt/bin /mnt/helper-scripts/usr/libexec /mnt/tb-updater/usr/libexec
cp --recursive --dereference -- "${helper_scripts_dir}" /mnt/helper-scripts/usr/libexec/helper-scripts
cp --recursive --dereference -- "${tb_updater_dir}" /mnt/tb-updater/usr/libexec/tb-updater
cat > /mnt/bin/qubesdb-read << 'EOF'
#!/bin/bash
case "$1" in
  /name) echo disp1234 ;;
  /qubes-vm-persistence) echo none ;;
  /default-user) echo root ;;
  *) exit 1 ;;
esac
EOF
## A Disposable is not a chroot, whatever the test runs in.
printf '%s\n' '#!/bin/bash' 'exit 1' > /mnt/bin/in-chroot-check
printf '%s\n' '#!/bin/bash' 'echo started' > /mnt/browser
chmod 0755 -- /mnt/bin/qubesdb-read /mnt/bin/in-chroot-check /mnt/browser
if [ "${variant}" = unreadable ]; then
  cat > /mnt/bin/findmnt << 'EOF'
#!/bin/bash
home_mount_id="$(awk '/^mnt_id:/ { print $2 }' /proc/self/fdinfo/0 < /home/root)"
[ "${*: -1}" = "${home_mount_id}" ] && exit 1
exec /usr/bin/findmnt "$@"
EOF
  chmod 0755 -- /mnt/bin/findmnt
fi

## systemd shares mounts, so a mount below /home also shows up below /rw/home.
mount --make-rshared /
mount -t tmpfs tmpfs /run
## Not tmpfs, because 'dispvm' remounts it, which a user namespace refuses.
mount -t ramfs ramfs /rw
mount -t ramfs ramfs /var/cache
mkdir --parents -- /rw/home/root /var/cache/tb-binary/.tb/tor-browser /var/cache/tb-binary/.cache/tb
cp -- /mnt/browser /rw/home/root/other
cp -- /mnt/browser /var/cache/tb-binary/.tb/tor-browser/start
cp -- /mnt/browser /var/cache/tb-binary/.cache/tb/download
if [ "${variant}" = stacked ]; then
  mount --bind /rw/home /home
  mount --options remount,bind,nosuid,nodev,noexec -- /home
fi
mount --bind /rw/home /home
noexec_folders=()
if [ "${variant}" != cache-exec ]; then
  noexec_folders+=( /var/cache )
fi
if [ "${level}" = 3 ]; then
  noexec_folders+=( /rw /home )
fi
for folder in "${noexec_folders[@]}"; do
  mount --options remount,bind,nosuid,nodev,noexec -- "${folder}"
done
if [ "${variant}" = moved ]; then
  ## The visible noexec mount is older than the exec one that it hides, so
  ## 'findmnt' lists the hidden one last. A shared mount cannot be moved.
  mount --make-rprivate /
  mkdir -- /mnt/older
  mount --bind /home /mnt/older
  mount --bind /rw/home /home
  mount --options remount,bind,nosuid,nodev,exec -- /home
  mount --move /mnt/older /home
fi

try_start() {
  local output
  output="$("$2" 2>/dev/null)" || output='refused'
  printf '%s\n' "$1=${output}"
}

try_start home_before /home/root/other
try_start cache_before /var/cache/tb-binary/.tb/tor-browser/start

HELPER_SCRIPTS_PATH=/mnt/helper-scripts \
  PATH="/mnt/bin:${PATH}" \
  /mnt/tb-updater/usr/libexec/tb-updater/dispvm

mounted=no
if mountpoint --quiet /home/root/.tb; then
  mounted=yes
fi
printf '%s\n' "mounted=${mounted}"
try_start browser_after /home/root/.tb/tor-browser/start
try_start home_after /home/root/other
try_start download_after /home/root/.cache/tb/download
try_start rw_browser_after /rw/home/root/.tb/tor-browser/start
try_start rw_download_after /rw/home/root/.cache/tb/download
printf '%s\n' "options=$(findmnt --noheadings --output OPTIONS --target /home/root/.tb)"
