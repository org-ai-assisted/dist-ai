#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs INSIDE a private mount namespace. Rebuilds the mounts of a Qubes
## Disposable at the strictest remount-secure level, runs the real 'dispvm' and
## then starts a program from the Tor Browser folder.
## $2: folder with the staged 'tb-updater' and 'helper-scripts' trees.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

stage="$2"

## '/tmp' may be noexec, therefore a tmpfs for everything that has to run.
mount -t tmpfs tmpfs /mnt
cp --recursive -- "${stage}/." /mnt/
mkdir -- /mnt/bin
cat > /mnt/bin/qubesdb-read << 'EOF'
#!/bin/bash
case "$1" in
  /name) echo disp1234 ;;
  /qubes-vm-persistence) echo none ;;
  /default-user) echo root ;;
  *) exit 1 ;;
esac
EOF
printf '%s\n' '#!/bin/bash' 'echo started' > /mnt/browser
chmod 0755 -- /mnt/bin/qubesdb-read /mnt/browser

## systemd shares mounts, so a mount below /home also shows up below /rw/home.
mount --make-rshared /
mount -t tmpfs tmpfs /run
## Not tmpfs, because 'dispvm' remounts it, which a user namespace refuses.
mount -t ramfs ramfs /rw
mount -t ramfs ramfs /var/cache
mkdir --parents -- /rw/home/root /var/cache/tb-binary/.tb/tor-browser /var/cache/tb-binary/.cache/tb
cp -- /mnt/browser /rw/home/root/other
cp -- /mnt/browser /var/cache/tb-binary/.tb/tor-browser/start
mount --bind /rw/home /home
for folder in /rw /home /var/cache; do
  mount --options remount,bind,nosuid,nodev,noexec -- "${folder}"
done

try_start() {
  local output
  output="$("$2" 2>/dev/null)" || output='refused'
  printf '%s\n' "$1=${output}"
}

try_start home_before /home/root/other
try_start cache_before /var/cache/tb-binary/.tb/tor-browser/start

HELPER_SCRIPTS_PATH=/mnt/helper-scripts \
  PATH="/mnt/bin:/mnt/helper-scripts/usr/bin:${PATH}" \
  /mnt/tb-updater/usr/libexec/tb-updater/dispvm

try_start browser_after /home/root/.tb/tor-browser/start
try_start home_after /home/root/other
printf '%s\n' "options=$(findmnt --noheadings --output OPTIONS --target /home/root/.tb)"
