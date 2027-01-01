#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## fixkblayout-part1 runs as root on the live system and writes into the root directory of the new
## system. With manual partitioning that can be a used partition, with a link of the same name on it.
## The script must not write through that link, which can name a file of the live system.
##
## Runs the real script. Stand-in: 'setxkbmap', which needs a display. No root, no network.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck source=../dist-ai-tests-common/harness.bash
source "$(dirname -- "$(readlink --canonicalize -- "$0")")/../dist-ai-tests-common/harness.bash"

[ -v LIVE_CONFIG_DIST_REPO ] || LIVE_CONFIG_DIST_REPO=""
subject="${LIVE_CONFIG_DIST_REPO}/usr/libexec/live-config-dist/fixkblayout-part1"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: '${subject}' not found -- set LIVE_CONFIG_DIST_REPO to a checkout" >&2
  exit 1
fi

work_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

mkdir -- "${work_dir}/bin" "${work_dir}/live" "${work_dir}/target"
cat > "${work_dir}/bin/setxkbmap" <<'STANDIN'
#!/bin/bash
printf '%s\n' 'rules:      evdev' 'layout:     us' 'variant:    altgr-intl' 'options:    grp:alt_shift_toggle'
STANDIN
chmod +x -- "${work_dir}/bin/setxkbmap"
export PATH="${work_dir}/bin:${PATH}"

layout_file="${work_dir}/target/fixkblayout.live-config-dist"
expected='us
altgr-intl
grp:alt_shift_toggle'

bash -- "${subject}" "${work_dir}/target"
check_eq "$(cat -- "${layout_file}")" "${expected}" 'writes the keyboard layout'

printf '%s\n' 'live system' > "${work_dir}/live/file"
mkdir -- "${work_dir}/live/folder"
for link_target in "${work_dir}/live/file" "${work_dir}/live/new" "${work_dir}/live/folder" /dev/null; do
  name="a link to ${link_target##*/}"
  ln --symbolic --force --no-target-directory -- "${link_target}" "${layout_file}"
  bash -- "${subject}" "${work_dir}/target"
  check_eq "$(stat --format='%F %a' -- "${layout_file}")" 'regular file 644' "${name}: replaced by a file"
  check_eq "$(cat -- "${layout_file}")" "${expected}" "${name}: the file has the keyboard layout"
done
check_eq "$(cat -- "${work_dir}/live/file")" 'live system' 'the file of the live system is unchanged'
check_eq "$(find "${work_dir}/live" -mindepth 1 -printf '%P\n' | sort)" $'file\nfolder' \
  'no new file in the live system'

harness_summary
exit "$(harness_rc)"
