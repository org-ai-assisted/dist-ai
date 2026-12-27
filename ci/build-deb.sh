#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Build a native Debian source tree into .deb + source tarball, for CI.
##
## Usage: build-deb.sh <source-dir> <output-dir> <version-suffix>
##
## The source tree is copied first and never modified. Installs the package's
## Build-Depends with apt, so run it as root in a disposable container only.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive

if [ "$#" -ne 3 ]; then
  printf '%s\n' "usage: ${0##*/} <source-dir> <output-dir> <version-suffix>" >&2
  exit 64
fi
if [ "${CI:-}" != 'true' ]; then
  printf '%s\n' "${0##*/}: refusing to run outside CI: installs packages on this system (set CI=true in a disposable container)" >&2
  exit 1
fi

source_dir="$(readlink --canonicalize-existing -- "$1")"
output_dir="$2"
version_suffix="$3"

work_dir="$(mktemp --directory)"
cp --recursive --no-target-directory -- "${source_dir}" "${work_dir}/source"
## After the copy: the output dir may be inside the source tree.
mkdir --parents -- "${output_dir}"
output_dir="$(readlink --canonicalize-existing -- "${output_dir}")"

apt-get update --quiet
apt-get install --yes --no-install-recommends build-essential
apt-get build-dep --yes --no-install-recommends "${work_dir}/source"

cd -- "${work_dir}/source"
source_name="$(dpkg-parsechangelog --show-field Source)"
source_version="$(dpkg-parsechangelog --show-field Version)"
build_date="$(date --rfc-email)"
cat > debian/changelog << EOF
${source_name} (${source_version}${version_suffix}) UNRELEASED; urgency=medium

  * Automated Build

 -- Automated Build <builder@localhost>  ${build_date}
EOF

## --tar-ignore without a pattern excludes VCS dirs; source format 1.0 would
## otherwise pack .git into the tarball.
dpkg-buildpackage --no-sign --source-option=--tar-ignore

cp -- "${work_dir}"/*.deb "${work_dir}"/*.tar.* "${output_dir}/"
ls -l -- "${output_dir}"
