#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Show how the generated nft scripts differ between two whonix-firewall
## checkouts. Informational: rule changes do not fail, failed generation does.
##
## Usage: whonix-firewall-nft-diff.sh BASE_REPO PR_REPO OUTPUT_DIR

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

base_repo="${1:?missing BASE_REPO}"
pr_repo="${2:?missing PR_REPO}"
output_dir="${3:?missing OUTPUT_DIR}"

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
generate="${script_dir}/../usr/share/whonix-firewall-tests/generate_rulesets.sh"

WHONIX_FIREWALL_REPO="${base_repo}" "${generate}" "${output_dir}/base"
WHONIX_FIREWALL_REPO="${pr_repo}" "${generate}" "${output_dir}/pr"

diff_exit=0
diff --unified --recursive --new-file -- "${output_dir}/base" "${output_dir}/pr" || diff_exit="$?"
case "${diff_exit}" in
  0)
    printf '%s\n' "No nftables rule changes detected."
    ;;
  1)
    printf '%s\n' "" "nftables rule changes detected. Review the diff above."
    ;;
  *)
    printf '%s\n' "$0: ERROR: diff failed" >&2
    exit 1
    ;;
esac
