#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## debsbom is packaged in Debian trixie-backports ONLY. A meta-package hard
## 'Depends: debsbom' bakes an unsatisfiable dependency into the shipped image:
## end-user apt and the Qubes template build have no backports source, so the
## dependency cannot resolve and apt breaks. Instead debsbom is installed at BUILD
## time from a build-only backports source, so the binary ships (for the SBOM hook
## and the runtime derivative-sbom tool) with no runtime dependency metadata.
##
## This guards that invariant across the four places it lives. The realistic
## regression is a control-file sync re-promoting debsbom to a Depends, or the
## explicit build-step/template install being dropped (debsbom silently missing).
##
## Structural only (reads source files). No root, no network, no build.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

if [ -n "${DERIVATIVE_MAKER_DIR:-}" ]; then
  dm_checkout="${DERIVATIVE_MAKER_DIR}"
else
  dm_checkout="${HOME}/derivative-maker"
fi

meta_control="${dm_checkout}/packages/kicksecure/kicksecure-meta-packages/debian/control"
core_control="${dm_checkout}/packages/kicksecure/developer-meta-files/metapackage-data/core-control-file"
install_step="${dm_checkout}/build-steps.d/3500_install-packages"
qubes_ks="${dm_checkout}/qubes/qubes-template-kicksecure/kicksecure/04_install_qubes_post.sh"
qubes_whonix="${dm_checkout}/qubes/qubes-template-whonix/whonix-gateway/04_install_qubes_post.sh"

for subject in "${meta_control}" "${core_control}" "${install_step}" "${qubes_ks}" "${qubes_whonix}"; do
  if [ ! -r "${subject}" ]; then
    printf '%s\n' "FATAL: subject not readable at '${subject}' (set DERIVATIVE_MAKER_DIR)" >&2
    exit 1
  fi
done

pass_count=0
fail_count=0
pass() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $*"; }
fail() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $*" >&2; }

## Print the logical 'Depends:' value of the 'dist-general-cli' stanza only,
## joining RFC822 continuation lines. Column-zero '#' comment lines (deb822
## allows them) are transparent. A non-indented line ends the field; the next
## 'Package:' ends the stanza.
dist_general_cli_depends() {
  awk '
    BEGIN { instanza = 0; indep = 0; val = "" }
    {
      if ($0 ~ /^Package:[ \t]*dist-general-cli[ \t]*$/) { instanza = 1; next }
      if (!instanza) { next }
      if ($0 ~ /^Package:/) { exit }
      if ($0 ~ /^#/) { next }
      if (indep) {
        if ($0 ~ /^[ \t]/) { line = $0; sub(/^[ \t]+/, "", line); val = val " " line; next }
        indep = 0
      }
      if ($0 ~ /^Depends:[ \t]*/) { line = $0; sub(/^Depends:[ \t]*/, "", line); val = val " " line; indep = 1 }
    }
    END { print val }
  ' "$1"
}

## True if package NAME is a dependency token in deb822 relationship VALUE. Splits
## on ',' and '|' (alternatives), drops version '(...)' and ':arch' qualifiers.
value_has_dep() {
  local value="$1" name="$2" token
  value="${value//,/ }"
  value="${value//|/ }"
  for token in ${value}; do
    token="${token%%(*}"
    token="${token%%:*}"
    [ "${token}" = "${name}" ] && return 0
  done
  return 1
}

## ===== 1+2: dist-general-cli must NOT Depends debsbom (both control sources) =====
if value_has_dep "$(dist_general_cli_depends "${meta_control}")" debsbom; then
  fail "kicksecure-meta-packages dist-general-cli Depends on debsbom (unsatisfiable: debsbom is trixie-backports only)"
else
  pass "kicksecure-meta-packages dist-general-cli does not Depends debsbom"
fi

if value_has_dep "$(dist_general_cli_depends "${core_control}")" debsbom; then
  fail "core-control-file dist-general-cli Depends on debsbom (would re-sync the unsatisfiable Depends into the meta package)"
else
  pass "core-control-file dist-general-cli does not Depends debsbom"
fi

## ===== 3: the VM/ISO/baremetal build installs debsbom explicitly =====
if grep --extended-regexp --quiet '^[[:space:]]*pkg-add-to-install-list[[:space:]]+debsbom([[:space:]]|$)' "${install_step}"; then
  pass "3500_install-packages installs debsbom explicitly"
else
  fail "3500_install-packages does not install debsbom (image would ship without it: no SBOM hook, no derivative-sbom)"
fi

## ===== 3b: and its CycloneDX backend (needed by the mandatory 76_sbom hook in
## flavors that do not pull dist-general-cli; chroot install is --no-install-recommends) =====
if grep --extended-regexp --quiet '^[[:space:]]*pkg-add-to-install-list[[:space:]]+python3-cyclonedx-lib([[:space:]]|$)' "${install_step}"; then
  pass "3500_install-packages installs the CycloneDX backend explicitly"
else
  fail "3500_install-packages does not install python3-cyclonedx-lib (debsbom cdx generation would fail in ci-tiny: SBOM hook aborts)"
fi

## ===== 4+5: the Qubes template builds install debsbom explicitly =====
if grep --extended-regexp --quiet '^[[:space:]]*aptInstall[[:space:]]+debsbom([[:space:]]|$)' "${qubes_ks}"; then
  pass "qubes-template-kicksecure installs debsbom explicitly"
else
  fail "qubes-template-kicksecure does not install debsbom (template would ship without it)"
fi

if grep --extended-regexp --quiet '^[[:space:]]*aptInstall[[:space:]]+debsbom([[:space:]]|$)' "${qubes_whonix}"; then
  pass "qubes-template-whonix installs debsbom explicitly"
else
  fail "qubes-template-whonix does not install debsbom (template would ship without it)"
fi

printf '%s\n' "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
