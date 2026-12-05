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

## For EVERY package stanza, print '<package>\t<value>' where <value> is the
## joined logical value of its hard-dependency fields (Depends and Pre-Depends;
## both make a package unsatisfiable). The real invariant is that NO shipped
## meta-package hard-depends debsbom -- not merely dist-general-cli -- so this
## scans all stanzas. RFC822 continuation lines (leading whitespace) are joined;
## column-zero '#' comment lines (deb822 allows them) are transparent; a blank
## line or the next 'Package:' ends the stanza.
## SCOPE (deliberate, not a gap): canonical deb822 field capitalization and LF
## line endings, as dpkg writes and these generated files use. A structural
## existence check, not a reachability proof -- see the install-step checks below.
hard_dep_fields() {
  awk '
    function flush(   ) { if (pkg != "" && dep != "") printf "%s\t%s\n", pkg, dep }
    BEGIN { pkg = ""; dep = ""; indep = 0 }
    /^[ \t]*$/ { flush(); pkg = ""; dep = ""; indep = 0; next }
    /^#/       { next }
    /^Package:[ \t]*/ {
      flush(); dep = ""; indep = 0
      pkg = $0; sub(/^Package:[ \t]*/, "", pkg); sub(/[ \t]+$/, "", pkg); next
    }
    {
      if (indep && $0 ~ /^[ \t]/) { line = $0; sub(/^[ \t]+/, "", line); dep = dep " " line; next }
      indep = 0
      if ($0 ~ /^(Pre-)?Depends:[ \t]*/) {
        line = $0; sub(/^(Pre-)?Depends:[ \t]*/, "", line); dep = dep " " line; indep = 1
      }
    }
    END { flush() }
  ' "$1"
}

## True if package NAME is a dependency token in deb822 relationship VALUE. Splits
## on ',' and '|' (alternatives), drops version '(...)' and ':arch' qualifiers.
## 'local -' confines 'set -o noglob' to this call: the token loop must word-split
## ${value} but must not glob a stray metacharacter against the filesystem.
value_has_dep() {
  local - value="$1" name="$2" token
  set -o noglob
  value="${value//,/ }"
  value="${value//|/ }"
  for token in ${value}; do
    token="${token%%(*}"
    token="${token%%:*}"
    [ "${token}" = "${name}" ] && return 0
  done
  return 1
}

## Fail if ANY package stanza in FILE hard-depends debsbom; name the offender(s).
no_stanza_hard_depends_debsbom() {
  local file="$1" label="$2" pkg value offenders=""
  while IFS=$'\t' read -r pkg value; do
    if value_has_dep "${value}" debsbom; then
      offenders="${offenders:+${offenders}, }${pkg}"
    fi
  done < <(hard_dep_fields "${file}")
  if [ -n "${offenders}" ]; then
    fail "${label}: package(s) hard-depend debsbom (unsatisfiable, trixie-backports only): ${offenders}"
  else
    pass "${label}: no package hard-depends debsbom"
  fi
}

## ===== 1+2: no shipped meta-package may hard-depend debsbom (both sources) =====
no_stanza_hard_depends_debsbom "${meta_control}" "kicksecure-meta-packages"
no_stanza_hard_depends_debsbom "${core_control}" "core-control-file"

## ===== 2b: guard against a VACUOUS pass -- a renamed/empty/unparsed file would
## report "no hard-dep" wrongly. The migrated stanza must still be present, and
## the parser must extract at least one hard-dep field from the meta control. =====
for f in "${meta_control}" "${core_control}"; do
  if grep --extended-regexp --quiet '^Package:[[:space:]]*dist-general-cli[[:space:]]*$' "${f}"; then
    pass "dist-general-cli stanza present in $(basename -- "${f}")"
  else
    fail "dist-general-cli stanza absent from $(basename -- "${f}") (renamed? the no-hard-dep check would pass vacuously)"
  fi
done
if [ "$(hard_dep_fields "${meta_control}" | wc -l)" -ge 1 ]; then
  pass "hard-dep parser extracts fields from the meta control (not silently empty)"
else
  fail "hard-dep parser extracted nothing from the meta control (parser broke: no-hard-dep check is vacuous)"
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

## ===== 4+5: the Qubes template builds install debsbom AND its cdx backend. They
## use a direct 'apt-get install' (not aptInstall) to force --no-install-recommends,
## so match the install invocation, not a bare aptInstall. =====
qubes_installs_debsbom_and_backend() {
  local file="$1" label="$2"
  if grep --extended-regexp --quiet 'apt-get.*[[:space:]]install[[:space:]].*debsbom([[:space:]]|$)' "${file}" \
     && grep --extended-regexp --quiet 'apt-get.*[[:space:]]install[[:space:]].*python3-cyclonedx-lib([[:space:]]|$)' "${file}"; then
    pass "${label} installs debsbom + CycloneDX backend explicitly"
  else
    fail "${label} does not install debsbom + python3-cyclonedx-lib (template SBOM would be absent or unable to generate cdx)"
  fi
}
qubes_installs_debsbom_and_backend "${qubes_ks}" "qubes-template-kicksecure"
qubes_installs_debsbom_and_backend "${qubes_whonix}" "qubes-template-whonix"

printf '%s\n' "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
