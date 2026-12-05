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
## Canonicalize to an ABSOLUTE path: a relative dir containing '=' would be read by awk
## as a variable assignment, and one starting with '-' as an option. An absolute path
## (leading '/') is neither, so every derived subject path is safe to pass to awk/grep.
dm_checkout="$(cd -- "${dm_checkout}" 2>/dev/null && pwd -P)" \
  || { printf '%s\n' "FATAL: DERIVATIVE_MAKER_DIR is not a readable directory" >&2; exit 1; }

meta_control="${dm_checkout}/packages/kicksecure/kicksecure-meta-packages/debian/control"
core_control="${dm_checkout}/packages/kicksecure/developer-meta-files/metapackage-data/core-control-file"
install_step="${dm_checkout}/build-steps.d/3500_install-packages"
qubes_ks="${dm_checkout}/qubes/qubes-template-kicksecure/kicksecure/04_install_qubes_post.sh"
qubes_whonix="${dm_checkout}/qubes/qubes-template-whonix/whonix-gateway/04_install_qubes_post.sh"
apt_sources_bsh="${dm_checkout}/variables.d/55_apt-sources.bsh"
backports_frozen_in="${dm_checkout}/build_sources/debian_trixie_backports_frozen_clearnet.sources.in"

for subject in "${meta_control}" "${core_control}" "${install_step}" "${qubes_ks}" "${qubes_whonix}" "${apt_sources_bsh}" "${backports_frozen_in}"; do
  if [ ! -r "${subject}" ]; then
    printf '%s\n' "FATAL: subject not readable at '${subject}' (set DERIVATIVE_MAKER_DIR)" >&2
    exit 1
  fi
done

pass_count=0
fail_count=0
pass() { pass_count=$(( pass_count + 1 )); printf '%s\n' "PASS: $*"; }
fail() { fail_count=$(( fail_count + 1 )); printf '%s\n' "FAIL: $*" >&2; }

## A file's ACTIVE (non whole-line-comment) lines. A commented-out directive (install
## command, apt pin, source URI) installs/configures nothing, so a check must not let
## one satisfy it (silent green). Consume via here-string, never a quiet grep in a pipe
## (R-161).
active_lines() { grep --invert-match --extended-regexp '^[[:space:]]*#' -- "$1" || true; }

## For EVERY package stanza, print '<package>\t<value>' where <value> is the
## joined logical value of its hard-dependency fields (Depends and Pre-Depends;
## both make a package unsatisfiable). The real invariant is that NO shipped
## meta-package hard-depends debsbom -- not merely dist-general-cli -- so this
## scans all stanzas. RFC822 continuation lines (leading whitespace) are joined;
## column-zero '#' comment lines (deb822 allows them) are transparent; a blank line
## (or EOF) ends the stanza, and field order within a stanza does not matter -- a
## Depends: appearing BEFORE the Package: line still counts.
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
      ## Do NOT reset dep here: a Depends/Pre-Depends may appear BEFORE Package: in the
      ## stanza. dep accumulates for the whole (blank-separated) stanza and is flushed at
      ## the blank line / EOF, so field order does not matter.
      indep = 0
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
  if grep --extended-regexp --quiet -- '^Package:[[:space:]]*dist-general-cli[[:space:]]*$' "${f}"; then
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

## ===== 3: the VM/ISO/baremetal build carries the debsbom install directive. It is
## CONDITIONAL by design -- added only when resolvable, so a --remote-derivative-packages
## build (no local repo, no backports) does not abort pkg-list-install. This guards that
## the directive is not DROPPED entirely; whether a remote-packages build must still carry
## an SBOM (the mandatory 76_sbom hook needs debsbom) is a separate build-policy question. =====
if grep --extended-regexp --quiet -- '^[[:space:]]*pkg-add-to-install-list[[:space:]]+debsbom([[:space:]]|$)' "${install_step}"; then
  pass "3500_install-packages has the debsbom install directive (installed when resolvable)"
else
  fail "3500_install-packages dropped the debsbom install directive (image would ship without it: no SBOM hook, no derivative-sbom)"
fi

## ===== 3b: and its CycloneDX backend (needed by the mandatory 76_sbom hook in
## flavors that do not pull dist-general-cli; chroot install is --no-install-recommends) =====
if grep --extended-regexp --quiet -- '^[[:space:]]*pkg-add-to-install-list[[:space:]]+python3-cyclonedx-lib([[:space:]]|$)' "${install_step}"; then
  pass "3500_install-packages installs the CycloneDX backend explicitly"
else
  fail "3500_install-packages does not install python3-cyclonedx-lib (debsbom cdx generation would fail in ci-tiny: SBOM hook aborts)"
fi

## ===== 4+5: the Qubes template builds install debsbom AND its cdx backend. They use a
## direct 'apt-get install' (not aptInstall) to force --no-install-recommends. Match the
## install invocation with the package as a WHITESPACE-BOUNDED token (so 'libdebsbom' /
## 'notdebsbom' do not false-PASS), after stripping whole-line comments (a commented-out
## install satisfies nothing) and joining shell '\' line-continuations (so a multi-line
## 'apt-get install \<nl> debsbom' does not false-FAIL). =====
qubes_installs_debsbom_and_backend() {
  local file="$1" label="$2" active joined inst
  active="$(active_lines "${file}")"
  joined="$(sed ':a;/\\$/{N;s/\\\n/ /;ba}' <<< "${active}")"
  ## apt-get ... install ... <token>: the pkg name follows 'install' as its own word.
  inst='apt-get[[:space:]].*install[[:space:]]+([^[:space:]]+[[:space:]]+)*'
  if grep --extended-regexp --quiet -- "${inst}debsbom([[:space:]]|\$)" <<< "${joined}" \
     && grep --extended-regexp --quiet -- "${inst}python3-cyclonedx-lib([[:space:]]|\$)" <<< "${joined}"; then
    pass "${label} installs debsbom + CycloneDX backend explicitly"
  else
    fail "${label} does not install debsbom + python3-cyclonedx-lib (template SBOM would be absent or unable to generate cdx)"
  fi
}
qubes_installs_debsbom_and_backend "${qubes_ks}" "qubes-template-kicksecure"
qubes_installs_debsbom_and_backend "${qubes_whonix}" "qubes-template-whonix"

## ===== 6: the build-only backports pin must match the backports Codename (n=), not
## the Suite (a=). Debian backports' Release Suite is 'stable-backports', so a pin on
## 'a=trixie-backports' silently matches nothing -- leaving BOTH the catch-all deny-pin
## and the debsbom allow-pin inert. This regression shipped once (fixed in review). =====
qubes_backports_pin_uses_codename() {
  local file="$1" label="$2" active
  active="$(active_lines "${file}")"
  ## The known regression is specifically 'a=trixie-backports': apt's a= matches the
  ## Release Suite ('stable-backports'), so the Codename in the Suite field matches
  ## nothing. Scope the failure to that exact broken form (an unrelated a= pin, e.g.
  ## a=stable, is not a false alarm). Token-bound the Codename (so 'n=trixie-backports-
  ## sloppy' does not pass), and require the 'Package: debsbom' allow-stanza too.
  if grep --extended-regexp --quiet -- 'Pin:[[:space:]]+release[[:space:]]+a=trixie-backports([^-[:alnum:]]|$)' <<< "${active}"; then
    fail "${label}: backports pinned by Suite field (a=trixie-backports) -- Release Suite is 'stable-backports', so it matches nothing. Pin the Codename (n=trixie-backports)."
  elif grep --extended-regexp --quiet -- 'Package:[[:space:]]+debsbom([^-[:alnum:]]|$)' <<< "${active}" \
     && grep --extended-regexp --quiet -- 'Pin:[[:space:]]+release[[:space:]]+n=trixie-backports([^-[:alnum:]]|$)' <<< "${active}"; then
    pass "${label}: backports pinned by Codename (n=trixie-backports) with a Package: debsbom allow-stanza"
  else
    fail "${label}: missing the Codename backports pin (Package: debsbom + Pin: release n=trixie-backports)"
  fi
}
qubes_backports_pin_uses_codename "${qubes_ks}" "qubes-template-kicksecure"
qubes_backports_pin_uses_codename "${qubes_whonix}" "qubes-template-whonix"

## ===== 7: a FROZEN non-qubes build must fetch debsbom from the SAME snapshot.debian.org
## pin as the rest of the build, or the image is not bit-reproducible. Guard the two
## halves of that wiring: the backports source is freshness-selected (so --freshness
## frozen picks the frozen file, not the live mirror), and the frozen template resolves
## to the snapshot ('debian-frozen') endpoint. Fixed-string matches, not a parse. =====
# shellcheck disable=SC2016 ## literal grep --fixed-strings pattern, not an expansion
if grep --fixed-strings --quiet \
     'debian_trixie_backports_${dist_build_apt_freshness_selected}_clearnet.sources' \
     <<< "$(active_lines "${apt_sources_bsh}")"; then
  pass "backports source is freshness-selected (a frozen build freezes debsbom too)"
else
  fail "backports source is NOT freshness-selected in 55_apt-sources.bsh (a frozen build would still pull debsbom from the live mirror: not reproducible)"
fi
frozen_active="$(active_lines "${backports_frozen_in}")"
if grep --fixed-strings --quiet -- \
     'URIs: http://127.0.0.1:9977/debian-frozen/XXX_TS_XXX' \
     <<< "${frozen_active}" \
   && grep --extended-regexp --quiet -- '^Enabled:[[:space:]]+yes[[:space:]]*$' <<< "${frozen_active}"; then
  pass "frozen backports template is an enabled debian-frozen snapshot source"
else
  fail "frozen backports template is not an ENABLED debian-frozen snapshot source (needs the debian-frozen URI and Enabled: yes) -- not reproducible"
fi

printf '%s\n' "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
