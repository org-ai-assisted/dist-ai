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
## Suppress cd STDOUT too: with CDPATH set, cd prints the resolved dir to stdout, which
## would be captured as a spurious second line of dm_checkout.
dm_checkout="$(cd -- "${dm_checkout}" >/dev/null 2>&1 && pwd -P)" \
  || { printf '%s\n' "FATAL: DERIVATIVE_MAKER_DIR is not a readable directory" >&2; exit 1; }

meta_control="${dm_checkout}/packages/kicksecure/kicksecure-meta-packages/debian/control"
core_control="${dm_checkout}/packages/kicksecure/developer-meta-files/metapackage-data/core-control-file"
install_step="${dm_checkout}/build-steps.d/3500_install-packages"
qubes_ks="${dm_checkout}/qubes/qubes-template-kicksecure/kicksecure/04_install_qubes_post.sh"
qubes_whonix="${dm_checkout}/qubes/qubes-template-whonix/whonix-gateway/04_install_qubes_post.sh"
apt_sources_bsh="${dm_checkout}/variables.d/55_apt-sources.bsh"
backports_frozen_in="${dm_checkout}/build_sources/debian_trixie_backports_frozen_clearnet.sources.in"
create_debian_packages="${dm_checkout}/build-steps.d/2100_create-debian-packages"

for subject in "${meta_control}" "${core_control}" "${install_step}" "${qubes_ks}" "${qubes_whonix}" "${apt_sources_bsh}" "${backports_frozen_in}" "${create_debian_packages}"; do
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
      ## A Depends/Pre-Depends may appear BEFORE Package: in a stanza, so do NOT reset dep
      ## when opening the FIRST stanza (pkg == ""): dep carries into this package. But when
      ## a new Package: arrives with a stanza already open (pkg != "", e.g. two stanzas not
      ## blank-separated), flush the previous package first so its dep is neither dropped
      ## nor misattributed to this one.
      if (pkg != "") { flush(); dep = "" }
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
## 'apt-get install \<nl> debsbom' does not false-FAIL).
## SCOPE (deliberate, not a gap): a STRUCTURAL existence check over the CANONICAL generated
## form -- a single 'apt-get ... install <pkgs>' command with the packages as plain trailing
## args. It is NOT a shell parser: exotic, non-generated shapes (a package reached only
## through '$(...)', eval, an array splice, or a deliberately obfuscated separator run) are
## out of scope. A real build executes this script, so a shape this miss would be caught
## there, not in this source-only guard. =====
qubes_installs_debsbom_and_backend() {
  local file="$1" label="$2" raw active inst
  ## Join shell '\'-continuations FIRST, DELETING the backslash-newline exactly as bash
  ## does (a space would split 'debsbom\<nl>-extra' into two tokens -- real: debsbom-extra).
  ## Join BEFORE dropping comments: stripping comments first could glue a comment-terminated
  ## line onto the next one, hiding that the comment would have eaten the rest in bash.
  raw="$(sed ':a;/\\$/{N;s/\\\n//;ba}' -- "${file}")"
  active="$(grep --invert-match --extended-regexp '^[[:space:]]*#' <<< "${raw}" || true)"
  ## Match 'apt-get ... install <pkg>': 'install' is a WHOLE word (token-aligned, so it is
  ## not the tail of 'uninstall'), and the package is a whitespace-bounded token in the
  ## install arg run. The arg run stops at a command separator (; & | #), so a package after
  ## '&&' / ';' / a '#' comment is not miscounted as installed.
  inst='apt-get[[:space:]]+([^[:space:]]+[[:space:]]+)*install[[:space:]]+([^[:space:];&|#]+[[:space:]]+)*'
  if grep --extended-regexp --quiet -- "${inst}debsbom([[:space:]]|\$)" <<< "${active}" \
     && grep --extended-regexp --quiet -- "${inst}python3-cyclonedx-lib([[:space:]]|\$)" <<< "${active}"; then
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
## and the debsbom allow-pin inert. This regression shipped once (fixed in review).
## SCOPE (deliberate, not a gap): a STRUCTURAL check over the CANONICAL generated form --
## 'Package: debsbom' immediately followed by a single-attribute 'Pin: release
## n=trixie-backports' printf arg. It is NOT an apt_preferences(5) parser: a hand-authored
## preferences file with reordered/comma-split release keys, multi-line stanzas, or inline
## comments is out of scope -- those forms are not what this generator emits, and a real
## build would surface a non-matching pin. =====
qubes_backports_pin_uses_codename() {
  local file="$1" label="$2" raw joined
  ## The pin is emitted as printf args, one per continuation line, so join '\'-continuations
  ## (deleting the backslash-newline) to put 'Package: debsbom' and its 'Pin:' arg on one
  ## logical line, then drop comments. The '([^-._/[:alnum:]]|$)' boundary ends the Codename
  ## at a non-name char (a trailing quote is fine) so 'n=trixie-backports-sloppy' /
  ## 'n=trixie-backports/now' do not pass.
  raw="$(sed ':a;/\\$/{N;s/\\\n//;ba}' -- "${file}")"
  joined="$(grep --invert-match --extended-regexp '^[[:space:]]*#' <<< "${raw}" || true)"
  ## Known broken form: the backports Codename placed in the Suite field. apt's a= matches
  ## Release Suite 'stable-backports', so a=trixie-backports matches nothing. Catch it
  ## wherever it appears, including a comma-ordered 'release o=..., a=trixie-backports'.
  if grep --extended-regexp --quiet -- '(^|[^[:alnum:]])a=trixie-backports([^-._/[:alnum:]]|$)' <<< "${joined}"; then
    fail "${label}: backports pinned by the Suite field (a=trixie-backports) -- Release Suite is 'stable-backports', so it matches nothing. Pin the Codename (n=trixie-backports)."
  ## Tie the Codename pin to debsbom's OWN stanza: the printf emits 'Package: debsbom'
  ## immediately followed by its 'Pin: release ...' arg, so match that adjacency (only
  ## non-alphanumerics -- quotes/whitespace -- may sit between). A debsbom pin of n=stable
  ## beside an unrelated n=trixie-backports pin therefore cannot satisfy it.
  elif grep --extended-regexp --quiet -- 'Package:[[:space:]]+debsbom[^[:alnum:]]+Pin:[[:space:]]+release[[:space:]]+n=trixie-backports([^-._/[:alnum:]]|$)' <<< "${joined}"; then
    pass "${label}: debsbom allow-pin uses the Codename (n=trixie-backports)"
  else
    fail "${label}: debsbom is not pinned by the Codename (expected 'Package: debsbom' followed by 'Pin: release n=trixie-backports')"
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
## The frozen template is a SINGLE deb822 source stanza, so a file-wide URI + not-disabled
## check needs no per-stanza association. 'Enabled' is optional (sources.list(5): a source
## with no Enabled field is enabled), so assert the source is not DISABLED rather than
## requiring an explicit 'Enabled: yes'. apt parses the value with StringToBool, whose FALSE
## set is case-insensitive {no,false,0,off,disable,without}; reject that whole set, not just
## the literal 'no' (the generator could emit 'false'). An unrecognized value is apt's
## default (enabled), so it is not rejected.
## SCOPE (deliberate, not a gap): covers the named falsy keywords + literal '0'. apt's
## StringToBool runs strtol, so other integer-zero spellings (00, +0, -0, 0x0, ...) are
## also false, but the generator never emits them -- out of scope, not re-parsed as ints.
frozen_active="$(active_lines "${backports_frozen_in}")"
if grep --fixed-strings --quiet -- \
     'URIs: http://127.0.0.1:9977/debian-frozen/XXX_TS_XXX' \
     <<< "${frozen_active}" \
   && ! grep --ignore-case --extended-regexp --quiet -- '^Enabled:[[:space:]]*(no|false|0|off|disable|without)[[:space:]]*$' <<< "${frozen_active}"; then
  pass "frozen backports template is an enabled debian-frozen snapshot source"
else
  fail "frozen backports template is not an ENABLED debian-frozen snapshot source (needs the debian-frozen URI and must not be disabled: Enabled: no/false/0/off/disable/without) -- not reproducible"
fi

## ===== 8: a --remote-derivative-packages build still fetches debsbom. Remote mode skips
## the local derivative package BUILD (prebuilt packages come from the remote repo), but
## debsbom is an UPSTREAM trixie-backports package the mandatory 76_sbom hook needs; if the
## remote branch skips it too, the hook aborts the build. Guard that 2100's remote-mode
## branch still invokes the backports debsbom fetch.
## SCOPE (deliberate, not a gap): a STRUCTURAL check that the remote-mode elif branch (up to
## its else/fi) names the fetch -- not a shell parser, not a proof the fetch runs. =====
if awk '
    /^[[:space:]]*#/ { next }
    /elif[[:space:]].*build_remote_derivative_pkgs.*=.*"true"/ { inblk = 1; next }
    inblk && /download_packages_from_debian_trixie_backports/ { found = 1 }
    inblk && /^[[:space:]]*(else|fi)([[:space:]]|$)/ { inblk = 0 }
    END { exit (found ? 0 : 1) }
  ' "${create_debian_packages}"; then
  pass "remote-derivative-packages build still fetches upstream debsbom for the SBOM hook"
else
  fail "2100 remote-derivative-packages branch does not fetch debsbom (the mandatory 76_sbom hook would abort in remote mode)"
fi

printf '%s\n' "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
