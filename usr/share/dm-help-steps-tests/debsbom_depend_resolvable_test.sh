#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## dist-general-cli hard-'Depends: debsbom' on purpose. debsbom is packaged in
## Debian trixie-backports ONLY, but ALL of its hard dependencies are in trixie
## main, so the dependency is satisfiable wherever debsbom itself is available:
##   - image build: debsbom is carried into the build's local apt repo
##     (build-steps.d/*_create-debian-packages) for the VM/ISO/baremetal images, or
##     installed from a build-only trixie-backports source pinned by Codename (n=)
##     for the Qubes templates, and installed into every image for the 76_sbom hook
##     and the runtime derivative-sbom tool.
##   - end-user apt: the SAME carry mirrors debsbom (binary) into the derivative apt
##     repo (deb.kicksecure.com; Whonix systems enable that repo too), so apt
##     resolves it from there -- NOT via end-user Debian backports or apt pinning,
##     which is rejected for a derivative (see kicksecure.com/wiki/Dev/APT_Pinning).
##     Installed images additionally ship trixie-backports enabled NotAutomatic,
##     which resolves debsbom (its only candidate) without any pin.
##
## This guards that policy across the places it lives: both meta control files KEEP
## the Depends, the build carries + installs debsbom (plus its CycloneDX backend),
## the Qubes templates install it under a Codename pin, a frozen build freezes it,
## and a remote-derivative-packages build still fetches it. The carry function's own
## knobs (suite, package, binary-only, dispatch) are covered by
## trixie_backports_download_test.sh; here we guard the call site and the policy.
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

## True if FILE declares debsbom as a HARD dependency (Depends / Pre-Depends) of the
## dist-general-cli stanza specifically. Extract ONLY that stanza's hard-dep field value (the
## 'Depends:'/'Pre-Depends:' line plus its leading-whitespace continuation lines, ending at the
## next field, the next stanza, or a blank line), then token-match debsbom in it. Field scoping
## means a debsbom moved to Recommends/Suggests (a SOFT dep -- apt may skip it: a real
## regression) or into another package's stanza no longer false-PASSes. Name-char boundaries
## ([a-z0-9][a-z0-9+.-]) both sides so 'libdebsbom' / 'debsbom-extra' do not match, while a bare
## continuation entry (' debsbom,'), a version/arch qualifier ('debsbom (>= 1)') and an inline
## entry ('a, debsbom, b') all match. A bounded stanza+field slice over the generator's canonical
## deb822 output -- NOT a deb822 parser, same complexity as the '\'-continuation joins below.
dist_general_cli_hard_depends_debsbom() {
  local f="$1" deps
  ## No `--` before the file: awk has no end-of-options marker (it would read '--' as a
  ## filename). Safe anyway -- the subject paths are canonicalized absolute (see top), which
  ## awk reads as a filename, never an option or a var=value assignment.
  deps="$(awk '
     /^Package:[[:space:]]*dist-general-cli[[:space:]]*$/ { in_s=1; in_d=0; next }
     /^Package:/                                          { in_s=0; in_d=0; next }
     in_s && /^[[:space:]]*$/                             { in_s=0; in_d=0; next }
     in_s && /^(Pre-)?Depends:/ { in_d=1; sub(/^(Pre-)?Depends:/, ""); print; next }
     in_s && /^[^[:space:]]/                              { in_d=0; next }
     in_s && in_d                                         { print }
  ' "${f}")"
  grep --extended-regexp --quiet -- '(^|[^-+.[:alnum:]])debsbom([^-+.[:alnum:]]|$)' <<< "${deps}"
}

## Matcher self-test (CANARY: FAILS on the old file-wide grep). The real control files PASS
## either way (debsbom IS in Depends), so only negative fixtures distinguish the field-scoped
## matcher from a file-wide one: a debsbom confined to Recommends, or to another package's
## stanza, must NOT satisfy the dist-general-cli hard-dep check.
selftest_workdir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked indirectly by the EXIT trap
cleanup() { [ -z "${selftest_workdir:-}" ] || safe-rm --recursive --force -- "${selftest_workdir}"; }
trap cleanup EXIT
matcher_expect() {
  local label="$1" expect="$2" fx="${selftest_workdir}/fx" got
  cat > "${fx}"
  if dist_general_cli_hard_depends_debsbom "${fx}"; then got=match; else got=nomatch; fi
  if [ "${got}" = "${expect}" ]; then
    pass "matcher self-test: ${label}"
  else
    fail "matcher self-test: ${label} (got ${got}, want ${expect})"
  fi
}
matcher_expect 'debsbom in Depends continuation -> match' match <<'FX'
Package: dist-general-cli
Depends: foo,
 debsbom,
 bar
FX
matcher_expect 'debsbom only in Recommends -> no match' nomatch <<'FX'
Package: dist-general-cli
Depends: foo, bar
Recommends: debsbom
FX
matcher_expect 'debsbom in another package stanza -> no match' nomatch <<'FX'
Package: other-pkg
Depends: debsbom

Package: dist-general-cli
Depends: foo, bar
FX
matcher_expect 'debsbom in Pre-Depends -> match' match <<'FX'
Package: dist-general-cli
Pre-Depends: debsbom
Depends: foo
FX

## ===== 1: both shipped meta control files KEEP debsbom. This is the intentional policy
## (debsbom is mirrored into the derivative repo, so the dependency is satisfiable). The
## stanza-present half also guards against a VACUOUS pass: a renamed/empty/unparsed file must
## not let the debsbom check pass by absence. =====
control_keeps_debsbom_depends() {
  local f="$1" label="$2"
  if grep --extended-regexp --quiet -- '^Package:[[:space:]]*dist-general-cli[[:space:]]*$' "${f}"; then
    pass "${label}: dist-general-cli stanza present"
  else
    fail "${label}: dist-general-cli stanza absent (renamed? the debsbom check would pass vacuously)"
    return
  fi
  if dist_general_cli_hard_depends_debsbom "${f}"; then
    pass "${label}: dist-general-cli hard-depends debsbom (intentional; mirrored into the derivative repo)"
  else
    fail "${label}: dist-general-cli no longer hard-depends debsbom (moved to Recommends/another stanza?) -- end-user apt loses the SBOM tool"
  fi
}
control_keeps_debsbom_depends "${meta_control}" "kicksecure-meta-packages"
control_keeps_debsbom_depends "${core_control}" "core-control-file"

## ===== 2: the VM/ISO/baremetal build carries the debsbom install directive. It is
## CONDITIONAL by design -- added only when resolvable, so a --remote-derivative-packages
## build (no local repo, no backports) does not abort pkg-list-install. This guards that
## the directive is not DROPPED entirely; whether a remote-packages build must still carry
## an SBOM (the mandatory 76_sbom hook needs debsbom) is a separate build-policy question. =====
if grep --extended-regexp --quiet -- '^[[:space:]]*pkg-add-to-install-list[[:space:]]+debsbom([[:space:]]|$)' "${install_step}"; then
  pass "3500_install-packages has the debsbom install directive (installed when resolvable)"
else
  fail "3500_install-packages dropped the debsbom install directive (image would ship without it: no SBOM hook, no derivative-sbom)"
fi

## ===== 2b: and its CycloneDX backend (needed by the mandatory 76_sbom hook in
## flavors that do not pull dist-general-cli; chroot install is --no-install-recommends) =====
if grep --extended-regexp --quiet -- '^[[:space:]]*pkg-add-to-install-list[[:space:]]+python3-cyclonedx-lib([[:space:]]|$)' "${install_step}"; then
  pass "3500_install-packages installs the CycloneDX backend explicitly"
else
  fail "3500_install-packages does not install python3-cyclonedx-lib (debsbom cdx generation would fail in ci-tiny: SBOM hook aborts)"
fi

## ===== 3: the Qubes template builds install debsbom AND its cdx backend. They use a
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

## ===== 4: the build-only backports pin must match the backports Codename (n=), not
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

## ===== 5: a FROZEN non-qubes build must fetch debsbom from the SAME snapshot.debian.org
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

## ===== 6: a --remote-derivative-packages build still fetches debsbom. Remote mode skips
## the local derivative package BUILD (prebuilt packages come from the remote repo), but
## debsbom is an UPSTREAM trixie-backports package the mandatory 76_sbom hook needs; if the
## remote branch skips it too, the hook aborts the build. That fetch is one distinctive line
## in 2100 (the FUNCTION= single-entry into create-debian-packages); a regression dropping it
## (reverting to a plain skip) removes the line. Fixed-string match over active (non-comment)
## lines -- not a parse. =====
if grep --fixed-strings --quiet \
     'FUNCTION="download_packages_from_debian_trixie_backports" build_run_function create-debian-packages' \
     <<< "$(active_lines "${create_debian_packages}")"; then
  pass "remote-derivative-packages build still fetches upstream debsbom for the SBOM hook"
else
  fail "2100 remote-derivative-packages branch does not fetch debsbom (the mandatory 76_sbom hook would abort in remote mode)"
fi

## ===== 7: the NORMAL (non-remote) build also carries debsbom into the local apt repo.
## This is the mirror-into-the-derivative-repo mechanism (reprepro includedeb, the same path
## that publishes tor) that makes end-user 'apt install dist-general-cli' resolvable. Section
## 6 guards only the remote branch's single-entry call; this guards the ordinary path's
## dispatch, so dropping it (images + published repo would lack debsbom) fails loud. The
## function's own knobs (suite, package=debsbom, binary-only) are covered by
## trixie_backports_download_test.sh. =====
if grep --extended-regexp --quiet -- '^[[:space:]]*build_run_function[[:space:]]+download_packages_from_debian_trixie_backports([[:space:]]|$)' \
     <<< "$(active_lines "${create_debian_packages}")"; then
  pass "normal build path carries debsbom into the local repo (mirrored to the derivative repo)"
else
  fail "2100 create-debian-packages no longer calls download_packages_from_debian_trixie_backports in the normal path (images + derivative repo would lack debsbom)"
fi

printf '%s\n' "${pass_count} pass, ${fail_count} fail, 0 skip"
[ "${fail_count}" -eq 0 ] || exit 1
exit 0
