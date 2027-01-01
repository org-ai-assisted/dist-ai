#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Shared extraction for the virtualbox-host toolchain drift guards. SOURCED by
## virtualbox_host_toolchain_consistency_test.sh (offline) and
## virtualbox_recommends_coverage_test.sh (fetches the Oracle apt index); not a test
## itself (no *_test.sh suffix). The callers set the strict shell options and
## 'set -o noglob' (these helpers rely on word-splitting unquoted token lists).
##
## NOT a bash parser: it matches the one known, simple toolchain lines in
## dist-installer-cli and FAILS loudly (return 1) if their shape changes, rather
## than parsing arbitrary shell.
## style-ok: no-strict -- sourced-only fragment; the callers set the strict-mode preamble
## style-ok: allow-apt-get -- 'update' of a private index only, which never prompts

## Resolve the installer path from a usability-misc checkout.
vbox_installer_path() {
   local repo="${USABILITY_MISC_REPO:-}"
   if [ -z "${repo}" ]; then
      repo="${HOME:-}/derivative-maker/packages/kicksecure/usability-misc"
   fi
   printf '%s\n' "${repo}/usr/bin/dist-installer-cli"
}

## Resolve the self-contained standalone from a usability-misc checkout.
vbox_standalone_path() {
   local installer
   installer="$(vbox_installer_path)"
   printf '%s\n' "${installer%/usr/bin/*}/usr/share/usability-misc/dist-installer-cli-standalone"
}

## Resolve the control file from a kicksecure-meta-packages checkout.
vbox_meta_control_path() {
   local repo="${KICKSECURE_META_PACKAGES_REPO:-}"
   if [ -z "${repo}" ]; then
      repo="${HOME:-}/derivative-maker/packages/kicksecure/kicksecure-meta-packages"
   fi
   printf '%s\n' "${repo}/debian/control"
}

## Fetch the Oracle VirtualBox index for this release into the empty directory $2 and set
## export APT_CONFIG, which points apt-get / apt-cache at that index only. No root; the apt
## configuration, pins, sources and lists of the machine are not used. $1 is the
## probe printing the signing key the installer ships, so a key the installer could not use
## fails here too. Return 1 on any fetch or signature error.
vbox_oracle_index_fetch() {
   local key_probe="$1" dir="$2" codename
   # shellcheck disable=SC1091  # os-release: a system file, not part of this tree
   codename="$(source /etc/os-release && printf '%s' "${VERSION_CODENAME}")" || return 1
   mkdir --parents -- "${dir}/lists/partial" "${dir}/cache/archives/partial" "${dir}/empty" || return 1
   bash -- "${key_probe}" > "${dir}/oracle.asc" || return 1
   ## Oracle publishes amd64 only.
   printf '%s\n' \
      "deb [arch=amd64 signed-by=${dir}/oracle.asc] https://download.virtualbox.org/virtualbox/debian/ ${codename} contrib" \
      > "${dir}/sources.list" || return 1
   ## apt reads APT_CONFIG before the configuration of the machine, so only this file can
   ## keep that from loading; command line options come too late. A Default-Release or pin
   ## of the machine would hide the package, AllowInsecureRepositories accept a wrong key.
   ## Error-Mode any: by default apt-get exits 0 when an index could not be fetched.
   printf '%s\n' \
      'Dir::Etc::main "/dev/null";' \
      "Dir::Etc::parts \"${dir}/empty\";" \
      'Dir::Etc::preferences "/dev/null";' \
      "Dir::Etc::preferencesparts \"${dir}/empty\";" \
      "Dir::Etc::sourcelist \"${dir}/sources.list\";" \
      "Dir::Etc::sourceparts \"${dir}/empty\";" \
      "Dir::State::lists \"${dir}/lists\";" \
      'Dir::State::status "/dev/null";' \
      "Dir::Cache \"${dir}/cache\";" \
      'APT::Architecture "amd64";' \
      'APT::Update::Error-Mode "any";' \
      'Acquire::Retries "3";' \
      > "${dir}/apt.conf" || return 1
   export APT_CONFIG="${dir}/apt.conf"
   apt-get update >&2 || return 1
}

## Normalize a package-name list into a sorted space-delimited set. Folds any
## linux-headers-<arch>/<flavour> to the family token 'linux-headers': the installer uses
## linux-headers-$(dpkg --print-architecture) (the arch is only known at runtime, so it
## cannot be compared literally), the meta uses linux-headers-amd64, and Oracle Recommends a
## long alternative chain -- all mean "the kernel headers meta". A deliberate limitation:
## an arch MISMATCH (e.g. a meta typo'd to linux-headers-arm64) is not caught here; the
## package build / lintian is the backstop for a wrong-arch headers dep. Strips a Multi-Arch
## ':qualifier' (make:any -> make), drops linux-image* (a kernel image, not build toolchain)
## and substvars.
normalize_set() {
   local token out=""
   for token in $1; do
      token="${token%%:*}"
      case "${token}" in
         linux-headers*)
            token="linux-headers"
            ;;
         linux-image*)
            continue
            ;;
      esac
      out="${out} ${token}"
   done
   # shellcheck disable=SC2086
   printf '%s\n' ${out} | sort --unique | tr '\n' ' ' | tr --squeeze-repeats ' '
}

## Echo the installer's normalized VirtualBox-host build toolchain set. The oracle-repo
## workaround installs the compiler toolchain on ONE 'install_pkg gcc ... udev' line;
## the kernel headers meta via the linux_headers variable. Return 1 on a shape change.
vbox_installer_toolchain_set() {
   local installer="$1" lines count args
   lines="$(grep -E '^[[:space:]]*install_pkg gcc( |$)' -- "${installer}" || true)"
   count="$(printf '%s\n' "${lines}" | grep --count . || true)"
   if [ "${count}" != "1" ]; then
      printf '%s\n' "installer: expected exactly 1 'install_pkg gcc ...' toolchain line, found ${count} (shape changed -- update the guard)" >&2
      return 1
   fi
   args="${lines##*install_pkg }"
   ## Verify the ACTUAL headers install call, not merely the linux_headers assignment -- a
   ## removed install_pkg that left the assignment behind would otherwise read as covered.
   # shellcheck disable=SC2016  # literal '${linux_image}'/'${linux_headers}' match the installer source text
   if grep --quiet --fixed-strings 'install_pkg "${linux_image}" "${linux_headers}"' -- "${installer}"; then
      args="${args} linux-headers-ARCH"
   else
      printf '%s\n' "installer: linux headers install line not found in expected form (shape changed -- update the guard)" >&2
      return 1
   fi
   normalize_set "${args}"
}

## Echo the virtualbox-host meta's normalized build toolchain set: its Depends minus the
## virtualbox-* host alternatives and substvars. Return 1 if the package is absent.
vbox_meta_toolchain_set() {
   local meta_control="$1" raw flat token keep=""
   raw="$(grep-dctrl --exact-match --field=Package virtualbox-host --show-field=Depends --no-field-names -- "${meta_control}" || true)"
   if [ -z "${raw}" ]; then
      printf '%s\n' "meta: virtualbox-host package or its Depends not found in ${meta_control}" >&2
      return 1
   fi
   flat="$(printf '%s' "${raw}" \
      | tr '\n' ' ' \
      | sed -e 's/,/ /g' -e 's/([^)]*)//g' -e 's/\[[^]]*\]//g' -e 's/|/ /g' -e 's/${[^}]*}//g')"
   for token in ${flat}; do
      case "${token}" in
         virtualbox*)
            ## Drop every VirtualBox host alternative: the versioned virtualbox-7.x/8.x AND a
            ## bare unversioned 'virtualbox' (Debian's package name) -- neither is toolchain.
            continue
            ;;
         *)
            keep="${keep} ${token}"
            ;;
      esac
   done
   normalize_set "${keep}"
}
