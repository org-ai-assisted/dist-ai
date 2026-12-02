#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the ci/ siblings.

## Install each privleap-shipping component CHECKOUT over the host, so a test's
## privleap-gated code path runs the CHECKOUT's code, not the stale INSTALLED copy.
##
## WHY: the systemcheck bwrap scenario (and any privleap consumer) ro-binds the
## checkout at /usr/libexec/<component> INSIDE its bwrap namespace, but a
## `leaprun <action>` call reaches privleapd -- a HOST daemon OUTSIDE that namespace
## -- which runs the action's fixed Command from the INSTALLED /usr copy. So the
## privleap-gated code under test is whatever the sandbox base image installed
## (stale), NOT the bound checkout. That bwrap suite is the component's SOLE
## validation surface (CI cannot run bubblewrap under the kernel's
## apparmor_restrict_unprivileged_userns LSM), so a stale install silently tests OLD
## code: e.g. an unbounded journal read in log-checker that times the leak-test out
## even though the checkout fixed it. Install the checkout over the host so the two
## agree.
##
## genmkfile install is the installer: it is .deb-faithful and perms-SAFE -- it
## rsyncs `usr`/`etc` into / WITHOUT --perms/--owner, so it never clobbers an existing
## system dir's perms the way `cp -a <src>/. /usr/` does (which resets /usr to the
## source's non-root 0770 and breaks all non-root exec). The action's Command path is
## stable and privleapd re-execs that file per call, so replacing the file suffices --
## no privleapd reload. A component that CHANGES an action DEFINITION (not just the
## invoked script) would additionally need a reload; out of scope until one does.
##
## Usage:
##   install-privleap-escape-components.sh <root>...
##     each <root> (a monorepo or a component dir) is scanned for components shipping
##     usr/lib/privleap/conf.d/*.conf or etc/privleap/conf.d/*.conf; each is installed
##     once. Best-effort per component: a failure WARNs and continues.
##   DESTDIR -- forwarded to genmkfile (default /); tests set it to a throwaway root.
##   GENMKFILE_BIN -- genmkfile to invoke (default: `genmkfile` on PATH).
##
## Must run as root for a real (DESTDIR=/) install.

set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

me="${0##*/}"

main() {
   if [ "$#" -lt 1 ]; then
      printf '%s\n' "${me}: ERROR: need at least one root to scan" >&2
      return 64
   fi

   local genmkfile_bin
   genmkfile_bin="${GENMKFILE_BIN:-genmkfile}"

   ## Collect component roots (dedup) shipping a privleap action config.
   local -a comps=()
   local root conf comp
   for root in "$@"; do
      [ -d "${root}" ] || continue
      while IFS= read -r conf; do
         case "${conf}" in
            */usr/lib/privleap/conf.d/*)
               comp="${conf%/usr/lib/privleap/conf.d/*}"
               ;;
            */etc/privleap/conf.d/*)
               comp="${conf%/etc/privleap/conf.d/*}"
               ;;
            *)
               continue
               ;;
         esac
         ## A component root is genmkfile-installable only with a debian/ dir.
         [ -d "${comp}/debian" ] || continue
         comps+=( "${comp}" )
      done < <( find "${root}" \
         \( -path '*/usr/lib/privleap/conf.d/*.conf' -o -path '*/etc/privleap/conf.d/*.conf' \) \
         -type f -print )
   done

   if [ "${#comps[@]}" -eq 0 ]; then
      printf '%s\n' "${me}: no privleap-shipping component checkouts found; nothing to install" >&2
      return 0
   fi

   ## Dedup (a component may ship several action configs).
   local -a uniq=()
   mapfile -t uniq < <( printf '%s\n' "${comps[@]}" | sort -u )

   local rc=0 c
   for c in "${uniq[@]}"; do
      printf '%s\n' "${me}: installing privleap-escape component over host: ${c}" >&2
      if ! ( cd "${c}" && "${genmkfile_bin}" install ); then
         printf '%s\n' "${me}: WARN: genmkfile install failed for ${c}; its privleap-gated suite may test stale installed code" >&2
         rc=1
      fi
   done
   return "${rc}"
}

main "$@"
