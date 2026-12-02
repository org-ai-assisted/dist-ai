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

   ## Resolve genmkfile + DESTDIR to ABSOLUTE up front: each install cd's INTO the
   ## component root, so a relative GENMKFILE_BIN (one with a '/') or a relative DESTDIR
   ## would resolve inside that dir (wrong binary / wrong target). A bare name stays a
   ## PATH lookup. DESTDIR default '/' is already absolute; -m tolerates a not-yet-made
   ## target (genmkfile mkdirs it).
   local genmkfile_bin destdir_abs
   genmkfile_bin="${GENMKFILE_BIN:-genmkfile}"
   case "${genmkfile_bin}" in
      */*)
         genmkfile_bin="$( realpath -- "${genmkfile_bin}" )"
         ;;
   esac
   destdir_abs="$( realpath -m -- "${DESTDIR:-/}" )"

   ## Collect component roots (dedup) shipping a privleap action config. realpath each
   ## scan root: it FOLLOWS a symlinked root (plain `find <link>` would not descend),
   ## yields an ABSOLUTE path (so a root whose name starts with '-' cannot be parsed as
   ## a find predicate), and canonicalizes for the dedup below.
   local -a comps=()
   local root root_abs conf comp
   for root in "$@"; do
      [ -e "${root}" ] || continue
      root_abs="$( realpath -- "${root}" )"
      [ -d "${root_abs}" ] || continue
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
         ## Never an empty comp (a root-level conf path) -- `cd ""` would stay put and
         ## install the caller's cwd. A component is genmkfile-installable only with a
         ## debian/ dir.
         [ -n "${comp}" ] || continue
         [ -d "${comp}/debian" ] || continue
         comps+=( "${comp}" )
      done < <( find "${root_abs}" \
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
      ## `cd --` so a component dir named '-...' is a path, not an option; CDPATH
      ## cleared so a relative ${c} is never resolved via it. genmkfile_bin + destdir
      ## are already absolute (above), so they survive the cd.
      if ! ( CDPATH='' cd -- "${c}" && DESTDIR="${destdir_abs}" "${genmkfile_bin}" install ); then
         printf '%s\n' "${me}: WARN: genmkfile install failed for ${c}; its privleap-gated suite may test stale installed code" >&2
         rc=1
      fi
   done
   return "${rc}"
}

main "$@"
