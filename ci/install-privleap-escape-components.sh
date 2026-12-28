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
## genmkfile install is the installer: it rsyncs `usr`/`etc` into / WITHOUT
## --perms/--owner, so it never clobbers an EXISTING system dir's perms the way
## `cp -a <src>/. /usr/` does (which resets /usr to the source's non-root 0770 and
## breaks all non-root exec). But rsync-without-perms gives a NEW dest dir the SOURCE
## checkout's mode, and a dev umask (0077/0027) ships usr/libexec/<c> etc. go-less
## (0700/0750) -- so unlike a .deb (dh_fixperms -> 0755) the install lands them
## non-traversable; fixperms_installed_dirs restores .deb-faithful world-traverse after
## each install (see its comment).
##
## genmkfile install runs no maintainer script, so on DESTDIR=/ this also does the two
## things privleapd needs from them: create the [persistent-users] accounts (privleapd
## refuses to start while one is missing) and restart privleapd on the installed code
## and config. A privleapd that does not come up is a failure.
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

## Files a component may ship under etc/ that must NEVER be rsynced over this live host:
## /etc/machine-id (and the legacy dbus alias). The default DESTDIR is '/', so without this a
## component shipping a static anti-fingerprinting machine-id (dist-base-files) would overwrite
## the Qubes platform-assigned id (systemd.machine_id=) mid-boot -- stranding journald's current
## logs under the old machine-id dir (journalctl then reads an empty journal). genmkfile honors
## make_install_exclude_list as rsync --exclude patterns AND skips them in its mode-fix loop, so
## the host's machine-id is neither copied nor chmod'd. Anchored paths -> exact files only.
machine_id_install_exclude_list='/etc/machine-id /var/lib/dbus/machine-id'

## genmkfile install rsyncs usr/etc into DESTDIR WITHOUT --perms, so a NEW dest
## directory inherits the SOURCE checkout's dir mode. A dev checkout's umask
## (0077/0027) leaves usr/libexec/<c>, usr/lib/python3/dist-packages/<pkg> etc.
## go-less (0700/0750), so -- unlike a .deb, whose dh_fixperms normalizes dirs to
## 0755 -- the install lands them non-traversable and a NON-ROOT suite cannot reach
## the component's sourced helpers / python packages (the tb-updater e2e saw every
## scenario die on an unreadable /usr/libexec/tb-updater and an unimportable
## kernel_cmdline).
##
## dh_fixperms-equivalent fixup, with dh_fixperms' SCOPE: it normalizes only the
## package's OWN freshly-staged dirs, never a pre-existing dest dir. So widen only
## the dirs THIS install CREATED -- snapshot the dest dirs that already exist BEFORE
## the install, then skip them in the fixup. A pre-existing restricted dir under a
## real DESTDIR=/ (e.g. a deliberately 0700 dir the component's path overlaps) thus
## keeps its mode; only the NEW dirs THIS install created are normalized -- set to EXACTLY
## 0755 (the dh_fixperms target), which opens world-traverse AND clears any group/other WRITE
## bit. A plain additive `go+rx` would not: a permissive install umask (umask 000 -> a new
## rsync dir lands 0777) would leave a world-WRITABLE dir holding a root-run privleap Command,
## an LPE (any user could swap the binary privleapd runs as root). The chmod is 5-digit
## `00755`, NOT 4-digit `0755`: GNU chmod PRESERVES a directory's setuid/setgid bits for a
## 4-digit octal, so a 2xxx source dir (or a new dir created under a setgid dest parent)
## would land 2755 -- a setgid dir privleapd's root Command writes into would stamp its gid
## onto attacker-controlled files. The leading 0 of `00755` sets the special-bits digit to 0,
## clearing setuid/setgid/sticky. The find maps source dir -> dest, so only the component's
## own dirs are ever touched.
## Record (into pre_existing_dest_dirs) the dest dirs the component ships that ALREADY
## exist, for the fixup to skip. A module-global associative array carries the set
## across the install with NO serialization: `find -print0` feeds EXACT keys on BOTH
## sides, so a dir path containing any byte (a newline included) stays an exact key and
## a pre-existing restricted dir is never widened by a split-path near-miss. (A string
## return cannot carry NUL, so the set could not pass as a function argument NUL-safe.)
declare -A pre_existing_dest_dirs=()

snapshot_existing_dest_dirs() {
   local comp="$1" destdir="$2" sub srcdir dest
   pre_existing_dest_dirs=()
   for sub in usr etc; do
      [ -d "${comp}/${sub}" ] || continue
      while IFS= read -r -d '' srcdir; do
         dest="${destdir%/}/${srcdir#"${comp}/"}"
         if [ -d "${dest}" ]; then
            pre_existing_dest_dirs["${dest}"]=1
         fi
      done < <( find "${comp}/${sub}" -type d -print0 )
   done
}

fixperms_installed_dirs() {
   local comp="$1" destdir="$2" sub srcdir dest
   for sub in usr etc; do
      [ -d "${comp}/${sub}" ] || continue
      while IFS= read -r -d '' srcdir; do
         dest="${destdir%/}/${srcdir#"${comp}/"}"
         [ -d "${dest}" ] || continue
         if [ -n "${pre_existing_dest_dirs["${dest}"]:-}" ]; then
            continue
         fi
         chmod 00755 -- "${dest}" || true
      done < <( find "${comp}/${sub}" -type d -print0 )
   done
}

## Print the User= values of a config's [persistent-users] section. A plain line match,
## not a parser: privleapd --check-config afterwards is the authority.
persistent_users() {
   awk '
      { gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
      /^\[/ { in_section = ($0 == "[persistent-users]"); next }
      in_section && sub(/^User=/, "") { print }
   ' "$1"
}

create_persistent_users() {
   local comp="$1" conf account accounts rc=0
   for conf in "${comp}"/usr/lib/privleap/conf.d/*.conf "${comp}"/etc/privleap/conf.d/*.conf; do
      [ -f "${conf}" ] || continue
      accounts="$( persistent_users "${conf}" )"
      while IFS= read -r account; do
         [ -n "${account}" ] || continue
         if getent passwd -- "${account}" >/dev/null; then
            continue
         fi
         printf '%s\n' "${me}: creating system account '${account}' required by '${conf}'" >&2
         if ! adduser --quiet --system --group --no-create-home --home /nonexistent -- "${account}"; then
            printf '%s\n' "${me}: WARN: could not create system account '${account}'" >&2
            rc=1
         fi
      done <<< "${accounts}"
   done
   return "${rc}"
}

restart_privleapd() {
   local runtime_dir uid
   if ! privleapd --check-config >&2; then
      printf '%s\n' "${me}: ERROR: privleapd rejects the installed config; no privleap action can work" >&2
      return 1
   fi
   ## Explicit check, because the caller's `||` turns errexit off in here.
   if ! systemctl daemon-reload; then
      printf '%s\n' "${me}: ERROR: systemd did not reload the installed units" >&2
      return 1
   fi
   ## Repeated failed starts hit the unit's start limit, which also refuses a manual restart.
   ## A unit that is not loaded has no such state, and reset-failed fails on it.
   systemctl reset-failed privleapd.service || true
   if ! systemctl restart privleapd.service; then
      printf '%s\n' "${me}: ERROR: privleapd did not start; no privleap action can work" >&2
      return 1
   fi
   ## leapctl@ Requires= privleapd, so it never started for a user who logged in while
   ## privleapd was down. An account without privleap access has no socket to create.
   for runtime_dir in /run/user/*; do
      [ -d "${runtime_dir}" ] || continue
      uid="${runtime_dir##*/}"
      systemctl start "leapctl@${uid}.service" \
         || printf '%s\n' "${me}: no privleap socket for uid '${uid}'" >&2
   done
}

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
   ## scan_rc separates a VALID empty scan (exit 0) from a scan that could not be
   ## trusted -- an invalid root (caller typo: silently skipping it would leave stale
   ## components installed) or a find that errored on a subtree (components possibly
   ## MISSED). A process substitution would swallow find's exit status, so discover
   ## into a temp file and check it.
   local -a comps=()
   local root root_abs conf comp find_out find_rc
   local scan_rc=0
   for root in "$@"; do
      if [ ! -e "${root}" ]; then
         printf '%s\n' "${me}: WARN: scan root does not exist: '${root}'" >&2
         scan_rc=1
         continue
      fi
      root_abs="$( realpath -- "${root}" )"
      [ -d "${root_abs}" ] || continue
      ## Command substitution (not a process substitution) so find's exit status is
      ## visible: a process sub would swallow it, reporting a clean empty scan when a
      ## subtree was unreadable and components were missed.
      find_rc=0
      find_out="$( find "${root_abs}" \
         \( -path '*/usr/lib/privleap/conf.d/*.conf' -o -path '*/etc/privleap/conf.d/*.conf' \) \
         -type f -print )" || find_rc="$?"
      if [ "${find_rc}" -ne 0 ]; then
         printf '%s\n' "${me}: WARN: scan of '${root_abs}' errored; a component may be missed" >&2
         scan_rc=1
      fi
      while IFS= read -r conf; do
         [ -n "${conf}" ] || continue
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
      done <<< "${find_out}"
   done

   if [ "${#comps[@]}" -eq 0 ]; then
      printf '%s\n' "${me}: no privleap-shipping component checkouts found; nothing to install" >&2
      return "${scan_rc}"
   fi

   ## Dedup (a component may ship several action configs).
   local -a uniq=()
   mapfile -t uniq < <( printf '%s\n' "${comps[@]}" | sort -u )

   local rc="${scan_rc}" c
   for c in "${uniq[@]}"; do
      if [ "${destdir_abs}" = '/' ]; then
         create_persistent_users "${c}" || rc=1
      fi
      printf '%s\n' "${me}: installing privleap-escape component over host: ${c}" >&2
      ## Snapshot the dest dirs that EXIST before this install, so the fixup widens
      ## only the dirs genmkfile creates (dh_fixperms scope), never a pre-existing one.
      snapshot_existing_dest_dirs "${c}" "${destdir_abs}"
      ## `cd --` so a component dir named '-...' is a path, not an option; CDPATH
      ## cleared so a relative ${c} is never resolved via it. genmkfile_bin + destdir
      ## are already absolute (above), so they survive the cd.
      if ! ( CDPATH='' cd -- "${c}" \
             && DESTDIR="${destdir_abs}" \
                make_install_exclude_list="${machine_id_install_exclude_list}" \
                "${genmkfile_bin}" install ); then
         printf '%s\n' "${me}: WARN: genmkfile install failed for ${c}; its privleap-gated suite may test stale installed code" >&2
         rc=1
      fi
      fixperms_installed_dirs "${c}" "${destdir_abs}"
   done
   if [ "${destdir_abs}" = '/' ]; then
      restart_privleapd || rc=1
   fi
   return "${rc}"
}

main "$@"
