#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: no-strict -- sourced-only fragment; a top-level strict-mode block would leak
## set -o errexit/nounset into the consumer (every caller already sets it).
## style-ok: R-003 -- 3-space indent to match its uwt-tests siblings and the shared test libs.
## style-ok: allow-exec -- the whole point is to re-exec the test process inside a mount
## namespace (process replacement), so the body runs against the masked config dirs.

## Shared helper for the uwt-dispatch tests (bindp/nested/uwtwrapper_dispatch/
## uwtwrapper_sanity). uwtwrapper sources /etc/uwt.d/*.conf and
## /usr/local/etc/uwt.d/*.conf from HARDCODED paths -- deliberately NOT env-overridable,
## so a torification wrapper cannot be pointed at rogue config. An INSTALLED uwt ships
## default confs there (every real kicksecure system), which could flip the global
## toggles these tests assert -- so running against them is non-hermetic.
##
## Rather than FATAL wherever uwt is installed, re-exec the test inside a PRIVATE mount
## namespace with an empty tmpfs masking each uwt config dir, so uwtwrapper sources NO
## host conf. The isolation is the namespace; production keeps its fixed, non-env paths
## untouched. No host conf present -> already hermetic, run directly (no namespace, so a
## clean CI container with no uwt installed is unaffected). Host conf present but the
## kernel forbids an unprivileged user+mount namespace (hardened userns) -> SKIP(77):
## the test cannot be made hermetic there.
##
## uid note: --map-root-user grants the CAP_SYS_ADMIN the tmpfs mounts need; the in-ns
## uid 0 is immaterial because the 4 dispatch tests and uwtwrapper do NOT branch on uid.

## Source this and call `uwt_reexec_hermetic "$@"` once, right after strict-mode setup
## and BEFORE the host-conf guard loop. On the masked re-entry the guard loop sees empty
## dirs and passes; it remains a safety net if masking ever fails.
uwt_reexec_hermetic() {
   ## Masked re-entry (the bootstrap set the sentinel): run the body.
   if [ -n "${UWT_HERMETIC_NS:-}" ]; then
      return 0
   fi

   ## Already hermetic (no installed host conf) -> run directly; no namespace needed, so
   ## an environment without uwt installed is never forced onto the unshare path.
   local have_conf=0 _conf
   for _conf in /etc/uwt.d/*.conf /usr/local/etc/uwt.d/*.conf; do
      if [ -e "${_conf}" ]; then
         have_conf=1
         break
      fi
   done
   if [ "${have_conf}" -eq 0 ]; then
      return 0
   fi

   if [ -z "$(type -P unshare)" ]; then
      printf '%s\n' "SKIP: unshare absent; cannot mask the installed uwt config dirs hermetically." >&2
      ## style-ok: allow-skip: the hermetic re-exec needs unshare to mask the installed /etc/uwt.d; it is absent here
      exit 77
   fi

   ## Probe the exact capability (unprivileged userns + tmpfs mount) in a THROWAWAY
   ## namespace; a hardened kernel fails here -> SKIP, not a false FATAL. The probe's
   ## mount is namespace-private and torn down when the probe process exits.
   local probe
   probe="$(mktemp --directory)"
   # shellcheck disable=SC2016  ## literal child-script text; $1 expands in the unshare'd child
   if ! unshare --mount --map-root-user -- bash -c 'mount -t tmpfs none "$1"' bash "${probe}" >/dev/null 2>&1; then
      rmdir -- "${probe}" 2>/dev/null || true
      printf '%s\n' "SKIP: unprivileged user+mount namespace unavailable (hardened userns?); cannot mask the installed uwt config dirs hermetically." >&2
      ## style-ok: allow-skip: the hermetic re-exec needs an unprivileged mount namespace to mask the installed /etc/uwt.d; the kernel forbids unprivileged userns here
      exit 77
   fi
   rmdir -- "${probe}" 2>/dev/null || true

   ## Re-exec the whole test inside the namespace, each existing uwt config dir masked by
   ## an empty tmpfs. The bootstrap sets the sentinel so the re-entry skips this and runs
   ## the body against empty config. `exec bash "$@"` (not the raw path) so a non-exec
   ## invocation still works.
   export UWT_HERMETIC_NS=1
   # shellcheck disable=SC2016  ## literal child-script text; $0/$@/${_d} expand in the unshared child
   exec unshare --mount --map-root-user -- bash -c '
      for _d in /etc/uwt.d /usr/local/etc/uwt.d; do
         if [ -d "${_d}" ]; then
            mount -t tmpfs none "${_d}" || exit 99
         fi
      done
      exec bash -- "$@"
   ' bash "$0" "$@"
}
