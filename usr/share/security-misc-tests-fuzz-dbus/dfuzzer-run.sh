#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Run dfuzzer against fm-shim-backend's D-Bus surface.
##
## fm-shim-backend implements org.freedesktop.FileManager1 on the
## session bus. dfuzzer is the standard D-Bus service fuzzer
## (Debian-archive-shipped); given a bus name it iterates every
## method and signal on every interface the service exposes, sends
## type-correct adversarial payloads (overflow, mangled UTF-8,
## empty / max-length strings, weird container nesting), and
## flags any case where the service crashes, hangs, or returns
## an unexpected error.
##
## This is process-level fuzzing - we boot the actual binary
## under a transient D-Bus session bus rather than driving the
## function dispatcher in-process. Catches the integration
## surface (D-Bus marshaling glue, sd_notify, signal handlers,
## leaks across method calls) that an in-process libFuzzer
## harness on the parser alone would miss.
##
## Cwd contract: caller workflow runs this with the
## security-misc repo checkout as cwd. ci/codeql-prepare.sh
## must have run first to create the .c symlink the upstream
## compile script expects.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## CI guard.
if [ "${CI:-}" != "true" ] && [ "${ALLOW_LOCAL:-}" != "true" ]; then
  printf '%s\n' "${BASH_SOURCE[0]}: refusing to run outside CI (CI != 'true'). Set ALLOW_LOCAL=true to override." >&2
  exit 1
fi

dfuzzer_seconds="${DFUZZER_SECONDS:-60}"
## Gate the budget to a positive integer: an unvalidated value flows into the
## inner 'timeout <seconds>' below, where e.g. DFUZZER_SECONDS=--help would be
## read as a timeout option -> help printed, exit 0 = false clean pass.
if ! [[ "${dfuzzer_seconds}" =~ ^[1-9][0-9]*$ ]]; then
  printf '%s\n' "${BASH_SOURCE[0]}: DFUZZER_SECONDS must be a positive integer, got '${dfuzzer_seconds}'." >&2
  exit 1
fi

work="$(mktemp -d)"

dfuzzer_run_cleanup() {
  # shellcheck disable=SC2317  ## invoked via 'trap'
  safe-rm --recursive --force -- "${work}"
}

trap dfuzzer_run_cleanup EXIT

printf '%s\n' "::group::Build fm-shim-backend"
'./usr/libexec/security-misc/compile-fm-shim-backend#security-misc-shared' \
  usr/src/security-misc/fm-shim-backend.c \
  "${work}/fm-shim-backend"
chmod 0755 -- "${work}/fm-shim-backend"
ls -l -- "${work}/fm-shim-backend"
printf '%s\n' "::endgroup::"

## Inner script that runs INSIDE dbus-run-session's transient
## session bus. Manually starts fm-shim-backend in the background
## (auto-activation via XDG service files turned out to be
## flaky inside dbus-run-session) and fuzzes it.
##
## Written to a temp file rather than passed inline via 'bash -c'
## to avoid the multi-level shell quoting that was hiding bugs
## during initial debugging.
inner="${work}/dfuzzer-inner.sh"
cat > "${inner}" <<'INNER'
#!/bin/bash
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose

## Args (positional) from outer script:
##   $1 = backend binary path
##   $2 = dfuzzer seconds budget
backend_bin="$1"
seconds="$2"

printf '%s\n' "DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS}"

backend_log="$(dirname -- "${backend_bin}")/fm-shim-backend.log"

## Start fm-shim-backend in the background. Capture its stdout +
## stderr so we can surface them in the workflow log if dfuzzer
## fails to connect (without a tty the backend's output is
## block-buffered and would otherwise be lost on kill).
"${backend_bin}" >"${backend_log}" 2>&1 &
backend_pid=$!

dfuzzer_inner_cleanup() {
  kill "${backend_pid}" 2>/dev/null || true
}

trap dfuzzer_inner_cleanup EXIT

## Wait up to 5s for the backend to register the well-known name
## on the bus. dbus-run-session-internal name registration is
## usually < 100ms but allow a generous budget for slow runners.
for _i in {1..5}; do
  sleep 1
  if ! kill -0 "${backend_pid}" 2>/dev/null; then
    printf '%s\n' "::error::fm-shim-backend exited during startup"
    cat -- "${backend_log}" || true
    ## Guard the reap: under errexit a non-zero child status from wait would
    ## abort the inner script here (before 'exit 1'), and the outer timeout
    ## wrapper could then misread the startup failure as a clean budget timeout.
    wait "${backend_pid}" 2>/dev/null || true
    exit 1
  fi
  name_owner="$(dbus-send --session --print-reply --dest=org.freedesktop.DBus \
       /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
       string:org.freedesktop.FileManager1 2>/dev/null || true)"
  if grep -q 'boolean true' <<< "${name_owner}"; then
    printf '%s\n' "fm-shim-backend registered (after ${_i}s)"
    break
  fi
done

## Sanity-check: confirm the name is actually owned and dump the
## backend's startup output to the workflow log. If anything
## subsequent fails, this gives a maintainer enough to triage.
printf '%s\n' "::group::backend startup log"
cat -- "${backend_log}" 2>/dev/null || printf '%s\n' "(no log lines flushed yet)"
printf '%s\n' "::endgroup::"

printf '%s\n' "::group::busctl introspect (verifies Introspectable wiring)"
busctl --user --no-pager introspect \
  org.freedesktop.FileManager1 /org/freedesktop/FileManager1 || true
printf '%s\n' "::endgroup::"

## Run the actual fuzzer. Iteration-bounded by default (-I 50
## per method gives enough coverage on the small FileManager1
## surface; bumpable per consumer). Total wall-clock bounded
## by the outer timeout wrapper.
rc=0
## -n  bus name (required)
## -o  object path - dfuzzer defaults to '/' if omitted, which is
##     empty for fm-shim-backend (its methods are at
##     /org/freedesktop/FileManager1). Without -o the previous
##     runs exited in milliseconds because there was nothing to
##     fuzz at the default path.
## -s  --no-suppressions. Without this flag dfuzzer 2.6 treats
##     "no suppression file found at ./dfuzzer.conf,
##     ~/.dfuzzer.conf, or /etc/dfuzzer.conf" as a fatal error
##     and exits 1 before fuzzing anything. None of those paths
##     exist on a fresh GitHub runner. We don't need suppressions
##     anyway - we want every error reported.
## -I  iterations per method.
## -v  verbose per-method progress.
##
## Explicit /usr/local/bin/dfuzzer (where dfuzzer-build.sh installs the pinned
## build), never a bare 'dfuzzer' that PATH could resolve to a distro package or
## a stale/stub binary on a persistent runner.
##
## No 'timeout --preserve-status': with it, timeout exits 128+SIGTERM (143) on
## expiry, which the budget case below would misread as a dfuzzer crash. Plain
## timeout returns 124 on expiry and passes dfuzzer's own status through
## otherwise (0 clean, 2 crash-finding). The budget is a SAFETY cap: the small
## FileManager1 surface finishes well within it, so dfuzzer exits on its own and
## its real crash status is used -- a timeout means fuzzing was cut short, not a
## clean pass (keep the budget >> the natural runtime so a late crash is not
## killed before dfuzzer maps it to exit 2).
timeout -- "${seconds}" \
  /usr/local/bin/dfuzzer \
    -n org.freedesktop.FileManager1 \
    -o /org/freedesktop/FileManager1 \
    -s \
    -I 50 \
    -v || rc=$?

printf '%s\n' "::group::backend log after fuzz"
cat -- "${backend_log}" 2>/dev/null || true
printf '%s\n' "::endgroup::"

printf '%s\n' "dfuzzer raw exit code: ${rc}"
exit "${rc}"
INNER
chmod +x "${inner}"

printf '%s\n' "::group::dfuzzer (org.freedesktop.FileManager1, ${dfuzzer_seconds}s)"
rc=0
dbus-run-session -- "${inner}" "${work}/fm-shim-backend" "${dfuzzer_seconds}" || rc=$?
printf '%s\n' "::endgroup::"
printf '%s\n' "dfuzzer wrapper exit code: ${rc}"

case "${rc}" in
  0)
    printf '%s\n' "dfuzzer: completed cleanly; no crashes / exceptions detected."
    ;;
  124)
    ## timeout returns 124 when the wall-clock budget is reached. Fuzzing was cut
    ## short (not a clean completion): no crash was seen in the window, but a
    ## crash in the final seconds can be missed (dfuzzer sleeps before it maps a
    ## fault to exit 2). Warn loudly and pass -- budget-bounded fuzzing is
    ## best-effort coverage, and on the small surface this budget is rarely hit.
    printf '%s\n' "::warning::dfuzzer: ${dfuzzer_seconds}s budget reached; fuzzing INCOMPLETE (no crash seen in window; raise DFUZZER_SECONDS if this recurs)."
    rc=0
    ;;
  *)
    printf '%s\n' "::error::dfuzzer reported a finding (exit ${rc}). See log above for the failing method."
    ;;
esac

exit "${rc}"
