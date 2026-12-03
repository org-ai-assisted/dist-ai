#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: normal-user-with-sudo.sh's enforce_dir_mode must STRIP setuid/setgid when it sets a
## lock-dir mode. GNU chmod PRESERVES a directory's setuid/setgid bits even under a numeric mode
## with an explicit leading zero (`chmod 0711` on a 2711 dir leaves 2711), so a numeric chmod alone
## would let an inherited (setgid parent) or pre-planted 06000 survive on /run/flocker. Source the
## REAL CI script (its source-guard stops before the root-only adduser setup) and drive the real
## enforce_dir_mode on scratch dirs -- no root needed (chmod on our own dir, no chown). The CANARY
## runs the bare `chmod 0711` idiom and pins that it does NOT clear setgid, so the main assertion
## cannot silently go insensitive. Assertion 4 pins the script's source-guard: executing it on stdin
## under `set -o nounset` must not abort on an unset BASH_SOURCE.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
## usr/share/dist-ai-registry-tests -> repo root is three levels up (installed: '/').
repo="${DIST_AI_REPO:-${test_dir}/../../..}"
subject="${repo}/ci/dist-installer-cli-build/normal-user-with-sudo.sh"
[ -r "${subject}" ] || { printf '%s\n' "FATAL: subject not found: ${subject}" >&2; exit 1; }

failures=0
pass() { printf '%s\n' "PASS: $*"; }
fail() { printf '%s\n' "FAIL: $*" >&2; failures=$(( failures + 1 )); }

work="$(mktemp --directory)"
cleanup() { safe-rm --recursive --force -- "${work}" 2>/dev/null || true; }
trap cleanup EXIT

# shellcheck source=../../../ci/dist-installer-cli-build/normal-user-with-sudo.sh
source "${subject}"

if ! declare -F enforce_dir_mode >/dev/null; then
  printf '%s\n' "FATAL: sourcing the subject did not define enforce_dir_mode" >&2
  exit 1
fi

## 1. The 0711 parent: a pre-existing setgid (2711) dir must come out 711 with NO special bit.
d="${work}/parent"
mkdir --mode=2711 -- "${d}"
enforce_dir_mode "${d}" 0711
got="$(stat -c '%a' -- "${d}")"
if [ "${got}" = "711" ]; then
  pass "enforce_dir_mode 0711 strips setgid from a 2711 dir (got ${got})"
else
  fail "enforce_dir_mode 0711 left special bits on a 2711 dir (got ${got}, want 711)"
fi

## 2. The 0700 per-uid leaf: a pre-existing setuid+setgid (6700) dir must come out 700.
d="${work}/peruid"
mkdir --mode=6700 -- "${d}"
enforce_dir_mode "${d}" 0700
got="$(stat -c '%a' -- "${d}")"
if [ "${got}" = "700" ]; then
  pass "enforce_dir_mode 0700 strips setuid+setgid from a 6700 dir (got ${got})"
else
  fail "enforce_dir_mode 0700 left special bits on a 6700 dir (got ${got}, want 700)"
fi

## 3. CANARY: the bare `chmod 0711` idiom (what enforce_dir_mode replaces) does NOT clear setgid on
## a directory -- proves the bug is real and that assertion 1 detects it. If enforce_dir_mode ever
## regressed to a numeric-only chmod, assertion 1 would see this same 2711 and fail.
d="${work}/canary"
mkdir --mode=2711 -- "${d}"
## style-ok: R-173 -- the bare 'chmod 0711' here IS the idiom under test; the mkdir seeds setgid on
## purpose so we can prove a numeric chmod does NOT strip it (not a redundant initial mode-set).
chmod 0711 -- "${d}"
got="$(stat -c '%a' -- "${d}")"
if [ "${got}" = "2711" ]; then
  pass "canary: a bare 'chmod 0711' leaves setgid on a dir (got ${got}) -- the strip is load-bearing"
else
  fail "canary: 'chmod 0711' already cleared setgid (got ${got}); the test cannot prove the fix"
fi

## 4. The source-guard must not abort when the script is EXECUTED via stdin (`bash < script.sh`):
## BASH_SOURCE is unset there, so a `${BASH_SOURCE[0]}` guard dies under `set -o nounset` before any
## setup runs. Drive the REAL script on stdin with a non-existent PATH so no CI command resolves and
## nothing is created. `env -i` scrubs the environment first: a stray BASH_ENV, or an exported
## BASH_FUNC_adduser, would otherwise let `adduser` actually run (mutating the host if the suite runs
## as root). Assert only the ABSENCE of the unbound-variable abort -- the distro-INDEPENDENT signal:
## what the script does after the guard (adduser-not-found on Debian/Fedora, or the unsupported-distro
## `exit 1`) varies by host, so requiring `adduser` in stderr would false-FAIL on e.g. Arch/Alpine.
## CANARY: the old `[ "${BASH_SOURCE[0]}" = "${0}" ]` guard aborts here with 'unbound variable'.
guard_err="${work}/guard_stderr"
env -i PATH=/nonexistent/dist-ai-stub LC_ALL=C /bin/bash < "${subject}" >/dev/null 2>"${guard_err}" || true
if ! grep --quiet 'unbound variable' -- "${guard_err}"; then
  pass "source-guard lets stdin-fed execution past it under nounset (no BASH_SOURCE abort)"
else
  fail "source-guard aborted stdin-fed execution: $(tr '\n' ' ' < "${guard_err}")"
fi

if [ "${failures}" -ne 0 ]; then
  printf '%s\n' "FAILED: ${failures} assertion(s)." >&2
  exit 1
fi
printf '%s\n' "OK: enforce_dir_mode strips setuid/setgid from lock dirs; source-guard is stdin-safe."
