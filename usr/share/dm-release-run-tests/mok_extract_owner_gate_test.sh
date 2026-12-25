#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-release-run-tests siblings

## Pins vbox-mok-extract's disk OWNERSHIP gate to the caller-side EXIT CODE ('test -O'), never a
## captured stdout. The gate decides whether a privleap caller may have a disk extracted AS ROOT, so
## forging its result is a vertical privilege gain (read a root-owned image as root).
##
## Canary (RED on the pre-fix code): the gate was
##   disk_owner_uid="$(run_as_caller_capped stat --format='%u' -- "${disk_real}")"
##   [ "${disk_owner_uid}" = "${PRIVLEAP_CALLER_UID}" ] || die ...
## A same-UID peer can reopen the setpriv stat child's fd 1 (/proc/<pid>/fd/1 -- a
## PTRACE_MODE_READ_FSCREDS access yama does NOT gate at ANY ptrace_scope) and inject the caller's own
## uid, so a root-owned disk passes the check. The fix takes ownership from 'test -O' (owned by the
## child's euid == caller) via its EXIT CODE, which a peer cannot forge.
##
## This drives the REAL main() (sourced) with caller_prefix pointed at a stub that models the attack:
## every caller-side probe behaves as for a valid request EXCEPT 'test -O' reports NOT-owned (the real
## state of a root-owned disk) while a 'stat --format=%u' would still report the caller uid (the
## injection). The fixed main() MUST refuse with "not owned by the caller"; the pre-fix main() trusts
## the stat capture, passes the gate, and never emits that refusal. Unprivileged, no root, no privleap.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject=""
for candidate in "${VBOX_MOK_EXTRACT_BIN:-}" \
   "${test_dir}/../../libexec/image-test/vbox-mok-extract" \
   "/usr/libexec/image-test/vbox-mok-extract"; do
   [ -n "${candidate}" ] || continue
   if [ -x "${candidate}" ]; then
      subject="$(readlink --canonicalize -- "${candidate}")"
      break
   fi
done
[ -n "${subject}" ] || { printf '%s\n' "FATAL: vbox-mok-extract not found" >&2; exit 1; }

work="$(mktemp --directory --tmpdir mok-extract-owner-test.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
owner_cleanup() { safe-rm --recursive --force -- "${work}"; }
trap owner_cleanup EXIT

failures=0
passes=0
check() {
   if [ "$2" = 'true' ]; then
      printf '%s\n' "ok: $1"
      passes=$((passes + 1))
   else
      printf '%s\n' "FAIL: $1" >&2
      failures=$((failures + 1))
   fi
}

## Caller-side probe stub: stands in for the setpriv-to-caller children. A valid request in every
## respect EXCEPT the ownership answer -- 'test -O' reports NOT-owned (a root-owned disk), while a
## 'stat --format=%u' still reports the caller uid (the pre-fix injection). The disk/format/passphrase
## paths are fully virtual (every op on them is intercepted here), so nothing touches the real fs.
stub="${work}/caller-probe-stub"
cat > "${stub}" <<'STUB'
#!/bin/bash
case "$1" in
   test)
      ## test <flag> <path>
      case "$2" in
         -L) exit 1 ;;                       ## not a symlink
         -O) exit 1 ;;                       ## NOT owned by the caller (root-owned disk)
         -f)
            case "$3" in
               */format) exit 1 ;;           ## 'format' absent -> wrapper defaults to vdi
               *) exit 0 ;;                   ## disk / passphrase / disk_real exist
            esac
            ;;
         *) exit 0 ;;
      esac
      ;;
   realpath) printf '%s\n' '/attack/root-owned.vdi' ;;  ## realpath -- <disk>
   stat)     printf '%s\n' "${PRIVLEAP_CALLER_UID}" ;;  ## PRE-FIX injection: forge the caller uid
   head)
      ## read_req_caller_side: head --bytes=N -- <file>; file is the last argument
      file="${!#}"
      case "${file}" in
         */disk)       printf '%s\n' '/attack/root-owned.vdi' ;;
         */passphrase) printf '%s\n' 'dummy-passphrase' ;;
         *) : ;;
      esac
      ;;
   *) exit 0 ;;
esac
STUB
chmod +x -- "${stub}"

## Drive the REAL main() in a child bash: source define-only, point caller_prefix at the stub, set a
## valid (own) caller uid so getent succeeds, stub the extractor to a no-op so the PRE-FIX path (which
## wrongly passes the gate) runs to a clean exit with no refusal -- isolating "did the gate refuse".
gate_err="${work}/gate.err"
gate_rc=0
# shellcheck disable=SC2016  ## $1 subject, $2 stub, $3 uid expand in the CHILD bash
VBOX_MOK_PROBE_TIMEOUT=5 timeout --kill-after=5 40 "${BASH:-bash}" -c '
   source -- "$1"
   caller_prefix=("$2")
   export PRIVLEAP_CALLER_UID="$3"
   VBOX_DISK_EXTRACT=/bin/true
   main' owner-gate-canary "${subject}" "${stub}" "$(id -u)" >/dev/null 2>"${gate_err}" || gate_rc=$?

check "ownership gate refuses a not-owned disk via test -O despite a caller-uid stat injection (rc ${gate_rc})" \
   "$([ "${gate_rc}" -ne 0 ] && grep --quiet -- 'not owned by the caller' "${gate_err}" && printf '%s' true || printf '%s' false)"

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "FAIL: mok_extract_owner_gate_test had ${failures} failing check(s)." >&2
   exit 1
fi
printf '%s\n' "PASS: mok_extract_owner_gate_test (${passes} checks ok)."
exit 0
