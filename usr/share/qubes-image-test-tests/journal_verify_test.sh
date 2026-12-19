#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the offline-journal verifier qubes-journal-verify.bsh, sourced define-only. A JOURNALCTL
## stub dispatches on the query so each assertion sees a controlled fixture:
##   -u remount-secure.service -> ${QJ_REMOUNT};  -p err -> ${QJ_ERR};  else (-o cat) -> ${QJ_ALL}.
## A GUESTFISH stub fabricates the copied-out system.journal so the copyout + verify orchestration
## run without a real qcow2. Covers: the benign-noise filter, remount-secure success/failure,
## pam_namespace grant/deny, multi-user reached, the surfaced (non-fatal) remount warning, and the
## full verify verdict.

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
lib="${here}/../../libexec/image-test/qubes-journal-verify.bsh"
[ -r "${lib}" ] || { printf '%s\n' "FAIL: qubes-journal-verify.bsh not found at ${lib}" >&2; exit 1; }
# shellcheck source=../../libexec/image-test/qubes-journal-verify.bsh
source "${lib}"

pass=0
fail=0
assert() {
   local label="$1"
   shift
   if "$@"; then
      pass=$(( pass + 1 ))
      printf '%s\n' "PASS: ${label}"
   else
      fail=$(( fail + 1 ))
      printf '%s\n' "FAIL: ${label}"
   fi
}

work="$(mktemp --directory --tmpdir qit-journal.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

stub_dir="${work}/bin"
install -d -- "${stub_dir}"
export QJ_ALL="${work}/all.txt"
export QJ_ERR="${work}/err.txt"
export QJ_REMOUNT="${work}/remount.txt"
export QJ_ARGS="${work}/journalctl.args"   ## every journalctl invocation's args, for the -D check
true > "${QJ_ALL}"; true > "${QJ_ERR}"; true > "${QJ_REMOUNT}"; true > "${QJ_ARGS}"

## journalctl stub: dispatch on the query to the matching fixture (see header); record args so a
## test can assert the verifier reads the whole journal DIR (-D) rather than one --file.
cat > "${stub_dir}/journalctl" <<'EOF'
#!/bin/bash
args="$*"
printf '%s\n' "${args}" >> "${QJ_ARGS}" 2>/dev/null || true
case "${args}" in
  *remount-secure.service*) cat -- "${QJ_REMOUNT}" 2>/dev/null ;;
  *"-p err"*) cat -- "${QJ_ERR}" 2>/dev/null ;;
  *) cat -- "${QJ_ALL}" 2>/dev/null ;;
esac
exit 0
EOF
## guestfish stub: create the copied-out journal tree so copyout + find resolve a system.journal.
cat > "${stub_dir}/guestfish" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >> "${work}/guestfish.args"   ## record argv so a test can assert the format pin
out=""
for a in "\$@"; do out="\${a}"; done   ## last arg is the copy-out destination dir
mkdir -p -- "\${out}/journal"
true > "\${out}/journal/system.journal"
exit 0
EOF
chmod +x "${stub_dir}"/*
export PATH="${stub_dir}:${PATH}"
export JOURNALCTL="${stub_dir}/journalctl"
export GUESTFISH="${stub_dir}/guestfish"

J="${work}/fake.journal"   ## path is irrelevant: the stub ignores the journal dir and uses the fixtures.
true > "${J}"

## --- qubes_journal_failed_units: benign standalone noise filtered, real failure kept ---
## The tor@default line uses the REAL hard-format signature: it matches HARD_FAIL_ERE, so a soft
## benign token cannot clear it -- only the scoped no-network PRE-FILTER drops it (canary: the old
## code, with tor in the soft benign set + hard-first ordering, KEEPS it and false-fails the boot).
printf '%s\n' \
   'disabled-something-by-security-misc ... retcode 1' \
   "tor@default.service: Failed with result 'exit-code'." \
   'foobar.service failed with result exit-code' > "${QJ_ERR}"
failed="$(qubes_journal_failed_units "${J}")"
assert "failed_units: keeps a REAL failure" grep --quiet --fixed-strings -- 'foobar.service failed' <<< "${failed}"
assert "failed_units: drops the security-misc blacklist noise" \
   test -z "$(grep --fixed-strings -- 'security-misc' <<< "${failed}" || true)"
assert "failed_units: drops tor@default no-network failure even in HARD format (pre-filter, not soft)" \
   test -z "$(grep --fixed-strings -- 'tor@default' <<< "${failed}" || true)"
printf '%s\n' 'disabled-x-by-security-misc ... retcode 1' > "${QJ_ERR}"
assert "failed_units: all-benign -> empty (clean)" test -z "$(qubes_journal_failed_units "${J}")"

## REGRESSION: a REAL failure that merely CONTAINS a benign token must NOT be filtered (an
## unanchored benign ERE would drop 'security-misc.service: Failed' and 'I/O error on dev xvda',
## PASSing a broken boot -- the one thing this verifier exists to catch).
printf '%s\n' \
   'security-misc.service: Failed with result exit-code.' \
   'kernel: I/O error on dev xvda, logical block 0' \
   'disabled-x-by-security-misc ... retcode 1' > "${QJ_ERR}"
failed="$(qubes_journal_failed_units "${J}")"
assert "failed_units: KEEPS a security-misc.service failure (benign token must not mask it)" \
   grep --quiet --fixed-strings -- 'security-misc.service: Failed' <<< "${failed}"
assert "failed_units: KEEPS a kernel I/O error on xvd (benign 'xvd' token must not mask it)" \
   grep --quiet --fixed-strings -- 'I/O error on dev xvda' <<< "${failed}"
assert "failed_units: still drops the pure security-misc blacklist noise line" \
   test -z "$(grep --fixed-strings -- 'disabled-x-by-security-misc' <<< "${failed}" || true)"

## REGRESSION: the Qubes bind-dir /var mounts (var-cache/log/tmp) are never mounted in a standalone
## KVM boot, so systemd's shutdown unmount of them fails with umount 'not mounted' (exit 32) -- a
## PHANTOM unmount of a never-mounted fs, not a template defect (the boot ran on the single root).
## It must be DROPPED (the whole cluster matches HARD_FAIL_ERE via status=32, so the OLD verifier
## red-failed this exact real-hardware journal). A REAL mount failure of the SAME unit (status != 32
## / 'Failed to mount') must still be KEPT -- the filter is scoped, not a blanket mount waiver.
printf '%s\n' \
   'Unmounting var-cache.mount - /var/cache...' \
   'umount: /var/cache: not mounted.' \
   'var-cache.mount: Mount process exited, code=exited, status=32/n/a' \
   'Failed unmounting var-cache.mount - /var/cache.' \
   'umount: /var/log: not mounted.' \
   'var-log.mount: Mount process exited, code=exited, status=32/n/a' \
   'Failed unmounting var-log.mount - /var/log.' \
   'umount: /var/tmp: not mounted.' \
   'var-tmp.mount: Mount process exited, code=exited, status=32/n/a' \
   'Failed unmounting var-tmp.mount - /var/tmp.' > "${QJ_ERR}"
assert "failed_units: drops the phantom Qubes bind-dir /var unmount-at-shutdown noise -> clean" \
   test -z "$(qubes_journal_failed_units "${J}")"

printf '%s\n' \
   'var-log.mount: Mount process exited, code=exited, status=1/FAILURE' \
   'Failed to mount var-log.mount - /var/log.' > "${QJ_ERR}"
failed="$(qubes_journal_failed_units "${J}")"
assert "failed_units: KEEPS a REAL var-log mount failure (status 1, not the phantom status-32 unmount)" \
   grep --quiet --fixed-strings -- 'status=1/FAILURE' <<< "${failed}"

## --- qubes_journal_copyout: points guestfish at the provisioned appliance ---
## REGRESSION: without LIBGUESTFS_PATH guestfish cannot build its sandbox on the hardened host and
## copy-out fails -- the guest boots + OCR passes but the journal never gets read (seen on OVH).
appliance="${work}/appliance"
install -d -- "${appliance}"
unset LIBGUESTFS_PATH
QUBES_JOURNAL_GUESTFS_APPLIANCE="${appliance}" qubes_journal_copyout "${work}/x.qcow2" "${work}/jrnl-app" >/dev/null 2>&1 || true
assert "copyout: exports LIBGUESTFS_PATH to the appliance when unset + the dir exists" \
   test "${LIBGUESTFS_PATH:-}" = "${appliance}"
unset LIBGUESTFS_PATH
QUBES_JOURNAL_GUESTFS_APPLIANCE="${work}/no-such-appliance" qubes_journal_copyout "${work}/x.qcow2" "${work}/jrnl-noapp" >/dev/null 2>&1 || true
assert "copyout: leaves LIBGUESTFS_PATH unset when the appliance dir is absent" \
   test -z "${LIBGUESTFS_PATH:-}"
## SECURITY (codex): guestfish must PIN --format=qcow2. Without it, auto-detect honors a backing/data
## -file header in a tampered image and this root-side read follows it to arbitrary HOST files.
assert "copyout: pins --format=qcow2 (no format auto-detect on an untrusted image)" \
   grep --quiet --fixed-strings -- '--format=qcow2' "${work}/guestfish.args"

## --- qubes_journal_remount_secure_ok ---
printf '%s\n' 'systemd[1]: Finished remount-secure.service - Remount with secure options.' > "${QJ_REMOUNT}"
assert "remount_secure_ok: Finished + no failure -> ok" qubes_journal_remount_secure_ok "${J}"
printf '%s\n' \
   'systemd[1]: Starting remount-secure.service ...' \
   'systemd[1]: remount-secure.service: Main process exited, code=exited, status=1/FAILURE' \
   'systemd[1]: remount-secure.service: Failed with result exit-code.' > "${QJ_REMOUNT}"
rs_rc=0; qubes_journal_remount_secure_ok "${J}" || rs_rc=$?
assert "remount_secure_ok: a failed unit -> not ok" test "${rs_rc}" -ne 0
true > "${QJ_REMOUNT}"
rs_abs=0; qubes_journal_remount_secure_ok "${J}" || rs_abs=$?
assert "remount_secure_ok: unit never ran -> not ok" test "${rs_abs}" -ne 0

## --- qubes_journal_pam_namespace_ok ---
printf '%s\n' \
   'pam_namespace(login:session): grantor=pam_namespace acct=user res=success' \
   'pam_namespace(login:session): close res=success' > "${QJ_ALL}"
assert "pam_namespace_ok: all res=success -> ok" qubes_journal_pam_namespace_ok "${J}"
printf '%s\n' 'pam_namespace(login:session): grantor=pam_namespace acct=user res=failed' > "${QJ_ALL}"
pn_rc=0; qubes_journal_pam_namespace_ok "${J}" || pn_rc=$?
assert "pam_namespace_ok: a res=failed -> not ok" test "${pn_rc}" -ne 0
printf '%s\n' 'nothing about pam here' > "${QJ_ALL}"
pn_abs=0; qubes_journal_pam_namespace_ok "${J}" || pn_abs=$?
assert "pam_namespace_ok: no pam_namespace at all -> not ok" test "${pn_abs}" -ne 0

## --- qubes_journal_multiuser_reached ---
printf '%s\n' 'systemd[1]: Reached target Multi-User System.' > "${QJ_ALL}"
assert "multiuser_reached: reached -> ok" qubes_journal_multiuser_reached "${J}"
printf '%s\n' 'systemd[1]: Reached target Basic System.' > "${QJ_ALL}"
mu_rc=0; qubes_journal_multiuser_reached "${J}" || mu_rc=$?
assert "multiuser_reached: not reached -> not ok" test "${mu_rc}" -ne 0

## --- qubes_journal_remount_secure_warned (surfaced, non-fatal) ---
printf '%s\n' 'remount-secure: WARNING: reading remount-secure drop-in configuration failed; using the most restrictive level 3' > "${QJ_ALL}"
assert "remount_secure_warned: warning present -> detected" qubes_journal_remount_secure_warned "${J}"
printf '%s\n' 'remount-secure: all good' > "${QJ_ALL}"
wn_rc=0; qubes_journal_remount_secure_warned "${J}" || wn_rc=$?
assert "remount_secure_warned: absent -> not detected" test "${wn_rc}" -ne 0

## --- qubes_journal_verify: full PASS and a FAIL, with evidence text ---
printf '%s\n' 'systemd[1]: Finished remount-secure.service - Remount with secure options.' > "${QJ_REMOUNT}"
printf '%s\n' \
   'pam_namespace(login:session): grantor=pam_namespace res=success' \
   'systemd[1]: Reached target Multi-User System.' \
   'remount-secure: all good' > "${QJ_ALL}"
true > "${QJ_ERR}"
ev="${work}/evidence-pass.log"
v_rc=0
qubes_journal_verify "${work}/fake.qcow2" "${work}/jrnl-pass" > "${ev}" 2>&1 || v_rc=$?
assert "verify: full green -> rc 0" test "${v_rc}" -eq 0
assert "verify: evidence reports remount-secure PASS" \
   grep --quiet --fixed-strings -- 'PASS remount-secure.service ran and succeeded' "${ev}"
assert "verify: evidence has the non-fatal remount warning NOTICE (absent here)" \
   grep --quiet --fixed-strings -- 'NOTICE remount-secure drop-in config warning absent' "${ev}"

## FAIL: remount-secure never ran -> rc nonzero, evidence shows the FAIL line.
true > "${QJ_REMOUNT}"
ev2="${work}/evidence-fail.log"
vf_rc=0
qubes_journal_verify "${work}/fake.qcow2" "${work}/jrnl-fail" > "${ev2}" 2>&1 || vf_rc=$?
assert "verify: a failed assertion -> rc nonzero" test "${vf_rc}" -ne 0
assert "verify: evidence reports the remount-secure FAIL" \
   grep --quiet --fixed-strings -- 'FAIL remount-secure.service missing/failed' "${ev2}"

## REGRESSION (#5, PR #1041 :92): a HARD failure carrying NEITHER 'failed' nor 'error' (an OOM kill,
## a kernel panic, a segfault) must still be caught. The old candidate pre-filter grepped
## 'failed|error' FIRST and dropped such a line, PASSing a broken boot; hard failures are now
## classified from the complete -p err output before any narrowing.
printf '%s\n' \
   'kernel: Out of memory: Killed process 1234 (worker)' \
   'disabled-x-by-security-misc ... retcode 1' > "${QJ_ERR}"
failed="$(qubes_journal_failed_units "${J}")"
assert "failed_units: KEEPS an OOM kill lacking failed/error (#5 :92)" \
   grep --quiet --fixed-strings -- 'Out of memory: Killed process 1234' <<< "${failed}"
assert "failed_units: still drops pure security-misc blacklist noise (#5 :92)" \
   test -z "$(grep --fixed-strings -- 'disabled-x-by-security-misc' <<< "${failed}" || true)"

## REGRESSION (#3, PR #1041 :57): the verifier must read the COMPLETE rotated journal set via
## `journalctl -D <dir>`, not pin a single `--file=<system.journal>` (which misses a boot's records
## rotated into system@*.journal). Every query above was recorded to QJ_ARGS by the stub.
assert "journal queries use -D <dir> for the whole rotated set (#3 :57)" \
   grep --quiet -- ' -D ' "${QJ_ARGS}"
assert "journal queries no longer pin a single --file (#3 :57)" \
   test -z "$(grep --fixed-strings -- '--file' "${QJ_ARGS}" || true)"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
