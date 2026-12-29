#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pins the pure logic of the qubes-image-test runner, sourced define-only (the main guard keeps
## sourcing from running a boot test): segment validation, the login OCR marker, the worst-wins rc
## merge, and the newest-RPM resolver.

## style-ok: R-003 -- 3-space indent to match the image-test siblings.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"
tool="${here}/../../bin/qubes-image-test"
[ -r "${tool}" ] || { printf '%s\n' "FAIL: qubes-image-test not found at ${tool}" >&2; exit 1; }
# shellcheck source=../../bin/qubes-image-test
source "${tool}"
# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "${here}/../dist-ai-tests-common/proc-lib.bash"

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

work="$(mktemp --directory --tmpdir qit-runner.XXXXXX)"
# shellcheck disable=SC2317  ## runs via the EXIT trap
cleanup() { safe-rm --recursive --force -- "${work}"; }
trap cleanup EXIT

## --- qit_validate_segment: die (exit 2) on an unsafe segment; a subshell contains the exit ---
assert "validate_segment: accepts a plain flavor" qit_validate_segment kicksecure-18
vs_rc=0; ( qit_validate_segment 'a/b' ) >/dev/null 2>&1 || vs_rc=$?
assert "validate_segment: rejects a path separator (exit 2)" test "${vs_rc}" -eq 2
vs_dot=0; ( qit_validate_segment '..' ) >/dev/null 2>&1 || vs_dot=$?
assert "validate_segment: rejects '..' (exit 2)" test "${vs_dot}" -eq 2
vs_dash=0; ( qit_validate_segment '-x' ) >/dev/null 2>&1 || vs_dash=$?
assert "validate_segment: rejects a leading dash (exit 2)" test "${vs_dash}" -eq 2
vs_empty=0; ( qit_validate_segment '' ) >/dev/null 2>&1 || vs_empty=$?
assert "validate_segment: rejects empty (exit 2)" test "${vs_empty}" -eq 2
vs_glob=0; ( qit_validate_segment 'kicksecure-*' ) >/dev/null 2>&1 || vs_glob=$?
assert "validate_segment: rejects a glob metachar (exit 2)" test "${vs_glob}" -eq 2
vs_comma=0; ( qit_validate_segment 'a,b' ) >/dev/null 2>&1 || vs_comma=$?
assert "validate_segment: rejects a comma (exit 2)" test "${vs_comma}" -eq 2
## REGRESSION (codex): a backslash is a find -name ESCAPE -- 'foo\bar' would match/delete the
## 'foobar' runs. The flavor sanitizer must reject it (also guards the --disk / domain interpolation).
vs_bs=0; ( qit_validate_segment 'foo\bar' ) >/dev/null 2>&1 || vs_bs=$?
assert "validate_segment: rejects a backslash (exit 2)" test "${vs_bs}" -eq 2

## --- qit_boot_marker: a lowercase login ERE ---
assert "boot_marker: the login milestone ERE" test "$(qit_boot_marker)" = 'login:|log ?in:'

## --- qit_enter_own_mount_namespace: re-exec under unshare once, args kept ---
## A host process started mid-ingest otherwise copies the template mount and pins the loop device.
ns_stub="${work}/unshare"
cat > "${ns_stub}" <<'EOF'
#!/bin/bash
[ "${!#}" = true ] && exit 0
printf '%s\n' "marker=${QIT_OWN_MOUNT_NAMESPACE:-}" "$@"
EOF
chmod +x -- "${ns_stub}"
ns_out="$( unset QIT_OWN_MOUNT_NAMESPACE; UNSHARE="${ns_stub}" qit_enter_own_mount_namespace --rpm 'a b'; printf '%s\n' NOT-REEXECED )"
assert "own_mount_namespace: re-execs the tool under unshare with its arguments" \
   test "${ns_out}" = "$(printf '%s\n' 'marker=1' --mount --propagation slave -- bash -- "$(readlink --canonicalize -- "${tool}")" --rpm 'a b')"
## unshare looks a bare name up in PATH, so a relative invocation must be made absolute.
cat > "${work}/relative-reexec" <<'EOF'
#!/bin/bash
source ./qubes-image-test
qit_enter_own_mount_namespace
EOF
ns_out="$( cd -- "${tool%/*}"; unset QIT_OWN_MOUNT_NAMESPACE; UNSHARE="${ns_stub}" bash -- "${work}/relative-reexec" )"
assert "own_mount_namespace: the re-exec target is absolute" \
   test "${ns_out##*$'\n'}" = "$(readlink --canonicalize -- "${tool}")"
ns_rc=0; ( unset QIT_OWN_MOUNT_NAMESPACE; UNSHARE=false qit_enter_own_mount_namespace ) >/dev/null 2>&1 || ns_rc=$?
assert "own_mount_namespace: a refused namespace is a setup problem (exit 2)" test "${ns_rc}" -eq 2
ns_out="$( QIT_OWN_MOUNT_NAMESPACE=1; UNSHARE="${ns_stub}" qit_enter_own_mount_namespace --rpm x; printf '%s\n' "in-place ${QIT_OWN_MOUNT_NAMESPACE:-unset}" )"
assert "own_mount_namespace: does not re-exec twice" test "${ns_out}" = 'in-place unset'

## --- qit_graceful_poweroff: ACPI shutdown + poll domstate until shut off (not a hard destroy) ---
## REGRESSION: a hard destroy loses journald's unflushed tail, so the verifier saw a login prompt
## yet an empty journal; a clean poweroff flushes the full boot before the offline read.
gp_dir="${work}/gp"
install -d -- "${gp_dir}"
cat > "${gp_dir}/sudo" <<'EOF'
#!/bin/bash
## strip the leading '-u USER --', then exec the rest (env ... virsh ...)
shift 3
exec "$@"
EOF
cat > "${gp_dir}/virsh" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >> "${work}/virsh.calls"
case "\$*" in
   *shutdown*) exit 0 ;;
   *domstate*)
      n="\$(cat "${work}/domstate.n" 2>/dev/null || echo 0)"
      n=\$(( n + 1 )); printf '%s' "\$n" > "${work}/domstate.n"
      if [ "\$n" -ge 2 ]; then echo "shut off"; else echo "running"; fi
      ;;
esac
EOF
chmod +x "${gp_dir}/sudo" "${gp_dir}/virsh"
true > "${work}/virsh.calls"; true > "${work}/domstate.n"
SUDO="${gp_dir}/sudo" VIRSH="${gp_dir}/virsh" SLEEP=true \
   qit_graceful_poweroff user testdom 1000 30
assert "graceful_poweroff: sends an ACPI shutdown (not a hard destroy)" \
   grep --quiet --fixed-strings -- 'shutdown testdom' "${work}/virsh.calls"
assert "graceful_poweroff: polls domstate until the guest is shut off" \
   grep --quiet --fixed-strings -- 'domstate testdom' "${work}/virsh.calls"

## --- qit_rc_worst: FAIL > INCONCLUSIVE(2) > PASS; a non-5 FAIL is not downgraded ---
assert "rc_worst: PASS then PASS -> 0" test "$(qit_rc_worst 0 0)" = 0
assert "rc_worst: PASS then INCONCLUSIVE(2) -> 2" test "$(qit_rc_worst 0 2)" = 2
assert "rc_worst: PASS then FAIL(5) -> 5" test "$(qit_rc_worst 0 5)" = 5
assert "rc_worst: INCONCLUSIVE(2) then FAIL(1) -> 1 (a non-5 fail is NOT downgraded)" \
   test "$(qit_rc_worst 2 1)" = 1
assert "rc_worst: FAIL(5) then INCONCLUSIVE(2) -> 5 (sticky)" test "$(qit_rc_worst 5 2)" = 5
assert "rc_worst: INCONCLUSIVE(2) then PASS(0) -> 2" test "$(qit_rc_worst 2 0)" = 2

## --- qit_resolve_rpm: newest qubes-template-FLAVOR-*.noarch.rpm by mtime ---
rpmdir="${work}/rpm"
install -d -- "${rpmdir}"
true > "${rpmdir}/qubes-template-kicksecure-18-4.3.0-1.noarch.rpm"
true > "${rpmdir}/qubes-template-kicksecure-18-4.3.0-2.noarch.rpm"
true > "${rpmdir}/qubes-template-whonix-gateway-18-4.3.0-1.noarch.rpm"
## other-flavor + non-matching files must be ignored.
true > "${rpmdir}/qubes-template-kicksecure-17-4.3.0-9.noarch.rpm"
true > "${rpmdir}/README"
touch --date='2026-01-01' "${rpmdir}/qubes-template-kicksecure-18-4.3.0-1.noarch.rpm"
touch --date='2026-06-01' "${rpmdir}/qubes-template-kicksecure-18-4.3.0-2.noarch.rpm"
assert "resolve_rpm: picks the NEWEST matching kicksecure-18 RPM" \
   test "$(qit_resolve_rpm "${rpmdir}" kicksecure-18)" = "${rpmdir}/qubes-template-kicksecure-18-4.3.0-2.noarch.rpm"
assert "resolve_rpm: resolves a different flavor" \
   test "$(qit_resolve_rpm "${rpmdir}" whonix-gateway-18)" = "${rpmdir}/qubes-template-whonix-gateway-18-4.3.0-1.noarch.rpm"
rr_rc=0; qit_resolve_rpm "${rpmdir}" whonix-workstation-18 >/dev/null 2>&1 || rr_rc=$?
assert "resolve_rpm: fails when no RPM matches the flavor" test "${rr_rc}" -ne 0

## --- qit_confirm_domain_stopped: gate the offline disk read on a CONFIRMED guest stop (PR #1041
## :289). A domain still 'running' after the retries must return non-zero (so qit_boot keeps domain
## ownership + fails as setup rather than reading a disk the guest still holds open RW); a
## 'shut off' domain returns 0. SLEEP + QUBES_BOOT_DESTROY_RETRIES overridden so it does not wait.
rstub="${work}/rbin"
install -d -- "${rstub}"
cat > "${rstub}/sudo-passthru" <<'EOF'
#!/bin/bash
## strip 'sudo -u <user> --' then exec the remainder (env VAR=.. cmd ...).
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
[ "$1" = "--" ] && shift
exec "$@"
EOF
cat > "${rstub}/virsh-state" <<'EOF'
#!/bin/bash
for a in "$@"; do
   case "${a}" in
      domstate) printf '%s\n' "${QIT_FAKE_STATE:-running}"; exit 0 ;;
      destroy) exit 0 ;;
   esac
done
exit 0
EOF
cat > "${rstub}/sleep-noop" <<'EOF'
#!/bin/bash
exit 0
EOF
chmod +x "${rstub}/sudo-passthru" "${rstub}/virsh-state" "${rstub}/sleep-noop"
cds_run=0
SUDO="${rstub}/sudo-passthru" VIRSH="${rstub}/virsh-state" SLEEP="${rstub}/sleep-noop" \
   QIT_FAKE_STATE="running" QUBES_BOOT_DESTROY_RETRIES=2 \
   qit_confirm_domain_stopped testuser 1000 dom-x >/dev/null 2>&1 || cds_run=$?
assert "confirm_domain_stopped: still-running after retries -> non-zero (:289)" test "${cds_run}" -ne 0
cds_off=0
SUDO="${rstub}/sudo-passthru" VIRSH="${rstub}/virsh-state" SLEEP="${rstub}/sleep-noop" \
   QIT_FAKE_STATE="shut off" QUBES_BOOT_DESTROY_RETRIES=2 \
   qit_confirm_domain_stopped testuser 1000 dom-x >/dev/null 2>&1 || cds_off=$?
assert "confirm_domain_stopped: a shut-off guest -> rc 0 (:289)" test "${cds_off}" -eq 0

## REGRESSION (grok): the guest stops only on the FINAL destroy. The old loop sampled domstate at
## the TOP (before that round's destroy), so the last destroy's effect was never observed and a
## guest that DID stop was misreported as still-running (the offline verify wrongly skipped). The
## sample must follow the destroy. Counting stub: 'running' until the 3rd destroy, then 'shut off'.
cat > "${rstub}/virsh-transition" <<EOF
#!/bin/bash
cf="${work}/cds.destroys"
for a in "\$@"; do
   case "\${a}" in
      destroy)
         n="\$(cat "\${cf}" 2>/dev/null)"; [ -n "\${n}" ] || n=0
         printf '%s' "\$(( n + 1 ))" > "\${cf}"; exit 0 ;;
      domstate)
         n="\$(cat "\${cf}" 2>/dev/null)"; [ -n "\${n}" ] || n=0
         if [ "\${n}" -ge 3 ]; then printf '%s\n' "shut off"; else printf '%s\n' "running"; fi
         exit 0 ;;
   esac
done
exit 0
EOF
chmod +x "${rstub}/virsh-transition"
printf '%s' 0 > "${work}/cds.destroys"
cds_trans=0
SUDO="${rstub}/sudo-passthru" VIRSH="${rstub}/virsh-transition" SLEEP="${rstub}/sleep-noop" \
   QUBES_BOOT_DESTROY_RETRIES=3 \
   qit_confirm_domain_stopped testuser 1000 dom-x >/dev/null 2>&1 || cds_trans=$?
assert "confirm_domain_stopped: stops only on the FINAL destroy -> rc 0 (sample follows destroy)" \
   test "${cds_trans}" -eq 0

## REGRESSION (codex, silent-green): every domstate query FAILS (hypervisor unreachable). The old
## code mapped any virsh error to state="gone" and returned 0, so a broken virsh falsely confirmed a
## stop and green-lit an offline read of a qcow2 a LIVE QEMU still held open RW. A failed query must
## now FAIL the gate (fail-closed), never pass it. Canary: returns 0 on the old 'gone' mapping.
cat > "${rstub}/virsh-dead" <<'EOF'
#!/bin/bash
for a in "$@"; do
   case "${a}" in
      destroy) exit 0 ;;
      domstate) printf '%s\n' "error: failed to connect to the hypervisor" >&2; exit 1 ;;
   esac
done
exit 0
EOF
chmod +x "${rstub}/virsh-dead"
cds_dead=0
SUDO="${rstub}/sudo-passthru" VIRSH="${rstub}/virsh-dead" SLEEP="${rstub}/sleep-noop" \
   QUBES_BOOT_DESTROY_RETRIES=2 \
   qit_confirm_domain_stopped testuser 1000 dom-x >/dev/null 2>&1 || cds_dead=$?
assert "confirm_domain_stopped: a FAILED domstate query -> non-zero (fail-closed, not 'gone')" \
   test "${cds_dead}" -ne 0

## --- qit_prune_old_runs: cap retained run dirs per flavor+firmware (disk-fill guard) ---
## REGRESSION: nothing pruned old runs, so a multi-GB qcow2 per boot filled the disk -> the next
## ingest's grub-install hit EIO. Keep newest KEEP-1 EXISTING runs for ${name}, by mtime, leaving a
## different flavor's runs untouched.
pr_root="${work}/prune"
nm="qubes-pruneflavor-18-bios"
other="qubes-otherflavor-18-bios"
## A finished/crashed run always leaves a now-UNLOCKED .active (created at run start, the lock freed
## when the kernel drops the fd on exit). prune reclaims a dir ONLY when .active is present AND its
## lock is free; a dir with NO .active is mid-creation (pre-lock) and is SKIPPED, so a concurrent
## KEEP=1 prune cannot race-delete a just-created run dir. Every prunable fixture must model that.
mk_run() {
   mkdir --parents -- "$1"
   true > "$1/.active"
   ## set the dir mtime LAST: creating .active inside it bumps the dir mtime to now, and retention
   ## sorts candidates by dir mtime -- so the intended ${2} date must be stamped after the ${1}/.active.
   touch -d "$2" -- "$1"
}
## Write a minimal /proc/self/mountinfo-shape file at ${1}: each remaining arg is one mount point,
## placed in FIELD 5 exactly as given (so a test supplies the kernel octal-escaped form \040/\011/\012).
mk_mountinfo() {
   local out="$1" mp enc i=36 line
   shift
   true > "${out}"
   for mp in "$@"; do
      ## mountinfo field 5 is kernel-octal-escaped; encode as the kernel does so a run path with a
      ## space/tab/newline/backslash (e.g. a TMPDIR with a space) is written the way the real reader
      ## DECODES it -- else the reader splits the field and misses the mount. Backslash FIRST.
      enc="${mp//\\/\\134}"
      enc="${enc//$'\n'/\\012}"
      enc="${enc//$'\t'/\\011}"
      enc="${enc// /\\040}"
      line="${i} $((i - 1)) 0:32 / ${enc} rw,relatime shared:${i} - tmpfs tmpfs rw"
      printf '%s\n' "${line}" >> "${out}"
      i="$((i + 1))"
   done
}
for i in 1 2 3 4; do
   mk_run "${pr_root}/${nm}.${i}" "2026-01-0${i}T00:00:00"
done
mk_run "${pr_root}/${other}.9" "2026-01-01T00:00:00"
QUBES_IMAGE_TEST_KEEP_RUNS=2 qit_prune_old_runs "${pr_root}" "${nm}"
assert "prune: keeps the newest KEEP-1 existing run (.4)" test -d "${pr_root}/${nm}.4"
assert "prune: removes older run .1" test ! -d "${pr_root}/${nm}.1"
assert "prune: removes older run .2" test ! -d "${pr_root}/${nm}.2"
assert "prune: removes older run .3" test ! -d "${pr_root}/${nm}.3"
assert "prune: leaves a DIFFERENT flavor+firmware untouched" test -d "${pr_root}/${other}.9"
## A non-numeric KEEP override falls back to the default 3 (retain newest 2), never deletes all.
for i in 1 2 3 4; do
   mk_run "${pr_root}/${nm}.${i}" "2026-02-0${i}T00:00:00"
done
QUBES_IMAGE_TEST_KEEP_RUNS=bogus qit_prune_old_runs "${pr_root}" "${nm}"
assert "prune: bogus KEEP -> default 3, keeps newest 2 (.4)" test -d "${pr_root}/${nm}.4"
assert "prune: bogus KEEP -> default 3, keeps newest 2 (.3)" test -d "${pr_root}/${nm}.3"
assert "prune: bogus KEEP -> default 3, removes .2" test ! -d "${pr_root}/${nm}.2"
## REGRESSION (coderabbit): a fresh/nonexistent work_root must NOT abort. A bare `find <missing>`
## exits non-zero -> runner pipefail+errexit would kill the whole run before it creates the dir.
nonexist_rc=0
qit_prune_old_runs "${pr_root}/does-not-exist" "${nm}" || nonexist_rc=$?
assert "prune: nonexistent work_root -> rc 0 (no errexit abort on a fresh --work-dir)" \
   test "${nonexist_rc}" -eq 0
## REGRESSION (coderabbit/codex/grok): a LIVE run holds an exclusive flock on its .active for its
## WHOLE lifetime (RPM extract -> ingest bind-mounts -> boot -> verify -> publish). Pruning one would
## (ingest) let safe-rm follow the binds into host /dev,/run,/mirror, or (any phase) delete a
## concurrent run's files. The single lock check skips it in EVERY phase -- no qcow2/mount probing,
## no lifecycle window. Here the test shell holds the lock (a separate fd conflicts in-process).
for i in 1 2 3; do
   mk_run "${pr_root}/${nm}.${i}" "2026-03-0${i}T00:00:00"
done
exec {qit_test_lock}>"${pr_root}/${nm}.1/.active"
flock --nonblock --exclusive "${qit_test_lock}"
QUBES_IMAGE_TEST_KEEP_RUNS=1 qit_prune_old_runs "${pr_root}" "${nm}"
assert "prune: a LIVE run (.active lock held) is NOT pruned, any phase" test -d "${pr_root}/${nm}.1"
assert "prune: a finished dir beside it (.2, .active lock free) IS pruned" test ! -d "${pr_root}/${nm}.2"
assert "prune: a finished dir beside it (.3, .active lock free) IS pruned" test ! -d "${pr_root}/${nm}.3"
exec {qit_test_lock}>&-
## REGRESSION: a CRASHED run leaves a stale .active but holds no lock (the kernel dropped it on exit),
## so its dir MUST be reclaimable -- else a crash permanently wedges retention.
pr_crash="${work}/prune-crash"
mk_run "${pr_crash}/${nm}.1" "2026-06-01T00:00:00"
mk_run "${pr_crash}/${nm}.2" "2026-06-02T00:00:00"
QUBES_IMAGE_TEST_KEEP_RUNS=1 qit_prune_old_runs "${pr_crash}" "${nm}"
assert "prune: a crashed run (stale .active, lock released) IS reclaimed (.1 pruned)" \
   test ! -d "${pr_crash}/${nm}.1"
## REGRESSION (coderabbit #1052 :630): a run dir created but WITHOUT .active yet (the mkdir->lock
## window, or a crash before the lock) must NOT be pruned -- a concurrent KEEP=1 prune would otherwise
## race-delete a run dir still being set up. Skip any candidate lacking .active.
pr_noact="${work}/prune-noactive"
mkdir --parents -- "${pr_noact}/${nm}.1"
touch -d "2026-06-20T00:00:00" -- "${pr_noact}/${nm}.1"
mk_run "${pr_noact}/${nm}.2" "2026-06-21T00:00:00"
QUBES_IMAGE_TEST_KEEP_RUNS=1 qit_prune_old_runs "${pr_noact}" "${nm}"
assert "prune: a dir with NO .active (mid-creation/pre-lock) is NOT pruned (race guard)" \
   test -d "${pr_noact}/${nm}.1"
assert "prune: a finished dir WITH a free .active beside it IS pruned" test ! -d "${pr_noact}/${nm}.2"
## REGRESSION (coderabbit #1052 :209): an UNREADABLE mountinfo must fail CLOSED (skip the dir), never
## fall through to safe-rm -- if we cannot confirm the dir is unmounted we must not delete it.
pr_fmfail="${work}/prune-mountinfo-fail"
mk_run "${pr_fmfail}/${nm}.1" "2026-06-25T00:00:00"
mk_run "${pr_fmfail}/${nm}.2" "2026-06-26T00:00:00"
QUBES_IMAGE_TEST_KEEP_RUNS=1 PROC_MOUNTINFO="${work}/no-such-mountinfo" qit_prune_old_runs "${pr_fmfail}" "${nm}"
assert "prune: an UNREADABLE mountinfo -> dir NOT pruned (fail closed)" \
   test -d "${pr_fmfail}/${nm}.1"
## REGRESSION (codex b6027b05 #1 :198): the .active lock must be HELD across the delete, not probed
## with `flock -c true` (which releases on return, leaving a check-vs-delete gap a waking runner slips
## into). A SAFE_RM stub probes -- from its OWN fd -- whether .active is still lockable AT delete time:
## HELD proves the pruner holds it; LOCKABLE means the gap is open (old `-c true` behavior).
pr_hold="${work}/prune-lockhold"
mk_run "${pr_hold}/${nm}.1" "2026-07-01T00:00:00"
hold_log="${work}/lockhold.log"
true > "${hold_log}"
cat > "${rstub}/saferm-lockprobe" <<EOF
#!/bin/bash
for a in "\$@"; do d="\$a"; done
exec {probe}>"\${d}/.active" 2>/dev/null || { printf 'OPENFAIL\n' >> "${hold_log}"; exit 0; }
if flock --nonblock --exclusive "\${probe}" 2>/dev/null; then
   printf 'LOCKABLE\n' >> "${hold_log}"
else
   printf 'HELD\n' >> "${hold_log}"
fi
exec {probe}>&-
EOF
chmod +x "${rstub}/saferm-lockprobe"
QUBES_IMAGE_TEST_KEEP_RUNS=1 SAFE_RM="${rstub}/saferm-lockprobe" qit_prune_old_runs "${pr_hold}" "${nm}"
assert "prune: the .active lock is HELD across safe-rm (no check-vs-delete gap)" \
   bash -c 'grep -q HELD "'"${hold_log}"'" && ! grep -q LOCKABLE "'"${hold_log}"'"'
## REGRESSION (grok): a run SIGKILLed mid-ingest frees its lock but leaves bind-mounts UP, and
## --one-file-system does NOT spare a SAME-device bind (the Debian mirror) -- safe-rm would unlink
## the mirror source. A dir with any mount at/under it MUST be skipped even when its lock is free.
pr_wedge="${work}/prune-wedge"
mk_run "${pr_wedge}/${nm}.1" "2026-06-10T00:00:00"
mk_run "${pr_wedge}/${nm}.2" "2026-06-11T00:00:00"
## a lingering ingest bind-mount UNDER .1 only (mountinfo field 5, no escapes needed here).
mk_mountinfo "${work}/mi-wedge" "${pr_wedge}/${nm}.1/ingest/mnt/srv/debian-mirror"
QUBES_IMAGE_TEST_KEEP_RUNS=1 PROC_MOUNTINFO="${work}/mi-wedge" qit_prune_old_runs "${pr_wedge}" "${nm}"
assert "prune: a wedged dir (lingering mount under it) is NOT pruned (mirror-source guard)" \
   test -d "${pr_wedge}/${nm}.1"
assert "prune: a dir with NO mount under it (.2) IS pruned" test ! -d "${pr_wedge}/${nm}.2"
## REGRESSION (agy #5 part2): a mount EXACTLY AT ${d} (no trailing slash) must be caught. The old
## findmnt `case *"${d}/"*` missed it; the mountinfo exact-match catches it.
pr_atd="${work}/prune-mount-at-d"
mk_run "${pr_atd}/${nm}.1" "2026-07-10T00:00:00"
mk_run "${pr_atd}/${nm}.2" "2026-07-11T00:00:00"
mk_mountinfo "${work}/mi-atd" "${pr_atd}/${nm}.1"
QUBES_IMAGE_TEST_KEEP_RUNS=1 PROC_MOUNTINFO="${work}/mi-atd" qit_prune_old_runs "${pr_atd}" "${nm}"
assert "prune: a mount EXACTLY AT the dir (no submount) is NOT pruned" test -d "${pr_atd}/${nm}.1"
## REGRESSION (agy #5 part1): a run path with a NEWLINE + a mount under it. The kernel octal-escapes
## the newline in mountinfo as \012; the decode must restore it so the match fires. (findmnt's
## libsmartcols would have escaped it as \x0a and the literal match would MISS -> safe-rm across the
## bind.) mk_run handles the newline path; the mountinfo field carries the \012-escaped form.
pr_nlm="${work}/nl"$'\n'"mnt"
mk_run "${pr_nlm}/${nm}.1" "2026-07-20T00:00:00"
mk_run "${pr_nlm}/${nm}.2" "2026-07-21T00:00:00"
nlm_sub="${pr_nlm}/${nm}.1/ingest/mnt/srv/debian-mirror"
mk_mountinfo "${work}/mi-nl" "${nlm_sub}"
QUBES_IMAGE_TEST_KEEP_RUNS=1 PROC_MOUNTINFO="${work}/mi-nl" qit_prune_old_runs "${pr_nlm}" "${nm}"
assert "prune: a NEWLINE-path dir with a mount under it (mountinfo \\012) is NOT pruned" \
   test -d "${pr_nlm}/${nm}.1"
## REGRESSION (codex): an all-digit KEEP past int64 must NOT delete everything. Old code let it reach
## `[ -ge 1 ]` -> "integer expression expected" -> || keep=1 -> tail -n +1 deletes all. Now bounded.
pr_big="${work}/prune-big"
for i in 1 2 3 4; do
   mk_run "${pr_big}/${nm}.${i}" "2026-04-0${i}T00:00:00"
done
QUBES_IMAGE_TEST_KEEP_RUNS=9223372036854775808 qit_prune_old_runs "${pr_big}" "${nm}"
assert "prune: absurd KEEP (>int64) -> default 3, keeps newest 2 (.4)" test -d "${pr_big}/${nm}.4"
assert "prune: absurd KEEP (>int64) -> default 3, keeps newest 2 (.3)" test -d "${pr_big}/${nm}.3"
assert "prune: absurd KEEP (>int64) -> did NOT delete all (.2 removed, not .4/.3)" test ! -d "${pr_big}/${nm}.2"
## REGRESSION (codex): a SYMLINK work-dir must still be traversed (find does not follow it unresolved),
## else retention silently stops and the disk refills. Canonicalization inside the function fixes it.
pr_real="${work}/prune-real"
pr_link="${work}/prune-link"
for i in 1 2 3; do
   mk_run "${pr_real}/${nm}.${i}" "2026-05-0${i}T00:00:00"
done
ln --symbolic -- "${pr_real}" "${pr_link}"
QUBES_IMAGE_TEST_KEEP_RUNS=2 qit_prune_old_runs "${pr_link}" "${nm}"
assert "prune: symlink work-dir is traversed -> old run removed (.1)" test ! -d "${pr_real}/${nm}.1"
assert "prune: symlink work-dir -> newest KEEP-1 kept (.3)" test -d "${pr_real}/${nm}.3"
## REGRESSION (grok): safe-rm MUST carry --one-file-system so it cannot descend across a bind-mount
## boundary into a host source even if the active check is bypassed.
pr_ofs="${work}/prune-ofs"
for i in 1 2; do
   mk_run "${pr_ofs}/${nm}.${i}" "2026-08-0${i}T00:00:00"
done
ofs_log="${work}/ofs.log"
cat > "${rstub}/saferm-log" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >> "${ofs_log}"
EOF
chmod +x "${rstub}/saferm-log"
QUBES_IMAGE_TEST_KEEP_RUNS=1 SAFE_RM="${rstub}/saferm-log" qit_prune_old_runs "${pr_ofs}" "${nm}"
assert "prune: safe-rm invoked with the --one-file-system backstop" \
   grep -q -- "--one-file-system" "${ofs_log}"
## REGRESSION (codex/grok): a run dir whose name contains a NEWLINE must be handled as ONE path (NUL
## pipeline), so it is actually removed -- the old newline-split truncated the path to a no-op.
pr_nl="${work}/prune-nl"
nl_dir="${nm}.1"$'\n'"INJECT"
mk_run "${pr_nl}/${nl_dir}" "2026-09-01T00:00:00"
mk_run "${pr_nl}/${nm}.2" "2026-09-02T00:00:00"
QUBES_IMAGE_TEST_KEEP_RUNS=1 qit_prune_old_runs "${pr_nl}" "${nm}"
assert "prune: newline-named run dir is removed as ONE path (not split to a no-op)" \
   test ! -d "${pr_nl}/${nl_dir}"
## REGRESSION (agy): `read` WITHOUT IFS= trims trailing whitespace from the path, so a run dir whose
## name ends in a space would be mis-deleted as the trimmed path and the real dir leaked. IFS= fixes.
pr_sp="${work}/prune-sp"
sp_dir="${nm}.1 "
mk_run "${pr_sp}/${sp_dir}" "2026-10-01T00:00:00"
mk_run "${pr_sp}/${nm}.2" "2026-10-02T00:00:00"
QUBES_IMAGE_TEST_KEEP_RUNS=1 qit_prune_old_runs "${pr_sp}" "${nm}"
assert "prune: a trailing-space run dir is removed as the EXACT path (IFS= on read)" \
   test ! -d "${pr_sp}/${sp_dir}"

## --- qit_boot: boot-reached ANCHORS on the serial verdict SENTINEL, not OCR (#31) ---
## OCR (kvm-boot-ocr) is a flaky screenshot+tesseract read; the AUTHORITATIVE boot-reached signal is the
## verdict sentinel landing on the serial log. So a boot whose OCR MISSED 'login:' but whose sentinel
## landed must PASS, and one whose OCR PASSED but produced NO sentinel must FAIL -- both FLIP vs the old
## OCR-gated behaviour. Stubs: virt-install (no-op), kvm-boot-ocr (seeds the serial log per env + exits
## a chosen rc), and the shared sudo/virsh/sleep stubs; the REAL current user avoids stubbing `id -u`.
bstub="${work}/bbin"
install -d -- "${bstub}"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${bstub}/virt-install"
cat > "${bstub}/kvm-boot-ocr" <<'EOF'
#!/bin/bash
## Stand in for the screenshot/OCR driver: optionally write the sentinel the real guest's serial would
## carry, then exit the chosen OCR rc. QIT_TEST_SERIAL is the run's serial-log path (what qit_boot reads).
if [ "${QIT_TEST_EMIT_SENTINEL:-0}" = 1 ]; then
   printf 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=ok failed_units=none\n' > "${QIT_TEST_SERIAL}"
fi
exit "${QIT_TEST_OCR_RC:-0}"
EOF
chmod +x "${bstub}/virt-install" "${bstub}/kvm-boot-ocr"

me_user="$(id -un)"
run_qit_boot() {   ## $1 emit-sentinel(0|1)  $2 ocr-rc ; echoes qit_boot's rc
   local sdir slog rc=0
   sdir="$(mktemp --directory -- "${work}/sd.XXXXXX")"
   slog="$(mktemp --dry-run -- "${work}/serial.XXXXXX")"
   kvm_boot_ocr="${bstub}/kvm-boot-ocr" \
   SUDO="${rstub}/sudo-passthru" VIRT_INSTALL="${bstub}/virt-install" \
   VIRSH="${rstub}/virsh-state" SLEEP="${rstub}/sleep-noop" QIT_FAKE_STATE="shut off" \
   QUBES_BOOT_VERDICT_WAIT=3 QUBES_BOOT_SHUTDOWN_WAIT=1 QUBES_BOOT_DESTROY_RETRIES=2 \
   QIT_TEST_EMIT_SENTINEL="$1" QIT_TEST_OCR_RC="$2" QIT_TEST_SERIAL="${slog}" \
      qit_boot /dev/null "${me_user}" dom-anchor "${sdir}" 60 bios "${slog}" >/dev/null 2>&1 || rc=$?
   printf '%s\n' "${rc}"
}
assert "qit_boot: OCR missed login but the sentinel landed -> PASS (anchored on the sentinel)" \
   test "$(run_qit_boot 1 5)" = 0
assert "qit_boot: OCR passed but NO sentinel landed -> FAIL (boot hung before the verdict)" \
   test "$(run_qit_boot 0 0)" = "${BOOT_FAIL_RC}"
assert "qit_boot: OCR passed AND the sentinel landed -> PASS" \
   test "$(run_qit_boot 1 0)" = 0

## --- qit_pick_virtualizer: KVM cannot start while VirtualBox holds the CPU's virtualization ---
pick() {   ## $1 option  $2.. running process names ; echoes the choice
   local option="$1"
   shift
   printf '%s\n' '#!/bin/bash' "printf '%s\\n' $*" > "${bstub}/ps"
   chmod +x "${bstub}/ps"
   PS="${bstub}/ps" qit_pick_virtualizer "${option}" 2>/dev/null || printf '%s\n' refused
}
assert "pick_virtualizer: a running VirtualBox VM -> vbox" test "$(pick auto bash VBoxHeadless sshd)" = vbox
assert "pick_virtualizer: a VirtualBox VM in an SDL window -> vbox" test "$(pick auto bash VBoxSDL)" = vbox
assert "pick_virtualizer: no VirtualBox VM -> kvm" test "$(pick auto bash VBoxSVC qemu-system-x86)" = kvm
assert "pick_virtualizer: an explicit kvm wins" test "$(pick kvm VBoxHeadless)" = kvm
assert "pick_virtualizer: an explicit vbox wins" test "$(pick vbox bash)" = vbox
assert "pick_virtualizer: refuses anything else" test "$(pick xen bash)" = refused

## --- qit_boot_vbox + qubes-vbox-boot, with a recording VBoxManage ---
cat > "${bstub}/VBoxManage" <<'EOF'
#!/bin/bash
printf '%s | %s | %s\n' "${VBOX_USER_HOME:-unset}" "${VBOX_IPC_SOCKETID:-unset}" "$*" >> "${QIT_TEST_CALLS}"
if [ "$1" = createvm ]; then
   ## style-ok: no-tmp-hardcode -- the fixed place where VirtualBox creates it
   mkdir --parents -- "/tmp/.vbox-${VBOX_IPC_SOCKETID}-ipc"
fi
if [ "${QIT_TEST_POWEROFF_HANGS:-}" = 1 ] && [ "$1 ${3:-}" = 'controlvm poweroff' ]; then
   touch -- "${VBOX_USER_HOME}/off"
   exec sleep 30
fi
if [ "${QIT_TEST_POWEROFF_HANGS:-}" = 1 ] && [ ! -e "${VBOX_USER_HOME}/off" ]; then
   QIT_TEST_VM_STATE=running
fi
## VirtualBox hangs from the call QIT_TEST_HANGS_FROM on: the service and, once started, the VM exist, but
## no call is answered any more.
if [ -n "${QIT_TEST_HANGS_FROM:-}" ]; then
   if [ "$1" = createvm ]; then
      printf '%s\n' "$5" > "${QIT_TEST_CALLS}.id"
      touch -- "${VBOX_USER_HOME}/VBoxSVC.log"
      setsid sleep 60 >/dev/null 2>&1 9>> "${VBOX_USER_HOME}/VBoxSVC.log" &
      printf '%s\n' "$!" > "${QIT_TEST_CALLS}.pids"
      setsid sleep 60 >/dev/null 2>&1 < "${VBOX_USER_HOME}/VBoxSVC.log" &
      printf '%s\n' "$!" > "${QIT_TEST_CALLS}.reader"
      mkdir --parents -- "$9/$3"
      printf '%s\n' 'definition' > "$9/$3/$3.vbox"
   fi
   if [ "$1" = startvm ]; then
      setsid bash -c 'exec -a "VBoxHeadless --startvm $1" sleep 60' bash "$(cat "${QIT_TEST_CALLS}.id")" \
         >/dev/null 2>&1 &
      printf '%s\n' "$!" >> "${QIT_TEST_CALLS}.pids"
      ## Like the real one, return only once the VM process is there.
      for (( i = 0; i < 100; i++ )); do
         if pgrep --full -- "--startvm $(cat "${QIT_TEST_CALLS}.id")" >/dev/null; then
            break
         fi
         sleep 0.05
      done
      printf 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=ok failed_units=none\n' > "${QIT_TEST_SERIAL}"
   fi
   if [ "${QIT_TEST_HANGS_FROM} ${3:-}" = 'guest-end acpipowerbutton' ]; then
      kill -s KILL -- "$(tail --lines=1 -- "${QIT_TEST_CALLS}.pids")"
      touch -- "${VBOX_USER_HOME}/hangs"
   fi
   if [ "$1" = "${QIT_TEST_HANGS_FROM}" ]; then
      touch -- "${VBOX_USER_HOME}/hangs"
   fi
   ## startvm itself still returns: a VM that never started has no verdict.
   if [ -e "${VBOX_USER_HOME}/hangs" ] && [ "$1" != startvm ]; then
      exec sleep 60
   fi
fi
if [ "${QIT_TEST_CREATE_IS_SLOW:-}" = 1 ] && [ "$1" = createvm ]; then
   sleep 1 || exit 1
fi
if [ "${QIT_TEST_REMOVE_IS_SLOW:-}" = 1 ] && [ "$1" = unregistervm ]; then
   sleep 1 || exit 1
   printf '%s\n' 'removed' >> "${QIT_TEST_CALLS}"
fi
case "$1" in
   createvm)
      [ "${QIT_TEST_CREATE_RC:-0}" = 0 ] || exit 1
      ;;
   startvm)
      [ "${QIT_TEST_START_RC:-0}" = 0 ] || exit 1
      if [ "${QIT_TEST_EMIT_SENTINEL:-0}" = 1 ]; then
         printf 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=ok failed_units=none\n' > "${QIT_TEST_SERIAL}"
      fi
      ;;
   showvminfo)
      printf '%s\n' "VMState=\"${QIT_TEST_VM_STATE:-poweroff}\""
      ;;
esac
EOF
chmod +x "${bstub}/VBoxManage"
cat > "${bstub}/sudo-home" <<'EOF'
#!/bin/bash
## sudo --set-home -u USER -- COMMAND
shift 4
exec "$@"
EOF
chmod +x "${bstub}/sudo-home"
cat > "${bstub}/qemu-img" <<'EOF'
#!/bin/bash
## Create the converted disk, the last argument.
disk="${!#}"
mkdir --parents -- "${disk%/*}"
printf '%s\n' 'convert' >> "${QIT_TEST_CALLS}"
## Go on once the file QIT_TEST_CONVERT_RELEASE exists, or after 20 seconds.
if [ -n "${QIT_TEST_CONVERT_RELEASE:-}" ]; then
   for (( i = 0; i < 200; i++ )); do
      [ ! -e "${QIT_TEST_CONVERT_RELEASE}" ] || break
      sleep 0.1
   done
fi
printf '%s\n' 'disk' > "${disk}"
EOF
chmod +x "${bstub}/qemu-img"
run_vbox_boot() {   ## $1 emit-sentinel  $2 startvm-rc ; echoes the rc, the calls land in ${vcalls}
   local vdir rc=0
   vdir="$(mktemp --directory -- "${work}/vb.XXXXXX")"
   truncate --size=0 -- "${vcalls}"
   (
      export VBOXMANAGE="${bstub}/VBoxManage" QEMU_IMG="${bstub}/qemu-img" TESSERACT=true SLEEP=true
      export QIT_TEST_CALLS="${vcalls}" QIT_TEST_EMIT_SENTINEL="$1" QIT_TEST_START_RC="$2"
      export QIT_TEST_SERIAL="${vdir}/serial/serial.log"
      SUDO="${QIT_TEST_SUDO:-${bstub}/sudo-home}" QUBES_BOOT_VERDICT_WAIT=3 QUBES_BOOT_SHUTDOWN_WAIT=2 \
         qit_boot_vbox "${vdir}/disk.qcow2" "${me_user}" "${QIT_TEST_VM_NAME:-vm-test}" "${vdir}/shots" 60 bios "${vdir}/serial/serial.log"
   ) >/dev/null 2>&1 || rc=$?
   printf '%s\n' "${rc}"
}
vcalls="${work}/vbox-calls"
assert "vbox boot: the verdict landed -> PASS" test "$(run_vbox_boot 1 0)" = 0
assert "vbox boot: the VM is removed after a pass" grep --quiet 'unregistervm vm-test --delete' "${vcalls}"
assert "vbox boot: no call uses the settings or the service of other VMs" \
   test "$(grep --count --invert-match --extended-regexp '/vbox/settings \| vm-test \||^convert$' "${vcalls}")" = 0
assert "vbox boot: no verdict -> FAIL" test "$(run_vbox_boot 0 0)" = "${BOOT_FAIL_RC}"
assert "vbox boot: the VM is removed after a failure" grep --quiet 'unregistervm vm-test --delete' "${vcalls}"
assert "vbox boot: VirtualBox cannot start -> SETUP, not a verdict on the image" \
   test "$(run_vbox_boot 1 1)" = "${SETUP_RC}"
assert "vbox boot: the VM is removed when it cannot start" grep --quiet 'unregistervm vm-test --delete' "${vcalls}"
assert "vbox boot: creating the VM fails -> SETUP" test "$(QIT_TEST_CREATE_RC=1 run_vbox_boot 1 0)" = "${SETUP_RC}"
assert "vbox boot: creating the VM fails -> a VM registered nevertheless is removed" \
   grep --quiet 'unregistervm vm-test --delete' "${vcalls}"
assert "vbox boot: the converted disk is removed even if VirtualBox does not delete it" \
   test -z "$(find "${work}" -name disk.vdi)"
assert "vbox boot: the helper cannot be launched -> SETUP" \
   test "$(QIT_TEST_SUDO=/bin/false run_vbox_boot 1 0)" = "${SETUP_RC}"
assert "vbox boot: the VM cannot be stopped -> SETUP, although the verdict landed" \
   test "$(QIT_TEST_VM_STATE=running QUBES_VBOX_POWEROFF_LIMIT=2 run_vbox_boot 1 0)" = "${SETUP_RC}"
vbox_hang_start="${SECONDS}"
assert "vbox boot: a power-off call hangs -> the verdict is still reported" \
   test "$(QIT_TEST_POWEROFF_HANGS=1 run_vbox_boot 1 0)" = 0
assert "vbox boot: a power-off call hangs -> it is ended at its time limit" \
   test "$(( SECONDS - vbox_hang_start ))" -lt 25
assert "vbox boot: a power-off call hangs -> the VM is removed" \
   grep --quiet 'unregistervm vm-test --delete' "${vcalls}"
## The socket folder is in the real /tmp, so its name must not be the one of another test run.
vbox_own_name="vm-own-${work##*.}"
## style-ok: no-tmp-hardcode -- the fixed place where VirtualBox creates it
vbox_socket_dir="/tmp/.vbox-${vbox_own_name}-ipc"
assert "vbox boot: VirtualBox is not killed -> PASS" test "$(QIT_TEST_VM_NAME="${vbox_own_name}" run_vbox_boot 1 0)" = 0
assert "vbox boot: VirtualBox is not killed -> its socket folder is removed" test ! -e "${vbox_socket_dir}"
assert "vbox boot: creating the VM fails under an own name -> SETUP" \
   test "$(QIT_TEST_VM_NAME="${vbox_own_name}" QIT_TEST_CREATE_RC=1 run_vbox_boot 1 0)" = "${SETUP_RC}"
assert "vbox boot: creating the VM fails -> the socket folder is removed" test ! -e "${vbox_socket_dir}"
## A VM and a service of another run, which must survive.
vbox_other="$(mktemp --directory -- "${work}/other.XXXXXX")"
bash -c 'exec -a "VBoxHeadless --startvm 00000000-0000-4000-8000-000000000000" sleep 300' >/dev/null 2>&1 &
vbox_other_vm="$!"
sleep 300 >/dev/null 2>&1 9>> "${vbox_other}/VBoxSVC.log" &
vbox_other_service="$!"
## $1 the call from which VirtualBox hangs ; echoes the rc
run_vbox_hang() {
   QIT_TEST_VM_NAME="${vbox_own_name}" QIT_TEST_HANGS_FROM="$1" QUBES_VBOX_CALL_LIMIT=1 QUBES_VBOX_POWEROFF_LIMIT=2 run_vbox_boot 1 0
}
test_alive() {
   ! proc_dead "$1"
}
vbox_hang_is_clean() {
   local pid
   [ -s "${vcalls}.pids" ] || return 1
   while read -r pid; do
      if ! proc_dead "${pid}"; then
         proc_diag 'VirtualBox process' "${pid}"
         return 1
      fi
   done < "${vcalls}.pids"
   [ ! -e "${vbox_socket_dir}" ] || return 1
   [ -z "$(find "${work}" -path '*/vbox/*' \( -name '*.vdi' -o -name '*.vbox' -o -name VBoxSVC.log \))" ]
}
assert "vbox boot: VirtualBox hangs while the VM runs -> the verdict is still reported" \
   test "$(run_vbox_hang startvm)" = 0
assert "vbox boot: VirtualBox hangs while the VM runs -> VM, service and files are gone" vbox_hang_is_clean
assert "vbox boot: VirtualBox hangs after the guest has shut down -> the verdict is still reported" \
   test "$(run_vbox_hang guest-end)" = 0
assert "vbox boot: VirtualBox hangs after the guest has shut down -> service and files are gone" vbox_hang_is_clean
mkdir -- "${vbox_other}/bin"
printf '%s\n' '#!/bin/bash' 'exit 1' > "${vbox_other}/bin/pkill"
chmod +x "${vbox_other}/bin/pkill"
assert "vbox boot: the VM process cannot be killed -> SETUP, although the verdict landed" \
   test "$(PATH="${vbox_other}/bin:${PATH}" run_vbox_hang startvm)" = "${SETUP_RC}"
## Fails on the first look at the VM process. When asked again, the VM has ended.
mkdir -- "${vbox_other}/bin-pgrep"
cat > "${vbox_other}/bin-pgrep/pgrep" <<EOF
#!/bin/bash
if [ "\$1" = --uid ] && [ ! -e "${vbox_other}/pgrep-failed" ]; then
   touch -- "${vbox_other}/pgrep-failed"
   exit 2
fi
exec $(type -P pgrep) "\$@"
EOF
chmod +x "${vbox_other}/bin-pgrep/pgrep"
assert "vbox boot: the VM process was never seen because pgrep failed -> SETUP, although the verdict landed" \
   test "$(PATH="${vbox_other}/bin-pgrep:${PATH}" run_vbox_hang guest-end)" = "${SETUP_RC}"
assert "vbox boot: VirtualBox hangs during the removal -> the verdict is still reported" \
   test "$(run_vbox_hang unregistervm)" = 0
assert "vbox boot: VirtualBox hangs during the removal -> VM, service and files are gone" vbox_hang_is_clean
assert "vbox boot: VirtualBox hangs while the VM is created -> SETUP" \
   test "$(run_vbox_hang createvm)" = "${SETUP_RC}"
assert "vbox boot: VirtualBox hangs while the VM is created -> service and files are gone" vbox_hang_is_clean
assert "vbox boot: VirtualBox hangs -> a process that only reads the log survives" \
   test_alive "$(cat "${vcalls}.reader")"
assert "vbox boot: VirtualBox hangs -> the VM of another run survives" test_alive "${vbox_other_vm}"
assert "vbox boot: VirtualBox hangs -> the service of another run survives" test_alive "${vbox_other_service}"
kill -s KILL -- "${vbox_other_vm}" "${vbox_other_service}"
wait "${vbox_other_vm}" "${vbox_other_service}" 2>/dev/null || true
vbox_term="$(mktemp --directory -- "${work}/vb.XXXXXX")"
cat > "${vbox_term}/run" <<'EOF'
#!/bin/bash
set -o errexit -o nounset -o pipefail
source "$1"
trap qit_cleanup EXIT
qit_boot_vbox "$2/disk.qcow2" "$3" vm-test "$2/shots" 60 bios "$2/serial/serial.log"
EOF
## $1 the call to wait for  $2 pid|group
## $3 hold: the conversion ends only after the signal, burst: many signals,
##    all-during-removal: a second signal, to every process, while the VM is being removed,
##    all-nonstop: signals to every process without a pause, until the VM is being removed
terminate_vbox_boot() {
   local i pid target release=""
   if [ "${3:-}" = hold ]; then
      release="${vbox_term}/release"
   fi
   truncate --size=0 -- "${vcalls}"
   ## An own process group, so that the group can be terminated without this test.
   VBOXMANAGE="${bstub}/VBoxManage" QEMU_IMG="${bstub}/qemu-img" TESSERACT=true SUDO="${bstub}/sudo-home" \
      QIT_TEST_CALLS="${vcalls}" QUBES_BOOT_VERDICT_WAIT=60 QIT_TEST_CONVERT_RELEASE="${release}" \
      setsid bash "${vbox_term}/run" "${tool}" "${vbox_term}" "${me_user}" >/dev/null 2>&1 &
   pid="$!"
   for (( i = 0; i < 100; i++ )); do
      if grep --quiet -- "$1" "${vcalls}"; then
         break
      fi
      sleep 0.1
   done
   target="${pid}"
   if [ "$2" = group ]; then
      target="-${pid}"
   fi
   kill -s TERM -- "${target}"
   if [ "${3:-}" = burst ]; then
      for (( i = 0; i < 40; i++ )); do
         sleep 0.05
         kill -s TERM -- "${target}" 2>/dev/null || break
      done
   fi
   if [ "${3:-}" = all-nonstop ]; then
      for (( i = 0; i < 2000; i++ )); do
         pkill --signal TERM --session "${pid}" || break
         if grep --quiet 'unregistervm vm-test' "${vcalls}"; then
            break
         fi
      done
   fi
   if [ "${3:-}" = all-during-removal ]; then
      for (( i = 0; i < 100; i++ )); do
         if grep --quiet 'unregistervm vm-test' "${vcalls}"; then
            break
         fi
         sleep 0.1
      done
      ## Like a stopped systemd unit. setsid gave these processes a session of their own.
      pkill --signal TERM --session "${pid}" || true
   fi
   if [ -n "${release}" ]; then
      sleep 1
      touch -- "${release}"
   fi
   wait "${pid}" || true
   ## The signals can end the caller of qubes-vbox-boot first. What still runs would write into the calls
   ## and the disk of the next test. A zombie does nothing any more.
   for (( i = 0; i < 300; i++ )); do
      pgrep --runstates D,R,S,T --session "${pid}" >/dev/null || return 0
      sleep 0.1
   done
   printf '%s\n' "terminate_vbox_boot: processes still run after 30 seconds, killing them" >&2
   pkill --signal KILL --session "${pid}" || true
}
vbox_term_is_clean() {
   grep --quiet 'unregistervm vm-test --delete' "${vcalls}" && [ ! -e "${vbox_term}/vbox/vm-test/disk.vdi" ]
}
terminate_vbox_boot 'startvm vm-test' pid
assert "vbox boot: terminated while the VM runs -> VM and disk are gone" vbox_term_is_clean
terminate_vbox_boot 'startvm vm-test' group
assert "vbox boot: the whole process group terminated -> VM and disk are gone" vbox_term_is_clean
## Slows down the start of remove_vm, so that a signal surely arrives before its first command.
cat > "${vbox_term}/slow-remove" <<'EOF'
if [ "${0##*/}" = qubes-vbox-boot ]; then
   ## Shadows the builtin, with which remove_vm starts to ignore the signals.
   trap() {
      if [ "${FUNCNAME[1]:-}" = remove_vm ]; then
         sleep 0.3 || true
      fi
      builtin trap "$@"
   }
fi
EOF
BASH_ENV="${vbox_term}/slow-remove" terminate_vbox_boot 'startvm vm-test' group burst
assert "vbox boot: many signals in a row -> VM and disk are gone" vbox_term_is_clean
QIT_TEST_REMOVE_IS_SLOW=1 terminate_vbox_boot 'startvm vm-test' pid all-during-removal
assert "vbox boot: every process terminated during the VM removal -> it still finishes" \
   grep --quiet '^removed$' "${vcalls}"
assert "vbox boot: every process terminated during the VM removal -> VM and disk are gone" vbox_term_is_clean
## Signals also arrive while a VBoxManage call is only starting. Slow programs make that moment long.
mkdir -- "${vbox_term}/slow-start"
for slow_program in env timeout; do
   printf '%s\n' '#!/bin/bash' 'sleep 0.2 || true' "exec $(type -P "${slow_program}") \"\$@\"" \
      > "${vbox_term}/slow-start/${slow_program}"
   chmod +x "${vbox_term}/slow-start/${slow_program}"
done
PATH="${vbox_term}/slow-start:${PATH}" terminate_vbox_boot 'startvm vm-test' pid all-nonstop
assert "vbox boot: every process terminated without a pause -> VM and disk are gone" vbox_term_is_clean
QIT_TEST_CREATE_IS_SLOW=1 terminate_vbox_boot 'createvm --name vm-test' pid
assert "vbox boot: terminated while the VM is created -> the VM is gone" vbox_term_is_clean
assert "vbox boot: terminated while the VM is created -> the VM is never started" \
   test "$(grep --count 'startvm vm-test' "${vcalls}")" = 0
PATH="${vbox_term}/slow-start:${PATH}" QIT_TEST_CREATE_IS_SLOW=1 QIT_TEST_CREATE_RC=1 \
   terminate_vbox_boot 'createvm --name vm-test' pid all-nonstop
assert "vbox boot: terminated without a pause while creating the VM fails -> the VM is gone" vbox_term_is_clean
terminate_vbox_boot '^convert$' pid hold
assert "vbox boot: terminated during the disk conversion -> VM and disk are gone" vbox_term_is_clean
## Also proves that the signal arrived during the conversion: modifyvm is the step after it.
assert "vbox boot: terminated during the disk conversion -> the VM setup does not go on" \
   test "$(grep --count 'modifyvm vm-test' "${vcalls}")" = 0
vbox_blocked="$(mktemp --directory -- "${work}/vb.XXXXXX")"
printf '%s\n' 'a file where the settings folder belongs' > "${vbox_blocked}/settings"
vbox_blocked_rc=0
VBOXMANAGE="${bstub}/VBoxManage" QIT_TEST_CALLS="${vcalls}" \
   "${here}/../../libexec/image-test/qubes-vbox-boot" "${vbox_blocked}/disk.qcow2" vm-test bios \
   "${vbox_blocked}/serial.log" "${vbox_blocked}" "${vbox_blocked}" >/dev/null 2>&1 || vbox_blocked_rc=$?
assert "vbox boot: no settings folder -> SETUP" test "${vbox_blocked_rc}" = "${SETUP_RC}"

## --- qit_wait_for_verdict: a sentinel landing DURING the final sleep is still accepted (#31, coderabbit) ---
## The in-loop check runs, then sleeps, then the timeout trips -- a sentinel arriving in that last sleep
## window would be missed without a post-loop final check, failing a boot whose verdict IS present. The
## SLEEP stub writes the sentinel on its FIRST call, so every in-loop check misses it and ONLY the final
## check can catch it. CANARY: without the final check -> rc 1.
wv_dir="$(mktemp --directory -- "${work}/wv.XXXXXX")"
wv_serial="${wv_dir}/serial.log"
## no pre-create: a missing log reads as -s false (the normal "no verdict yet"), and the SLEEP stub's
## append creates it -- so the first in-loop check misses and only the post-loop final check can match.
cat > "${wv_dir}/sleep-emit" <<EOF
#!/bin/bash
## first call seeds the sentinel (simulates it landing during the wait), then behaves as sleep.
printf 'QUBES_BOOTTEST_VERDICT systemcheck=0 remount_secure=ok failed_units=none\n' >> "${wv_serial}"
exit 0
EOF
chmod +x "${wv_dir}/sleep-emit"
wv_rc=0
SLEEP="${wv_dir}/sleep-emit" \
   qit_wait_for_verdict "${wv_serial}" 3 >/dev/null 2>&1 || wv_rc=$?
assert "qit_wait_for_verdict: a sentinel arriving during the final sleep -> rc 0 (post-loop final check)" \
   test "${wv_rc}" = 0

## The progress trace shows the guest's last step without any control byte.
printf '%s\n' $'QUBES_BOOTTEST_STEP boot\033[2Jing' > "${wv_dir}/step.log"
wv_trace="$(SLEEP=true qit_wait_for_verdict "${wv_dir}/step.log" 60 2>&1 || true)"
assert "qit_wait_for_verdict: the guest step is traced" \
   grep --quiet 'last-step=.*boot.*ing' <<< "${wv_trace}"
assert "qit_wait_for_verdict: the traced step carries no ESC" \
   test "${wv_trace}" = "${wv_trace//$'\033'/}"
{ printf '%s' 'QUBES_BOOTTEST_STEP '; head --bytes=2097152 /dev/zero | tr '\0' '\033'; printf '%s\n' ""; } > "${wv_dir}/long.log"
wv_start="${SECONDS}"
SLEEP=true qit_wait_for_verdict "${wv_dir}/long.log" 60 >/dev/null 2>&1 || true
assert "qit_wait_for_verdict: a huge hostile step line does not stall the poll" \
   test "$(( SECONDS - wv_start ))" -lt 20

## REGRESSION (agy): the prune .active fd is opened READ-ONLY ('<', no O_CREAT/O_TRUNC). A '>' open
## (a) would RECREATE .active if a concurrent pruner unlinked it in the [ -e ]..open window -- making
## that pruner's rmdir fail ENOTEMPTY -- and (b) TRUNCATES the file at open. Probe the mode
## deterministically (root-independent): put a sentinel in .active, NO-OP safe-rm so the dir survives,
## and assert the sentinel is intact -- a '>' open would have truncated it to empty.
pr_ro="${work}/prune-ro-active"
mk_run "${pr_ro}/${nm}.1" "2026-08-01T00:00:00"
printf '%s\n' 'ACTIVESENTINEL' > "${pr_ro}/${nm}.1/.active"
QUBES_IMAGE_TEST_KEEP_RUNS=1 SAFE_RM=true qit_prune_old_runs "${pr_ro}" "${nm}"
assert "prune: opens .active READ-ONLY (no O_TRUNC/O_CREAT) -- content not truncated at open" \
   grep --quiet --fixed-strings -- 'ACTIVESENTINEL' "${pr_ro}/${nm}.1/.active"

## REGRESSION (agy): qubes_ingest_add_local_repo_source is guarded like its sibling local-repo steps --
## a missing host generator makes it return 1; UNGUARDED under errexit that aborts qit_ingest with a
## bare 1 (mapped to product FAIL) instead of SETUP_RC=2 (INCONCLUSIVE). Drive the REAL qit_ingest with
## its heavy loop/mount/extract steps stubbed and add_local_repo_source forced to fail; the exit must be
## SETUP_RC (=2). A CHILD bash: its errexit-abort must not be masked by the '|| rc=$?' capture here.
addrepo_rc=0
cat > "${work}/qi-losetup" <<'EOF'
#!/bin/bash
printf '%s\n' "losetup $*" >> "${QI_LOG}"
EOF
chmod +x -- "${work}/qi-losetup"
# shellcheck disable=SC2016  ## $1/$2/$(id) are evaluated by the CHILD bash (its -c program), not here
QI_LOG="${work}/qi-log" LOSETUP="${work}/qi-losetup" "${BASH:-bash}" -c '
   set -o errexit
   source "$1"
   qubes_ingest_extract_rpm() { :; }
   qubes_ingest_attach() { printf "%s\n" "loopdev rootp espp uuid"; }
   qubes_ingest_mount() { printf "%s\n" mount >> "${QI_LOG}"; }
   qubes_ingest_swap_apt_sources() { :; }
   qubes_ingest_neuter_initramfs() { :; }
   qubes_ingest_install_kernel_grub() { :; }
   qubes_ingest_add_local_repo_source() { return 1; }
   qit_ingest rpm bios mirror local "$2/qi-work" "$2/qi-out" "$(id --user --name)" /nonexistent-local-repo
' bash "${tool}" "${work}" >/dev/null 2>&1 || addrepo_rc=$?
assert "qit_ingest: a failed add_local_repo_source maps to SETUP_RC (INCONCLUSIVE, =2), not a bare 1 (FAIL)" \
   test "${addrepo_rc}" -eq 2
## A SIGKILLed run has no teardown, so the loop device must be autoclear as soon as it is mounted.
assert "qit_ingest: marks the loop device autoclear right after mounting" \
   test "$(cat -- "${work}/qi-log")" = "$(printf '%s\n' mount 'losetup --detach loopdev')"

## --- qit_wait_for_verdict: the serial log lives in a TEST_USER-owned dir, read by ROOT. It must not
## --- follow a symlink (read a file TEST_USER cannot -> disclosure) nor block on a FIFO (DoS). ---
## FINDING 7a: a SYMLINKED serial log is not read -- the sentinel in its TARGET must NOT be found.
## RED pre-fix: the grep follows the symlink, reads the target, finds the sentinel, returns 0.
vd_dir="${work}/verdict"
mkdir --parents -- "${vd_dir}"
printf '%s\n' 'QUBES-VERDICT: PASS VERDICT_SENTINEL_TOK' > "${vd_dir}/real-log"
ln --symbolic -- "${vd_dir}/real-log" "${vd_dir}/serial-symlink"
vd_sym_rc=0
SLEEP=true QUBES_VERDICT_SENTINEL='VERDICT_SENTINEL_TOK' \
   qit_wait_for_verdict "${vd_dir}/serial-symlink" 6 >/dev/null 2>&1 || vd_sym_rc=$?
assert "verdict: a SYMLINKED serial log is not read (sentinel in its target is NOT found)" \
   test "${vd_sym_rc}" -ne 0

## FINDING 7b: a FIFO serial log does not hang root's progress read (wc -c < log). timeout=60 so the
## ~60s progress tick fires with SLEEP stubbed instant; an OUTER timeout catches the pre-fix hang.
vd_fifo_dir="${work}/verdict-fifo"
mkdir --parents -- "${vd_fifo_dir}"
mkfifo -- "${vd_fifo_dir}/serial"
vf_start="$(date +%s)"
vf_rc=0
# shellcheck disable=SC2016  ## $1/$2 are the CHILD bash's positional params, expanded there
timeout --kill-after=5 30 "${BASH:-bash}" -c \
   'source -- "$1"; SLEEP=true QUBES_VERDICT_SENTINEL=TOK qit_wait_for_verdict "$2" 60 >/dev/null 2>&1' \
   verdict-fifo "${tool}" "${vd_fifo_dir}/serial" || vf_rc=$?
vf_elapsed=$(( $(date +%s) - vf_start ))
## rc 1 is qit_wait_for_verdict's no-verdict return: the FIFO was correctly NOT read and the wait
## timed out. A missing `timeout`/unsourced tool returns 127 fast, which would pass an elapsed-only
## check WITHOUT running the subject -- so require the no-verdict rc together with the elapsed bound.
vf_ok=false
if [ "${vf_elapsed}" -lt 20 ] && [ "${vf_rc}" -eq 1 ]; then vf_ok=true; fi
assert "verdict: a FIFO serial log does not hang root's read (rc ${vf_rc}, elapsed ${vf_elapsed}s, want rc 1)" \
   test "${vf_ok}" = true

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
[ "${fail}" -eq 0 ] || exit 1
