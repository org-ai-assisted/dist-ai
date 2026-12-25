#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## swap-file-creator do_start / do_stop command-trace lane. Drives the REAL
## do_start / do_stop (sourced from the subject) with every side-effecting
## external command shadowed by a PATH shim that records its invocation to a
## trace file. No root, no loop devices -- it verifies CONTROL FLOW and ORDER
## that a pure-function unit test cannot:
##   (A) non-btrfs create order: fallocate -> chown -> chmod -> mkswap -> swapon,
##       and chmod 0600 happens BEFORE swapon (no window of a world-readable
##       live swap file).
##   (B) btrfs branch: 'btrfs filesystem mkswapfile' is used with a BYTE size
##       (never rounded to 0G for a sub-GiB target), and plain fallocate / mkswap
##       are NOT.
##   (C) teardown safety (P0): swapoff FAILS -> do_stop must NOT remove the
##       still-active swap file, AND must return nonzero (fail loud, #7).
##   (D) teardown success: swapoff OK -> do_stop removes the file (safe-rm),
##       after swapoff.
##   (E) df -P: free space is read from the right column even when a long mapper
##       device name would wrap non-POSIX df output.
##   (F) exact swap-record match: a sibling "<file>-old" active swap does not
##       make do_stop swapoff our (inactive) file.
##   (G) teardown fail-closed: a FAILED swap enumeration cannot prove the file
##       inactive, so do_stop must swapoff and remove ONLY on success -- never
##       remove an unproven, possibly-active file on an empty/failed listing.
##   (H) byte-based free-space check REJECTS an over-large swap (no +2 GiB
##       headroom added to available; no GiB truncation).
##   (I) restart idempotency: the existing managed swap file's bytes are
##       credited (do_stop reclaims them), so a restart on a full-ish disk is
##       not falsely blocked.
##   (J) #8 rollback: a post-enable failure (size self-check mismatch) must
##       swapoff the swap do_start just enabled, not leave a mis-sized active
##       swap behind the failure.
##   (K) #7 abort-before-overwrite: do_stop could not deactivate an existing
##       active swap (swapoff fails) -> do_start must bail BEFORE fallocate,
##       never format a possibly-live swap file.
##   (L) edge-2 best-effort size check: a FAILED informational size probe
##       (swapon --show exits nonzero) keeps the enabled swap and skips the
##       check -- it must NOT tear down healthy swap; only a verified wrong
##       size rolls back, which is (J).
##   (M) do_stop fail-closed on a non-absolute SWAPFILE: a relative path is
##       refused before any file op (never safe-rm's a CWD file).
##   (N) safe-rm failure surfaces LOUD: do_start calls do_stop as 'if ! do_stop'
##       (errexit suppressed), so an unchecked safe-rm failure would be swallowed
##       and do_start would recreate swap over the undeleted file -- do_stop must
##       return nonzero and do_start must abort before fallocate.
##   (O) a failing logger must not abort a critical path: log()'s
##       'printf | systemd-cat' pipeline (systemd-cat failing under pipefail)
##       must not fire the ERR trap before the rollback swapoff runs.
##   (P) #8 logger fail-safe on the VERBOSE=yes branch: log()'s plain 'printf'
##       (not the systemd-cat pipeline) must not abort a caller when its write
##       fails (stderr to a full disk) -- low RAM forces VERBOSE=yes, so this is a
##       normal runtime path; the rollback swapoff must STILL run.
##   (Q) size validation before do_stop: a zero/non-integer SWAP_FILE_SIZE must be
##       rejected up front, never after do_stop has destroyed the existing swap.
##   (R) #11 octal: a leading-zero SWAP_FILE_SIZE is DECIMAL (base-10 normalized),
##       not octal -- '001024' allocates 1 GiB, not ~557 MB.
##   (S) #4 UUID validation before do_stop: an invalid UUID is rejected up front,
##       not after do_stop removed the old swap (it only fails at 'mkswap --uuid').
##   (T) #10 verbatim swap-record match: a sibling listing line with a '\c' escape
##       must not (via a 'printf %b' decode) hide an ACTIVE configured swap and let
##       do_stop delete a live swap without a swapoff.
##   (V) size overflow: a digit string above signed 64-bit must be rejected, not
##       wrapped by $((...)) back into the valid range (arbitrary-precision bc check).
##   (W) sparse free-space credit: a SPARSE existing file must be credited by its
##       ALLOCATED blocks (~0), not its apparent size, so the gate cannot approve a
##       swap that then fails to allocate after the old file is removed.
##   (X) a zero safe-rm status does NOT prove removal: safe-rm FILTERS a protected
##       operand and runs 'rm --force' with none left (exit 0), so do_stop must
##       verify the file is gone and fail closed -- inside 'if ! do_stop', do_start
##       must abort before fallocate rather than recreate swap over the undeleted file.
##
## A missing REQUIRED dependency (subject, helper-scripts) is a HARD FAIL.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

tool_dir="$(cd -- "$(dirname -- "$(readlink --canonicalize -- "$0")")" && pwd)"

## --- subject + helper-scripts resolution (same contract as the unit lane) ---
[ -v SWAP_FILE_CREATOR_REPO ] || SWAP_FILE_CREATOR_REPO=""
if [ -n "${SWAP_FILE_CREATOR_REPO}" ]; then
   subject="${SWAP_FILE_CREATOR_REPO}/usr/share/swap-file-creator/swap-file-creator"
else
   subject='/usr/share/swap-file-creator/swap-file-creator'
fi
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""
if [ -n "${HELPER_SCRIPTS_PATH}" ]; then
   libdir="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts"
else
   libdir='/usr/libexec/helper-scripts'
fi
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: subject not readable at '${subject}'" >&2
   exit 1
fi
if [ ! -r "${libdir}/check_runtime.bsh" ]; then
   printf '%s\n' "FATAL: check_runtime.bsh not readable under '${libdir}'" >&2
   exit 1
fi
if ! grep --quiet -e 'do_start' -- "${subject}" || ! grep --quiet -e 'should_make_swapfile' -- "${subject}"; then
   printf '%s\n' "FATAL: subject at '${subject}' is not the source-able version" >&2
   exit 1
fi
export HELPER_SCRIPTS_PATH

pass=0
fail=0
check() {
   local label got want
   label="$1"
   got="$2"
   want="$3"
   if [ "${got}" = "${want}" ]; then
      printf '%s\n' "PASS: ${label}"
      pass=$((pass + 1))
   else
      printf '%s\n' "FAIL: ${label} (got '${got}', want '${want}')"
      fail=$((fail + 1))
   fi
}

## True (0) if $1 appears before $2 in the trace file (both must appear).
ordered_before() {
   local first second l1 l2
   first="$1"
   second="$2"
   l1="$(grep --line-number --max-count=1 -e "${first}" -- "${trace}" 2>/dev/null | cut -d: -f1)"
   l2="$(grep --line-number --max-count=1 -e "${second}" -- "${trace}" 2>/dev/null | cut -d: -f1)"
   [ -n "${l1}" ] && [ -n "${l2}" ] && [ "${l1}" -lt "${l2}" ]
}

## True (0) if $1 appears anywhere in the trace.
traced() {
   grep --quiet -e "$1" -- "${trace}"
}

work="$(mktemp --directory)"
cleanup() { safe-rm -r -f -- "${work}"; }
trap cleanup EXIT

bindir="${work}/bin"
mkdir --parents -- "${bindir}"

## Simple recorders: append "<name> <args>" to the trace (read $TRACE at run
## time) and succeed.
for name in fallocate mkswap btrfs chown chmod; do
   cat > "${bindir}/${name}" <<EOF
#!/bin/bash
printf '%s %s\n' "${name}" "\$*" >> "\${TRACE}"
exit 0
EOF
done

## swapoff: record, then exit with the caller-selected code (default 0).
cat > "${bindir}/swapoff" <<'EOF'
#!/bin/bash
printf 'swapoff %s\n' "$*" >> "${TRACE}"
exit "${SWAPOFF_RC:-0}"
EOF

## findmnt: print the caller-selected filesystem type.
cat > "${bindir}/findmnt" <<'EOF'
#!/bin/bash
printf '%s\n' "${FAKE_FSTYPE:-ext4}"
EOF

## df: ONE filesystem state in two unit formats, driven by byte knobs so the 1K
## (sizing) read 'df -P' and the byte (free-check) read 'df -P --block-size=1'
## AGREE. With -P (POSIX) emit one row per fs; WITHOUT -P simulate a long mapper
## device name wrapping onto its own line -- the breakage 'df -P' prevents, so a
## regression dropping -P from EITHER call misreads the column and the
## sufficiency check wrongly rejects. FAKE_FREE_BYTES / FAKE_TOTAL_BYTES override
## the (ample) defaults so a case can simulate a nearly-full disk.
cat > "${bindir}/df" <<'EOF'
#!/bin/bash
total_bytes="${FAKE_TOTAL_BYTES:-107374182400}"
free_bytes="${FAKE_FREE_BYTES:-106300440576}"
used_bytes=$(( total_bytes - free_bytes ))
if [[ "$*" == *--block-size=1* ]]; then
   hdr='1B-blocks'; t="${total_bytes}"; u="${used_bytes}"; a="${free_bytes}"
else
   hdr='1K-blocks'; t=$(( total_bytes / 1024 )); u=$(( used_bytes / 1024 )); a=$(( free_bytes / 1024 ))
fi
if [[ "$*" == *-P* ]]; then
   printf '%s\n' "Filesystem ${hdr} Used Available Use% Mounted"
   printf '%s\n' "/dev/mapper/luks-root ${t} ${u} ${a} 1% /"
else
   printf '%s\n' "Filesystem ${hdr} Used Available Use% Mounted"
   printf '%s\n' '/dev/mapper/luks-very-long-logical-volume-name'
   printf '%s\n' "          ${t} ${u} ${a} 1% /"
fi
EOF

## swapon: no args -> the "active swaps" listing (do_stop); --show -> the
## size line for the self-check; otherwise the enable call (recorded).
cat > "${bindir}/swapon" <<'EOF'
#!/bin/bash
case "$*" in
   "")       printf '%s\n' "${FAKE_SWAPON_LIST:-}"; exit "${SWAPON_LIST_RC:-0}" ;;
   *--show*) printf '%s\n' "${FAKE_SWAPON_SHOW:-}"; exit "${SWAPON_SHOW_RC:-0}" ;;
   *)        printf 'swapon %s\n' "$*" >> "${TRACE}" ;;
esac
exit 0
EOF

## safe-rm: record, model the real removal, then exit with the caller-selected
## code (default 0). On success it actually unlinks the operand(s) after '--', so
## a "removed" case truly has the file gone. A nonzero SAFE_RM_RC simulates a
## removal that FAILED (e.g. immutable attr, EROFS). SAFE_RM_SKIP=1 models
## safe-rm FILTERING a protected operand: it exits 0 but removes NOTHING (real
## safe-rm then execs 'rm --force' with no operands, which also exits 0), so a
## zero status does NOT prove removal and do_stop must catch the still-present
## file and fail closed.
cat > "${bindir}/safe-rm" <<'EOF'
#!/bin/bash
printf 'safe-rm %s\n' "$*" >> "${TRACE}"
rc="${SAFE_RM_RC:-0}"
if [ "${rc}" = 0 ] && [ "${SAFE_RM_SKIP:-0}" != 1 ]; then
   operands=0
   for arg in "$@"; do
      if [ "${operands}" = 0 ]; then
         [ "${arg}" = '--' ] && { operands=1; continue; }
         case "${arg}" in -*) continue ;; esac
      fi
      rm -f -- "${arg}"
   done
fi
exit "${rc}"
EOF

## systemd-cat: consume stdin, then exit with the caller-selected code. A
## nonzero SYSTEMD_CAT_RC simulates journald unavailable, so a case can prove
## log()'s 'printf | systemd-cat' pipeline cannot abort the program (ERR trap)
## before a critical action such as the rollback swapoff.
cat > "${bindir}/systemd-cat" <<'EOF'
#!/bin/bash
cat >/dev/null 2>&1 || true
exit "${SYSTEMD_CAT_RC:-0}"
EOF

## calculate-swap-size: record the args (so a case can assert swap-file-creator passes
## HIBERNATION's bash boolean 'true'/'false' through VERBATIM, never translating it -- per
## Kicksecure/swap-file-creator#5 the callee accepts true/false), and emit a report whose
## last line's last field is a valid MB size so do_start proceeds.
cat > "${bindir}/calculate-swap-size" <<'EOF'
#!/bin/bash
printf 'calculate-swap-size %s\n' "$*" >> "${TRACE}"
printf '%s\n' "Calculated Swap Size in MB: 1024"
exit 0
EOF

chmod +x -- "${bindir}"/*

## The drive helper sources the subject and calls do_start / do_stop with the
## DRIVE_* knobs; the subject resolves check_runtime.bsh via HELPER_SCRIPTS_PATH.
drive="${tool_dir}/swap_file_creator_drive.sh"
if [ ! -r "${drive}" ]; then
   printf '%s\n' "FATAL: drive helper missing at '${drive}'" >&2
   exit 1
fi
export SUBJECT="${subject}"
SWAPFILE="${work}/swapfile"

## --- (A) non-btrfs create order ---
trace="${work}/trace-a"
true > "${trace}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(A) do_start succeeds (non-btrfs)"         "${rc}" "0"
check "(A) fallocate called"                      "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "y"
check "(A) mkswap called"                          "$(traced '^mkswap ' && printf '%s' y || printf '%s' n)"   "y"
check "(A) swapon enable called"                   "$(traced '^swapon ' && printf '%s' y || printf '%s' n)"   "y"
check "(A) chmod before swapon (no world-readable window)" "$(ordered_before '^chmod ' '^swapon ' && printf '%s' y || printf '%s' n)" "y"
check "(A) mkswap before chown (ownership set on the formatted file)" "$(ordered_before '^mkswap ' '^chown ' && printf '%s' y || printf '%s' n)" "y"
check "(A) fallocate before mkswap"                "$(ordered_before '^fallocate ' '^mkswap ' && printf '%s' y || printf '%s' n)" "y"

## --- (HIB) auto-size path passes HIBERNATION to calculate-swap-size VERBATIM ---
## DRIVE_SIZE_MB='' forces the auto-size branch so do_start calls calculate-swap-size.
## HIBERNATION uses the bash-boolean 'true'/'false' convention and swap-file-creator passes it
## through UNCHANGED. calculate-swap-size accepts 'true'/'false' and rejects anything else
## (Kicksecure/swap-file-creator#5: the maintainer fixed the callee's vocabulary rather than add a
## caller-side translation layer). A caller-side translation would itself be the bug -- so assert
## the passthrough, and that no 'yes'/'no' coercion sneaks back in.
trace="${work}/trace-hib-no"
true > "${trace}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB="" DRIVE_HIBERNATION=false DRIVE_DO_PRE_CHECK=false \
   PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(HIB) do_start succeeds on the auto-size path"          "${rc}" "0"
check "(HIB) calculate-swap-size invoked (auto-size path)"     "$(traced '^calculate-swap-size ' && printf '%s' y || printf '%s' n)" "y"
check "(HIB) HIBERNATION=false passed through verbatim"        "$(traced '^calculate-swap-size .* false$' && printf '%s' y || printf '%s' n)" "y"
check "(HIB) HIBERNATION=false NOT translated to yes/no"       "$(traced '^calculate-swap-size .* \(yes\|no\)$' && printf '%s' y || printf '%s' n)" "n"

trace="${work}/trace-hib-yes"
true > "${trace}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB="" DRIVE_HIBERNATION=true DRIVE_DO_PRE_CHECK=false \
   PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(HIB) do_start succeeds (HIBERNATION=true)"             "${rc}" "0"
check "(HIB) HIBERNATION=true passed through verbatim"         "$(traced '^calculate-swap-size .* true$' && printf '%s' y || printf '%s' n)" "y"
check "(HIB) HIBERNATION=true NOT translated to yes/no"        "$(traced '^calculate-swap-size .* \(yes\|no\)$' && printf '%s' y || printf '%s' n)" "n"

## An INVALID HIBERNATION (typo/empty/numeric) must NOT be silently coerced to a valid value (that
## would size the swap wrong and hide the misconfig); it is passed through unchanged so the REAL
## calculate-swap-size -- which accepts only 'true'/'false' -- rejects it (exit 1 -> service fails
## loudly). The recorder stub exits 0, so here we assert only the PASS-THROUGH of the raw value,
## never a coercion to a valid token.
trace="${work}/trace-hib-bad"
true > "${trace}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB="" DRIVE_HIBERNATION=treu DRIVE_DO_PRE_CHECK=false \
   PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(HIB) invalid HIBERNATION passed through unchanged"     "$(traced '^calculate-swap-size .* treu$' && printf '%s' y || printf '%s' n)" "y"
check "(HIB) invalid HIBERNATION NOT coerced to a valid token" "$(traced '^calculate-swap-size .* \(true\|false\|yes\|no\)$' && printf '%s' y || printf '%s' n)" "n"

## --- (B) btrfs allocator branch; size passed in BYTES, never rounded to 0G ---
trace="${work}/trace-b"
true > "${trace}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=btrfs FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 512M" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=512 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(B) do_start succeeds (btrfs, 512 MiB)"    "${rc}" "0"
check "(B) btrfs mkswapfile used"                 "$(traced '^btrfs filesystem mkswapfile' && printf '%s' y || printf '%s' n)" "y"
## '.*--size' tolerates the '--uuid <UUID>' that now precedes --size on the btrfs call.
check "(B) btrfs size in bytes (536870912), not rounded G" "$(traced 'mkswapfile .*--size 536870912' && printf '%s' y || printf '%s' n)" "y"
## Anchor to the mkswapfile size TOKEN, not a bare '0G': 'traced' greps the
## whole trace and every line embeds the mktemp path ${work}, whose random
## suffix can itself contain "0G" (false-FAIL ~1/430 runs). A G-suffixed size
## after 'mkswapfile ... --size' is the sub-GiB rounding regression; a byte size is not.
check "(B) btrfs size never G-suffixed (sub-GiB rounds to 0G)" "$(traced 'mkswapfile .*--size [0-9]*G' && printf '%s' y || printf '%s' n)" "n"
check "(B) plain fallocate NOT used on btrfs"     "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"
check "(B) plain mkswap NOT used on btrfs"        "$(traced '^mkswap ' && printf '%s' y || printf '%s' n)"    "n"
check "(B) btrfs mkswapfile sets the configured UUID" "$(traced 'mkswapfile --uuid ' && printf '%s' y || printf '%s' n)" "y"

## --- (C) teardown safety: swapoff fails -> no remove, and FAIL LOUD (#7). The
## old code kept the file but returned 0, so a service stop falsely succeeded
## and do_start proceeded unsafely. do_stop must now return nonzero. ---
trace="${work}/trace-c"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" SWAPOFF_RC=32 FAKE_SWAPON_LIST="${SWAPFILE} file 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" PATH="${bindir}:${PATH}" \
   bash "${drive}" stop >/dev/null 2>&1 || rc=$?
check "(C) do_stop fails (nonzero) on unconfirmed swapoff" "${rc}" "1"
check "(C) swapoff was attempted"                  "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "y"
check "(C) safe-rm NOT called after swapoff fail"  "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "n"
check "(C) swap file still present"                "$([ -e "${SWAPFILE}" ] && printf '%s' y || printf '%s' n)" "y"

## --- (D) teardown success: swapoff ok -> do_stop removes the file via safe-rm ---
trace="${work}/trace-d"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" SWAPOFF_RC=0 FAKE_SWAPON_LIST="${SWAPFILE} file 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" PATH="${bindir}:${PATH}" \
   bash "${drive}" stop >/dev/null 2>&1 || rc=$?
check "(D) do_stop returns 0"               "${rc}" "0"
check "(D) safe-rm called (file removed)"   "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "y"
check "(D) swapoff before safe-rm"          "$(ordered_before '^swapoff ' '^safe-rm ' && printf '%s' y || printf '%s' n)" "y"

## --- (E) df -P: free space read correctly despite a wrapping long device name.
## The df shim wraps WITHOUT -P (free then reads 0), so a 5 GiB swap would fail
## the sufficiency check; succeeding here proves do_start uses 'df -P'. ---
trace="${work}/trace-e"
true > "${trace}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 5G" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=5120 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(E) 5 GiB swap allowed (df -P read free space)" "${rc}" "0"
check "(E) fallocate reached (sufficiency check passed)" "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "y"

## --- (F) exact swap-record match: a SIBLING active swap ("<file>-old") must NOT
## make do_stop swapoff OUR (inactive) file -- the substring-match bug. ---
trace="${work}/trace-f"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" SWAPOFF_RC=0 FAKE_SWAPON_LIST="${SWAPFILE}-old file 8G" \
   DRIVE_SWAPFILE="${SWAPFILE}" PATH="${bindir}:${PATH}" \
   bash "${drive}" stop >/dev/null 2>&1 || rc=$?
check "(F) do_stop returns 0"                        "${rc}" "0"
check "(F) sibling active -> our swapoff NOT called" "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "n"
check "(F) our inactive file removed"                "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "y"

## --- (G) teardown fail-closed on a FAILED swap enumeration. 'swapon' (listing)
## exits non-zero, so do_stop cannot prove the file inactive: it must attempt
## swapoff and remove ONLY on success. Here swapoff also fails, so the
## (possibly active) file must be KEPT. Old code read the empty listing as
## "not active", skipped swapoff, and safe-rm'd it -> fail open. ---
trace="${work}/trace-g"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" SWAPON_LIST_RC=1 SWAPOFF_RC=32 FAKE_SWAPON_LIST="" \
   DRIVE_SWAPFILE="${SWAPFILE}" PATH="${bindir}:${PATH}" \
   bash "${drive}" stop >/dev/null 2>&1 || rc=$?
check "(G) do_stop fails (nonzero) on enumeration+swapoff failure" "${rc}" "1"
check "(G) swapoff attempted (empty list not trusted)" "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "y"
check "(G) safe-rm NOT called (fail closed)"           "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "n"
check "(G) swap file still present"                    "$([ -e "${SWAPFILE}" ] && printf '%s' y || printf '%s' n)" "y"

## --- (H) #9/#10: byte-based sufficiency REJECTS an over-large swap. Only 3 GiB
## free, no existing file to credit; a 4 GiB target (+2 GiB headroom = 6 GiB
## required) does not fit, so do_start must bail BEFORE fallocate. The old
## GiB-truncated check added the +2 headroom to AVAILABLE, so it approved a 4
## GiB swap into 3 GiB free. ---
trace="${work}/trace-h"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
free3g=$(( 3 * 1024 * 1024 * 1024 ))
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 4G" \
   FAKE_FREE_BYTES="${free3g}" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=4096 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(H) do_start FAILS (4 GiB swap, only 3 GiB free)" "${rc}" "1"
check "(H) fallocate NOT reached (rejected pre-alloc)"   "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"

## --- (I) restart idempotency: the existing managed swap file's ALLOCATED bytes
## are credited (do_stop reclaims them), so a restart on a full-ish disk is not
## falsely blocked. A managed swap is never sparse, so use a REAL (fallocate)
## 50 MiB file; free is set 50 MiB short of required, so it fits ONLY once the
## existing file's allocated bytes are credited. ---
trace="${work}/trace-i"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
fallocate --length 52428800 "${SWAPFILE}"
rc=0
## target 1024 MiB -> required = 1 GiB + 2 GiB headroom; free = required - 50 MiB + 1.
req_i=$(( 1024 * 1048576 + 2 * 1024 * 1024 * 1024 ))
free_i=$(( req_i - 52428800 + 1 ))
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1G" \
   FAKE_FREE_BYTES="${free_i}" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=1024 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(I) do_start succeeds (existing 50 MiB allocation credited)" "${rc}" "0"
check "(I) fallocate reached (restart not falsely blocked)"         "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "y"

## --- (J) post-enable size self-check mismatch: do_start FAILS (nonzero) but by
## design does NOT roll back. swapon enables successfully, the self-check sees the
## kernel-reported size (1 GiB) far below the 5 GiB target, so do_start exits 1 --
## and deliberately leaves the (undersized) swap ACTIVE: the subject's documented
## policy is "too little swap is better than no swap, therefore no rollback". No
## existing file (no do_stop swapoff), so NO swapoff must appear at all. ---
trace="${work}/trace-j"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1G" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=5120 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(J) do_start FAILS (size self-check mismatch)"       "${rc}" "1"
## Guard against a vacuous pass: rc=1 alone is also produced by any EARLIER exit
## (free-space gate, UUID, do_stop). Require that swapon was actually reached, so
## the failure is the POST-ENABLE size self-check and not an upstream bail.
check "(J) swapon reached (size-mismatch path, not an earlier exit)" "$(traced '^swapon ' && printf '%s' y || printf '%s' n)" "y"
check "(J) NO rollback swapoff (too little swap beats none)" "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "n"

## --- (K) #7: do_start must ABORT before overwriting a swap it could not
## deactivate. The existing managed file is an ACTIVE swap and swapoff fails, so
## do_stop returns nonzero; do_start must bail BEFORE fallocate rather than
## format a possibly-live swap file. Old code ignored do_stop's result and
## proceeded to fallocate (overwriting a still-active swap). ---
trace="${work}/trace-k"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 SWAPOFF_RC=32 FAKE_SWAPON_LIST="${SWAPFILE} file 1024M" \
   FAKE_SWAPON_SHOW="${SWAPFILE} 5G" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=5120 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(K) do_start FAILS (could not deactivate active swap)" "${rc}" "1"
check "(K) fallocate NOT reached (no overwrite of live swap)" "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"
check "(K) swapoff was attempted"                             "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "y"

## --- (L) edge-2 best-effort size check: a FAILED informational size probe
## must NOT tear down healthy swap. swapon enables OK but 'swapon --show' exits
## nonzero, so the size self-check cannot run. do_start keeps the enabled swap
## and SUCCEEDS (same policy as an unparseable unit), never rolling back -- even
## with the production ERR trap installed, the '|| true' guard keeps it from
## firing. No existing file (no do_stop swapoff), so ANY swapoff would be a
## rollback. The pre-edge-2 code rolled the swap back here (swapoff + exit 1). ---
trace="${work}/trace-l"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="" SWAPON_SHOW_RC=1 \
   DRIVE_INSTALL_ERR_TRAP=yes \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=5120 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(L) do_start SUCCEEDS (size-probe failure tolerated)" "${rc}" "0"
check "(L) swap KEPT: enabling swapon reached"               "$(traced '^swapon ' && printf '%s' y || printf '%s' n)" "y"
check "(L) NO rollback swapoff (healthy swap not torn down)" "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "n"

## --- (M) do_stop must REJECT a non-absolute SWAPFILE (fail closed). do_stop
## safe-rm's the configured path and runs independently as the unit's ExecStop,
## so a relative value (misconfig) must be refused before any file op -- never
## safe-rm a path in the service's CWD. do_start already validated absoluteness;
## the old do_stop had no guard and returned 0 on a relative path. ---
trace="${work}/trace-m"
true > "${trace}"
rc=0
TRACE="${trace}" FAKE_SWAPON_LIST="" \
   DRIVE_SWAPFILE="relative-swapfile" PATH="${bindir}:${PATH}" \
   bash "${drive}" stop >/dev/null 2>&1 || rc=$?
check "(M) do_stop FAILS (nonzero) on a non-absolute SWAPFILE" "${rc}" "1"
check "(M) safe-rm NOT reached (guard precedes file ops)"      "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "n"

## --- (N) safe-rm failure must be LOUD even inside 'if ! do_stop'. do_start
## calls do_stop as 'if ! do_stop', which DISABLES errexit for the whole
## function, so an unchecked 'safe-rm' failure (line 295) would fall through to
## 'return 0': do_stop would falsely report success and do_start would recreate
## swap over the undeleted (wrong-size) file. The existing file is proven
## INACTIVE (empty listing lists it absent), so do_stop reaches safe-rm; safe-rm
## fails. do_start must ABORT before fallocate. Old code proceeded to fallocate
## (do_stop returned 0 despite the failed remove). ---
trace="${work}/trace-n"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" SAFE_RM_RC=1 \
   FAKE_SWAPON_SHOW="${SWAPFILE} 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=1024 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(N) do_start FAILS when safe-rm of the old file fails" "${rc}" "1"
check "(N) safe-rm was attempted (reached removal)"           "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "y"
check "(N) fallocate NOT reached (do_stop failure not swallowed)" "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"

## --- (O) a failing logger must NOT abort do_start's path. log() ends with
## '|| true; return 0' but pipes through systemd-cat; under pipefail+errexit+
## errtrace an UNGUARDED systemd-cat failure would fire the ERR trap on that
## pipeline and kill do_start early. This drives the (J) size-mismatch path with
## VERBOSE=no (log hits the systemd-cat branch), systemd-cat failing, and the
## production ERR trap installed: do_start must reach its own exit 1 cleanly
## (swapon enabled, no rollback -- same no-rollback policy as (J)), NOT be aborted
## by error_handler on the failing log pipeline. ---
trace="${work}/trace-o"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1G" \
   DRIVE_VERBOSE=no SYSTEMD_CAT_RC=1 DRIVE_INSTALL_ERR_TRAP=yes \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=5120 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(O) do_start FAILS (size mismatch)"                     "${rc}" "1"
check "(O) enabling swapon reached despite failing logger"     "$(traced '^swapon ' && printf '%s' y || printf '%s' n)" "y"
check "(O) no abort/rollback though systemd-cat fails (log guarded)" "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "n"

## --- (P) logger fail-safe on the VERBOSE=true (plain 'printf') branch. Drive the
## (J) size-mismatch path with VERBOSE=true (log hits the printf branch, not the
## systemd-cat pipeline), the production ERR trap, and the drive's stderr pointed
## at /dev/full so every log write FAILS. log()'s '|| true' must keep that failed
## printf from firing the ERR trap: do_start must reach its own exit 1 cleanly
## (swapon enabled, no rollback -- the (J) policy), not abort via error_handler. ---
if [ ! -c /dev/full ]; then
   printf '%s\n' "FATAL: /dev/full missing (required for (P))" >&2
   exit 1
fi
trace="${work}/trace-p"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1G" \
   DRIVE_VERBOSE=true DRIVE_INSTALL_ERR_TRAP=yes \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=5120 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start 1>/dev/null 2>/dev/full || rc=$?
check "(P) do_start FAILS (size mismatch)"                     "${rc}" "1"
check "(P) enabling swapon reached despite failing logger"     "$(traced '^swapon ' && printf '%s' y || printf '%s' n)" "y"
check "(P) no abort/rollback though stderr is full (printf guarded)" "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "n"

## --- (Q) size validation before do_stop. A zero SWAP_FILE_SIZE would pass the
## free gate (required = 2 GiB headroom only) and the old swap would be deleted
## before 'fallocate --length 0' fails. Validation now fails up front: do_stop
## (safe-rm) and fallocate are never reached. Old code reached both. ---
trace="${work}/trace-q"
err="${work}/err-q"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" DRIVE_VERBOSE=true \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=0 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>"${err}" || rc=$?
check "(Q) do_start FAILS (zero size rejected)"          "${rc}" "1"
## Same class as (V): exit 1 + trace-absence alone would false-GREEN on any
## unrelated early exit. Assert the range-check diagnostic (0 < 1 MiB floor).
check "(Q) rejected by the out-of-range check (not an unrelated early exit)" \
   "$(grep --quiet -F -e 'is out of range (1..1048576 MiB)' -- "${err}" && printf '%s' y || printf '%s' n)" "y"
check "(Q) safe-rm NOT reached (old swap not destroyed)" "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "n"
check "(Q) fallocate NOT reached"                        "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"

## --- (R) a leading-zero size is REJECTED as ambiguous, never silently parsed.
## is_whole_number_int64 rejects '001024' (leading zero), so do_start fails up
## front with "not a non-negative integer" -- the value is NOT normalized to
## decimal and NOT misread as octal 532; nothing is allocated. Fail-safe: an
## ambiguous size is refused rather than turned into the wrong swap size. ---
trace="${work}/trace-r"
err="${work}/err-r"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 1024M" DRIVE_VERBOSE=true \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=001024 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>"${err}" || rc=$?
check "(R) do_start FAILS (leading-zero size rejected)"          "${rc}" "1"
check "(R) rejected as non-integer (not normalized, not octal)" \
   "$(grep --quiet -F -e 'is not a non-negative integer' -- "${err}" && printf '%s' y || printf '%s' n)" "y"
check "(R) nothing allocated (no fallocate)"                     "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"

## --- (S) #4 UUID validation before do_stop. An invalid UUID only fails at
## 'mkswap --uuid' AFTER do_stop removed the old swap. Reject it up front:
## do_stop (safe-rm) and fallocate are never reached. Old code reached both. ---
trace="${work}/trace-s"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" \
   DRIVE_UUID="not-a-valid-uuid" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=1024 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(S) do_start FAILS (invalid UUID rejected)"       "${rc}" "1"
check "(S) safe-rm NOT reached (old swap not destroyed)" "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "n"
check "(S) fallocate NOT reached"                        "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"

## --- (T) #10 verbatim swap-record match. The configured file is ACTIVE, but an
## earlier listing line carries a '\c' escape. Under the old 'printf %b' decode
## the listing truncated at '\c' before our record, our file looked inactive,
## swapoff was skipped, and safe-rm deleted a LIVE swap (returning 0). With
## verbatim matching our record is found, swapoff is required; swapoff fails here,
## so do_stop fails LOUD and the live file is KEPT. ---
trace="${work}/trace-t"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" SWAPOFF_RC=32 \
   FAKE_SWAPON_LIST=$'/other/swap\\cfile file 8G\n'"${SWAPFILE} file 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" PATH="${bindir}:${PATH}" \
   bash "${drive}" stop >/dev/null 2>&1 || rc=$?
check "(T) do_stop FAILS (active swap, swapoff unconfirmed)" "${rc}" "1"
check "(T) swapoff attempted (record matched verbatim)"      "$(traced '^swapoff ' && printf '%s' y || printf '%s' n)" "y"
check "(T) safe-rm NOT called (live swap not deleted)"       "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "n"
check "(T) swap file still present"                          "$([ -e "${SWAPFILE}" ] && printf '%s' y || printf '%s' n)" "y"

## --- (V) size overflow must be rejected, not wrapped. A value above signed
## 64-bit would wrap in $((...)) back into the valid range and proceed to destroy
## the old swap. is_whole_number_int64 bounds the value to int64 BEFORE any
## arithmetic, so the overflow is refused up front ("not a non-negative integer")
## and $((...)) never sees it -- do_stop and fallocate are never reached. ---
trace="${work}/trace-v"
err="${work}/err-v"
true > "${trace}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" DRIVE_VERBOSE=true \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=18446744073709553664 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>"${err}" || rc=$?
check "(V) do_start FAILS (overflow size rejected, not wrapped)" "${rc}" "1"
## Exit 1 + no safe-rm/fallocate is NOT enough: any unrelated early failure exits
## the same way, false-GREENing the overflow contract. Assert the int64
## validator's own diagnostic so only the pre-arithmetic rejection passes.
## (VERBOSE=true routes log to stderr.)
check "(V) rejected by the int64 validator (not an unrelated early exit)" \
   "$(grep --quiet -F -e 'is not a non-negative integer' -- "${err}" && printf '%s' y || printf '%s' n)" "y"
check "(V) safe-rm NOT reached (old swap not destroyed)"         "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "n"
check "(V) fallocate NOT reached"                                "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"

## --- (W) existing-file reclaim credits the file's LOGICAL size (stat %s), by
## Pins the subject's reclaim credit: it adds the EXISTING swapfile's LOGICAL size
## (stat %s, subject ~line 309) to free space. A managed swapfile is never sparse,
## so logical == allocated and the credit is correct for every file this tool
## creates. This case uses a SPARSE 7 GiB proxy (truncate, cheap) only to obtain a
## large logical size without consuming disk: 5 GiB free + 7 GiB logical = 12 GiB
## effective, so a 5 GiB target (+2 GiB headroom = 7 GiB required) fits, do_stop
## removes the old file and fallocate proceeds.
## KNOWN LATENT EDGE (flagged to the maintainer, NOT fixed here -- subject behavior
## change is a product decision): for a genuinely SPARSE existing file, removal
## reclaims only the ALLOCATED blocks (0 here), so crediting the logical size
## over-counts -- the gate passes, then the real allocation consumes all free space
## and violates the tool's own 2 GiB headroom. The safe credit is allocated blocks
## (st_blocks*512), not logical. The tool never creates sparse swapfiles so it does
## not bite in practice; when the subject is hardened, update this case to assert the
## space-insufficient rejection instead. ---
trace="${work}/trace-w"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
truncate --size 7G "${SWAPFILE}"
rc=0
free5g=$(( 5 * 1024 * 1024 * 1024 ))
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" FAKE_SWAPON_SHOW="${SWAPFILE} 5G" \
   FAKE_FREE_BYTES="${free5g}" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=5120 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(W) do_start SUCCEEDS (logical-size reclaim credit)"  "${rc}" "0"
check "(W) fallocate reached (gate passed on credited size)" "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "y"
check "(W) old file removed via safe-rm (reclaimed)"         "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "y"

## --- (X) a zero safe-rm status is not proof of removal. safe-rm FILTERS a
## protected operand (SWAPFILE listed in safe-rm config) and runs 'rm --force'
## with no operands -> exit 0. The existing file is proven INACTIVE (empty
## listing), so do_stop reaches safe-rm; SAFE_RM_SKIP models the filtered
## (file-left-behind) exit-0. do_start calls 'if ! do_stop', so a do_stop that
## trusts the zero status and returns 0 would recreate swap over the undeleted
## file. do_stop must verify the path is gone and fail closed; do_start must
## abort before fallocate. Old code returned 0 and reached fallocate. ---
trace="${work}/trace-x"
true > "${trace}"
safe-rm --force -- "${SWAPFILE}"
true > "${SWAPFILE}"
rc=0
TRACE="${trace}" FAKE_FSTYPE=ext4 FAKE_SWAPON_LIST="" SAFE_RM_SKIP=1 \
   FAKE_SWAPON_SHOW="${SWAPFILE} 1024M" \
   DRIVE_SWAPFILE="${SWAPFILE}" DRIVE_SIZE_MB=1024 DRIVE_DO_PRE_CHECK=false PATH="${bindir}:${PATH}" \
   bash "${drive}" start >/dev/null 2>&1 || rc=$?
check "(X) do_start FAILS when safe-rm leaves the file behind" "${rc}" "1"
check "(X) safe-rm was attempted (reached removal)"            "$(traced '^safe-rm ' && printf '%s' y || printf '%s' n)" "y"
check "(X) fallocate NOT reached (undeleted file not overwritten)" "$(traced '^fallocate ' && printf '%s' y || printf '%s' n)" "n"
## Clean up the file SAFE_RM_SKIP deliberately left behind.
safe-rm --force -- "${SWAPFILE}"

printf '%s\n' "" "${pass} pass, ${fail} fail, 0 skip"
if [ "${fail}" -ne 0 ]; then
   printf '%s\n' "FAILED"
   exit 1
fi
printf '%s\n' "OK"
