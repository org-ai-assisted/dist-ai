#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## REGRESSION TEST for the spool symlink confused-deputy: a same-uid process can
## plant a symlink at a spool path; the unconfined daemon then 'cat's the victim
## the symlink points at (leak into the GUI/argv), or a write redirects onto a
## victim. The fix mounts a dedicated nosymfollow tmpfs over the spool
## (/run/msgcollector/<uid>), so the kernel refuses to follow ANY symlink on it
## (ELOOP), for every process, on read AND write.
##
## The helper runs as ROOT, but the spool's parent /run/msgcollector is
## ROOT-OWNED (mode 0711): an unprivileged process cannot create or swap the
## per-uid entry, so there is NO symlink-race / LPE to defend against -- the
## mount is safe by construction (contrast a spool under the user-owned
## /run/user/<uid>, which would need fd-pinning). This test asserts that
## construction directly.
##
## Runs the REAL mount helper -- the shared per-uid-runtime-mount primitive
## (helper-scripts usr/libexec/helper-scripts/per-uid-runtime-mount), which
## msgcollector drives via its user-runtime-dir@.service drop-in with the base
## /run/msgcollector -- inside a rootless user+mount namespace (unshare
## --map-root-user --mount), so no real root is needed. Asserts: (1) the bare
## nosymfollow mechanism refuses a
## symlink read AND write, while a PLAIN tmpfs DOES follow it (canary -- proves
## nosymfollow is what blocks, not a broken test); (2) the helper mounts the spool
## with nosymfollow and a symlink planted in the real spool is NOT followed on
## read; (3) SECURITY BY CONSTRUCTION -- /run/msgcollector is root-owned mode
## 0711, so by the permission model no non-root process can create the per-uid
## entry; (4) a re-run is idempotent (already-mounted -> exit 0); (5) the helper
## FAILS LOUD and unmounts if nosymfollow is silently dropped (a plain tmpfs never
## passes as success); (6) fail-open -- a mount failure leaves the spool as a
## usable USER-OWNED plain dir (no nosymfollow, but not locked out); (7) --umount
## tears the mount and dir down; (8) an unresolvable uid is rejected; (9) a
## symlinked per-uid entry is refused on BOTH mount and --umount (defense-in-depth
## -- never canonicalize the target), leaving the symlink untouched; (10) a
## symlinked PARENT is refused check-BEFORE-mutate, so install never widens its
## target's mode before the refusal.
## Canaried (verified to flip): dropping 'nosymfollow' flips 1-2; a 0777 parent
## flips 3. The ownership half of 5-6 (dir left USER-owned, not root-owned) holds
## positively on the real helper but is not canaryable rootless: --map-root-user
## maps only uid 0, so "user-owned" and "root-owned" are the same uid here.
##
## The helper uses the EXPLICIT named CLI (<verb> --path /run/<name> --uid
## <uid|username>); this suite also asserts the parser -- (11) a verb, --path and
## --uid are all REQUIRED and positional operands are rejected -- and the --uid
## AMBIGUITY RULE -- (13) a user NAME is resolved via 'getent passwd' to its
## numeric uid (the dir is number-keyed, not name-keyed), (14) an all-digit value
## is ALWAYS a numeric uid verbatim (no name lookup), (15) an unknown name is a
## loud error provisioning nothing, (16) a getent-strtoul token ('+0', ' 0') is
## NOT a user name and is refused (getent passwd is not getpwnam), (17) a
## leading-'-' --uid is refused so it cannot be read as a getent option. (18)
## --mount refuses to cover a POPULATED plain per-uid dir (never hides pending
## spool content / orphans the inotify watch under a fresh tmpfs). (19) the spool
## tmpfs budget (statfs) is strictly below the unsized ~50%-RAM default -- RAM-
## independent, overflow-free -- rejecting unsized / size=0 / size=50%.
##
## Needs user+mount namespaces; where unavailable the core lane skips (the
## sandbox/e2e lane has them).

set -o errexit
set -o nounset
set -o errtrace
set -o pipefail
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## The mount helper is the shared primitive, which lives in helper-scripts and
## sources its own check_runtime.bsh (was_executed). Required dep -> FATAL if
## absent, never a skip.
[ -v HELPER_SCRIPTS_PATH ] || HELPER_SCRIPTS_PATH=""
export HELPER_SCRIPTS_PATH
helper="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/per-uid-runtime-mount"

if [ ! -x "${helper}" ]; then
  printf '%s\n' "$0: FATAL: per-uid-runtime-mount not executable at '${helper}'" >&2
  printf '%s\n' "$0: set HELPER_SCRIPTS_PATH to a helper-scripts checkout, or install the package" >&2
  exit 1
fi

check_runtime="${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts/check_runtime.bsh"
if [ ! -r "${check_runtime}" ]; then
  printf '%s\n' "$0: FATAL: helper-scripts check_runtime.bsh not found at '${check_runtime}'" >&2
  printf '%s\n' "$0: set HELPER_SCRIPTS_PATH to a helper-scripts checkout (CI: dist-ai-tests.helper-scripts: true)" >&2
  exit 1
fi

## Probe that a rootless user+mount namespace can actually be created AND can
## mount a nosymfollow tmpfs (both the namespace and the kernel/util-linux
## feature are required).
## SC2016: the body is LITERAL -- its expansions run in the inner namespaced
## bash, not here.
## Every mktemp --directory in this test -- here, and INSIDE the mount namespaces below --
## lands under ONE cleaned-up base. The inner namespaces remount only /run, so a bare mktemp
## otherwise leaves its dir on the host /tmp after the namespace exits (a leak). Exporting
## TMPDIR makes the cleaned base the DEFAULT so no mktemp site must remember it, and the trap
## is armed BEFORE the capability probe so even an early skip-exit cleans up.
inner_tmp_base="$(mktemp --directory)"
export TMPDIR="${inner_tmp_base}"
## dist-ai-tests-common (checkout layout first, installed path fallback) for the shared
## signal-cleanup trap helper.
common_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common"
[ -d "${common_dir}" ] || common_dir='/usr/share/dist-ai-tests-common'
# shellcheck source=../dist-ai-tests-common/signal-cleanup.bash
source "${common_dir}/signal-cleanup.bash"
cleanup() {
  ## Invoked via trap, not called directly.
  # shellcheck disable=SC2317
  safe-rm --recursive --force -- "${inner_tmp_base}" 2>/dev/null || true
}
## INT/TERM via the shared helper (routes through `exit`) so a kill mid-run removes the temp
## base AND terminates -- a bare `trap cleanup EXIT INT TERM` runs cleanup then CONTINUES.
dist_ai_trap_cleanup cleanup

# shellcheck disable=SC2016
if ! unshare --map-root-user --mount --fork bash -c '
      base="$(mktemp --directory)"
      mount --types tmpfs --options nosymfollow tmpfs "${base}"' 2>/dev/null; then
  printf '%s\n' "$0: SKIP: user+mount namespace with nosymfollow unavailable here." >&2
  ## style-ok: allow-skip: requires user+mount namespaces + nosymfollow support; a runner without them cannot exercise a real mount. The sandbox/e2e lane runs it.
  exit 77
fi

secret_dir="$(mktemp --directory)"
printf '%s\n' "SPOOL-CANARY-SENTINEL" > "${secret_dir}/secret"
export helper secret_dir

## All assertions run inside ONE namespace; the inner script prints PASS/FAIL and
## exits non-zero if any assertion failed. $helper and $secret_dir reach it via
## the exported environment (the heredoc is quoted, so expansion is at runtime).
inner_rc=0
unshare --map-root-user --mount --fork bash -s <<'INNER' || inner_rc=$?
set -o errexit
set -o nounset
set -o pipefail
export LC_ALL=C

fail_count=0
ipass() { printf '%s\n' "  PASS: $1"; }
ifail() { printf '%s\n' "  FAIL: $1" >&2; fail_count=$(( fail_count + 1 )); }

secret="${secret_dir}/secret"
run_base="/run/msgcollector"

## -- (1) Mechanism + canary: nosymfollow vs a plain tmpfs --
mech="$(mktemp --directory)"
nf="${mech}/nosym"
pf="${mech}/plain"
mkdir --parents -- "${nf}" "${pf}"
mount --types tmpfs --options nosymfollow tmpfs "${nf}"
mount --types tmpfs tmpfs "${pf}"
ln --symbolic -- "${secret}" "${nf}/link"
ln --symbolic -- "${secret}" "${pf}/link"

if cat -- "${nf}/link" >/dev/null 2>&1; then
  ifail "nosymfollow tmpfs FOLLOWED a symlink on read"
else
  ipass "nosymfollow tmpfs refused a symlink read"
fi
if printf '%s\n' x > "${nf}/link" 2>/dev/null; then
  ifail "nosymfollow tmpfs FOLLOWED a symlink on write"
else
  ipass "nosymfollow tmpfs refused a symlink write"
fi
if [ "$(cat -- "${pf}/link" 2>/dev/null)" = "SPOOL-CANARY-SENTINEL" ]; then
  ipass "canary: plain tmpfs DID follow the symlink (so the refusals above are nosymfollow)"
else
  ifail "canary broken: plain tmpfs did not follow a symlink"
fi

## -- The real helper end to end --
## Private /run so the helper's /run/msgcollector is isolated from the host.
## uid 0: --map-root-user maps ONLY the caller to uid 0 in this namespace, so
## chown/mount-uid= can target only 0 here. Real root in production maps every
## uid; the helper's logic is uid-agnostic (string substitution), so uid 0
## exercises the same code path.
mount --types tmpfs tmpfs /run
testuid=0
spool="${run_base}/${testuid}"

reset_spool() {
  umount -- "${spool}" 2>/dev/null || true
  rm --force -- "${spool}" 2>/dev/null || true
  rmdir -- "${spool}" 2>/dev/null || true
}

## -- (2) helper mounts nosymfollow + refuses a same-uid spool symlink on read --
"${helper}" --mount --path "${run_base}" --uid "${testuid}"
opts="$(findmnt --noheadings --output OPTIONS -- "${spool}")" || opts=""
case ",${opts}," in
  *,nosymfollow,*)
    ipass "helper mounted the spool with nosymfollow (options: ${opts})"
    ;;
  *)
    ifail "helper spool mount lacks nosymfollow (options: '${opts}')"
    ;;
esac

## -- (19) DoS cap: the spool tmpfs budget must be strictly BELOW the kernel's
## UNSIZED default (~50% RAM data, ~pages/2 inodes), measured via statfs against a
## live throwaway unsized reference tmpfs. RAM-INDEPENDENT by construction -- a
## fixed byte ceiling false-passes on a small-RAM host (e.g. a 512 MiB Gateway VM)
## where 50% RAM is itself small, the exact pre-fix case it must reject. Compare
## block and inode COUNTS, never bytes: blocks*bsize overflows 64-bit bash for a
## huge mount and can wrap a vast tmpfs down into the "small" range (false PASS).
## A 0 budget means UNLIMITED (size=0 / nr_inodes=0) -- rejected by the > 0 bound.
## Flips on the pre-fix unsized mount. --
ref_dir="$(mktemp --directory)"
mount --types tmpfs tmpfs "${ref_dir}"
read -r ref_blocks _ ref_inodes < <(stat --file-system --format='%b %S %c' -- "${ref_dir}")
umount -- "${ref_dir}"
rmdir -- "${ref_dir}"
read -r sp_blocks _ sp_inodes < <(stat --file-system --format='%b %S %c' -- "${spool}")
if [ "${sp_blocks}" -gt 0 ] && [ "${sp_inodes}" -gt 0 ] \
   && [ "${sp_blocks}" -lt "${ref_blocks}" ] && [ "${sp_inodes}" -lt "${ref_inodes}" ]; then
  ipass "spool tmpfs budget (${sp_blocks} blk / ${sp_inodes} inodes) strictly below the unsized default (${ref_blocks} blk / ${ref_inodes} inodes)"
else
  ifail "spool tmpfs budget (${sp_blocks} blk / ${sp_inodes} inodes) NOT strictly below the unsized ~50%-RAM default (${ref_blocks} blk / ${ref_inodes} inodes; 0 = unlimited)"
fi

ln --symbolic -- "${secret}" "${spool}/evil_titlex"
if cat -- "${spool}/evil_titlex" >/dev/null 2>&1; then
  ifail "a symlink in the real spool was FOLLOWED on read"
else
  ipass "a symlink in the real spool was refused on read"
fi

## -- (3) Security by construction: the root-owned 0711 parent makes it
## impossible for an unprivileged process to plant the per-uid entry. --
## Structural proof: owner 0 (root) + mode 0711 means, by the permission model,
## no non-root process has the write bit on the parent, so none can create or
## swap the per-uid entry. (A behavioral drop-to-nobody write is not runnable
## here: --map-root-user maps only uid 0, so there is no second uid to attempt
## the write as -- setpriv to an unmapped uid fails EINVAL before any write.)
base_uid="$(stat --format='%u' -- "${run_base}")"
base_mode="$(stat --format='%a' -- "${run_base}")"
if [ "${base_uid}" = "0" ] && [ "${base_mode}" = "711" ]; then
  ipass "parent ${run_base} is root-owned mode 0711 (unprivileged cannot create the per-uid entry)"
else
  ifail "parent ${run_base} is not root:0711 (uid '${base_uid}' mode '${base_mode}')"
fi

## -- (4) Idempotent re-run: already our nosymfollow mount -> exit 0, still mounted. --
if "${helper}" --mount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1; then
  opts2="$(findmnt --noheadings --output OPTIONS -- "${spool}")" || opts2=""
  case ",${opts2}," in
    *,nosymfollow,*)
      ipass "re-run is idempotent (still mounted nosymfollow)"
      ;;
    *)
      ifail "re-run lost the nosymfollow mount (options: '${opts2}')"
      ;;
  esac
else
  ifail "re-run on an existing mount exited non-zero"
fi

## -- (7) --umount tears down the mount and the dir (ExecStopPost path). --
"${helper}" --umount --path "${run_base}" --uid "${testuid}"
if [ -e "${spool}" ] || [ -n "$(findmnt --noheadings --output TARGET -- "${spool}" 2>/dev/null || true)" ]; then
  ifail "--umount left the spool mounted or present"
else
  ipass "--umount removed the mount and the dir"
fi

## -- (5) nosymfollow silently dropped -> helper unmounts and FAILS LOUD, leaving
## a usable user-owned dir (a plain tmpfs must never pass as success). Stub
## 'mount' to exit 0 WITHOUT mounting, so the post-mount verify sees no
## nosymfollow. --
reset_spool
nf_stub="$(mktemp --directory)"
printf '%s\n' '#!/bin/bash' 'exit 0' > "${nf_stub}/mount"
chmod u+rwx -- "${nf_stub}/mount"
if PATH="${nf_stub}:${PATH}" "${helper}" --mount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1; then
  ifail "helper reported success though nosymfollow was not applied"
elif [ -n "$(findmnt --noheadings --output TARGET -- "${spool}" 2>/dev/null || true)" ]; then
  ifail "helper left a non-nosymfollow tmpfs mounted on the spool"
elif [ ! -d "${spool}" ] || [ "$(stat --format='%u' -- "${spool}")" != "${testuid}" ]; then
  ifail "helper did not leave a usable user-owned spool dir after the nosymfollow-drop"
else
  ipass "nosymfollow-drop: helper failed loud, unmounted, left a usable user-owned dir"
fi

## -- (6) fail-open: a mount failure leaves the spool as a usable USER-OWNED plain
## dir (no nosymfollow, but the session is not locked out). Stub 'mount' to fail. --
reset_spool
fo_stub="$(mktemp --directory)"
printf '%s\n' '#!/bin/bash' 'exit 32' > "${fo_stub}/mount"
chmod u+rwx -- "${fo_stub}/mount"
PATH="${fo_stub}:${PATH}" "${helper}" --mount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1 || true
if [ ! -d "${spool}" ]; then
  ifail "fail-open: spool missing after a mount failure (session locked out)"
elif [ -n "$(findmnt --noheadings --output TARGET -- "${spool}" 2>/dev/null || true)" ]; then
  ifail "fail-open: spool unexpectedly mounted after a failing mount stub"
elif [ "$(stat --format='%u' -- "${spool}")" != "${testuid}" ]; then
  ifail "fail-open: spool left root-owned, not user-owned (EACCES lock-out)"
else
  ipass "fail-open: a mount failure leaves a usable user-owned plain spool dir"
fi

## -- (8) input validation: an unresolvable --uid (a non-numeric token that is
## not a known user name) is refused BEFORE any mount -- assert exit non-zero AND
## that no tmpfs was mounted and no per-uid entry was created for it. --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
if "${helper}" --mount --path "${run_base}" --uid "not-a-uid" >/dev/null 2>&1; then
  ifail "helper accepted an unresolvable uid/name"
elif [ -n "$(findmnt --noheadings --output TARGET -- "${run_base}/not-a-uid" 2>/dev/null || true)" ]; then
  ifail "helper mounted a tmpfs for the rejected uid/name"
elif [ -e "${run_base}/not-a-uid" ] || [ -L "${run_base}/not-a-uid" ]; then
  ifail "helper created a per-uid entry for the rejected uid/name"
else
  ipass "helper rejected an unresolvable uid/name, mounting/creating nothing"
fi

## -- (8b) base validation: a --path outside /run is rejected before any mount. --
if "${helper}" --mount --path "/not-run-base" --uid "${testuid}" >/dev/null 2>&1; then
  ifail "helper accepted a --path outside /run"
else
  ipass "helper rejected a --path outside /run"
fi

## -- (9) defense-in-depth: a symlinked per-uid ENTRY is refused on BOTH mount and
## --umount, so the helper never mounts through / tears down a canonicalized
## target. Planting it needs root (the parent is root-owned 0711); the helper
## refuses regardless, and leaves the symlink itself untouched. --
reset_spool
mkdir --parents -- "${run_base}"
decoy="$(mktemp --directory)"
ln --symbolic -- "${decoy}" "${spool}"
if "${helper}" --mount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1; then
  ifail "helper mounted through a symlinked per-uid entry"
elif [ -n "$(findmnt --noheadings --output TARGET -- "${decoy}" 2>/dev/null || true)" ]; then
  ifail "helper mounted onto the symlink target"
else
  ipass "helper refused a symlinked per-uid entry on mount"
fi
## umount must REFUSE, not follow. Mount a tmpfs on the decoy target so a FOLLOWED
## umount would remove a mount we can detect; a refusal leaves it intact. (A bare
## exit-code check could not tell refusal from a traversal that failed because the
## decoy was never mounted.)
mount --types tmpfs tmpfs "${decoy}"
"${helper}" --umount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1 || true
if [ -z "$(findmnt --noheadings --output TARGET -- "${decoy}" 2>/dev/null || true)" ]; then
  ifail "--umount followed the symlinked entry and unmounted the decoy target"
else
  ipass "--umount refused the symlinked entry (decoy mount intact)"
fi
umount -- "${decoy}" 2>/dev/null || true
if [ -L "${spool}" ]; then
  ipass "the symlinked entry was left untouched"
else
  ifail "the helper modified or removed the symlinked entry"
fi

## -- (10) check-before-mutate: a symlinked PARENT (/run/msgcollector) is refused
## WITHOUT install first widening its target's mode, on both mount and --umount.
## A security assert must not make things worse before refusing. Planting the
## parent symlink needs root; this guards a mis-set/compromised parent, not an
## unprivileged attacker (which cannot write the root-owned /run). --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
victim="$(mktemp --directory)"
chmod 0700 -- "${victim}"
printf '%s\n' secret > "${victim}/key"
chmod 0644 -- "${victim}/key"
ln --symbolic -- "${victim}" "${run_base}"
if "${helper}" --mount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1; then
  ifail "helper proceeded on a symlinked parent"
elif [ "$(stat --format='%a' -- "${victim}")" != "700" ]; then
  ifail "helper widened the symlink target to mode $(stat --format='%a' -- "${victim}") before refusing"
else
  ipass "symlinked parent refused on mount WITHOUT widening its target"
fi
## umount must REFUSE a symlinked parent, not follow it. Mount a tmpfs at the
## resolved per-uid path so a FOLLOWED umount would remove a detectable mount; a
## refusal leaves it intact.
mkdir --parents -- "${victim}/${testuid}"
mount --types tmpfs tmpfs "${victim}/${testuid}"
"${helper}" --umount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1 || true
if [ -z "$(findmnt --noheadings --output TARGET -- "${victim}/${testuid}" 2>/dev/null || true)" ]; then
  ifail "--umount followed the symlinked parent and unmounted the target"
else
  ipass "symlinked parent refused on --umount (target mount intact)"
fi
umount -- "${victim}/${testuid}" 2>/dev/null || true
rm -- "${run_base}" 2>/dev/null || true
rm --recursive --force -- "${victim}" 2>/dev/null || true

## -- (11) parser: a verb, --path and --uid are all REQUIRED, and positional
## operands are NOT accepted (the old positional CLI is gone). --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
if "${helper}" --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1; then
  ifail "helper accepted an invocation with no verb"
else
  ipass "missing verb refused"
fi
if "${helper}" --mkdir-only --uid "${testuid}" >/dev/null 2>&1; then
  ifail "helper accepted a missing --path"
else
  ipass "missing --path refused"
fi
if "${helper}" --mkdir-only --path "${run_base}" >/dev/null 2>&1; then
  ifail "helper accepted a missing --uid"
else
  ipass "missing --uid refused"
fi
## The OLD positional CLI -- the bare '<base> <uid>' AND every '<verb> <base>
## <uid>' form -- must be fully GONE: each is refused and mounts/creates nothing.
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
old_cli_ok=1
for old in \
  "${run_base} ${testuid}" \
  "--mount ${run_base} ${testuid}" \
  "--umount ${run_base} ${testuid}" \
  "--mkdir-only ${run_base} ${testuid}"; do
  ## Intentional word-split of the old positional argv.
  # shellcheck disable=SC2086
  if "${helper}" ${old} >/dev/null 2>&1; then
    ifail "helper accepted the removed positional form: '${old}'"
    old_cli_ok=0
  elif [ -n "$(findmnt --noheadings --output TARGET -- "${run_base}/${testuid}" 2>/dev/null || true)" ]; then
    ifail "removed positional form '${old}' mounted a tmpfs"
    old_cli_ok=0
  elif [ -e "${run_base}/${testuid}" ] || [ -L "${run_base}/${testuid}" ]; then
    ifail "removed positional form '${old}' created a per-uid entry"
    old_cli_ok=0
  fi
  reset_spool
  rm --recursive --force -- "${run_base}" 2>/dev/null || true
done
if [ "${old_cli_ok}" = "1" ]; then
  ipass "removed positional CLI (bare + --mount/--umount/--mkdir-only <base> <uid>) refused"
fi

## -- (12) --mkdir-only: provisions the root-owned base + user-owned per-uid dir
## WITHOUT mounting (the chroot / image-build-safe form, no tmpfs). --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
if ! "${helper}" --mkdir-only --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1; then
  ifail "--mkdir-only failed to provision the dirs"
elif [ -n "$(findmnt --noheadings --output TARGET -- "${run_base}/${testuid}" 2>/dev/null || true)" ]; then
  ifail "--mkdir-only mounted a tmpfs (expected plain dirs only)"
elif [ "$(stat --format='%u' -- "${run_base}")" != "0" ] || [ "$(stat --format='%a' -- "${run_base}")" != "711" ]; then
  ifail "--mkdir-only base not root-owned 0711 (owner $(stat --format='%u' -- "${run_base}"), mode $(stat --format='%a' -- "${run_base}"))"
elif [ "$(stat --format='%u' -- "${run_base}/${testuid}")" != "${testuid}" ] || [ "$(stat --format='%a' -- "${run_base}/${testuid}")" != "700" ]; then
  ifail "--mkdir-only per-uid dir not owner ${testuid} mode 0700"
else
  ipass "--mkdir-only provisioned root-owned 0711 base + user-owned 0700 per-uid dir, no mount"
fi

## -- (13) username resolution: --uid accepts a NAME, resolved via 'getent passwd'
## to its numeric uid; the per-uid dir is keyed by the NUMBER, not the name. In
## this namespace 'root' maps to uid 0, so --uid root must provision
## ${run_base}/0 and never ${run_base}/root. --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
if ! "${helper}" --mkdir-only --path "${run_base}" --uid root >/dev/null 2>&1; then
  ifail "--uid root (user name) was not accepted/resolved"
elif [ ! -d "${run_base}/0" ]; then
  ifail "--uid root did not provision the numeric ${run_base}/0"
elif [ -e "${run_base}/root" ] || [ -L "${run_base}/root" ]; then
  ifail "--uid root created a name-keyed entry ${run_base}/root (name not resolved to uid)"
else
  ipass "--uid root resolved to numeric uid 0 (dir ${run_base}/0, not /root)"
fi

## -- (14) ambiguity rule: an all-digit --uid is ALWAYS numeric, never a name
## lookup -- --uid 0 provisions ${run_base}/0 directly. --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
if ! "${helper}" --mkdir-only --path "${run_base}" --uid 0 >/dev/null 2>&1; then
  ifail "all-digit --uid 0 was not accepted as a numeric uid"
elif [ ! -d "${run_base}/0" ]; then
  ifail "all-digit --uid 0 did not provision ${run_base}/0"
else
  ipass "all-digit --uid 0 used verbatim as a numeric uid"
fi

## -- (15) an unknown user name is a loud error, provisioning nothing (the refusal
## happens before any base/per-uid dir is created). --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
if "${helper}" --mkdir-only --path "${run_base}" --uid no-such-user-xyz >/dev/null 2>&1; then
  ifail "helper accepted an unknown user name"
elif [ -e "${run_base}" ] || [ -L "${run_base}" ]; then
  ifail "helper created the base while failing on an unknown user name"
else
  ipass "unknown user name refused, nothing provisioned"
fi

## -- (16) getent-not-getpwnam guard: a NON-numeric token that 'getent passwd'
## would strtoul() into a UID ('+0', leading whitespace) is NOT a user name and
## must be refused, never silently provisioned for the resolved account. Each
## must leave nothing behind. --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
getent_guard_ok=1
for bad in '+0' ' 0' '+1'; do
  if "${helper}" --mkdir-only --path "${run_base}" --uid "${bad}" >/dev/null 2>&1; then
    ifail "helper accepted '${bad}' as a user name (getent strtoul uid lookup)"
    getent_guard_ok=0
  elif [ -e "${run_base}" ] || [ -L "${run_base}" ]; then
    ifail "helper provisioned something for the non-name '${bad}'"
    getent_guard_ok=0
    rm --recursive --force -- "${run_base}" 2>/dev/null || true
  fi
done
if [ "${getent_guard_ok}" = "1" ]; then
  ipass "getent-strtoul tokens ('+0', ' 0', '+1') refused, nothing provisioned"
fi

## -- (17) a --uid starting with '-' is refused up front, so it can never be read
## as a 'getent' option (e.g. '-i' / '--service=files' dump passwd rows). --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
dash_guard_ok=1
for bad in '-i' '--service=files'; do
  if "${helper}" --mkdir-only --path "${run_base}" --uid "${bad}" >/dev/null 2>&1; then
    ifail "helper accepted a --uid option-injection token '${bad}'"
    dash_guard_ok=0
  elif [ -e "${run_base}" ] || [ -L "${run_base}" ]; then
    ifail "helper provisioned something for the option-injection token '${bad}'"
    dash_guard_ok=0
    rm --recursive --force -- "${run_base}" 2>/dev/null || true
  fi
done
if [ "${dash_guard_ok}" = "1" ]; then
  ipass "leading-dash --uid tokens ('-i', '--service=files') refused"
fi

## -- (18) --mount must NOT cover a POPULATED plain per-uid dir: a fresh tmpfs
## would hide pending spool/message files and orphan msgdispatcher's inotify watch
## on the now-covered inode. The helper refuses, leaving the plain dir and its
## content UNCOVERED (the drop-in's '-' prefix keeps login safe). --
reset_spool
rm --recursive --force -- "${run_base}" 2>/dev/null || true
"${helper}" --mkdir-only --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1
printf '%s\n' PENDING-MESSAGE > "${spool}/pending_msg"
if "${helper}" --mount --path "${run_base}" --uid "${testuid}" >/dev/null 2>&1; then
  ifail "--mount succeeded over a populated plain dir (would hide content)"
elif [ -n "$(findmnt --noheadings --output TARGET -- "${spool}" 2>/dev/null || true)" ]; then
  ifail "--mount mounted a tmpfs over the populated plain dir (content hidden)"
elif [ "$(cat -- "${spool}/pending_msg" 2>/dev/null)" != "PENDING-MESSAGE" ]; then
  ifail "--mount hid or lost the pre-existing spool content"
else
  ipass "--mount refused to cover a populated plain dir; content left intact"
fi

if [ "${fail_count}" -ne 0 ]; then
  exit 1
fi
exit 0
INNER

## Regression guard (finding: inner-namespace mktemp dirs leaked to the host /tmp): every
## scratch dir must have landed under the cleaned base -- proving the TMPDIR redirect held.
## Reverting the `export TMPDIR` above leaves this base EMPTY (dirs leak to /tmp) -> FAIL.
tmp_redirect_ok=0
if [ -n "$(find "${inner_tmp_base}" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ]; then
  tmp_redirect_ok=1
fi

if [ "${inner_rc}" -eq 0 ] && [ "${tmp_redirect_ok}" -eq 1 ]; then
  printf '%s\n' "$0: PASS: nosymfollow spool mount, root-owned-parent construction, fail-open (helper + mechanism + canary)"
  printf '%s\n' "$0: PASS: scratch dirs confined to the cleaned temp base (no host-tmpdir leak)"
  printf '%s\n' "$0: SUMMARY: PASS=2 FAIL=0"
  exit 0
fi

if [ "${inner_rc}" -ne 0 ]; then
  printf '%s\n' "$0: FAIL: nosymfollow spool-mount assertions failed (see inner FAIL lines above)" >&2
fi
if [ "${tmp_redirect_ok}" -ne 1 ]; then
  printf '%s\n' "$0: FAIL: inner-namespace scratch dirs leaked outside the cleaned temp base (host tmpdir)" >&2
fi
printf '%s\n' "$0: SUMMARY: PASS=0 FAIL=1" >&2
exit 1
