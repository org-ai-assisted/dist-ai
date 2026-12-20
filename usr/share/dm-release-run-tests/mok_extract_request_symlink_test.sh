#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  ## 3-space indent to match the dm-release-run-tests siblings

## vbox-mok-extract runs ELEVATED via privleap (root) on request files in the CALLER-OWNED req dir.
## A request field read AS ROOT and then echoed back is a cross-privilege-boundary leak: a caller
## could symlink 'disk' or 'format' at a root-only file (e.g. /etc/shadow) and read its content out
## of a reject message. The fix: refuse a symlinked request file BEFORE reading it, require caller
## ownership, and NEVER echo the raw disk/format content in any reject message.
##
## Canary (RED on the pre-fix code): 'format' as a symlink to a sentinel file was cat-ed (-f follows)
## and the content echoed in "disk format '<content>' is not one of ..."; 'disk' likewise leaked via
## "disk path '<content>' does not resolve". This drives the REAL vbox-mok-extract and asserts the
## sentinel NEVER appears on stdout+stderr and a symlinked field is refused. The test runs
## unprivileged (sentinel file is caller-readable), reproducing the leak SHAPE, not a real root read.
## The passing inverse (a valid caller-owned 'format') proves the guard does not break the real path.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

subject="${VBOX_MOK_EXTRACT_BIN:-}"
if [ -z "${subject}" ]; then
   if [ -x "${test_dir}/../../libexec/image-test/vbox-mok-extract" ]; then
      subject="${test_dir}/../../libexec/image-test/vbox-mok-extract"
   else
      subject='/usr/libexec/image-test/vbox-mok-extract'
   fi
fi
[ -x "${subject}" ] || { printf '%s\n' "FATAL: vbox-mok-extract not found at ${subject}" >&2; exit 1; }

## Register the EXIT trap the instant the scratch dir exists -- before the getent probe below,
## whose pipeline could abort under errexit and leak the dir otherwise. cleanup guards on the
## later-set state so a trap firing before req is resolved only removes the scratch dir.
work="$(mktemp --directory --tmpdir mok-extract-symlink-test.XXXXXX)"
created='false'
req=''
req_preexisted='true'
cleanup() {
   if [ "${created}" = 'true' ] && [ -n "${req}" ]; then
      safe-rm --force -- "${req}/disk" "${req}/passphrase" "${req}/format" "${req}/fakedisk" 2>/dev/null || true
      if [ "${req_preexisted}" = 'false' ]; then
         rmdir -- "${req}" 2>/dev/null || true
      fi
   fi
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

## The request dir is derived from the caller's passwd home (unspoofable PRIVLEAP_CALLER_UID), a
## shared real-home slot. Refuse an occupied/symlinked slot so a concurrent real MOK request is
## never clobbered; clean only files WE create.
uid="$(id -u)"
home="$(getent passwd "${uid}" | cut -d: -f6)"
[ -n "${home}" ] || { printf '%s\n' "FATAL: caller uid ${uid} has no home directory" >&2; exit 1; }
req="${home}/.cache/vbox-mok-extract"
[ -d "${req}" ] || req_preexisted='false'

[ -L "${req}" ] && { printf '%s\n' "FATAL: ${req} is a symlink; refusing" >&2; exit 1; }
for leaf in disk passphrase format fakedisk; do
   if [ -e "${req}/${leaf}" ] || [ -L "${req}/${leaf}" ]; then
      printf '%s\n' "FATAL: ${req}/${leaf} exists; refusing to clobber a concurrent MOK request" >&2
      exit 1
   fi
done
mkdir --parents -- "${req}"
created='true'

failures=0
check() {
   if [ "$2" = 'true' ]; then
      printf '%s\n' "ok: $1"
   else
      printf '%s\n' "FAIL: $1" >&2
      failures=$((failures + 1))
   fi
}

## A caller-owned sentinel "secret": stands in for a root-only file a caller might symlink a field
## at. Unique token so a match cannot be coincidental.
sentinel="LEAK_CANARY_$$_${RANDOM}_DO_NOT_ECHO"
secret="${work}/secret"
printf '%s\n' "${sentinel}" > "${secret}"

## Stub extractor: only reached by the passing inverse (the reject cases die first). Emits a fixed
## DER so "accepted" is observable as a clean stdout cert.
der="${work}/cert.der"
printf '%s' 'MIIBKgABAv9NT0tDRVJUQk9EWX8A' | base64 --decode > "${der}"
stub="${work}/vbox-disk-extract-stub"
cat > "${stub}" <<STUB
#!/bin/bash
dest=''
passfile=''
while [ "\$#" -gt 0 ]; do
   case "\$1" in
      --dest) dest="\$2"; shift 2 ;;
      --passphrase-file) passfile="\$2"; shift 2 ;;
      *) shift ;;
   esac
done
## Record the byte size of the passphrase file the subject actually handed us, so the test can
## assert the caller-side copy is BOUNDED (not an unbounded cat of a huge/sparse request file).
[ -z "\${MOK_TEST_PASSSIZE_OUT:-}" ] || wc -c < "\${passfile}" > "\${MOK_TEST_PASSSIZE_OUT}"
cp -- "\${MOK_TEST_DER}" "\${dest}"
STUB
chmod +x "${stub}"

reset_req() { safe-rm --force -- "${req}/disk" "${req}/passphrase" "${req}/format" "${req}/fakedisk" 2>/dev/null || true; }

## CASE 1 -- 'format' is a symlink to the sentinel: refuse, and never echo the content.
reset_req
printf '%s\n' "/nonexistent-disk" > "${req}/disk"
printf '%s' 'irrelevant' > "${req}/passphrase"
ln --symbolic -- "${secret}" "${req}/format"
rc=0
PRIVLEAP_CALLER_UID="${uid}" VBOX_DISK_EXTRACT="${stub}" "${subject}" > "${work}/o1" 2> "${work}/e1" || rc=$?
check "symlinked 'format' is refused (nonzero exit)" "$([ "${rc}" -ne 0 ] && printf '%s' true || printf '%s' false)"
check "symlinked 'format' is refused BY the symlink guard (message names it)" \
   "$(grep --quiet --text --no-filename -- 'is a symlink' "${work}/e1" && printf '%s' true || printf '%s' false)"
check "sentinel from a symlinked 'format' never reaches stdout+stderr" \
   "$(grep --quiet --text --no-filename -- "${sentinel}" "${work}/o1" "${work}/e1" && printf '%s' false || printf '%s' true)"

## CASE 2 -- 'disk' is a symlink to the sentinel: refuse, and never echo the content.
reset_req
ln --symbolic -- "${secret}" "${req}/disk"
printf '%s' 'irrelevant' > "${req}/passphrase"
rc=0
PRIVLEAP_CALLER_UID="${uid}" VBOX_DISK_EXTRACT="${stub}" "${subject}" > "${work}/o2" 2> "${work}/e2" || rc=$?
check "symlinked 'disk' is refused (nonzero exit)" "$([ "${rc}" -ne 0 ] && printf '%s' true || printf '%s' false)"
check "symlinked 'disk' is refused BY the symlink guard (message names it)" \
   "$(grep --quiet --text --no-filename -- 'is a symlink' "${work}/e2" && printf '%s' true || printf '%s' false)"
check "sentinel from a symlinked 'disk' never reaches stdout+stderr" \
   "$(grep --quiet --text --no-filename -- "${sentinel}" "${work}/o2" "${work}/e2" && printf '%s' false || printf '%s' true)"

## CASE 3 -- an UNSUPPORTED (regular, caller-owned) 'format' value is not echoed in the reject.
reset_req
printf '%s\n' "/nonexistent-disk" > "${req}/disk"
printf '%s' 'irrelevant' > "${req}/passphrase"
printf '%s\n' "${sentinel}" > "${req}/format"
rc=0
PRIVLEAP_CALLER_UID="${uid}" VBOX_DISK_EXTRACT="${stub}" "${subject}" > "${work}/o3" 2> "${work}/e3" || rc=$?
check "unsupported 'format' is rejected (nonzero exit)" "$([ "${rc}" -ne 0 ] && printf '%s' true || printf '%s' false)"
check "rejected 'format' content is not echoed in the message" \
   "$(grep --quiet --text --no-filename -- "${sentinel}" "${work}/o3" "${work}/e3" && printf '%s' false || printf '%s' true)"

## CASE 4 -- an unresolvable (regular, caller-owned) 'disk' path is not echoed in the reject.
reset_req
printf '%s\n' "/nonexistent/${sentinel}/path" > "${req}/disk"
printf '%s' 'irrelevant' > "${req}/passphrase"
rc=0
PRIVLEAP_CALLER_UID="${uid}" VBOX_DISK_EXTRACT="${stub}" "${subject}" > "${work}/o4" 2> "${work}/e4" || rc=$?
check "unresolvable 'disk' path is rejected (nonzero exit)" "$([ "${rc}" -ne 0 ] && printf '%s' true || printf '%s' false)"
check "rejected 'disk' path content is not echoed in the message" \
   "$(grep --quiet --text --no-filename -- "${sentinel}" "${work}/o4" "${work}/e4" && printf '%s' false || printf '%s' true)"

## CASE 5 (passing inverse) -- a VALID caller-owned 'format' is accepted; the guard does not break
## the real path. Stage a caller-owned disk the ownership gate accepts + the stub extractor.
reset_req
printf '%s' '' > "${req}/fakedisk"
printf '%s\n' "${req}/fakedisk" > "${req}/disk"
printf '%s' 'irrelevant' > "${req}/passphrase"
printf '%s' 'qcow2' > "${req}/format"
rc=0
PRIVLEAP_CALLER_UID="${uid}" VBOX_DISK_EXTRACT="${stub}" MOK_TEST_DER="${der}" "${subject}" > "${work}/o5" 2> "${work}/e5" || rc=$?
check "valid caller-owned 'format' (qcow2) is accepted (exit 0)" "$([ "${rc}" -eq 0 ] && printf '%s' true || printf '%s' false)"
check "accepted path streams EXACTLY the DER cert on stdout" \
   "$(cmp --silent -- "${der}" "${work}/o5" && printf '%s' true || printf '%s' false)"

## CASE 6 (DoS bound) -- a HUGE (sparse) caller-owned passphrase is copied BOUNDED to the 1 MiB the
## extractor reads, not materialized whole into the root-owned scratch. CANARY (RED on an unbounded
## cat copy): the recorded passphrase size would be the full 2 MiB, not capped at 1 MiB.
reset_req
printf '%s' '' > "${req}/fakedisk"
printf '%s\n' "${req}/fakedisk" > "${req}/disk"
truncate --size=2M "${req}/passphrase"
printf '%s' 'qcow2' > "${req}/format"
passsize="${work}/passsize"
rc=0
PRIVLEAP_CALLER_UID="${uid}" VBOX_DISK_EXTRACT="${stub}" MOK_TEST_DER="${der}" \
   MOK_TEST_PASSSIZE_OUT="${passsize}" "${subject}" > "${work}/o6" 2> "${work}/e6" || rc=$?
check "oversized passphrase run still succeeds (bounded copy, not a failure)" \
   "$([ "${rc}" -eq 0 ] && printf '%s' true || printf '%s' false)"
got_passsize="$(tr -d '[:space:]' < "${passsize}" 2>/dev/null || true)"
check "the passphrase handed to the extractor is bounded to 1 MiB (1048576), not the full 2 MiB" \
   "$([ "${got_passsize}" = '1048576' ] && printf '%s' true || printf '%s' false)"

if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "${failures} mok-extract-symlink assertion(s) failed" >&2
   exit 1
fi
printf '%s\n' 'all mok-extract-symlink assertions passed'
