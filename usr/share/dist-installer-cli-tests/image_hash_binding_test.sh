#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.

## Regression test for dist-installer-cli filename/content binding via the
## signed SHA512 checksum manifest (check_hash / check_hash_test).
##
## sqv authenticates the image BYTES, but a detached signature alone does not
## bind the file to the requested version: a validly signed image of a different
## version verifies just as well. The installer closes that by ALSO fetching the
## signed '.sha512sums' manifest and running 'sha512sum --check --strict' in the
## image directory -- the manifest names the expected file and its hash, so an
## image that is not the named one (wrong content under the right name, or a
## truncated download) is rejected even though its own signature is valid.
##
## SUBJECT: the shipped self-contained dist-installer-cli-standalone, SOURCED by
## image_hash_binding_probe.sh (its 'was_executed' guard stops main). Each case
## runs the probe, which lays out a real manifest/file pair under a tmpdir and
## drives the REAL check_hash / check_hash_test. No signature, no root, no
## network: the hash binding is independent of the OpenPGP layer.
##
## Canary: dropping check_hash (the pre-fix sqv port verified only the detached
## signature) removes every assertion here; a check_hash that stops rejecting a
## content mismatch fails case B.
##
## Exit: 0 pass | 1 fail. A missing subject or sha512sum is FATAL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
   repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
standalone="${repo}/usr/share/usability-misc/dist-installer-cli-standalone"
if [ ! -r "${standalone}" ]; then
   printf '%s\n' "FATAL: standalone not readable at '${standalone}'" >&2
   printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
   exit 1
fi
## sha512sum is the manifest-check dependency; checked before sourcing, so
## helper-scripts' 'has' is not yet available.
## style-ok: no-has
if ! command -v sha512sum >/dev/null; then
   printf '%s\n' "FATAL: 'sha512sum' not found; it is the required checksum tool." >&2
   exit 1
fi

tests_dir="$( dirname -- "$( readlink --canonicalize -- "$0" )" )"
probe="${tests_dir}/image_hash_binding_probe.sh"
if [ ! -r "${probe}" ]; then
   printf '%s\n' "FATAL: probe helper not found at '${probe}'" >&2
   exit 1
fi

work="$( mktemp --directory )"
# shellcheck disable=SC2317  # reached only via the EXIT trap
cleanup() {
   safe-rm --recursive --force -- "${work}"
}
trap cleanup EXIT

pass_count=0
fail_count=0
ok() {
   printf '%s\n' "PASS: ${1}"
   pass_count=$(( pass_count + 1 ))
}
notok() {
   printf '%s\n' "FAIL: ${1}" >&2
   fail_count=$(( fail_count + 1 ))
}

## Drive a check_hash / check_hash_test case in a child bash.
## $1: 'match' | 'mismatch' | 'wrongversion' | 'selftest'.
## Echoes 'accept' / 'reject' (check_hash) or 'selftest-ok' / 'selftest-bad'.
run_hash_case() {
   local mode="${1}"
   local casedir
   casedir="$( mktemp --directory --tmpdir="${work}" )"
   env STANDALONE="${standalone}" CASEDIR="${casedir}" \
      /usr/bin/bash -- "${probe}" "${mode}"
}

## A. The image matches its signed manifest -> accept.
decision="$( run_hash_case match )"
if [ "${decision}" = "accept" ]; then
   ok "check_hash accepts an image matching its signed checksum manifest"
else
   notok "check_hash rejected an image that matches its manifest (got '${decision}')"
fi

## B. Same file name, wrong content -> reject (the binding the signature alone
##    cannot provide). This is the security property check_hash restores.
decision="$( run_hash_case mismatch )"
if [ "${decision}" = "reject" ]; then
   ok "check_hash rejects content that does not match the manifest hash"
else
   notok "check_hash accepted content not matching the manifest (got '${decision}'); a wrong-version or truncated image would pass"
fi

## C. Downgrade: a validly-signed manifest for a DIFFERENT release names another
##    file that is present + matches (persistent cache), but NOT the requested
##    image -> reject. 'sha512sum --check' alone passes here (the named file
##    matches); only binding the REQUESTED image's name to the manifest catches
##    it. Canary: pre-fix check_hash (no name-binding) returns 'accept'.
decision="$( run_hash_case wrongversion )"
if [ "${decision}" = "reject" ]; then
   ok "check_hash rejects a signed manifest that does not name the requested image (wrong-version downgrade)"
else
   notok "check_hash accepted a manifest naming a different file (got '${decision}'); a signed wrong-version image would pass"
fi

## D. BSD one-space separator: sha512sum --check accepts '<hash> <name>' (one
##    space) and a naive column-131 slice would drop the leading char of the
##    name, matching 'X<requested>' as the requested image -> reject. Canary:
##    the column-131-slice form accepts this.
decision="$( run_hash_case bsdsep )"
if [ "${decision}" = "reject" ]; then
   ok "check_hash rejects a one-space BSD-format line naming a decoy, not the requested image"
else
   notok "check_hash accepted a BSD one-space decoy line (got '${decision}'); a name-slice bypass"
fi

## E. Comment line: sha512sum --strict skips a '#' line but a naive column-131
##    slice would still read the requested name from it, while only a different
##    cached file is actually verified -> reject. Canary: the slice form accepts.
decision="$( run_hash_case commentline )"
if [ "${decision}" = "reject" ]; then
   ok "check_hash rejects a manifest that names the requested image only in an ignored comment line"
else
   notok "check_hash accepted a comment-line-only name (got '${decision}'); a name-slice bypass"
fi

## F. The built-in check_hash_test self-canary: a corrupted manifest MUST be
##    rejected, else check_hash_test die()s. It returning is the pass.
decision="$( run_hash_case selftest )"
if [ "${decision}" = "selftest-ok" ]; then
   ok "check_hash_test confirms a corrupted manifest is rejected"
else
   notok "check_hash_test did not confirm rejection of a corrupted manifest (got '${decision}')"
fi

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli checksum-manifest binding: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
