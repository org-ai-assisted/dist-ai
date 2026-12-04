#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003 -- 3-space to match the dist-installer-cli-tests siblings.

## Regression test for dist-installer-cli image integrity verification.
##
## The installer verifies downloaded images with a detached OpenPGP signature
## via sqv, against a single embedded trust anchor (derivative_signing_openpgp,
## the Kicksecure and Whonix release signing key), for every hypervisor. This
## replaced signify, whose per-hypervisor key list once accepted only the stale
## HulaHoop KVM key and rejected an adrelanos-signed release ("checked against
## wrong key").
##
## SUBJECT: the REAL usr/bin/dist-installer-cli, SOURCED (the 'was_executed'
## guard stops main). set_globals populates the embedded key from source; the
## real check_signature and check_signature_test are then driven against a real
## fixture. No re-embedded key, no re-implemented verify.
##
## Fixture: a genuine, same-key detached OpenPGP signature over the published
## Whonix-LXQt-18.2.4.3 KVM .sha512sums file (180 B data + 1036 B signature).
## The installer verifies <image>.asc over <image>; the ~1.9 GB image cannot be
## vendored, so this small real pair stands in -- identical signing key,
## identical sqv detached-verify path.
##
## Canary: breaking the embedded key, dropping sqv, or restoring a verifier that
## does not accept the current release key fails the accept assertion; a verifier
## that stops rejecting modified data fails the tamper assertion.
##
## Self-contained; no root, no network. sqv and helper-scripts are REQUIRED; a
## missing dependency or subject is FATAL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## The canonical Kicksecure/Whonix release signing key the embedded trust anchor
## must resolve to. sqv prints the signer fingerprint on a successful verify.
expected_fingerprint="916B8D99C38EAF5E8ADC7A2A8D66066A2EEACCDA"

dir="$( dirname -- "$( readlink --canonicalize -- "${BASH_SOURCE[0]}" )" )"
fixtures_dir="${dir}/fixtures"

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
   repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
subject="${repo}/usr/bin/dist-installer-cli"
if [ ! -r "${subject}" ]; then
   printf '%s\n' "FATAL: not readable: '${subject}'" >&2
   printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
   exit 1
fi

## sqv is the verification dependency; its absence is an environment bug. Checked
## before the subject is sourced, so helper-scripts' 'has' is not yet available.
## style-ok: no-has
if ! command -v sqv >/dev/null; then
   printf '%s\n' "FATAL: 'sqv' not found; it is the required OpenPGP verification tool." >&2
   exit 1
fi

## Wire the pinned helper-scripts checkout (the subject sources helper-scripts
## libraries for log / run_as_target_user), mirroring dist-ai-tests-all's wire.
if [ -z "${HELPER_SCRIPTS_PATH:-}" ] \
   && [ -d "${repo}/../helper-scripts/usr/libexec/helper-scripts" ]; then
   export HELPER_SCRIPTS_PATH="${repo}/../helper-scripts"
fi
## log pipes through helper-scripts' sanitize-string (python3). A checkout does
## not put its package on the default path; wire its dist-packages dir on
## PYTHONPATH (the '-Bsu' shebang honors it). Required, not stubbed.
if [ -n "${HELPER_SCRIPTS_PATH:-}" ] \
   && [ -d "${HELPER_SCRIPTS_PATH}/usr/lib/python3/dist-packages/sanitize_string" ]; then
   export PYTHONPATH="${HELPER_SCRIPTS_PATH}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}"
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
   if [ -n "${2:-}" ]; then
      printf '%s\n' "      ${2}" >&2
   fi
   fail_count=$(( fail_count + 1 ))
}

## Source the real subject (shebang '-e' is ignored on source; the was_executed
## guard stops main) and populate the embedded key from source.
# shellcheck disable=SC1090
source "${subject}"
## Clear any inherited derivative_signing_openpgp before set_globals: an env-supplied
## cert would otherwise satisfy the non-empty guard below even if set_globals stopped
## embedding the key, so this test would silently validate a CALLER cert as the trust
## anchor instead of catching the regression. The real set_globals assigns it
## unconditionally, so this only ever removes an ambient value, never the embedded one.
unset derivative_signing_openpgp
set_globals >/dev/null 2>&1 || true

if [ -z "${derivative_signing_openpgp:-}" ]; then
   notok "set_globals did not populate derivative_signing_openpgp"
   printf '%s\n' "===== dist-installer-cli sqv verification: ${pass_count} pass, ${fail_count} fail =====" >&2
   exit 1
fi

## Minimal runtime state check_signature reads; the fixture is laid out as the
## installer lays out a downloaded image: the image file plus its '.asc'. The
## next two are consumed by the sourced subject, not locally.
# shellcheck disable=SC2034
target_user=""
# shellcheck disable=SC2034
log_dir_cur="${work}"
directory_prefix="${work}"
guest_file="whonix-image-fixture"
guest_file_ext="dat"
image="${directory_prefix}/${guest_file}.${guest_file_ext}"
cp -- "${fixtures_dir}/whonix-release.sha512sums" "${image}"
cp -- "${fixtures_dir}/whonix-release.sha512sums.asc" "${image}.asc"

## 1. The real check_signature ACCEPTS a genuine signature over the image, and
## the accepted signer is the canonical release key (not some other embedded
## key). sqv prints the signer fingerprint on success.
verify_out="$( check_signature "${image}" 2>&1 )" && rc=0 || rc="$?"
if [ "${rc}" -eq 0 ]; then
   ok "check_signature accepts a genuine detached OpenPGP signature"
else
   notok "check_signature rejected a genuine signature (rc=${rc})" \
      "$(printf '%s' "${verify_out}" | tail -n3 | tr '\n' '|')"
fi
if grep --quiet --fixed-strings -- "${expected_fingerprint}" <<< "${verify_out}"; then
   ok "accepted signer is the canonical Kicksecure/Whonix release key"
else
   notok "accepted signer is not the expected release key ${expected_fingerprint}" \
      "$(printf '%s' "${verify_out}" | tail -n3 | tr '\n' '|')"
fi

## 2. The real check_signature_test REJECTS data that does not match the
## signature (it verifies the real signature against a throwaway file of
## different content and requires a non-zero sqv exit).
if check_signature_test "${image}" >/dev/null 2>&1; then
   ok "check_signature_test confirms a modified file is rejected"
else
   notok "check_signature_test failed: the verifier did not reject modified data"
fi

## 3. The embedded key is a MINIMIZED export carrying only the current
## re-certification self-signature. sqv validates a subkey binding AS OF the
## signature's creation time, so a release signed BEFORE that re-certification
## is correctly REJECTED ("No binding signature at time ..."). DESIGN DECISION
## (operator): keep the trust anchor minimized; an image signed under a stale
## binding is re-signed upstream with the current key, NOT worked around by
## embedding the full self-sig history. This genuine, same-key signature
## predates the embedded re-certification, so rejection is the expected, correct
## outcome -- the canary that the trust anchor stays minimized (it FAILS if the
## full self-sig history is ever embedded back in).
pre_recert_image="${directory_prefix}/whonix-image-pre-recert.dat"
cp -- "${fixtures_dir}/whonix-release-pre-recert.sha512sums" "${pre_recert_image}"
cp -- "${fixtures_dir}/whonix-release-pre-recert.sha512sums.asc" "${pre_recert_image}.asc"
## Require the rejection to be the binding-TIME rejection on the expected key
## ("No binding signature at time ..." naming the release fingerprint), not any
## non-zero exit: a keyring-setup failure or a data/signature mismatch must NOT
## be scored as a pass for the minimized-anchor property.
pre_recert_out="$( check_signature "${pre_recert_image}" 2>&1 )" && pre_recert_rc=0 || pre_recert_rc="$?"
if [ "${pre_recert_rc}" -eq 0 ]; then
   notok "check_signature ACCEPTED a signature predating the key's re-certification" \
      "the embedded key is no longer minimized (full self-sig history leaked back in)"
elif grep --quiet --fixed-strings -- "No binding signature at time" <<< "${pre_recert_out}" \
   && grep --quiet --fixed-strings -- "${expected_fingerprint}" <<< "${pre_recert_out}"; then
   ok "check_signature rejects a signature predating the key's re-certification (minimized trust anchor)"
else
   notok "check_signature rejected the pre-recert fixture for the WRONG reason (rc=${pre_recert_rc})" \
      "expected a binding-time rejection on ${expected_fingerprint}; got: $(printf '%s' "${pre_recert_out}" | tail -n3 | tr '\n' '|')"
fi

printf '%s\n' ""
printf '%s\n' "===== dist-installer-cli sqv verification: ${pass_count} pass, ${fail_count} fail ====="
[ "${fail_count}" -eq 0 ]
