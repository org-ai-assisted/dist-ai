#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Root reached from a user session must see the /tmp of the system: also from a session
## inside a session, and from a process whose /tmp is that of the system already.
##
## Real su, PAM modules and PAM profile, in a mount namespace of its own.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

: "${SECURITY_MISC_REPO:?set it to a security-misc checkout}"

if [ "${1:-}" != 'in-namespace' ]; then
  unshare --mount --propagation private -- bash -- "${BASH_SOURCE[0]}" in-namespace
  exit
fi

profile="${SECURITY_MISC_REPO}/usr/share/pam-configs/namespace-security-misc#security-misc-shared"
script="${SECURITY_MISC_REPO}/usr/libexec/security-misc/pam-namespace-elevation#security-misc-shared"
account='pamnstest'
work='/mnt'

mount --types tmpfs --options mode=0755 test-work "${work}"
mkdir --mode=0000 -- "${work}/tmp-inst"

## Hardened systems do not let other accounts run su.
su="${work}/su-setuid"
install --mode=4755 -- "$(type -P su)" "${su}"

## An account with a valid shell, only in this mount namespace.
printf '%s\n' 'root:x:0:0:root:/root:/bin/bash' "${account}:x:64990:64990::/:/bin/sh" \
  > "${work}/passwd"
mount --bind -- "${work}/passwd" /etc/passwd

## pam_exec does not use a shell, so the '#' in the file name must go.
## Copied, because the checkout can be on a noexec mount.
touch -- "${work}/pam-namespace-elevation"
if [ -f "${script}" ]; then
  install --mode=0755 -- "${script}" "${work}/pam-namespace-elevation"
fi
{
  printf '%s\n' 'auth sufficient pam_permit.so' 'account sufficient pam_permit.so'
  sed --quiet '/^Session:$/,$ s/^\t/session /p' -- "${profile}" \
    | sed "s#/usr/libexec/security-misc/pam-namespace-elevation#${work}/pam-namespace-elevation#"
} > "${work}/su"
mount --bind -- "${work}/su" /etc/pam.d/su
printf '%s\n' "/tmp ${work}/tmp-inst/ user root" > "${work}/namespace.conf"
mount --bind -- "${work}/namespace.conf" /etc/security/namespace.conf
if [ -d /etc/security/namespace.d ]; then
  mount --types tmpfs test-empty /etc/security/namespace.d
fi

## style-ok: R-170 - /tmp is the folder under test.
mount --types tmpfs --options nosuid,nodev,noexec,mode=1777 test-system /tmp
touch -- /tmp/of-system

fail_count=0
## $1: description, $2: expected marker, $3...: command that prints the content of /tmp.
check() {
  local description expected output
  description="$1"
  expected="$2"
  shift 2
  output="$("$@" 2>&1 < /dev/null)" || true
  if [ "${output}" = "${expected}" ]; then
    printf '%s\n' "PASS: ${description}"
  else
    printf '%s\n' "FAIL: ${description}: expected '${expected}', got '${output}'" >&2
    fail_count=$(( fail_count + 1 ))
  fi
}
as_root="${su} --command 'ls /tmp' root"

check 'control: a user session has its own /tmp' 'of-user' \
  "${su}" --command 'touch /tmp/of-user; ls /tmp' "${account}"
check 'user session -> root' 'of-system' \
  "${su}" --command "${as_root}" "${account}"
check 'user session -> user session -> root' 'of-system' \
  "${su}" --command "${su} --command \"${as_root}\" ${account}" "${account}"
check 'process without its own /tmp -> root' 'of-system' \
  setpriv --reuid=64990 --regid=64990 --clear-groups -- "${su}" --command 'ls /tmp' root
check 'root -> root' 'of-system' \
  "${su}" --command 'ls /tmp' root
check 'the user session keeps its /tmp after it became root' 'of-user' \
  "${su}" --command "${as_root} > /dev/null; ls /tmp" "${account}"

if [ "${fail_count}" -ne 0 ]; then
  exit 1
fi
printf '%s\n' 'PASS: pam_namespace elevation'
