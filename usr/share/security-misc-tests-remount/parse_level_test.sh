#!/bin/bash
## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for 'remount-secure' option parsing / level resolution.
##
## Asserts (via '--check', which audits without root and never mounts):
##   - each explicit level maps to the right mount-option set
##   - level 0 opts out (exit 0, warning)
##   - an unrecognized argument fails closed (the parser must never silently
##     fall back to a level for a typo)
##
## The 'noremountsecure' debug off-switch and the hardcoded no-config default
## (level 3) are checked here via '--check'. The real mount enforcement as root
## is covered by the image boot test.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

rs_bin="${REMOUNT_SECURE_BIN:-${SECURITY_MISC_REPO:-}/usr/bin/remount-secure#security-misc-shared}"

if [ ! -f "${rs_bin}" ]; then
  printf '%s\n' "FAIL: remount-secure not found at '${rs_bin}'." >&2
  exit 1
fi

## Real helper-scripts tree (source_folder.bsh). dist-ai-tests-all exports
## HELPER_SCRIPTS_PATH at the checkout; standalone it is unset -> installed
## /usr/libexec. Captured before the per-case overrides below repoint it, so the
## drop-in cases can drive the REAL source_config. helper-scripts is a required
## dependency -- a missing source_folder.bsh is a FATAL, never a silent skip.
real_helper_scripts="${HELPER_SCRIPTS_PATH:-}"
if [ ! -r "${real_helper_scripts}/usr/libexec/helper-scripts/source_folder.bsh" ]; then
  printf '%s\n' "FAIL: source_folder.bsh not readable at '${real_helper_scripts}/usr/libexec/helper-scripts/source_folder.bsh'." >&2
  exit 1
fi

fail() {
  printf '%s\n' "FAIL: ${1}" >&2
  exit 1
}

assert_contains() {
  local desc="$1" haystack="$2" needle="$3"
  if [[ "${haystack}" != *"${needle}"* ]]; then
    fail "${desc}: expected output to contain '${needle}'"
  fi
}

assert_absent() {
  local desc="$1" haystack="$2" needle="$3"
  if [[ "${haystack}" == *"${needle}"* ]]; then
    fail "${desc}: expected output to NOT contain '${needle}'"
  fi
}

## --check exits non-zero when the live system deviates from the audited level,
## which is the normal state on a build/dev host, so the level INFO lines (not
## the exit status) are the machine-independent signal for levels 1-3.

## Level 3: noexec everywhere, including /home.
out="$(bash -- "${rs_bin}" --check 3 2>&1 || true)"
assert_contains 'level 3' "${out}" 'INFO: level 3/3'
assert_contains 'level 3' "${out}" 'using noexec for all: yes'

## Level 2: noexec for most, excluding /home.
out="$(bash -- "${rs_bin}" --check 2 2>&1 || true)"
assert_contains 'level 2' "${out}" 'INFO: level 2/3'
assert_contains 'level 2' "${out}" 'using noexec for most (not all): yes'
assert_absent   'level 2' "${out}" 'using noexec for all: yes'

## Level 1: nosuid,nodev only, no noexec.
out="$(bash -- "${rs_bin}" --check 1 2>&1 || true)"
assert_contains 'level 1' "${out}" 'INFO: level 1/3'
assert_absent   'level 1' "${out}" 'using noexec for all: yes'

## A level is a single value. TWO levels are a usage error -- fail closed rather
## than silently pick a winner. The parse loop records the FIRST level and rejects
## any second with "only one level" BEFORE acting, so this holds regardless of
## order and regardless of whether 0 is involved: 0 is a level like any other at
## parse time, so '0 3' / '3 0' are "two levels given", NOT a level-0 opt-out.
## Canary: the pre-rework mid-loop dispatch acted on the first level inside the
## loop, so a leading '0 3' short-circuited to exit 0 "Not using remount-secure"
## (fail OPEN -- the trailing 3 silently dropped). This asserts the fail-closed fix.
for multi in '3 2' '2 1' '0 3' '3 0'; do
  rc=0
  read -r -a largs <<< "${multi}"
  out="$(bash -- "${rs_bin}" --check "${largs[@]}" 2>&1)" || rc=$?
  [ "${rc}" -ne 0 ] || fail "multi-level '${multi}' should fail closed, exited 0."
  assert_contains "multi-level '${multi}'" "${out}" 'only one level'
  assert_absent   "multi-level '${multi}'" "${out}" 'Not using remount-secure'
done

## Level 0: opt out entirely (exit 0, explicit warning).
rc=0
out="$(bash -- "${rs_bin}" --check 0 2>&1)" || rc=$?
[ "${rc}" -eq 0 ] || fail "--check 0 should exit 0, got ${rc}."
assert_contains 'level 0' "${out}" 'Not using remount-secure'

## An unrecognized argument (a typo, or an out-of-range level) must fail closed,
## never silently fall back to the default level.
for bad in 'bogus' '9'; do
  rc=0
  out="$(bash -- "${rs_bin}" --check "${bad}" 2>&1)" || rc=$?
  [ "${rc}" -ne 0 ] || fail "unrecognized argument '${bad}' should fail but exited 0."
  assert_contains "bad arg '${bad}'" "${out}" 'unexpected argument'
done

## The same after '--', where a level would otherwise be ignored silently.
rc=0
out="$(bash -- "${rs_bin}" --check -- 0 2>&1)" || rc=$?
[ "${rc}" -ne 0 ] || fail "an argument after '--' should fail but exited 0."
assert_contains "argument after '--'" "${out}" 'unexpected argument'

## No explicit level: resolve from the drop-in config / cmdline. A fake cmdline
## file is injected so the test does not depend on the host's real /proc/cmdline.
tmp_cmdline="$(mktemp -t rs-parse-cmdline.XXXXXX)"
stub_helpers=''
dropin_dir=''
cleanup() {
  safe-rm --force -- "${tmp_cmdline}"
  [ -z "${stub_helpers}" ] || safe-rm --recursive --force -- "${stub_helpers}"
  [ -z "${dropin_dir}" ] || safe-rm --recursive --force -- "${dropin_dir}"
}
trap cleanup EXIT

## No drop-in config readable (HELPER_SCRIPTS_PATH points nowhere) and no
## 'noremountsecure' token -> the hardcoded default level 3.
printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"
out="$(HELPER_SCRIPTS_PATH=/nonexistent remount_secure_cmdline_file="${tmp_cmdline}" \
  bash -- "${rs_bin}" --check 2>&1 || true)"
assert_contains 'no-config default' "${out}" 'INFO: level 3/3'

## 'noremountsecure' on the kernel command line is a debug off-switch (level 0,
## exit 0), overriding the drop-in level.
printf '%s\n' 'BOOT_IMAGE=/vmlinuz noremountsecure ro quiet' > "${tmp_cmdline}"
rc=0
out="$(HELPER_SCRIPTS_PATH=/nonexistent remount_secure_cmdline_file="${tmp_cmdline}" \
  bash -- "${rs_bin}" --check 2>&1)" || rc=$?
[ "${rc}" -eq 0 ] || fail "noremountsecure --check should exit 0, got ${rc}."
assert_contains 'noremountsecure' "${out}" 'Not using remount-secure'

## A drop-in read that FAILS after a fragment already set state must fall back to
## the hardcoded most-restrictive level (3), never to a stale or mutable partial
## value. Stub a source_folder.bsh whose 'source_config' sets BOTH the level and
## the default-level variable and then returns non-zero -- exactly the 'an earlier
## fragment set these, a later fragment failed bash -n' case. The fallback must be
## a hardcoded 3; blanking the level and deferring to the (now 0) default would
## fail open and print a warning that lies about the level in effect.
stub_helpers="$(mktemp --directory -t rs-stub-helpers.XXXXXX)"
mkdir --parents -- "${stub_helpers}/usr/libexec/helper-scripts"
{
  printf '%s\n' 'source_config() {'
  printf '%s\n' '  remount_secure_level=0'
  printf '%s\n' '  remount_secure_default_level=0'
  printf '%s\n' '  return 1'
  printf '%s\n' '}'
} > "${stub_helpers}/usr/libexec/helper-scripts/source_folder.bsh"
printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"
out="$(HELPER_SCRIPTS_PATH="${stub_helpers}" remount_secure_cmdline_file="${tmp_cmdline}" \
  bash -- "${rs_bin}" --check 2>&1 || true)"
assert_contains 'stale-level fallback' "${out}" 'reading remount-secure drop-in configuration failed'
assert_contains 'stale-level fallback' "${out}" 'INFO: level 3/3'
assert_absent   'stale-level fallback' "${out}" 'Not using remount-secure'

## Fresh-template scenario: the REAL source_folder.bsh is present and the drop-in
## directory exists with only a non-'.conf' file (security-misc ships a README
## there, no '*.conf'). source_config must iterate zero '*.conf' and succeed, so
## NO drop-in-read warning is printed and the hardcoded default level 3 stands.
## Regression guard: a source_config that returned non-zero for a directory with
## no '*.conf' (e.g. a lost 'nullglob') would print 'reading ... drop-in
## configuration failed' on every fresh boot and could mask real admin level
## overrides. User-kind ('${HOME}') dirs keep the case root-free, matching
## '--check'; the empty-'*.conf'-glob path is identical for a system-kind dir.
## source_config only accepts a drop-in dir under /etc, /run, /usr or ${HOME},
## so this user-kind dir must live under ${HOME}; make that an explicit
## precondition rather than a cryptic 'unbound variable' abort under nounset.
## It also requires root-owned parent dirs, which an unprivileged user namespace
## shows as 'nobody'.
[ "$(stat --format='%U' -- /)" = 'root' ] \
  || fail "'/' is not owned by root here (unprivileged user namespace?), so source_config rejects every drop-in dir. In the sandbox, use '--pid-scope host'."
dropin_dir="$(mktemp --directory -- "${HOME:?HOME must be set for the drop-in dir case}/rs-dropin.XXXXXX")"
chmod 0755 -- "${dropin_dir}"
touch -- "${dropin_dir}/README"
printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"
out="$(HELPER_SCRIPTS_PATH="${real_helper_scripts}" \
  remount_secure_cmdline_file="${tmp_cmdline}" \
  remount_secure_config_list_str="${dropin_dir};${dropin_dir}/absent-local.d" \
  bash -- "${rs_bin}" --check 2>&1 || true)"
assert_absent   'readme-only drop-in' "${out}" 'reading remount-secure drop-in configuration failed'
assert_contains 'readme-only drop-in' "${out}" 'INFO: level 3/3'

## '--print-effective-level' reports the level ACTUALLY enforced, so the
## 'noremountsecure' off-switch wins (-> 0), UNLIKE '--print-config-level' which
## reports only the persistent drop-in level. A status check (systemcheck) must use
## the effective query or it reports a reassuring level while hardening is disabled.
printf '%s\n' 'BOOT_IMAGE=/vmlinuz ro quiet' > "${tmp_cmdline}"
out="$(HELPER_SCRIPTS_PATH=/nonexistent remount_secure_cmdline_file="${tmp_cmdline}" \
  bash -- "${rs_bin}" --print-effective-level 2>/dev/null)"
[ "${out}" = "3" ] || fail "--print-effective-level without noremountsecure should be 3, got '${out}'."

printf '%s\n' 'BOOT_IMAGE=/vmlinuz noremountsecure ro quiet' > "${tmp_cmdline}"
out="$(HELPER_SCRIPTS_PATH=/nonexistent remount_secure_cmdline_file="${tmp_cmdline}" \
  bash -- "${rs_bin}" --print-effective-level 2>/dev/null)"
[ "${out}" = "0" ] || fail "--print-effective-level with noremountsecure should be 0, got '${out}'."

out="$(HELPER_SCRIPTS_PATH=/nonexistent remount_secure_cmdline_file="${tmp_cmdline}" \
  bash -- "${rs_bin}" --print-config-level 2>/dev/null)"
[ "${out}" = "3" ] || fail "--print-config-level must ignore noremountsecure (drop-in 3), got '${out}'."

printf '%s\n' "PASS: remount-secure option parsing / level resolution"
