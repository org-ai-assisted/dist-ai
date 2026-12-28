#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## style-ok: R-003  -- 3-space indent to match the ci/ siblings.

## Regression test for ci/install-privleap-escape-components.sh, which installs each
## privleap-shipping component CHECKOUT over the host so a test's privleap-gated code
## path runs the checkout, not the stale INSTALLED copy (privleapd runs the action's
## fixed Command from /usr, OUTSIDE the test's bwrap bind -- so wire() cannot reach it,
## and the bwrap suite is the component's SOLE validation surface since CI cannot run
## bubblewrap). Without this the systemcheck leak-test times out on an unbounded
## installed log-checker even though the checkout bounds it.
##
## genmkfile is the genuine external installer; the test STUBS it as a recorder (the
## logic under test is the DETECTION + per-component dispatch, not genmkfile itself):
## - a component with debian/ + a privleap action config IS installed (usr/lib and the
##   etc/privleap variant both detected),
## - a privleap-shipping dir WITHOUT debian/ (not genmkfile-installable) is SKIPPED,
## - a debian/ component with NO privleap config is SKIPPED,
## - a component shipping SEVERAL action configs is installed ONCE (dedup),
## - no args is a usage error (exit 64); a root with no shippers is exit 0 (no-op).
##
## Source-tree test: set DIST_AI_REPO, or run from a checkout. No root, no network,
## no real genmkfile. The host commands of a DESTDIR=/ install (getent, adduser, privleapd,
## systemctl) are PATH stubs that record their calls.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -n "${TMP:-}" ] || TMP=/tmp

## An ambient make_install_exclude_list would be inherited by the subject (and its genmkfile stub),
## masking a subject that passes nothing -- a false green for the machine-id canary below. Clear it;
## only the subject's own wire-up may set it.
unset make_install_exclude_list

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"

repo="${DIST_AI_REPO:-}"
if [ -z "${repo}" ]; then
   candidate="${script_dir}/../../.."
   if [ -f "${candidate}/ci/install-privleap-escape-components.sh" ] && [ -d "${candidate}/debian" ]; then
      repo="$(cd -- "${candidate}" && pwd)"
   fi
fi

if [ -z "${repo}" ] || [ ! -f "${repo}/ci/install-privleap-escape-components.sh" ]; then
   printf '%s\n' 'FATAL: install-privleap-escape-components-test: no dist-ai source tree (set DIST_AI_REPO).' >&2
   exit 1
fi

subject="${repo}/ci/install-privleap-escape-components.sh"

work_dir="$(mktemp --directory -- "${TMP}/install-privleap-escape-test.XXXXXX")"

## Reached only via the EXIT trap; shellcheck cannot see that path (SC2317).
# shellcheck disable=SC2317
cleanup_work_dir() {
   local rc=$?
   safe-rm --recursive --force -- "${work_dir}" || true
   return "${rc}"
}
trap cleanup_work_dir EXIT

failures=0
fail() {
   printf '%s\n' "FAIL: $1" >&2
   failures=$(( failures + 1 ))
}

## ---- a recorder stub for genmkfile ------------------------------------------
## Appends its invocation cwd to a log when called `genmkfile install`, so the test
## sees WHICH component roots the subject dispatched, without a real install.
stub_bin="${work_dir}/bin"
mkdir --parents -- "${stub_bin}"
record_log="${work_dir}/genmkfile-install.log"
exclude_log="${work_dir}/genmkfile-exclude.log"
## Pre-create exclude_log so the NUL-delimited read below never aborts under errexit when the
## subject records ZERO installs -- the exact case the leg-count check must REPORT, not
## hard-abort before (record_log is read behind a [ -f ] guard; this is its analogue).
printf '%s' '' > "${exclude_log}"
## The stub reads the log paths from env (NOT baked into the script body), so a work_dir
## containing a single quote cannot break out of the heredoc / inject a command. It also
## records -- NUL-delimited, ONE record per install leg -- the make_install_exclude_list the
## subject passes, so the test can assert the host's machine-id is excluded from the
## DESTDIR='/' install; NUL so a value containing a newline stays ONE record, not several lines.
cat >"${stub_bin}/genmkfile" <<'EOF'
#!/bin/bash
if [ "${1:-}" = 'install' ]; then
   printf '%s\n' "$(pwd)" >> "${RECORD_LOG}"
   printf '%s\0' "${make_install_exclude_list:-<unset>}" >> "${EXCLUDE_LOG}"
fi
EOF
chmod +x -- "${stub_bin}/genmkfile"

## Pin the installer to the recorder stub by ABSOLUTE path (the subject honors
## GENMKFILE_BIN before PATH) so an inherited GENMKFILE_BIN -- dist-ai-tests-all's
## genmkfile suite exports one -- cannot make the subject run the REAL genmkfile
## install against /. Export the record-log path for the stub.
export GENMKFILE_BIN="${stub_bin}/genmkfile"
export RECORD_LOG="${record_log}"
export EXCLUDE_LOG="${exclude_log}"

## Host-command recorder: known accounts are '0' and 'present'; PRIVLEAPD_RC,
## SYSTEMCTL_RELOAD_RC, SYSTEMCTL_RESET_FAILED_RC and SYSTEMCTL_RESTART_RC inject a rejected
## config, a unit reload failure, a unit that is not loaded and a daemon that does not start.
host_log="${work_dir}/host-commands.log"
export HOST_LOG="${host_log}"
cat >"${stub_bin}/host-stub" <<'EOF'
#!/bin/bash
name="${0##*/}"
printf '%s\n' "${name} $*" >> "${HOST_LOG}"
case "${name} $*" in
   'getent passwd -- 0'|'getent passwd -- present')
      exit 0
      ;;
   getent*)
      exit 2
      ;;
   privleapd*)
      exit "${PRIVLEAPD_RC:-0}"
      ;;
   'systemctl daemon-reload')
      exit "${SYSTEMCTL_RELOAD_RC:-0}"
      ;;
   'systemctl reset-failed '*)
      exit "${SYSTEMCTL_RESET_FAILED_RC:-0}"
      ;;
   'systemctl restart '*)
      exit "${SYSTEMCTL_RESTART_RC:-0}"
      ;;
esac
EOF
chmod +x -- "${stub_bin}/host-stub"
for host_command in getent adduser privleapd systemctl; do
   ln --symbolic -- host-stub "${stub_bin}/${host_command}"
done
export PATH="${stub_bin}:${PATH}"

## ---- fixtures ---------------------------------------------------------------
## comp_a: debian/ + usr/lib/privleap action config          -> INSTALL
## comp_b: usr/lib/privleap config but NO debian/             -> SKIP (not installable)
## comp_c: debian/ but NO privleap config                     -> SKIP (not a shipper)
## comp_d: debian/ + etc/privleap/conf.d config               -> INSTALL (etc variant)
## comp_e: debian/ + TWO usr/lib/privleap configs             -> INSTALL ONCE (dedup)
mono="${work_dir}/monorepo"
make_comp() {
   local name="$1" with_debian="$2"; shift 2
   local base="${mono}/packages/${name}"
   mkdir --parents -- "${base}/usr/libexec/${name}"
   printf '%s\n' "sentinel" >"${base}/usr/libexec/${name}/marker"
   [ "${with_debian}" != 'debian' ] || mkdir --parents -- "${base}/debian"
   local conf
   for conf in "$@"; do
      mkdir --parents -- "$(dirname -- "${base}/${conf}")"
      printf '%s\n' "[allow]" >"${base}/${conf}"
   done
   ## Canonical: the subject realpaths each root, so it records the canonical
   ## component path -- match it even when TMP is a symlink (e.g. /tmp -> /private/tmp).
   printf '%s' "$(realpath -- "${base}")"
}

a="$(make_comp comp_a debian    usr/lib/privleap/conf.d/a.conf)"
          make_comp comp_b nodebian  usr/lib/privleap/conf.d/b.conf >/dev/null
          make_comp comp_c debian    >/dev/null
d="$(make_comp comp_d debian    etc/privleap/conf.d/d.conf)"
e="$(make_comp comp_e debian    usr/lib/privleap/conf.d/e1.conf usr/lib/privleap/conf.d/e2.conf)"

## ---- run the subject over the monorepo --------------------------------------
run_rc=0
"${subject}" "${mono}" >/dev/null 2>&1 || run_rc=$?
[ "${run_rc}" -eq 0 ] || fail "subject exited ${run_rc} on a monorepo with shippers (wanted 0)"

installed=""
[ ! -f "${record_log}" ] || installed="$(cat -- "${record_log}")"

installed_has() { grep --quiet --line-regexp --fixed-strings -- "$1" <<< "${installed}"; }

installed_has "${a}" || fail "comp_a (debian + usr/lib privleap) was NOT installed"
installed_has "${d}" || fail "comp_d (debian + etc/privleap) was NOT installed"
installed_has "${e}" || fail "comp_e (debian + two configs) was NOT installed"
! installed_has "${mono}/packages/comp_b" || fail "comp_b (no debian) was installed -- not genmkfile-installable"
! installed_has "${mono}/packages/comp_c" || fail "comp_c (no privleap config) was installed -- not a shipper"

## dedup: comp_e ships two action configs but must be installed exactly once.
e_count="$(grep --count --line-regexp --fixed-strings -- "${e}" <<< "${installed}" || true)"
[ "${e_count}" -eq 1 ] || fail "comp_e installed ${e_count} times (wanted 1 -- dedup)"

## ---- the install excludes the host machine-id -------------------------------
## The default DESTDIR is '/', so a component shipping a static etc/machine-id (dist-base-files)
## would overwrite the Qubes platform-assigned id mid-boot and strand journald's logs. The
## subject must pass make_install_exclude_list covering /etc/machine-id AND the dbus alias on
## EVERY install. Canary: before the wire-up the stub records '<unset>'.
## EVERY install leg must pass EXACTLY this list -- an unanchored substring grep would accept a
## single mashed token ('/etc/machine-id/var/lib/dbus/machine-id') or a per-leg partial list that
## leaves a host file unprotected, so match each recorded leg whole. The recorder is
## NUL-delimited: ONE record per install leg, so a leg passing a newline-bearing value (e.g.
## make_install_exclude_list=$'\n', which leaves machine-id UNPROTECTED) stays one record that
## fails the whole-match -- rather than splitting into skippable blank LINES that undercount the
## legs and read as a false green. The exclude_log holds only this dispatch's legs (checked before
## the later subject runs append to it); this dispatch installs EXACTLY 3 shippers: comp_a, comp_d, comp_e.
expected_excl='/etc/machine-id /var/lib/dbus/machine-id'
expected_excl_legs=3
excl_legs=0
excl_bad=0
while IFS= read -r -d '' excl_line; do
   excl_legs=$(( excl_legs + 1 ))
   if [ "${excl_line}" != "${expected_excl}" ]; then
      excl_bad=$(( excl_bad + 1 ))
      printf '%s\n' "  leg exclude list: [$(printf '%q' "${excl_line}")]" >&2
   fi
done < "${exclude_log}"
[ "${excl_legs}" -eq "${expected_excl_legs}" ] || fail "recorded ${excl_legs} install-leg exclude list(s), want exactly ${expected_excl_legs} (comp_a, comp_d, comp_e); 0 means the recorder saw no install"
[ "${excl_bad}" -eq 0 ] || fail "${excl_bad}/${excl_legs} install leg(s) did not pass exactly [${expected_excl}] (machine-id unprotected)"

## ---- DESTDIR=/ creates missing persistent accounts and restarts privleapd ----
## privleapd refuses to start while a [persistent-users] account is missing, and genmkfile
## install runs no maintainer script that would create it.
accounts_comp="$(make_comp comp_accounts debian usr/lib/privleap/conf.d/accounts.conf)"
cat >"${accounts_comp}/usr/lib/privleap/conf.d/accounts.conf" <<'EOF'
[allowed-users]
User=not-persistent

[persistent-users]
User=0
User=present
  User=missing

  [action:example]
User=not-persistent
TargetUser=not-persistent
EOF
printf '%s' '' >"${host_log}"
accounts_rc=0
DESTDIR=/ "${subject}" "${accounts_comp}" >/dev/null 2>&1 || accounts_rc=$?
[ "${accounts_rc}" -eq 0 ] || fail "subject exited ${accounts_rc} installing comp_accounts (wanted 0)"
adduser_calls="$(grep '^adduser ' -- "${host_log}" || true)"
[ "${adduser_calls}" = 'adduser --quiet --system --group --no-create-home --home /nonexistent -- missing' ] \
   || fail "wanted exactly the 'missing' persistent account created, got: [${adduser_calls}]"
privleapd_unit_calls="$(grep ' privleapd.service$' -- "${host_log}" || true)"
[ "${privleapd_unit_calls}" = $'systemctl reset-failed privleapd.service\nsystemctl restart privleapd.service' ] \
   || fail "wanted privleapd's start limit cleared, then a restart, got: [${privleapd_unit_calls}]"

for injected in PRIVLEAPD_RC SYSTEMCTL_RELOAD_RC SYSTEMCTL_RESTART_RC; do
   injected_rc=0
   env "${injected}=1" DESTDIR=/ "${subject}" "${accounts_comp}" >/dev/null 2>&1 || injected_rc=$?
   [ "${injected_rc}" -ne 0 ] || fail "${injected}=1 (privleapd unusable) still exited 0"
done

printf '%s' '' >"${host_log}"
SYSTEMCTL_RESET_FAILED_RC=1 DESTDIR=/ "${subject}" "${accounts_comp}" >/dev/null 2>&1 \
   || fail "a privleapd unit that is not loaded (reset-failed exits 1) failed the install"
grep --quiet --line-regexp --fixed-strings -- 'systemctl restart privleapd.service' "${host_log}" \
   || fail "a privleapd unit that is not loaded was not started"

printf '%s' '' >"${host_log}"
mkdir --parents -- "${work_dir}/throwaway"
DESTDIR="${work_dir}/throwaway" "${subject}" "${accounts_comp}" >/dev/null 2>&1 \
   || fail "throwaway DESTDIR install of comp_accounts failed"
[ ! -s "${host_log}" ] || fail "a throwaway DESTDIR touched the host: $(cat -- "${host_log}")"

## ---- no args is a usage error (exit 64) -------------------------------------
noargs_rc=0
"${subject}" >/dev/null 2>&1 || noargs_rc=$?
[ "${noargs_rc}" -eq 64 ] || fail "no-arg exit ${noargs_rc} (wanted 64)"

## ---- a root with no shippers is a clean no-op (exit 0, no install) -----------
empty_root="${work_dir}/empty"
mkdir --parents -- "${empty_root}/packages/plain"
printf '%s' '' >"${record_log}"
noop_rc=0
"${subject}" "${empty_root}" >/dev/null 2>&1 || noop_rc=$?
[ "${noop_rc}" -eq 0 ] || fail "no-shipper root exit ${noop_rc} (wanted 0)"
[ ! -s "${record_log}" ] || fail "no-shipper root still invoked genmkfile install"

## ---- canonical dedup across differently-spelled roots -----------------------
## The same monorepo passed as '${mono}' AND '${mono}/' must install each
## component ONCE (roots are canonicalized before dedup).
printf '%s' '' >"${record_log}"
"${subject}" "${mono}" "${mono}/" >/dev/null 2>&1 || true
dedup_installed=""
[ ! -f "${record_log}" ] || dedup_installed="$(cat -- "${record_log}")"
a_count="$(grep --count --line-regexp --fixed-strings -- "${a}" <<< "${dedup_installed}" || true)"
[ "${a_count}" -eq 1 ] || fail "comp_a installed ${a_count} times across '${mono}' + '${mono}/' (wanted 1 -- canonical dedup)"

## ---- an invalid (non-existent) root is a loud failure, not a silent no-op ----
## A caller typo must NOT read as a clean empty scan (which would leave stale
## components installed); exit nonzero.
badroot_rc=0
"${subject}" "${work_dir}/does-not-exist" >/dev/null 2>&1 || badroot_rc=$?
[ "${badroot_rc}" -ne 0 ] || fail "non-existent root exited 0 (wanted nonzero -- caller typo must fail)"

## ---- perms: a go-less source dir installs world-traversable (dh_fixperms-faithful) ----
## genmkfile install rsyncs WITHOUT --perms, so a NEW dest dir inherits the dev
## checkout's umask-derived mode (0700/0750); a .deb's dh_fixperms makes dirs 0755. The
## subject must match, or a NON-ROOT suite cannot traverse the installed
## /usr/libexec/<c> (or dist-packages/<pkg>) to reach the component's sourced helpers /
## python packages. A COPYING genmkfile stub (DESTDIR-aware) mimics genmkfile install's
## perm-preserving `cp -a` of a NEW dir, so the installed dir keeps the source 0700 --
## exactly the bug -- and the subject's post-install fixup must restore world-traverse.
perm_destdir="${work_dir}/perm-dest"
mkdir --parents -- "${perm_destdir}"
cat >"${stub_bin}/genmkfile" <<'EOF'
#!/bin/bash
if [ "${1:-}" = 'install' ]; then
   for sub in usr etc; do
      [ -d "${sub}" ] || continue
      cp -a -- "${sub}" "${DESTDIR%/}/"
   done
fi
EOF
chmod +x -- "${stub_bin}/genmkfile"
perm_comp="$(make_comp comp_perm debian usr/lib/privleap/conf.d/p.conf)"
## A dev-umask checkout leaves the shipped dir go-less; recreate that exactly.
chmod 0700 -- "${perm_comp}/usr/libexec/comp_perm"
perm_rc=0
DESTDIR="${perm_destdir}" "${subject}" "${perm_comp}" >/dev/null 2>&1 || perm_rc=$?
[ "${perm_rc}" -eq 0 ] || fail "subject exited ${perm_rc} installing comp_perm (wanted 0)"
perm_installed="${perm_destdir}/usr/libexec/comp_perm"
if [ ! -d "${perm_installed}" ]; then
   fail "comp_perm usr/libexec dir not installed to DESTDIR (copying stub failed)"
elif [ "$(stat -c %a -- "${perm_installed}")" != 755 ]; then
   fail "installed dir mode $(stat -c %a -- "${perm_installed}"), want EXACTLY 0755 (dh_fixperms-faithful fixup); a go-less dir blocks a non-root suite, a wider mode is an over-widen"
fi

## ---- perms: a PRE-EXISTING restricted dest dir is NOT widened ----------------
## dh_fixperms normalizes only the package's OWN freshly-staged dirs, never a
## pre-existing dest dir. Under a real DESTDIR=/ a component's path can overlap a
## deliberately-restricted dir (e.g. 0700); the fixup must leave its mode alone and
## open only the dirs this install CREATED. Pre-create the dest dir 0700 BEFORE the
## install (still using the perm-preserving cp -a stub above); it must stay 0700.
## Canary: the unguarded fixup chmod go+rx'd EVERY shipped dir -> widened it to 0755.
preexist_destdir="${work_dir}/preexist-dest"
preexist_installed="${preexist_destdir}/usr/libexec/comp_pre"
install -d -m 0700 -- "${preexist_installed}"
preexist_comp="$(make_comp comp_pre debian usr/lib/privleap/conf.d/pre.conf)"
chmod 0700 -- "${preexist_comp}/usr/libexec/comp_pre"
preexist_rc=0
DESTDIR="${preexist_destdir}" "${subject}" "${preexist_comp}" >/dev/null 2>&1 || preexist_rc=$?
[ "${preexist_rc}" -eq 0 ] || fail "subject exited ${preexist_rc} installing comp_pre (wanted 0)"
## Exact mode (not `-perm -o+rx`, which tests only other-bits): the dir must stay
## EXACTLY 0700, so a group-only widen (0750/0710) is caught too, not just an other widen.
preexist_mode="$(stat -c %a -- "${preexist_installed}")"
[ "${preexist_mode}" = 700 ] || fail "a PRE-EXISTING 0700 dest dir changed to mode ${preexist_mode} (must stay EXACTLY 0700); the fixup must touch only dirs it created"

## ---- perms: a PRE-EXISTING restricted dir whose path embeds a NEWLINE is NOT widened ----
## The pre-existing-dir set must carry each dir path NUL-exact, never split on newlines:
## a newline-split snapshot key cannot match the full dest path, so the fixup would widen
## (0755) a pre-existing restricted dir whose path contains a newline. Build the component
## by hand (a newline would mangle make_comp's package path) with the perm-preserving cp -a
## stub still active. Canary: the old newline-delimited snapshot split the path -> 0755.
nl_destdir="${work_dir}/newline-dest"
nl_comp="${work_dir}/comp_nl"
mkdir --parents -- "${nl_comp}/debian"
mkdir --parents -- "$(dirname -- "${nl_comp}/usr/lib/privleap/conf.d/nl.conf")"
printf '%s\n' "[allow]" >"${nl_comp}/usr/lib/privleap/conf.d/nl.conf"
## A shipped dir whose name embeds a literal newline (ANSI-C quoting, no printf format).
nl_dir="${nl_comp}/usr/libexec/comp"$'\n'"nl"
mkdir --parents -- "${nl_dir}"
printf '%s\n' "sentinel" >"${nl_dir}/marker"
chmod 0700 -- "${nl_dir}"
## Pre-create the matching dest dir 0700 BEFORE the install; it must stay 0700.
nl_installed="${nl_destdir}/usr/libexec/comp"$'\n'"nl"
install -d -m 0700 -- "${nl_installed}"
nl_rc=0
DESTDIR="${nl_destdir}" "${subject}" "${nl_comp}" >/dev/null 2>&1 || nl_rc=$?
[ "${nl_rc}" -eq 0 ] || fail "subject exited ${nl_rc} installing the newline component (wanted 0)"
nl_mode="$(stat -c %a -- "${nl_installed}")"
[ "${nl_mode}" = 700 ] || fail "a PRE-EXISTING 0700 dest dir with a newline in its path changed to mode ${nl_mode} (must stay EXACTLY 0700); the pre-existing set must be carried NUL-exact, not split on newlines"

## ---- perms: a world-writable NEW dir is normalized to 0755, never left 0777 ----
## The fixup must set EXACTLY 0755 on dirs THIS install created, not an additive `go+rx`
## (which never clears the WRITE bit). A permissive install umask (umask 000 -> a new
## rsync dir lands 0777) would otherwise leave a world-WRITABLE dir holding a root-run
## privleap Command: any user could swap the binary privleapd runs as root (LPE). cp -a
## preserves the source mode, so a 0777 source dir reproduces the 0777 new-dest case.
## Canary: the old `chmod go+rx` left this 0777 (g+w,o+w still set).
ww_destdir="${work_dir}/worldwritable-dest"
mkdir --parents -- "${ww_destdir}"
ww_comp="$(make_comp comp_ww debian usr/lib/privleap/conf.d/ww.conf)"
chmod 0777 -- "${ww_comp}/usr/libexec/comp_ww"
ww_rc=0
DESTDIR="${ww_destdir}" "${subject}" "${ww_comp}" >/dev/null 2>&1 || ww_rc=$?
[ "${ww_rc}" -eq 0 ] || fail "subject exited ${ww_rc} installing comp_ww (wanted 0)"
ww_installed="${ww_destdir}/usr/libexec/comp_ww"
if [ ! -d "${ww_installed}" ]; then
   fail "comp_ww usr/libexec dir not installed to DESTDIR (copying stub failed)"
elif [ "$(stat -c %a -- "${ww_installed}")" != 755 ]; then
   fail "a NEW install-created dir is mode $(stat -c %a -- "${ww_installed}"), want EXACTLY 0755; a group/other-writable dir holding a root-run privleap Command is an LPE -- the fixup must set 0755, not additive go+rx"
fi

## ---- perms: a setgid NEW dir is normalized to EXACTLY 0755, special bit cleared ----
## The fixup must CLEAR setuid/setgid/sticky, not only set the low bits. GNU chmod with a
## 4-digit `0755` PRESERVES a directory's setgid bit, so a 2xxx source dir (or a new dir
## created under a setgid dest parent) would land 2755 -- a setgid dir privleapd's root-run
## Command writes into stamps its gid onto attacker-controlled files. The fixup uses 5-digit
## `00755` (special-bits digit 0). cp -a preserves the source mode, so a 2755 source dir
## reproduces the setgid NEW-dest case. Canary: a 4-digit `chmod 0755` leaves this 2755.
sg_destdir="${work_dir}/setgid-dest"
mkdir --parents -- "${sg_destdir}"
sg_comp="$(make_comp comp_sg debian usr/lib/privleap/conf.d/sg.conf)"
chmod 2755 -- "${sg_comp}/usr/libexec/comp_sg"
sg_rc=0
DESTDIR="${sg_destdir}" "${subject}" "${sg_comp}" >/dev/null 2>&1 || sg_rc=$?
[ "${sg_rc}" -eq 0 ] || fail "subject exited ${sg_rc} installing comp_sg (wanted 0)"
sg_installed="${sg_destdir}/usr/libexec/comp_sg"
if [ ! -d "${sg_installed}" ]; then
   fail "comp_sg usr/libexec dir not installed to DESTDIR (copying stub failed)"
elif [ "$(stat -c %a -- "${sg_installed}")" != 755 ]; then
   fail "a NEW install-created dir is mode $(stat -c %a -- "${sg_installed}"), want EXACTLY 0755 with special bits CLEARED; GNU chmod's 4-digit 0755 leaves setgid (2755) -- the fixup must use 5-digit 00755"
fi

## ---- result -----------------------------------------------------------------
if [ "${failures}" -ne 0 ]; then
   printf '%s\n' "install-privleap-escape-components-test: ${failures} fail" >&2
   exit 1
fi
printf '%s\n' "install-privleap-escape-components-test: all checks passed"
