#!/bin/bash
## Copyright (C) 2025 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test for 'remount-secure --set-level' / '--print-config-level'.
##
## These subcommands back the System Maintenance Panel "Mount Security Options"
## dialog. --set-level COPIES the matching shipped per-level template drop-in
## (/usr/share/security-misc/remount-secure-levels/level-N.conf) into the managed
## drop-in (/etc/remount-secure.d/40_managed.conf); --print-config-level reads the
## configured level back so the GUI can preselect.
##
## Asserts:
##   - absent config -> --print-config-level reports the hardcoded default (3)
##   - --set-level N installs the managed drop-in BYTE-IDENTICAL to the shipped
##     template (copied, not generated), a REGULAR file mode 644, round-trips
##   - --set-level ATOMICALLY replaces an existing symlink at the managed path
##     with a regular file (mv over a rename, never install-into-the-symlink)
##   - --set-level creates an absent managed dir with an explicit 0755 (not umask)
##   - --set-level warns when another drop-in overrides the level just written
##   - a /usr/local/etc drop-in overrides /etc (last sourced wins)
##   - a drop-in that sets no level falls back to the default
##   - level 0 is recorded explicitly
##   - an invalid level fails closed (non-zero exit)
##   - --set-level is its OWN operation: combining it with --check / a level
##     argument, or giving it twice / no level, fails closed
##   - --set-level as non-root fails closed with the root-check error
##   - a second --set-level fails while the first holds the lock, and changes nothing
##
## Drives the REAL remount-secure and the REAL shipped templates (a symlink farm
## bridges the '#security-misc-shared' install-name suffix -- no copy, so the test
## cannot drift from the templates). The drop-in dirs, template dir and managed
## path are redirected via the environment; 'source_config' is stubbed on
## HELPER_SCRIPTS_PATH (its hardened ownership/mode/symlink checks are
## helper-scripts' own concern), and 'id' is stubbed to report RS_TEST_UID so the
## root / non-root paths run HERMETICALLY regardless of the runner's real uid.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

repo="${SECURITY_MISC_REPO:-}"
rs_bin="${REMOUNT_SECURE_BIN:-${repo}/usr/bin/remount-secure#security-misc-shared}"

if [ ! -f "${rs_bin}" ]; then
  printf '%s\n' "FAIL: remount-secure not found at '${rs_bin}'." >&2
  exit 1
fi

## The shipped templates live in the SAME checkout as remount-secure. Derive the
## checkout root from rs_bin when SECURITY_MISC_REPO is unset (a REMOUNT_SECURE_BIN
## -only run, as sibling suites allow) so the templates are still found, not
## sought under the host's installed /usr where the '#...-shared' suffix is absent.
if [ -z "${repo}" ]; then
  ## realpath first so a RELATIVE rs_bin (e.g. 'usr/bin/remount-secure#...') still
  ## yields an absolute checkout root; '%/usr/bin/*' only strips when a slash
  ## precedes '/usr/bin/', which a bare relative path lacks.
  repo="$(realpath -- "${rs_bin}")"
  repo="${repo%/usr/bin/*}"
fi
template_src_dir="${repo}/usr/share/security-misc/remount-secure-levels"

## remount-secure forces running_as_root=true whenever NEWROOT is non-empty (its
## dracut/initramfs path). An inherited NEWROOT would thus silently satisfy the
## root check and defeat the non-root assertion below, so clear it for every
## invocation here (none of these tests run in an initramfs context).
unset NEWROOT

## realpath so a RELATIVE TMPDIR (preserved verbatim by 'mktemp -t') cannot leave
## test_dir -- nor any path derived from it, e.g. the sentinel symlink target below
## -- relative. A relative symlink target resolves against the link's own parent,
## dangles, and silently voids the write-through assertion.
test_dir="$(realpath -- "$(mktemp --directory -t rs-set-level-test.XXXXXX)")"

cleanup() {
  safe-rm --recursive --force -- "${test_dir}"
}
trap cleanup EXIT

fail() {
  printf '%s\n' "FAIL: ${1}" >&2
  exit 1
}

## The suite splits config dirs on ';' (remount_secure_config_list_str) and PATH on
## ':', and a realpath'd test_dir carries the cwd/TMPDIR verbatim. A test_dir
## bearing ';', ':' or a newline would split those lists and source an unintended
## .conf (as root, arbitrary code). Benign temp paths only -- a metacharacter-
## bearing one is an environment bug, so fail loud rather than silently wrong.
case "${test_dir}" in
  *';'* | *':'* | *$'\n'*)
    fail "pathological test_dir contains ';', ':' or newline: '${test_dir}'."
    ;;
esac

## Redirect the drop-in config dirs and managed path into the temp dir.
etc_dir="${test_dir}/etc"
local_dir="${test_dir}/local"
mkdir --parents -- "${etc_dir}" "${local_dir}"
export remount_secure_config_list_str="${etc_dir};${local_dir}"
export remount_secure_managed_conf="${etc_dir}/40_managed.conf"
export remount_secure_runtime_dir="${test_dir}/run"
## A clean cmdline (no 'noremountsecure') so --print-config-level is unaffected.
export remount_secure_cmdline_file=/dev/null

## Symlink farm: expose each shipped template under its installed name
## 'level-N.conf' (production strips the '#security-misc-shared' suffix). Symlinks,
## not copies -- 'install' follows them and copies the real template bytes. The
## target is made ABSOLUTE (realpath): the symlink lives under ${test_dir}, so a
## relative SECURITY_MISC_REPO would otherwise resolve against there and dangle.
tmpl_dir="${test_dir}/templates"
mkdir --parents -- "${tmpl_dir}"
for n in 0 1 2 3; do
  src="${template_src_dir}/level-${n}.conf#security-misc-shared"
  [ -f "${src}" ] || fail "shipped template missing: '${src}'."
  ln --symbolic -- "$(realpath -- "${src}")" "${tmpl_dir}/level-${n}.conf"
done
export remount_secure_level_template_dir="${tmpl_dir}"

## Stub 'source_config' via HELPER_SCRIPTS_PATH: source every *.conf in directory
## order, later files win -- the contract the real hardened source_config honors.
helper_lib_dir="${test_dir}/helper/usr/libexec/helper-scripts"
mkdir --parents -- "${helper_lib_dir}"
cat > "${helper_lib_dir}/source_folder.bsh" <<'STUB'
source_config() {
  local dir_item file_item
  shopt -s nullglob
  for dir_item in "$@"; do
    for file_item in "${dir_item}"/*.conf; do
      # shellcheck disable=SC1090
      source "${file_item}"
    done
  done
}
STUB
## The real lockfile.sh, installed or from the checkout HELPER_SCRIPTS_PATH names. It
## keeps its locks below XDG_RUNTIME_DIR.
lockfile_sh="$(realpath -- "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/lockfile.sh")"
[ -f "${lockfile_sh}" ] || fail "lockfile.sh missing: '${lockfile_sh}'."
ln --symbolic -- "${lockfile_sh}" "${helper_lib_dir}/lockfile.sh"
export HELPER_SCRIPTS_PATH="${test_dir}/helper"
export XDG_RUNTIME_DIR="${test_dir}/xdg"
mkdir --mode=0700 -- "${XDG_RUNTIME_DIR}"

## Stub 'id' so remount-secure's root detection ('id -u') reports RS_TEST_UID
## rather than the runner's real uid: unset / 0 drives the root path, a non-zero
## value drives the non-root path -- HERMETIC whether the suite runs as root (CI
## root container) or not, unlike stripping the stub to fall through to the real id.
stub_dir="${test_dir}/stub"
mkdir --parents -- "${stub_dir}"
cat > "${stub_dir}/id" <<'STUB'
#!/bin/bash
[ "${1:-}" = "-u" ] && { printf '%s\n' "${RS_TEST_UID:-0}"; exit 0; }
exit 0
STUB
chmod 0755 -- "${stub_dir}/id"
export PATH="${stub_dir}:${PATH}"

print_config_level() {
  bash -- "${rs_bin}" --print-config-level
}

## Absent config must report the hardcoded default level.
level="$(print_config_level)"
[ "${level}" = '3' ] \
  || fail "absent config: expected default '3', got '${level}'."

## --set-level 2 must install the managed drop-in byte-identical to the template.
bash -- "${rs_bin}" --set-level 2 >/dev/null \
  || fail "--set-level 2 exited non-zero."
## Must be a REGULAR file, not a symlink: assert BEFORE cmp/stat, which both
## dereference, so a managed path that was a symlink to the template would read
## byte-identical and mode 644 yet not be the copy the contract promises.
[ ! -L "${remount_secure_managed_conf}" ] \
  || fail "managed drop-in is a symlink, expected a regular file."
cmp --silent -- "${remount_secure_managed_conf}" "${template_src_dir}/level-2.conf#security-misc-shared" \
  || fail "managed drop-in is not byte-identical to the shipped level-2 template."

## The drop-in must be world-readable: set_level runs as root, but
## --print-config-level is read unprivileged (the GUI).
mode="$(stat --format='%a' -- "${remount_secure_managed_conf}")"
[ "${mode}" = '644' ] \
  || fail "drop-in mode is '${mode}', expected 644 (unprivileged read must work)."

level="$(print_config_level)"
[ "${level}" = '2' ] \
  || fail "after set-level 2: expected '2', got '${level}'."

## Atomic replace: a pre-existing SYMLINK at the managed path must be swapped for a
## regular file (mv over a rename), never written THROUGH (install into the symlink
## would clobber the symlink's target). Guards the atomic-write path.
##
## Target a sentinel INSIDE test_dir, never the host's real /dev/null: the suite
## can run as real root (above), where a regressed remount-secure writing through
## the symlink would both mutate the host /dev/null mode (0666 -> 0644, breaking it
## for every user) and have its write silently discarded (undetectable). A sentinel
## is host-safe and makes a write-through observable.
symlink_sentinel="${test_dir}/symlink-sentinel"
touch -- "${symlink_sentinel}"
ln --symbolic --force -- "${symlink_sentinel}" "${remount_secure_managed_conf}"
## The sentinel symlink MUST resolve (absolute target): a dangling link would make
## the write-through assertion below vacuous -- it could never observe a write.
[ -e "${remount_secure_managed_conf}" ] \
  || fail "sentinel symlink dangles (non-absolute target); write-through check would be vacuous."
bash -- "${rs_bin}" --set-level 1 >/dev/null \
  || fail "--set-level 1 over a symlink exited non-zero."
[ ! -L "${remount_secure_managed_conf}" ] \
  || fail "--set-level left the managed path a symlink (not replaced atomically)."
[ ! -s "${symlink_sentinel}" ] \
  || fail "--set-level wrote THROUGH the symlink into its target (not atomic replace)."
cmp --silent -- "${remount_secure_managed_conf}" "${template_src_dir}/level-1.conf#security-misc-shared" \
  || fail "after symlink replace: managed drop-in not byte-identical to level-1 template."

## --set-level must create an ABSENT managed dir with an explicit 0755 (not the
## caller's umask): a group-writable dir makes source_config reject it and reads
## then silently force level 3. Point the managed path at a fresh missing subdir.
fresh="${test_dir}/fresh/sub"
## umask 002 so the explicit-mode 'install --directory --mode=0755' (umask-
## independent -> 755) is DISTINGUISHABLE from a umask-dependent 'mkdir --parents'
## regression (775 under this umask): without a non-default umask the check passes
## against that regression too. Subshell so the umask does not leak to later tests.
## Both the leaf AND its created parent are asserted ('install -d a/b' applies the
## mode to every directory it creates, so a 775 parent is a regression as well).
(
  umask 002
  remount_secure_managed_conf="${fresh}/40_managed.conf" \
  remount_secure_config_list_str="${fresh}" \
    bash -- "${rs_bin}" --set-level 3 >/dev/null
) || fail "--set-level into an absent dir exited non-zero."
[ -d "${fresh}" ] || fail "--set-level did not create the absent managed dir."
for created_dir in "${fresh}" "${test_dir}/fresh"; do
  dmode="$(stat --format='%a' -- "${created_dir}")"
  [ "${dmode}" = '755' ] \
    || fail "created managed dir '${created_dir}' mode is '${dmode}', expected 755."
done

## --set-level must WARN when another drop-in overrides the level just written
## (the post-write read-back): a /usr/local drop-in (sourced last) pins level 1, so
## setting 2 leaves the effective level 1.
printf '%s\n' 'remount_secure_level=1' > "${local_dir}/50_local.conf"
set_out="$(bash -- "${rs_bin}" --set-level 2 2>&1)" \
  || fail "--set-level 2 with an overriding drop-in exited non-zero."
grep --quiet 'another drop-in overrides this' <<< "${set_out}" \
  || fail "--set-level did not warn that another drop-in overrides the written level."
safe-rm --force -- "${local_dir}/50_local.conf"

## A /usr/local/etc drop-in must override /etc (last sourced wins).
printf '%s\n' 'remount_secure_level=1' > "${local_dir}/50_local.conf"
level="$(print_config_level)"
[ "${level}" = '1' ] \
  || fail "local drop-in should override etc: expected '1', got '${level}'."
safe-rm --force -- "${local_dir}/50_local.conf"

## A drop-in that sets no level must fall back to the default.
printf '%s\n' '## comment only, no level' > "${remount_secure_managed_conf}"
level="$(print_config_level)"
[ "${level}" = '3' ] \
  || fail "drop-in without remount_secure_level: expected default '3', got '${level}'."

## Off must be recorded explicitly, not left to the default.
bash -- "${rs_bin}" --set-level 0 >/dev/null \
  || fail "--set-level 0 exited non-zero."
cmp --silent -- "${remount_secure_managed_conf}" "${template_src_dir}/level-0.conf#security-misc-shared" \
  || fail "after set-level 0: managed drop-in not byte-identical to level-0 template."
level="$(print_config_level)"
[ "${level}" = '0' ] \
  || fail "after set-level 0: expected '0', got '${level}'."

## An out-of-range level must fail closed.
rc=0
bash -- "${rs_bin}" --set-level 9 >/dev/null 2>&1 || rc="$?"
[ "${rc}" -ne 0 ] \
  || fail "--set-level 9 should fail but exited 0."

## --set-level given no level, or more than once, must fail closed.
rc=0
bash -- "${rs_bin}" --set-level >/dev/null 2>&1 || rc="$?"
[ "${rc}" -ne 0 ] || fail "--set-level with no level should fail but exited 0."
rc=0
bash -- "${rs_bin}" --set-level 2 --set-level 3 >/dev/null 2>&1 || rc="$?"
[ "${rc}" -ne 0 ] || fail "--set-level given twice should fail but exited 0."

## --set-level is its OWN operation: combining it with --check (an audit) or a
## bare level argument must fail closed, not silently do one and drop the other.
for combo in '--check --set-level 2' '--set-level 2 3'; do
  rc=0
  # shellcheck disable=SC2086
  out="$(bash -- "${rs_bin}" ${combo} 2>&1)" || rc="$?"
  [ "${rc}" -ne 0 ] || fail "'${combo}' should fail closed but exited 0."
  grep --quiet 'mutually exclusive' <<< "${out}" \
    || fail "'${combo}' did not report the mutual-exclusion error."
done

## --set-level as non-root must fail closed with the root-check error (not merely
## some non-zero exit): force the stubbed uid non-root via RS_TEST_UID.
rc=0
out="$(RS_TEST_UID=1000 bash -- "${rs_bin}" --set-level 2 2>&1)" || rc="$?"
[ "${rc}" -ne 0 ] \
  || fail "--set-level as non-root should fail but exited 0."
grep --quiet 'must be run as root' <<< "${out}" \
  || fail "--set-level as non-root failed for the wrong reason (no root-check error)."

## A second --set-level must fail while the first one runs, and change nothing. The
## stubbed 'mv' holds the first one between writing the staging file and renaming it.
bash -- "${rs_bin}" --set-level 0 >/dev/null || fail "--set-level 0 exited non-zero."
mkfifo -- "${test_dir}/reached" "${test_dir}/continue"
export RS_TEST_DIR="${test_dir}"
cat > "${stub_dir}/mv" <<'STUB'
#!/bin/bash
printf '%s\n' reached > "${RS_TEST_DIR}/reached"
read -r _ < "${RS_TEST_DIR}/continue"
exec /usr/bin/mv "$@"
STUB
chmod 0755 -- "${stub_dir}/mv"
bash -- "${rs_bin}" --set-level 1 >/dev/null 2>&1 &
first_pid="$!"
read -r -t 60 _ <> "${test_dir}/reached" || fail "first --set-level never reached 'mv'."
safe-rm --force -- "${stub_dir}/mv"
rc=0
## Bounded: a lock that waits would wait for the first one, which waits for this test.
out="$(timeout --kill-after=60 60 bash -- "${rs_bin}" --set-level 2 2>&1)" || rc="$?"
level="$(print_config_level)"
printf '%s\n' continue > "${test_dir}/continue"
first_rc=0
wait "${first_pid}" || first_rc="$?"
[ "${rc}" -ne 0 ] || fail "concurrent --set-level exited 0: ${out}"
grep --quiet 'already running' <<< "${out}" \
  || fail "concurrent --set-level (exit ${rc}) was not refused by the lock: ${out}"
[ "${level}" = '0' ] || fail "concurrent --set-level changed the level to '${level}'."
[ "${first_rc}" -eq 0 ] || fail "first --set-level exited ${first_rc}."
level="$(print_config_level)"
[ "${level}" = '1' ] || fail "after the first --set-level: expected '1', got '${level}'."

## --- the whole suite must stay honest under a RELATIVE TMPDIR ---
## 'mktemp -t' preserves a relative TMPDIR verbatim; a relative test_dir would
## dangle the sentinel symlink above and silently void the write-through check.
## Re-run the REAL suite once under a relative TMPDIR (recursion-gated via the env
## flag) and require it to pass -- a regression that drops the realpath on test_dir
## turns this red. Pass the subject paths ABSOLUTE: the child cd's into canary_base,
## so a relative REMOUNT_SECURE_BIN / SECURITY_MISC_REPO (both supported, realpath'd
## above) would otherwise resolve against the wrong dir and fail to find the binary.
if [ -z "${RS_SET_LEVEL_TMPDIR_CANARY:-}" ]; then
  self="$(realpath -- "${BASH_SOURCE[0]}")"
  ## NUL-terminated reads so a wire path ending in a newline is not truncated by
  ## $() (which strips trailing newlines) and mis-pointed at an adjacent path; the
  ## child needs the EXACT absolute wire paths. '${repo:-/}' guards the degenerate
  ## empty-repo case (rs_bin directly under /usr/bin) against 'realpath -- ""'.
  IFS= read -r -d '' canary_rs_bin < <(realpath --zero -- "${rs_bin}") || true
  IFS= read -r -d '' canary_repo < <(realpath --zero -- "${repo:-/}") || true
  canary_base="$(mktemp --directory)"
  canary_rc=0
  (
    cd -- "${canary_base}" \
      && mkdir -- reltmp \
      && RS_SET_LEVEL_TMPDIR_CANARY=1 TMPDIR=reltmp \
         REMOUNT_SECURE_BIN="${canary_rs_bin}" SECURITY_MISC_REPO="${canary_repo}" \
         HELPER_SCRIPTS_PATH="${lockfile_sh%/usr/libexec/*}" \
         bash -- "${self}"
  ) >/dev/null 2>&1 || canary_rc="$?"
  safe-rm --recursive --force -- "${canary_base}"
  [ "${canary_rc}" -eq 0 ] \
    || fail "relative-TMPDIR canary: suite not robust to a relative test_dir (rc=${canary_rc})."
fi

printf '%s\n' "PASS: remount-secure --set-level / --print-config-level"
