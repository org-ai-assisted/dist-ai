#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression test: the firewall fail-closed lockdown must load as ONE atomic
## nft transaction, not as many separate live nft commands.
##
## With separate commands the gateway's own output traffic is unfiltered between
## `flush table inet filter` and the re-add of the output drop-policy chain -- a
## leak window on the fail-closed path, precisely when closure matters most. A
## single `nft --file` atomically replaces any still-loaded ruleset.
##
## Non-destructive: the invocation-count check stubs nft/mkdir/touch on PATH;
## the ruleset checks run nft against a throwaway isolated network namespace,
## never the host firewall. Requires the Whonix role markers in /usr/share to
## be absent (true in CI, the sandbox VM and a dev VM; a configured gateway is
## not a test host).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=./firewall_lib.bash
source "${script_dir}/firewall_lib.bash"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${script_dir}/../dist-ai-tests-common/harness.bash"

firewall_require_subject \
  /usr/libexec/whonix-firewall/enable-firewall \
  /usr/libexec/whonix-firewall/firewall-common \
  /usr/libexec/whonix-firewall/lockdown.nft
firewall_check_lockdown
firewall_need_userns "$@"

if [ -n "${firewall_repo}" ]; then
  preinst="${firewall_repo}/debian/whonix-firewall.preinst"
else
  preinst=/var/lib/dpkg/info/whonix-firewall.preinst
fi

cd -- "${firewall_repo:-/}"

enable_firewall="usr/libexec/whonix-firewall/enable-firewall"
lockdown_nft="usr/libexec/whonix-firewall/lockdown.nft"
lockdown_nft_abs="${PWD}/${lockdown_nft}"

stub_dir="$(mktemp --directory)"
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  safe-rm --recursive --force -- "${stub_dir}"
}
trap cleanup EXIT

## ---------------------------------------------------------------------------
## Preconditions
## ---------------------------------------------------------------------------

for marker in \
  /usr/share/anon-gw-base-files/gateway \
  /usr/share/anon-ws-base-files/workstation \
  /usr/share/libvirt-dist/marker; do
  if [ -e "${marker}" ]; then
    printf '%s\n' "$0: ERROR: ${marker} exists; refusing to run on a configured Whonix host (enable-firewall would load the real firewall instead of the fail-closed path)." >&2
    exit 1
  fi
done

## ---------------------------------------------------------------------------
## 1. Atomicity canary: the fail-closed path issues exactly one nft transaction
## ---------------------------------------------------------------------------

## Stub nft to log each invocation; stub mkdir/touch so the status-file writes
## stay non-destructive. The markers are absent (asserted above), so
## enable-firewall takes the else -> on_failure -> firewall_lockdown path.
nft_log="${stub_dir}/nft-invocations.log"
printf '%s' "" > "${nft_log}"
## Quoted heredoc + ${NFT_LOG} from the environment: never interpolate a path
## into the generated script body, so a checkout/TMPDIR path containing shell
## metacharacters cannot be re-evaluated when the stub runs.
cat > "${stub_dir}/nft" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${NFT_LOG}"
exit "${NFT_EXIT:-0}"
EOF
printf '%s\n' "#!/bin/bash" "exit 0" > "${stub_dir}/mkdir"
for tool in touch safe-rm; do
  cat > "${stub_dir}/${tool}" <<'EOF'
#!/bin/bash
printf '%s\n' "${0##*/} $*" >> "${STATUS_LOG}"
EOF
done
chmod -- +x "${stub_dir}/nft" "${stub_dir}/mkdir" "${stub_dir}/touch" "${stub_dir}/safe-rm"
## The installed preinst also moves obsolete conffiles.
printf '%s\n' "#!/bin/bash" "exit 0" > "${stub_dir}/dpkg-maintscript-helper"
chmod -- +x "${stub_dir}/dpkg-maintscript-helper"
status_log="${stub_dir}/status-invocations.log"
export STATUS_LOG="${status_log}"
printf '%s' "" > "${status_log}"

run_exit=0
firewall_lockdown_nft="${lockdown_nft_abs}" NFT_LOG="${nft_log}" PATH="${stub_dir}:${PATH}" \
  "${firewall_confine[@]}" bash "${enable_firewall}" >/dev/null 2>&1 || run_exit="$?"

if [ "${run_exit}" = "1" ]; then
  pass "on_failure path exits 1"
else
  fail "on_failure path: expected exit 1, got ${run_exit}"
fi

invocation_count="$(wc -l < "${nft_log}")"
if [ "${invocation_count}" = "1" ]; then
  pass "lockdown issues exactly one nft transaction"
else
  fail "lockdown issues ${invocation_count} nft invocation(s), expected 1 (non-atomic == leak window)"
  printf '%s\n' "--- nft invocations ---" >&2
  cat -- "${nft_log}" >&2
fi

if grep --quiet --fixed-strings --line-regexp -- "--file ${lockdown_nft_abs}" "${nft_log}"; then
  pass "lockdown loads the static ruleset via a single 'nft --file <path>'"
else
  fail "lockdown did not load the static ruleset via 'nft --file ${lockdown_nft_abs}'"
fi

## ---------------------------------------------------------------------------
## 1b. Network bring-up is permitted only if the lockdown was loaded
## ---------------------------------------------------------------------------

network_permitted_status=/run/anon-firewall/network-permitted.status

if grep --quiet --fixed-strings --line-regexp -- "touch ${network_permitted_status}" "${status_log}"; then
  pass "loaded lockdown permits network bring-up"
else
  fail "loaded lockdown does not permit network bring-up"
fi

printf '%s' "" > "${status_log}"
run_exit=0
firewall_lockdown_nft="${lockdown_nft_abs}" NFT_LOG="${nft_log}" NFT_EXIT=1 PATH="${stub_dir}:${PATH}" \
  "${firewall_confine[@]}" bash "${enable_firewall}" >/dev/null 2>&1 || run_exit="$?"

if [ "${run_exit}" = "1" ]; then
  pass "failed lockdown exits 1"
else
  fail "failed lockdown: expected exit 1, got ${run_exit}"
fi
if grep --quiet --fixed-strings --line-regexp -- "touch ${network_permitted_status}" "${status_log}"; then
  fail "failed lockdown permits network bring-up"
else
  pass "failed lockdown does not permit network bring-up"
fi
if grep --quiet --fixed-strings --line-regexp -- "safe-rm --force -- ${network_permitted_status}" "${status_log}"; then
  pass "failed lockdown withdraws an earlier network permission"
else
  fail "failed lockdown does not withdraw an earlier network permission"
fi

## Also covers a manual whonix_firewall or reloadfirewall run.
cat > "${stub_dir}/status-files" <<'EOF'
#!/bin/bash
source usr/libexec/whonix-firewall/firewall-common
dry_run="$1"
status_files
EOF
chmod -- +x "${stub_dir}/status-files"
status_files_log() {
  printf '%s' "" > "${status_log}"
  PATH="${stub_dir}:${PATH}" "${firewall_confine[@]}" "${stub_dir}/status-files" "${1}"
}
status_files_log ""
if grep --quiet --fixed-strings --line-regexp -- "touch ${network_permitted_status}" "${status_log}"; then
  pass "loaded firewall permits network bring-up"
else
  fail "loaded firewall does not permit network bring-up"
fi
status_files_log 1
if [ -s "${status_log}" ]; then
  fail "dry run writes status files"
else
  pass "dry run writes no status files"
fi

## Runs the preinst with a stubbed systemctl; $1: its exit code.
preinst_log() {
  printf '%s' "" > "${status_log}"
  printf '%s\n' "#!/bin/bash" "exit ${1}" > "${stub_dir}/systemctl"
  chmod -- +x "${stub_dir}/systemctl"
  PATH="${stub_dir}:${PATH}" DPKG_MAINTSCRIPT_PACKAGE=whonix-firewall DPKG_MAINTSCRIPT_NAME=preinst \
    "${preinst}" upgrade 0 >/dev/null 2>&1
}
preinst_log 0
if grep --quiet --fixed-strings --line-regexp -- "touch ${network_permitted_status}" "${status_log}"; then
  pass "package upgrade keeps network bring-up permitted"
else
  fail "package upgrade does not keep network bring-up permitted"
fi
preinst_log 3
if [ -s "${status_log}" ]; then
  fail "package upgrade permits network bring-up without a loaded firewall"
else
  pass "package upgrade does not permit network bring-up without a loaded firewall"
fi

for unit in networking.service ifup@.service qubes-network-uplink@.service \
  NetworkManager.service systemd-networkd.service; do
  if grep --quiet --no-messages --fixed-strings --line-regexp -- "AssertPathExists=${network_permitted_status}" \
    "usr/lib/systemd/system/${unit}.d/"*.conf; then
    pass "${unit} requires the network permission"
  else
    fail "${unit} does not require the network permission"
    continue
  fi
  ## These also stop the network when a package upgrade restarts the firewall.
  if grep --extended-regexp -- '^(Requires|Requisite|BindsTo|PartOf)=.*whonix-firewall' \
    "usr/lib/systemd/system/${unit}.d/"*.conf >&2; then
    fail "${unit} is stopped together with whonix-firewall.service"
  else
    pass "${unit} is not stopped together with whonix-firewall.service"
  fi
done

## ---------------------------------------------------------------------------
## 2. The static ruleset matches the expected statement sequence
## ---------------------------------------------------------------------------

expected_rules="$(cat <<'EOF'
add table inet filter
flush table inet filter
add chain inet filter input { type filter hook input priority 0; policy drop; }
add chain inet filter forward { type filter hook forward priority 0; policy drop; }
add chain inet filter output { type filter hook output priority 0; policy drop; }
add rule inet filter input counter drop
add rule inet filter forward counter drop
add rule inet filter output counter drop
EOF
)"
## Strip the shebang, comments and blank lines from the shipped ruleset.
actual_rules="$(grep --invert-match --extended-regexp -- '^(#|[[:space:]]*$)' "${lockdown_nft}")"
if [ "${actual_rules}" = "${expected_rules}" ]; then
  pass "lockdown.nft statements match the expected sequence"
else
  fail "lockdown.nft statements diverge from the expected sequence"
  diff <(printf '%s\n' "${expected_rules}") <(printf '%s\n' "${actual_rules}") >&2 || true
fi

## ---------------------------------------------------------------------------
## 3. The drop policies replace a permissive ruleset even while another process
##    owns inet nat, so nat operations fail with EPERM
## ---------------------------------------------------------------------------

## The ruleset comes on stdin: root in a user namespace may not open a checkout
## owned by another user. Prepend the sbin dirs so the real nft
## (/usr/sbin/nft on Debian) resolves even under a non-root PATH that omits them.
cat > "${stub_dir}/owned-nat.sh" <<'EOF'
set -e
export PATH="/usr/sbin:/sbin:${PATH}"
nft add table inet filter
nft "add chain inet filter output { type filter hook output priority 0; policy accept; }"
coproc OWNER { nft --interactive 2>&1; }
printf '%s\n' 'add table inet nat { flags owner; }' >&"${OWNER[1]}"
for _ in {1..50}; do
  if nft list table inet nat >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
nft list table inet nat >/dev/null
if nft delete table inet nat 2>/dev/null; then
  printf '%s\n' "ERROR: inet nat is not owned by another process" >&2
  exit 1
fi
nft --file - >&2 || true
nft --stateless list table inet filter
EOF

loaded_ruleset="$(unshare --user --map-root-user --net -- bash "${stub_dir}/owned-nat.sh" < "${lockdown_nft}")"

for hook in input forward output; do
  if grep --quiet --extended-regexp -- "hook ${hook} .*policy drop;" <<< "${loaded_ruleset}"; then
    pass "${hook} policy is drop while inet nat is owned by another process"
  else
    fail "${hook} policy is not drop while inet nat is owned by another process"
  fi
done

## ---------------------------------------------------------------------------
## 4. The lockdown loads over a chain with another priority
## ---------------------------------------------------------------------------

## Only the status files are stubbed, nft is real.
mkdir -- "${stub_dir}/status-stubs"
cp -- "${stub_dir}"/{mkdir,touch,safe-rm} "${stub_dir}/status-stubs/"
## Copies for the reason given in section 3.
cp -- "${enable_firewall}" "${lockdown_nft}" "${stub_dir}/"
cat > "${stub_dir}/other-priority.sh" <<'EOF'
set -e
stub_dir="$1"
export PATH="${stub_dir}/status-stubs:/usr/sbin:/sbin:${PATH}"
export firewall_lockdown_nft="${stub_dir}/lockdown.nft"
nft add table inet filter
nft "add chain inet filter output { type filter hook output priority -100; policy accept; }"
rc=0
bash "${stub_dir}/enable-firewall" >&2 || rc="$?"
printf '%s\n' "exit code ${rc}"
nft --stateless list ruleset
EOF
printf '%s' "" > "${status_log}"
loaded_ruleset="$(unshare --user --map-root-user --net -- bash "${stub_dir}/other-priority.sh" "${stub_dir}" 2>"${stub_dir}/other-priority.log")"
check_eq "$(head --lines=1 <<< "${loaded_ruleset}")" "exit code 1" "lockdown over another priority reports the failure"
for hook in input forward output; do
  if grep --quiet --extended-regexp -- "hook ${hook} .*policy drop;" <<< "${loaded_ruleset}"; then
    pass "${hook} policy is drop although a chain had another priority"
  else
    fail "${hook} policy is not drop when a chain had another priority"
    cat -- "${stub_dir}/other-priority.log" >&2
  fi
done
if grep --quiet --fixed-strings --line-regexp -- "touch ${network_permitted_status}" "${status_log}"; then
  pass "lockdown over another priority permits network bring-up"
else
  fail "lockdown over another priority does not permit network bring-up"
fi

## ---------------------------------------------------------------------------
## 5. A lockdown that cannot be read leaves the loaded firewall alone
## ---------------------------------------------------------------------------

cat > "${stub_dir}/unreadable.sh" <<'EOF'
set -e
stub_dir="$1"
export PATH="${stub_dir}/status-stubs:/usr/sbin:/sbin:${PATH}"
nft --file "${stub_dir}/lockdown.nft"
firewall_lockdown_nft="${stub_dir}/absent.nft" bash "${stub_dir}/enable-firewall" >&2 || true
nft --stateless list ruleset
EOF
printf '%s' "" > "${status_log}"
loaded_ruleset="$(unshare --user --map-root-user --net -- bash "${stub_dir}/unreadable.sh" "${stub_dir}" 2>/dev/null)"
check_eq "$(grep --count -- 'policy drop;' <<< "${loaded_ruleset}" || true)" 3 \
  "the loaded firewall survives a lockdown that cannot be read"
if grep --quiet --fixed-strings --line-regexp -- "touch ${network_permitted_status}" "${status_log}"; then
  fail "a lockdown that cannot be read permits network bring-up"
else
  pass "a lockdown that cannot be read does not permit network bring-up"
fi

harness_summary
exit "$(harness_rc)"
