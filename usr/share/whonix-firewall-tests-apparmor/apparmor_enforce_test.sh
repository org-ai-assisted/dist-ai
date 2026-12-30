#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## The AppArmor profiles must allow everything the firewall does. They ship in
## complain mode, which hides a missing rule, so this test enforces them.
##
## A denied qubesdb-read does not fail the firewall: it falls back to gateway
## 127.0.0.1 and to UDP port 53 open to any address. Therefore the rulesets are
## compared to those of an unconfined run.
##
## Not covered: firewall30default and firewall50user, which open a graphical
## editor, sudo asking for a password in reloadfirewall, and the connection to
## systemd when the time sync gate stops a unit.
##
## The enforced part needs a Qubes VM, for QubesDB, that does not have the package
## installed: systemctl would reach the firewall service of the machine. It loads the
## profiles into the kernel of the machine and unloads them on exit. The firewall of
## the machine is not touched: everything runs in namespaces of its own.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
export PATH="${PATH}:/usr/sbin"

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
# shellcheck source=../whonix-firewall-tests/firewall_lib.bash
source "${script_dir}/../whonix-firewall-tests/firewall_lib.bash"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${script_dir}/../dist-ai-tests-common/harness.bash"

firewall_require_subject \
  /etc/apparmor.d/whonix-firewall \
  /etc/apparmor.d/abstractions/whonix-firewall \
  /usr/bin/whonix_firewall \
  /usr/libexec/whonix-firewall/enable-firewall

if [ -e /usr/share/qubes/marker-vm ] && [ "$(id -u)" != "0" ]; then
  rc=0
  sudo --non-interactive -- env \
    "WHONIX_FIREWALL_REPO=${WHONIX_FIREWALL_REPO:-}" \
    "HELPER_SCRIPTS_PATH=${HELPER_SCRIPTS_PATH:-}" \
    "DAI_CASE_TIMES=${DAI_CASE_TIMES:-}" \
    bash "$(readlink --canonicalize -- "$0")" "$@" || rc="$?"
  exit "${rc}"
fi

profile_dir="${firewall_repo}/etc/apparmor.d"

if grep --line-number --extended-regexp -- '^[^#]*qubesdb-[^[:space:]]*[[:space:]]+[[:alpha:]]*[uU]x' \
  "${profile_dir}/whonix-firewall" "${profile_dir}/abstractions/whonix-firewall"; then
  fail "qubesdb-read runs unconfined"
else
  pass "qubesdb-read does not run unconfined"
fi
if grep --line-number --extended-regexp -- '^[^#]*capability([[:space:]]*,|[^,]*[[:space:]]dac_)' \
  "${profile_dir}/whonix-firewall" "${profile_dir}/abstractions/whonix-firewall"; then
  fail "the profiles let root into the private files of users"
else
  pass "the profiles do not let root into the private files of users"
fi

if ! [ -e /usr/share/qubes/marker-vm ]; then
  if [ "${fail_count}" != "0" ]; then
    result_fail ""
  fi
  result_skip_env_unmet "the enforced run needs a Qubes VM, for QubesDB"
fi

if [ -e /usr/bin/whonix_firewall ] || grep --quiet --fixed-strings -- whonix /sys/kernel/security/apparmor/profiles; then
  result_fail "FATAL: this machine has whonix-firewall installed or its profiles loaded"
fi

work_dir="$(mktemp --directory)"
profiles="${work_dir}/apparmor.d"
loaded=""
# shellcheck disable=SC2317  # invoked by the EXIT trap
cleanup() {
  if [ -n "${loaded}" ]; then
    ## Fails for a profile that could not be loaded.
    apparmor_parser --remove --Include "${profiles}" -- "${profiles}/whonix-firewall" || true
    if grep --fixed-strings -- whonix /sys/kernel/security/apparmor/profiles >&2; then
      printf '%s\n' "FATAL: these profiles are still loaded, see ${profiles}" >&2
      exit 1
    fi
  fi
  safe-rm --recursive --force -- "${work_dir}"
}
trap cleanup EXIT

## Installed files belong to root. AppArmor tells owners apart, so the checkout of
## another user would not do.
layers="${work_dir}/layers"
mkdir --parents -- "${layers}/usr/libexec" "${layers}/usr/lib/systemd/system"
cp --no-dereference -- "${firewall_repo}"/usr/lib/systemd/system/whonix-firewall* "${layers}/usr/lib/systemd/system/"
cp --recursive --no-dereference -- "${firewall_repo}/usr/bin" "${layers}/usr/"
cp --recursive --no-dereference -- "${firewall_repo}/usr/libexec/whonix-firewall" "${layers}/usr/libexec/"
mkdir -- "${layers}/etc"
cp --recursive --no-dereference -- "${firewall_repo}/etc/whonix_firewall.d" "${layers}/etc/"
safe-rm --force -- "${layers}/etc/whonix_firewall.d/50_user.conf"
## The rulesets name these users, which the machine may lack.
sed --expression='/^debian-tor:/d' --expression='/^sdwdate:/d' -- /etc/passwd > "${layers}/etc/passwd"
printf '%s\n' \
  'debian-tor:x:64101:65534::/nonexistent:/usr/sbin/nologin' \
  'sdwdate:x:64107:65534::/nonexistent:/usr/sbin/nologin' >> "${layers}/etc/passwd"
if [ -n "${HELPER_SCRIPTS_PATH:-}" ]; then
  cp --recursive --no-dereference -- "${HELPER_SCRIPTS_PATH}/usr/libexec/helper-scripts" "${layers}/usr/libexec/"
fi
chown --recursive --no-dereference -- root:root "${layers}"
chmod --recursive -- u+rwX,go-w,a+rX "${layers}"
chmod -- 0755 "${work_dir}"

## $1: name of the role layer. $2: marker file. $3: config
make_role() {
  local layer="${work_dir}/role-$1" marker="$2" config="${3:-}"
  mkdir --parents -- "${layer}/etc" "${layer}/usr/share/${marker%/*}" "${layer}/usr/local/etc/whonix_firewall.d"
  touch -- "${layer}/usr/share/${marker}"
  printf '%s\n' "${config}" > "${layer}/usr/local/etc/whonix_firewall.d/50_test.conf"
}
## Exists, and no rule allows it.
canary='if { true < /etc/debian_version; } 2>/dev/null; then
  printf "%s\n" "canary: allowed"
else
  printf "%s\n" "canary: denied"
fi'
make_role gateway anon-gw-base-files/gateway
make_role workstation anon-ws-base-files/workstation
make_role host libvirt-dist/marker
make_role gate-gateway anon-gw-base-files/gateway
make_role gate-workstation anon-ws-base-files/workstation
for role in gate-gateway gate-workstation; do
  wants="${work_dir}/role-${role}/etc/systemd/system/multi-user.target.wants"
  mkdir --parents -- "${wants}"
  ln --symbolic -- /usr/lib/systemd/system/whonix-firewall-timesync.path "${wants}/"
done
make_role broken anon-ws-base-files/workstation 'if'
make_role canary anon-ws-base-files/workstation "${canary}"

## $1: folder for the results. $2: role. Rest: command.
run_case() {
  local output="${work_dir}/$1" role="$2"
  shift 2
  mkdir --parents -- "${output}" "${work_dir}/root"
  timeout --kill-after=5 60 unshare --mount --net --ipc --pid --fork --kill-child -- \
    "${script_dir}/apparmor_root.sh" "${work_dir}/root" "${layers}" "${work_dir}/role-${role}" "${output}" "$@"
}

## $1: unconfined or enforced
run_all() {
  local role pid pids=() failed=0
  for role in gateway workstation host gate-gateway gate-workstation; do
    ## As with sudo from the home folder of a user.
    ## Offline: the gate stops a unit, and systemd does not answer another PID namespace.
    run_case "$1/${role}-direct" "${role}" env --chdir=/home/user SYSTEMD_OFFLINE=1 /usr/bin/whonix_firewall &
    pids+=( "$!" )
    run_case "$1/${role}-service" "${role}" env SYSTEMD_OFFLINE=1 /usr/libexec/whonix-firewall/enable-firewall &
    pids+=( "$!" )
  done
  run_case "$1/lockdown" broken /usr/libexec/whonix-firewall/enable-firewall &
  pids+=( "$!" )
  ## Does not end by itself. The user starts it from the desktop.
  run_case "$1/reload" workstation \
    timeout 15 setpriv --reuid=user --regid=user --init-groups -- /usr/libexec/whonix-firewall/reloadfirewall &
  pids+=( "$!" )
  ## Each run has namespaces of its own.
  for pid in "${pids[@]}"; do
    wait "${pid}" || failed=1
  done
  if [ "${failed}" != "0" ]; then
    result_fail "FATAL: could not set up every run"
  fi
}

log_position() {
  journalctl --sync
  journalctl --lines=0 --show-cursor | sed --quiet --expression='s/^-- cursor: //p'
}

## Prints each kind of denial of the profiles since log position $1, once.
## Not from dmesg: the kernel drops messages there when many arrive.
denials() {
  journalctl --sync
  journalctl --after-cursor="$1" --output=cat _TRANSPORT=audit \
    | { grep --extended-regexp -- 'apparmor="DENIED".* profile="[^"]*whonix' || true; } \
    | sed --expression='s/ pid=[0-9]*//' --expression='s/ fsuid=.*//' \
    | sort --unique
}

run_all unconfined

mkdir --parents -- "${profiles}/abstractions" "${profiles}/local"
cp -- "${profile_dir}/abstractions/whonix-firewall" "${profiles}/abstractions/"
sed --expression='s/flags=(attach_disconnected,complain)/flags=(attach_disconnected)/' \
  -- "${profile_dir}/whonix-firewall" > "${profiles}/whonix-firewall"
touch -- "${profiles}/local/whonix-firewall"
loaded=1
## The kernel needs 512 KB of contiguous memory for a profile of this size. In
## fragmented memory it reports "Out of memory", however much is free. The page
## cache fragments it. Compacting it instead does not help.
sync
sysctl --quiet --write vm.drop_caches=3
apparmor_parser --add --skip-cache --Include "${profiles}" -- "${profiles}/whonix-firewall"
check_eq "$(grep --fixed-strings -- whonix /sys/kernel/security/apparmor/profiles | sed --expression='s/.* //' | sort --unique)" \
  "(enforce)" "the profiles are enforced"

position="$(log_position)"
run_case enforced/canary-direct canary /usr/bin/whonix_firewall
run_case enforced/canary-service canary /usr/libexec/whonix-firewall/enable-firewall
canary_denials="$(denials "${position}")"
for entry in direct:/usr/bin/whonix_firewall service:/usr/libexec/whonix-firewall/; do
  if grep --quiet --line-regexp --fixed-strings -- "canary: denied" "${work_dir}/enforced/canary-${entry%%:*}/log"; then
    pass "${entry%%:*}: a file without a rule is denied"
  else
    fail "${entry%%:*}: a file without a rule is not denied"
    cat -- "${work_dir}/enforced/canary-${entry%%:*}/log" >&2
  fi
  if grep --quiet -- "profile=\"${entry#*:}.*name=\"/etc/debian_version\"" <<< "${canary_denials}"; then
    pass "${entry%%:*}: the log shows the denial"
  else
    fail "${entry%%:*}: the log does not show the denial"
  fi
done

position="$(log_position)"
run_all enforced
## Started from a private folder, each program tries to look up its path. Being denied
## that is harmless, as the comparison below shows. The capability would open the files
## of every user that a rule names, such as .bash_history.
run_denials="$(denials "${position}" | { grep --invert-match --extended-regexp -- ' capname="dac_(override|read_search)"' || true; })"
if [ -z "${run_denials}" ]; then
  pass "no denials"
else
  fail "the profiles deny what the firewall does:"
  printf '%s\n' "${run_denials}" >&2
fi

for reference in "${work_dir}"/unconfined/*; do
  name="${reference##*/}"
  for file in rc generated.nft loaded.nft; do
    if [ ! -e "${reference}/${file}" ]; then
      continue
    fi
    if cmp --silent -- "${reference}/${file}" "${work_dir}/enforced/${name}/${file}"; then
      pass "${name}: same ${file} as unconfined"
    else
      fail "${name}: ${file} differs from the unconfined run"
      diff --unified --new-file -- "${reference}/${file}" "${work_dir}/enforced/${name}/${file}" \
        | sed --quiet --expression='1,12p' >&2 || true
    fi
  done
  if [ "$(cat -- "${reference}/rc")" != "$(cat -- "${work_dir}/enforced/${name}/rc")" ]; then
    cat -- "${work_dir}/enforced/${name}/log" >&2
  fi
done

## The comparison above proves nothing if the unconfined run failed too.
for name in {,gate-}{gateway,workstation}-{direct,service} host-{direct,service}; do
  check_eq "$(cat -- "${work_dir}/unconfined/${name}/rc")" 0 "${name}: the unconfined run works"
done
for name in gate-{gateway,workstation}-{direct,service}; do
  if grep --quiet -- 'tcp dport .*9108' "${work_dir}/unconfined/${name}/loaded.nft" && [ ! -e "${work_dir}/unconfined/${name}/generated.nft" ]; then
    pass "${name}: the unconfined run loads the time sync gate"
  else
    fail "${name}: the unconfined run does not load the time sync gate"
  fi
done
check_eq "$(cat -- "${work_dir}/unconfined/lockdown/rc")" 1 "lockdown: the unconfined run fails closed"
check_eq "$(cat -- "${work_dir}/unconfined/reload/rc")" 124 "reload: the unconfined run keeps running"
for name in gateway-direct workstation-direct host-direct lockdown reload; do
  if grep --quiet -- "policy drop" "${work_dir}/unconfined/${name}/loaded.nft"; then
    pass "${name}: the unconfined run loads a ruleset"
  else
    fail "${name}: the unconfined run loads no ruleset"
  fi
done
for key in /qubes-gateway /qubes-primary-dns /qubes-secondary-dns; do
  address="$(qubesdb-read "${key}")" || result_fail "FATAL: QubesDB lacks ${key}: this VM needs a NetVM"
  if grep --quiet --fixed-strings -- "ip daddr ${address} udp dport 53" "${work_dir}/enforced/workstation-direct/generated.nft"; then
    pass "workstation: the ruleset has the address of ${key}"
  else
    fail "workstation: the ruleset lacks the address of ${key}"
  fi
done

harness_summary
exit "$(harness_rc)"
