#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Runs the unmodified dm-upload-repository against two throwaway ssh servers and
## compares what arrived.
##
## The script has the real servers hardcoded. It runs in a network namespace where
## only the loopback interface is up, so it cannot reach them. There, whonix.org and
## kicksecure.com are 127.0.0.1 and 127.0.0.2.
##
## All mounts, servers and changed system files exist only in the namespaces.
## Must not run as root: dm-upload-repository refuses that. Needs sudo.
##
## Usage: DERIVATIVE_MAKER_DIR=<checkout> upload_repository_test.sh

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C
umask 0022

# shellcheck source=../dist-ai-tests-common/proc-lib.bash
source "$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")/../dist-ai-tests-common/proc-lib.bash"

## stdout, because dist-ai-tests-all shows only that of a failing suite.
fail() {
  printf '%s\n' "FAIL: $*"
  exit 1
}

pass_count=0
pass() {
  pass_count=$(( pass_count + 1 ))
  printf '%s\n' "PASS: $*"
}

remote_folder='/var/rsync/developer-meta-files/internal'
host_list=( 'whonix.org' 'kicksecure.com' )
declare -A host_address=( ['whonix.org']='127.0.0.1' ['kicksecure.com']='127.0.0.2' )
declare -A host_project=( ['whonix.org']='whonix' ['kicksecure.com']='kicksecure' )

## Runs as root in the new namespaces.
server_start() {
  local host="$1"
  local server_folder="${work}/server-${host}"

  cat > "${work}/sshd_config-${host}" <<CONFIG
Port 22
ListenAddress ${host_address["${host}"]}
HostKey ${work}/hostkey
AuthorizedKeysFile ${work}/authorized_keys
PidFile ${work}/sshd-${host}.pid
UsePAM no
StrictModes no
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers root
CONFIG
  ## Both servers use the same folder, so each has a mount namespace of its own.
  # shellcheck disable=SC2016  ## expanded by the inner bash
  unshare --mount -- bash -c \
    'mount --bind -- "$1" /var/rsync && exec /usr/sbin/sshd -D -e -f "$2"' \
    bash "${server_folder}" "${work}/sshd_config-${host}" \
    2> "${work}/sshd-${host}.log" &
  server_pid["${host}"]="$!"

  local attempt
  for (( attempt = 0; attempt < 100; attempt++ )); do
    if (exec 3<> "/dev/tcp/${host}/22") 2>/dev/null; then
      return 0
    fi
    if proc_dead "${server_pid["${host}"]}"; then
      fail "sshd for ${host} ended: $(cat -- "${work}/sshd-${host}.log")"
    fi
    sleep 0.1
  done
  fail "sshd for ${host} does not answer"
}

## Args: <log file>
## Returns the exit code of dm-upload-repository.
upload_run() {
  timeout --kill-after=10 240 \
    setpriv --reuid="${test_uid}" --regid="${test_gid}" --init-groups -- \
    env --ignore-environment \
    HOME="${work}/home" \
    HOMEVAR="${work}/home" \
    USER="${test_user}" \
    LOGNAME="${test_user}" \
    PATH='/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin' \
    TERM='dumb' \
    binary_build_folder_dist="${work}/derivative-binary" \
    local_apt_repository_base="${work}/srv" \
    dist_build_version='upload-test' \
    build_upload_noninteractive='true' \
    "${subject}" > "$1" 2>&1 < /dev/null
}

## Args: <log file>
upload_log_show() {
  printf '%s\n' '--- last lines of the upload log'
  tail --lines=40 -- "$1"
}

namespace_main() {
  local host project folder rc log network_state owner_list
  local -A server_pid=()

  ## Checked before anything runs: this is what keeps the real servers safe. Some
  ## kernels add tunnel interfaces to each namespace, but these are down.
  network_state="$(ip -oneline link show up; ip -4 route show table all; ip -6 route show table all)"
  [ -z "${network_state}" ] || fail "the new network namespace is not empty: ${network_state}"
  ip link set lo up
  mount --bind -- "${work}/hosts" /etc/hosts
  for host in "${host_list[@]}"; do
    [ "$(getent ahosts "${host}" | cut --delimiter=' ' --fields=1 | sort --unique)" = "${host_address["${host}"]}" ] \
      || fail "${host} does not resolve to ${host_address["${host}"]} only"
  done
  pass 'only the loopback interface is up, both server names point to it'

  ## sshd without PAM refuses an account whose password field starts with '!'. No
  ## copy of the real file: that would put password hashes in the work folder.
  printf '%s\n' 'root:*:20000:0:99999:7:::' "${test_user}:*:20000:0:99999:7:::" > "${work}/shadow"
  chmod 0600 -- "${work}/shadow"
  mount --bind -- "${work}/shadow" /etc/shadow
  ## ssh takes the home folder from the password database, not from HOME.
  mount --bind -- "${work}/ssh" "${test_home}/.ssh"
  ## /var/rsync does not exist on most machines.
  mkdir -- "${work}/overlay"
  mount -t tmpfs tmpfs "${work}/overlay"
  mkdir -- "${work}/overlay/upper" "${work}/overlay/work"
  mount -t overlay \
    -o "lowerdir=/var,upperdir=${work}/overlay/upper,workdir=${work}/overlay/work" \
    overlay /var
  mkdir --parents -- /var/rsync
  mkdir --parents -- /run/sshd

  for host in "${host_list[@]}"; do
    ## A file that the upload must delete.
    install -D --mode=0644 -- /dev/null \
      "${work}/server-${host}/${remote_folder#/var/rsync/}/pool/main/s/stale/stale_1.deb"
    mkdir -- "${work}/server-${host}/${remote_folder#/var/rsync/}/dists"
    server_start "${host}"
  done

  log="${work}/upload.log"
  rc=0
  upload_run "${log}" || rc="$?"
  if [ "${rc}" != '0' ]; then
    upload_log_show "${log}"
    fail "dm-upload-repository exit code ${rc}"
  fi
  pass 'dm-upload-repository exit code 0'

  for host in "${host_list[@]}"; do
    project="${host_project["${host}"]}"
    folder="${work}/server-${host}/${remote_folder#/var/rsync/}"
    grep --quiet --fixed-strings -- 'Accepted publickey for root' "${work}/sshd-${host}.log" \
      || fail "no login on the server for ${host}"
    diff --recursive -- "${work}/derivative-binary/aptrepo_remote/${project}/dists" "${folder}/dists" \
      || fail "${host}: dists differs"
    diff --recursive -- "${work}/derivative-binary/aptrepo_remote/${project}/pool" "${folder}/pool" \
      || fail "${host}: pool differs"
    pass "${host}: all files arrived unchanged, the old file is gone"
    owner_list="$(find "${folder}/dists/"* "${folder}/pool/"* -printf '%u:%g\n' | sort --unique)"
    [ "${owner_list}" = 'root:www-data' ] || fail "${host}: owner is '${owner_list}'"
    [ -z "$(find "${folder}/dists/"* "${folder}/pool/"* -type f ! -perm -0444)" ] \
      || fail "${host}: a file is not readable for all"
    [ -z "$(find "${folder}/dists" "${folder}/pool" -type d ! -perm -0555)" ] \
      || fail "${host}: a folder is not accessible for all"
    pass "${host}: owner root:www-data, readable for all"
  done

  printf '%s\n' 'changed' > "${work}/derivative-binary/aptrepo_remote/kicksecure/dists/trixie-developers/Release"
  kill -- "${server_pid['kicksecure.com']}"
  wait "${server_pid['kicksecure.com']}" 2>/dev/null || true
  rc=0
  upload_run "${work}/upload-failing.log" || rc="$?"
  case "${rc}" in
    0)
      fail 'dm-upload-repository reports success although a server is down'
      ;;
    124|137)
      upload_log_show "${work}/upload-failing.log"
      fail 'dm-upload-repository hangs if a server is down'
      ;;
  esac
  pass "dm-upload-repository fails if a server is down (exit code ${rc})"

  printf '%s\n' '' "${pass_count} pass, 0 fail, 0 skip"
}

if [ "${1:-}" = '--in-namespace' ]; then
  work="$2"
  subject="$3"
  test_user="$4"
  test_uid="$(id --user -- "${test_user}")"
  test_gid="$(id --group -- "${test_user}")"
  test_home="$(getent passwd "${test_user}" | cut --delimiter=':' --fields=6)"
  namespace_main
  exit 0
fi

[ "$(id --user)" != '0' ] || fail 'run this as a normal user with sudo rights'
[ -n "${DERIVATIVE_MAKER_DIR:-}" ] || fail 'DERIVATIVE_MAKER_DIR is not set'
dm_dir="$(realpath -- "${DERIVATIVE_MAKER_DIR}")"
subject="${dm_dir}/packages/kicksecure/developer-meta-files/usr/bin/dm-upload-repository"
[ -x "${subject}" ] || fail "not found: ${subject}"
test_home="$(getent passwd "$(id --user)" | cut --delimiter=':' --fields=6)"
sudo --non-interactive -- test -d /usr || fail 'needs sudo without a password'

## Below the home folder: root may see another /tmp (pam_namespace).
work="$(mktemp --directory --tmpdir="${test_home}" -- .dm-upload-repository-test.XXXXXXXX)"
# shellcheck disable=SC2317  ## called by the trap
cleanup() {
  ## Contains files of root.
  sudo --non-interactive -- safe-rm --recursive --force --one-file-system -- "${work}"
}
trap cleanup EXIT

mkdir -- "${work}/home" "${work}/ssh" "${work}/derivative-binary"
chmod 0700 -- "${work}/ssh"
ln --symbolic -- "${dm_dir}" "${work}/home/derivative-maker"
## Mount point only. ssh would create it too.
install --directory --mode=0700 -- "${test_home}/.ssh"

ssh-keygen -q -t ed25519 -N '' -f "${work}/ssh/id_ed25519"
ssh-keygen -q -t ed25519 -N '' -f "${work}/hostkey"
cp -- "${work}/ssh/id_ed25519.pub" "${work}/authorized_keys"
printf '%s\n' "whonix.org,kicksecure.com $(cut --delimiter=' ' --fields=1,2 -- "${work}/hostkey.pub")" \
  > "${work}/ssh/known_hosts"
printf '%s\n' '127.0.0.1 localhost whonix.org' '127.0.0.2 kicksecure.com' > "${work}/hosts"
printf '%s\n' "127.0.0.1 $(uname --nodename)" >> "${work}/hosts"

for project in whonix kicksecure; do
  repository="${work}/derivative-binary/aptrepo_remote/${project}"
  mkdir --parents -- \
    "${repository}/dists/trixie-developers/main/binary-amd64" \
    "${repository}/pool/main/t/test-${project}"
  printf '%s\n' "Origin: ${project}" > "${repository}/dists/trixie-developers/Release"
  printf '%s\n' "Package: test-${project}" > "${repository}/dists/trixie-developers/main/binary-amd64/Packages"
  ## '%': an epoch is URL-encoded in the names of kept .changes files.
  for file_name in \
    "test-${project}_1.0-1_all.deb" \
    "test-${project}_1.0-1.dsc" \
    "test-${project}_1.0-1_amd64.buildinfo" \
    "test-${project}_3%3a1.0-1_amd64.changes"; do
    head --bytes=5000 -- /dev/urandom > "${repository}/pool/main/t/test-${project}/${file_name}"
  done
  ## The upload has to make these readable.
  chmod 0600 -- "${repository}/pool/main/t/test-${project}/test-${project}_1.0-1.dsc"
  chmod 0700 -- "${repository}/pool/main/t/test-${project}" "${repository}/dists/trixie-developers"
done

sudo --non-interactive -- \
  unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc -- \
  "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")" --in-namespace \
  "${work}" "${subject}" "$(id --user --name)"
