#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## restart-kanshi shows 'systemctl status' output in an HTML dialog. That output
## contains log lines of other programs, so it must not add markup, while the
## dialog's own markup and the line breaks of the log survive.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

[ -v DESKTOP_CONFIG_DIST_REPO ] || DESKTOP_CONFIG_DIST_REPO=""
[ -v HELPER_SCRIPTS_REPO ] || HELPER_SCRIPTS_REPO=""

script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
common_dir="${script_dir}/../dist-ai-tests-common"
[ -d "${common_dir}" ] || common_dir='/usr/share/dist-ai-tests-common'
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${common_dir}/harness.bash"
# shellcheck source=../dist-ai-tests-common/stub-path-harness.bash
source "${common_dir}/stub-path-harness.bash"

subject="${DESKTOP_CONFIG_DIST_REPO}/usr/libexec/desktop-config-dist/restart-kanshi"
if [ ! -x "${subject}" ]; then
  printf '%s\n' "FATAL: no script at '${subject}'" >&2
  exit 1
fi

export HELPER_SCRIPTS_PATH="${HELPER_SCRIPTS_REPO}"
if [ -n "${HELPER_SCRIPTS_REPO}" ]; then
  export PATH="${HELPER_SCRIPTS_REPO}/usr/bin:${PATH}"
  export PYTHONPATH="${HELPER_SCRIPTS_REPO}/usr/lib/python3/dist-packages${PYTHONPATH:+:${PYTHONPATH}}"
fi

trap stub_path_cleanup EXIT
stub_path_init
stub_cmd get-kernel-param

cat > "${STUB_PATH_ROOT}/bin/systemctl" <<'STUB'
#!/bin/bash
case "$*" in
  *' status '*)
    printf '%s\n' 'line one <img src="/etc/hostname">' 'line two <b>bold</b>'
    exit 3
    ;;
  *)
    exit 1
    ;;
esac
STUB
chmod 755 "${STUB_PATH_ROOT}/bin/systemctl"

dialog_dir="${STUB_PATH_ROOT}/usr/libexec/msgcollector"
mkdir --parents -- "${dialog_dir}"
cat > "${dialog_dir}/generic_gui_message.py" <<'STUB'
#!/bin/bash
printf '%s\n' "$3" > "${MSGCOLLECTOR_PATH}/message"
STUB
chmod 755 "${dialog_dir}/generic_gui_message.py"

subject_rc=0
## Time limit: a script that ignores MSGCOLLECTOR_PATH opens the real dialog.
HOME="${STUB_PATH_ROOT}" MSGCOLLECTOR_PATH="${STUB_PATH_ROOT}" timeout --kill-after=5 20 "${subject}" \
  || subject_rc=$?
check_eq "${subject_rc}" '1' 'failed restart is reported by the exit code'

message=''
if [ -f "${STUB_PATH_ROOT}/message" ]; then
  message="$(cat -- "${STUB_PATH_ROOT}/message")"
fi
case "${message}" in
  *'<img'* | *'<b>'*)
    fail 'status output adds no markup'
    ;;
  *)
    pass 'status output adds no markup'
    ;;
esac
case "${message}" in
  *'<pre>'$'\nline one \nline two bold\n''</pre>'*)
    pass 'status output keeps its lines inside the dialog markup'
    ;;
  *)
    fail "status output keeps its lines inside the dialog markup: ${message}"
    ;;
esac

harness_summary
exit "$(harness_rc)"
