#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## gsudoedit: real sudoedit on files that only root can read.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

# shellcheck source=./root-test-lib.bash
source "$(dirname -- "$(readlink --canonicalize -- "$0")")/root-test-lib.bash"
enter_namespace "$@"
start_compositor 22

mkdir -- /etc/gsudoedit-test
for name in plain 'with space' '-dash'; do
  printf '%s\n' "content of ${name}" > "/etc/gsudoedit-test/${name}"
done
chmod 0600 -- /etc/gsudoedit-test/*

cat > /run/test/editor <<'EDITOR_SCRIPT'
#!/bin/bash
id --user > /run/test/editor-uid
for file in "$@"; do
  head --lines=1 -- "${file}" >> /run/test/editor-saw
  printf '%s\n' 'edited' >> "${file}"
done
EDITOR_SCRIPT
chmod 0755 /run/test/editor
user_env+=( SUDO_EDITOR=/run/test/editor )

sudo_rule 'ALL'
as_user timeout 20 gsudoedit /etc/gsudoedit-test/plain > /run/test/out 2>&1 < /dev/null &
edit_pid="$!"
wait_until pgrep --full --exact '/bin/bash /usr/libexec/helper-scripts/sudo-askpass-gui.*' || true
check 'asks with the prompt of helper-scripts' pgrep --full --exact '/bin/bash /usr/libexec/helper-scripts/sudo-askpass-gui.*'
answer_prompt "${test_password}" Return || fail 'the prompt opens'
exit_code=0
wait "${edit_pid}" || exit_code="$?"
check_eq "${exit_code}" '0' 'exit code'
check_eq "$(cat /run/test/editor-saw)" 'content of plain' 'the editor sees the content of a root-only file'
check_eq "$(cat /run/test/editor-uid)" "${test_uid}" 'the editor does not run as root'
check_eq "$(tail --lines=1 /etc/gsudoedit-test/plain)" 'edited' 'the change is saved'
check_eq "$(stat --format='%a %U' /etc/gsudoedit-test/plain)" '600 root' 'mode and owner are kept'

sudo_rule 'NOPASSWD: ALL'
check_eq "$(exit_code_of as_user env --chdir=/etc/gsudoedit-test gsudoedit '-dash' 'with space')" '0' \
  'two files, leading dash and space: exit code'
check_eq "$(tail --quiet --lines=1 -- '/etc/gsudoedit-test/-dash' '/etc/gsudoedit-test/with space')" \
  $'edited\nedited' 'two files, leading dash and space: the changes are saved'

## sudo asks for the password before it refuses.
sudo_rule '/usr/bin/true'
as_user timeout 20 gsudoedit /etc/gsudoedit-test/plain > /run/test/out 2>&1 < /dev/null &
edit_pid="$!"
answer_prompt "${test_password}" Return || fail 'sudo refuses: the prompt opens'
exit_code=0
wait "${edit_pid}" || exit_code="$?"
check 'sudo refuses: exit code is not 0' ended_with_error "${exit_code}"
check 'sudo refuses: message' grep --quiet 'not allowed to execute' /run/test/out
check_eq "$(grep --count edited /etc/gsudoedit-test/plain)" '1' 'sudo refuses: the file is unchanged'

finish
