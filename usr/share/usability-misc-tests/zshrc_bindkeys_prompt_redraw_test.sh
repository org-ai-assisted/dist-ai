#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Regression: the vi mode hooks in usability-misc's /etc/zsh/zshrc_bindkeys
## must rebuild the prompt only if it shows the vi mode (uses KEYMAP).
## Rebuilding runs the commands in the prompt again. With a slow command that
## delays each new prompt and each press of Esc.
##
## SUBJECT: the real zshrc_bindkeys, sourced by a real zsh. The hooks are then
## called with 'zle' replaced by a function that prints its arguments.
##
## Exit: 0 pass | 1 fail. A missing subject is FATAL, never a skip.

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

test_dir="$(dirname -- "$(readlink --canonicalize -- "${BASH_SOURCE[0]}")")"
# shellcheck source=../dist-ai-tests-common/harness.bash
source "${test_dir}/../dist-ai-tests-common/harness.bash"

repo="${USABILITY_MISC_REPO:-}"
if [ -z "${repo}" ]; then
  repo="${HOME}/derivative-maker/packages/kicksecure/usability-misc"
fi
subject="$(readlink --canonicalize-missing -- "${repo}/etc/zsh/zshrc_bindkeys")"
if [ ! -r "${subject}" ]; then
  printf '%s\n' "FATAL: not readable: '${subject}'" >&2
  printf '%s\n' "set USABILITY_MISC_REPO to a usability-misc checkout." >&2
  exit 1
fi

## Print what hook $1 emits in keymap $2 with PS1 $3 and RPS1 $4.
run_hook() {
  # shellcheck disable=SC2016  # expanded by zsh, not by bash
  TERM=xterm-256color zsh -f -c '
    zmodload zsh/complist
    source "$5"
    zle() { print -r -- "[zle $*]" }
    KEYMAP="$2"
    PS1="$3"
    RPS1="$4"
    ## The return value of a hook is not a verdict; its output is.
    "$1" || true
  ' zsh "${1}" "${2}" "${3}" "${4}" "${subject}"
}

## check DESCRIPTION EXPECTED HOOK KEYMAP PS1 RPS1
check() {
  local actual
  actual="$(run_hook "${3}" "${4}" "${5}" "${6}")"
  if [ "${actual}" = "${2}" ]; then
    pass "${3} ${4}: ${1}"
    return 0
  fi
  fail "${3} ${4}: ${1}"
  printf '%s\n' "      expected: ${2@Q}" "      actual:   ${actual@Q}" >&2
}

# shellcheck disable=SC2016  # expanded by zsh when it draws the prompt
indicator='${KEYMAP/vicmd/NORMAL} '

for hook in zle-line-init zle-keymap-select; do
  for keymap in viins main vicmd; do
    cursor=$'\e[5 q'
    if [ "${keymap}" = "vicmd" ]; then
      cursor=$'\e[2 q'
    fi
    check "plain prompt is not rebuilt" "${cursor}" "${hook}" "${keymap}" "%n %~ %# " ""
    check "vi mode in PS1 is rebuilt" "${cursor}[zle reset-prompt]" "${hook}" "${keymap}" "${indicator}%# " ""
    check "vi mode in RPS1 is rebuilt" "${cursor}[zle reset-prompt]" "${hook}" "${keymap}" "%# " "${indicator}"
  done
done

harness_summary
exit "$(harness_rc)"
