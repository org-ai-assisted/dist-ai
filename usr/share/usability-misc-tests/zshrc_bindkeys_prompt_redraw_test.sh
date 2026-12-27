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

## Print what hook $1 emits in keymap $2 with prompt variable $3 set to $4.
## The other prompt variables keep their defaults, which leaves some unset, so
## the hook runs with nounset to show that it tolerates that.
run_hook() {
  # shellcheck disable=SC2016  # expanded by zsh, not by bash
  TERM=xterm-256color zsh -f -c '
    zmodload zsh/complist
    source "$5" || exit 1
    zle() { print -r -- "[zle $*]" }
    KEYMAP="$2"
    typeset -g "$3"="$4"
    setopt nounset
    ## The return value of a hook is not a verdict; its output is.
    "$1" || true
  ' zsh "${1}" "${2}" "${3}" "${4}" "${subject}"
}

## check DESCRIPTION EXPECTED HOOK KEYMAP VARIABLE VALUE
check() {
  local actual
  if ! actual="$(run_hook "${3}" "${4}" "${5}" "${6}")"; then
    fail "${3} ${4}: ${1} (zsh aborted)"
    return 0
  fi
  if [ "${actual}" = "${2}" ]; then
    pass "${3} ${4}: ${1}"
    return 0
  fi
  fail "${3} ${4}: ${1}"
  printf '%s\n' "      expected: ${2@Q}" "      actual:   ${actual@Q}" >&2
}

# shellcheck disable=SC2016  # expanded by zsh when it draws the prompt
indicator='${KEYMAP/vicmd/NORMAL} '
# shellcheck disable=SC2016  # expanded by zsh when it draws the prompt
command_prompt='%n $(git symbolic-ref HEAD) %# '

for hook in zle-line-init zle-keymap-select; do
  for keymap in viins main vicmd; do
    cursor=$'\e[5 q'
    if [ "${keymap}" = "vicmd" ]; then
      cursor=$'\e[2 q'
    fi
    check "prompt with a command is not rebuilt" "${cursor}" "${hook}" "${keymap}" PS1 "${command_prompt}"
    for variable in PS1 PROMPT PS2 PROMPT2 RPS1 RPROMPT RPS2 RPROMPT2; do
      check "vi mode in ${variable} is rebuilt" "${cursor}[zle reset-prompt]" "${hook}" "${keymap}" "${variable}" "${indicator}"
    done
  done
done

harness_summary
exit "$(harness_rc)"
