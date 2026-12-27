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
## called with 'zle' replaced by a function that prints its arguments and the
## hook's local variables, which a rebuilt prompt would see.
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
## the hook runs with nounset to show that it tolerates that. Prompt variables
## from the caller's environment would replace the defaults, so they are removed.
## The final 'done' shows that zsh was not aborted: it can exit 0 even then.
## stderr is a trace of the hook, each line starting with what '%_' expands to.
run_hook() {
  # shellcheck disable=SC2016  # expanded by zsh, not by bash
  env --unset=PS1 --unset=PROMPT --unset=prompt --unset=PS2 --unset=PROMPT2 --unset=PS3 \
    --unset=PROMPT3 --unset=RPS1 --unset=RPROMPT --unset=RPS2 --unset=RPROMPT2 \
    TERM=xterm-256color zsh -f -c '
    zmodload zsh/complist zsh/parameter
    source "$5" || exit 1
    zle() {
      print -r -- "[zle $*]${(k)parameters[(R)(scalar|array|association|integer|float)-local*]}"
    }
    KEYMAP="$2"
    typeset -g "$3"="$4"
    setopt nounset
    PS4="[%_] "
    setopt xtrace
    ## The return value of a hook is not a verdict; its output is.
    "$1" || true
    unsetopt xtrace
    print -r -- "done"
  ' zsh "${1}" "${2}" "${3}" "${4}" "${subject}"
}

## check DESCRIPTION EXPECTED HOOK KEYMAP VARIABLE VALUE
check() {
  local actual expected
  expected="${2}done"
  if ! actual="$(run_hook "${3}" "${4}" "${5}" "${6}" 2>/dev/null)"; then
    fail "${3} ${4}: ${1} (zsh aborted)"
    return 0
  fi
  if [ "${actual}" = "${expected}" ]; then
    pass "${3} ${4}: ${1}"
    return 0
  fi
  fail "${3} ${4}: ${1}"
  printf '%s\n' "      expected: ${expected@Q}" "      actual:   ${actual@Q}" >&2
}

## A continuation prompt shows '%_', such as 'dquote'. Rebuilt inside 'if' or
## after '&&' it would show 'then' or 'cmdand' as well.
## check_context HOOK KEYMAP
check_context() {
  local trace
  trace="$(run_hook "${1}" "${2}" PS2 "${indicator}" 2>&1 >/dev/null)" || true
  if grep --quiet --fixed-strings --line-regexp -- '[] zle reset-prompt' <<< "${trace}"; then
    pass "${1} ${2}: rebuilt prompt keeps its context"
    return 0
  fi
  fail "${1} ${2}: rebuilt prompt keeps its context"
  printf '%s\n' "${trace}" >&2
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
    check_context "${hook}" "${keymap}"
    for variable in PS1 PROMPT PS2 PROMPT2 PS3 PROMPT3 RPS1 RPROMPT RPS2 RPROMPT2; do
      check "${variable} with a command is not rebuilt" "${cursor}" "${hook}" "${keymap}" "${variable}" "${command_prompt}"
      check "vi mode in ${variable} is rebuilt" "${cursor}[zle reset-prompt]"$'\n' "${hook}" "${keymap}" "${variable}" "${indicator}"
    done
  done
done

harness_summary
exit "$(harness_rc)"
