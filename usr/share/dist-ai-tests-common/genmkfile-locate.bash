#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## genmkfile-locate.bash: resolve the genmkfile library (make-helper-one.bsh) a
## genmkfile *_test.sh sources, OR the genmkfile binary it execs, and apply the
## shared checkout capability gate. One copy of the discovery + gate for the whole
## genmkfile-tests suite, so the tests cannot drift into selecting different
## subjects (library vs binary) or different skip results. Also the one '='-path-safe
## way to EXEC that resolved binary with env + argv (genmkfile_invoke), so no test
## hand-rolls an 'env NAME=VALUE "${bin}"' that a '='-bearing path would misparse.
##
## Explicit selection is honored EXACTLY (the "check one, run another" false-green
## class): a SET GENMKFILE_BIN / GENMKFILE_SHARE that names an UNREADABLE helper or
## a non-executable binary FAILS loud -- it never falls back to an unrelated
## checkout, which would test code the caller did not select. Only when NEITHER is
## set does it fall back to the dm checkout, then the installed copy (the latter ->
## SKIP, since it drifts from the tree under review).
##
## Pure sourced-only fragment: functions only, no strict-mode preamble and no
## was_executed guard.
## style-ok: no-strict -- sourced-only fragment

## OUT globals set here and read by the sourcing test.
# shellcheck disable=SC2034

## genmkfile_require_helper
## Sets the global 'genmkfile_helper_file' to the resolved make-helper-one.bsh.
## Exits 77 (SKIP) when no checkout is wired and only the installed copy exists;
## exits 1 (FATAL) when an explicitly selected helper is unreadable or none is
## found. Call it NOT inside a command substitution, so its exit reaches the test.
genmkfile_require_helper() {
   local bin_real from_bin candidate dm_candidate
   ## GENMKFILE_BIN is how CI points at the component checkout (neither the dm path
   ## nor /usr). Derive the share dir from it; honor it exactly.
   if [ -n "${GENMKFILE_BIN:-}" ]; then
      ## Resolve the binary to an absolute, symlink-free path BEFORE deriving the
      ## share dir: a relative or symlinked GENMKFILE_BIN would otherwise resolve
      ## the helper lexically to the wrong checkout (or a cwd-relative path that
      ## breaks once a test changes directory).
      ## '|| bin_real=""' so a symlink-loop / dangling GENMKFILE_BIN (readlink exits 1)
      ## does not abort under errexit with no message: the empty path flows into the
      ## '[ ! -r ]' check below, which prints the FATAL and exits 1 (loud, diagnosed).
      bin_real="$(readlink --canonicalize -- "${GENMKFILE_BIN}")" || bin_real=""
      from_bin="$(dirname -- "$(dirname -- "${bin_real}")")/share/genmkfile/make-helper-one.bsh"
      if [ ! -r "${from_bin}" ]; then
         printf '%s\n' "FATAL: GENMKFILE_BIN set but '${from_bin}' is not readable." >&2
         exit 1
      fi
      genmkfile_helper_file="${from_bin}"
      return 0
   fi
   if [ -n "${GENMKFILE_SHARE:-}" ]; then
      if [ ! -r "${GENMKFILE_SHARE}/make-helper-one.bsh" ]; then
         printf '%s\n' "FATAL: GENMKFILE_SHARE set but '${GENMKFILE_SHARE}/make-helper-one.bsh' is not readable." >&2
         exit 1
      fi
      ## Absolute so a test that changes directory still sources it.
      genmkfile_helper_file="$(readlink --canonicalize -- "${GENMKFILE_SHARE}/make-helper-one.bsh")"
      return 0
   fi
   ## Nothing wired: the dm checkout BEFORE the installed copy (the installed copy
   ## drifts from the tree under review). Only consider the dm candidate when HOME is
   ## set -- an empty HOME would otherwise build a bogus root-level '/derivative-maker'
   ## path that must never be trusted; with no HOME, fall through to the installed skip.
   dm_candidate=""
   [ -n "${HOME:-}" ] && dm_candidate="${HOME}/derivative-maker/packages/kicksecure/genmkfile/usr/share/genmkfile/make-helper-one.bsh"
   for candidate in \
      "${dm_candidate}" \
      "/usr/share/genmkfile/make-helper-one.bsh"; do
      [ -n "${candidate}" ] || continue
      [ -r "${candidate}" ] || continue
      if [ "${candidate}" = "/usr/share/genmkfile/make-helper-one.bsh" ]; then
         printf '%s\n' "SKIP: no genmkfile checkout wired (set GENMKFILE_BIN); not testing the installed copy." >&2
         exit 77  ## style-ok: allow-skip: no wired checkout -> subject not under review, not a regression
      fi
      genmkfile_helper_file="${candidate}"
      return 0
   done
   printf '%s\n' 'FATAL: make-helper-one.bsh not found (set GENMKFILE_BIN or GENMKFILE_SHARE).' >&2
   exit 1
}

## genmkfile_require_bin
## Sets the global 'genmkfile_bin_path' to the resolved genmkfile binary, for the
## suites that EXEC the genmkfile binary end-to-end rather than sourcing the
## library. Same exact-honor / skip / FATAL contract as genmkfile_require_helper.
## Call it NOT inside a command substitution, so its exit reaches the test.
genmkfile_require_bin() {
   local candidate dm_candidate share_real
   ## GENMKFILE_BIN is how CI points at the component checkout's binary; honor it
   ## exactly -- a set-but-non-executable path is an env bug, not a reason to test
   ## an unrelated checkout.
   if [ -n "${GENMKFILE_BIN:-}" ]; then
      if [ ! -x "${GENMKFILE_BIN}" ]; then
         printf '%s\n' "FATAL: GENMKFILE_BIN set but '${GENMKFILE_BIN}' is not executable." >&2
         exit 1
      fi
      ## Absolute, symlink-free so a test that changes directory before exec still
      ## finds it (install_modes_test.sh cds into a temp tree, then execs this).
      genmkfile_bin_path="$(readlink --canonicalize -- "${GENMKFILE_BIN}")"
      return 0
   fi
   ## An explicit GENMKFILE_SHARE selects a checkout for binary tests too: derive
   ## the binary from the SAME checkout (symmetric to how require_helper derives
   ## the share dir from GENMKFILE_BIN), so a SHARE-only selection cannot silently
   ## fall through to the dm checkout and test a DIFFERENT subject.
   if [ -n "${GENMKFILE_SHARE:-}" ]; then
      ## '|| share_real=""' so a symlink-loop / dangling GENMKFILE_SHARE (readlink exits 1)
      ## does not abort under errexit with no message: the empty path flows into the
      ## '[ ! -x ]' check below, which prints the FATAL and exits 1 (loud, diagnosed).
      share_real="$(readlink --canonicalize -- "${GENMKFILE_SHARE}")" || share_real=""
      candidate="$(dirname -- "$(dirname -- "${share_real}")")/bin/genmkfile"
      if [ ! -x "${candidate}" ]; then
         printf '%s\n' "FATAL: GENMKFILE_SHARE set but '${candidate}' is not executable." >&2
         exit 1
      fi
      genmkfile_bin_path="${candidate}"
      return 0
   fi
   ## Nothing wired: the dm checkout BEFORE the installed copy (the installed copy
   ## drifts from the tree under review). Only consider the dm candidate when HOME is
   ## set -- an empty HOME would otherwise build a bogus root-level '/derivative-maker'
   ## path that must never be trusted; with no HOME, fall through to the installed skip.
   dm_candidate=""
   [ -n "${HOME:-}" ] && dm_candidate="${HOME}/derivative-maker/packages/kicksecure/genmkfile/usr/bin/genmkfile"
   for candidate in \
      "${dm_candidate}" \
      "/usr/bin/genmkfile"; do
      [ -n "${candidate}" ] || continue
      [ -x "${candidate}" ] || continue
      if [ "${candidate}" = "/usr/bin/genmkfile" ]; then
         printf '%s\n' "SKIP: no genmkfile checkout wired (set GENMKFILE_BIN); not testing the installed copy." >&2
         exit 77  ## style-ok: allow-skip: no wired checkout -> subject not under review, not a regression
      fi
      genmkfile_bin_path="${candidate}"
      return 0
   done
   printf '%s\n' 'FATAL: genmkfile binary not found (set GENMKFILE_BIN).' >&2
   exit 1
}

## ASCII shell-identifier test, robust in ANY caller locale/shopt state (genmkfile_invoke
## exists to stop a non-ASCII NAME that env accepts but /bin/sh (dash) silently DROPS before
## exec). Three traps this avoids, each an ACCEPTANCE fail-open:
##   - RANGE brackets ([A-Za-z], [0-9]) consult glibc COLLATION, so a full-collation UTF-8
##     locale folds non-ASCII code points (U+017F, U+212A, ...) INTO the range -> enumerated
##     SETS instead (no collation expansion, byte-deterministic in every locale).
##   - A 'local LC_ALL=C' to force C collation fails OPEN if the caller made LC_ALL readonly
##     under a UTF-8 locale -> use NO LC_ALL mutation at all (the sets need none).
##   - 'nocasematch' + a UTF-8 locale case-FOLDS a non-ASCII char (U+212A -> 'k') into the
##     set -> disable nocasematch for the test and restore the caller's setting.
## First char a letter or '_' (no leading digit); the body also allows digits.
_gmf_is_shell_ident() {
   local _gmf_alpha='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_'
   local _gmf_alnum="${_gmf_alpha}0123456789"
   ## Save/restore as a BOOLEAN, not a command string: an unquoted-string restore
   ## ('${cmd}' relying on word-splitting into 'shopt -s nocasematch') breaks under a
   ## non-space IFS -- the string runs as one word ('command not found') and the
   ## caller's nocasematch is left disabled. A quoted expansion fails the same way.
   local _gmf_had_nocase='false'
   shopt -q nocasematch && _gmf_had_nocase='true'
   shopt -u nocasematch
   local _gmf_rc=0
   [[ "$1" == ["${_gmf_alpha}"]* && "$1" != *[^"${_gmf_alnum}"]* ]] || _gmf_rc=1
   [ "${_gmf_had_nocase}" = 'true' ] && shopt -s nocasematch
   return "${_gmf_rc}"
}

## genmkfile_invoke [NAME=VALUE ...] -- ARG [ARG ...]
## Run the resolved genmkfile binary (global 'genmkfile_bin_path', set by
## genmkfile_require_bin) with the leading NAME=VALUE pairs added to its
## environment and the ARGs after '--' as its argv -- '='-path-safe.
##
## WHY the 'sh -c exec' trampoline, NOT 'env NAME=VALUE "${genmkfile_bin_path}"':
## GNU env treats ANY operand containing '=' as an assignment and does NOT validate
## the name, so even an absolute '='-bearing binary path (e.g. '/a/b=c/genmkfile' ->
## name '/a/b', value 'c/genmkfile') is swallowed as an assignment; env then runs the
## NEXT operand (e.g. 'install') as the command -- coreutils 'install', silently the
## wrong program, and a green test proves nothing. Passing the binary as an ARGUMENT
## to 'sh -c exec' (never env's command word) means env never inspects it; 'exec'
## then becomes the binary in place, so argv, exit status, signals and readonly vars
## (BASHOPTS) all pass through. One mechanism covers every caller: static env,
## dynamic "$@" env, and readonly-var env.
##
## '--' is mandatory: it separates the (possibly empty, possibly "$@"-expanded)
## assignment list from the genmkfile argv, so neither side has to be non-empty and a
## target that happened to contain '=' could never be mistaken for an assignment.
genmkfile_invoke() {
   local -a _gmf_env=()
   local _gmf_name
   while [ "$#" -gt 0 ] && [ "$1" != '--' ]; do
      ## Every pre-'--' token MUST be a NAME=VALUE with a VALID shell identifier name:
      ## a bare word becomes env's command, a '-'-leading token an env OPTION, and a
      ## bad-identifier name (e.g. the hyphen typo 'make-use-cowbuilder=true') is
      ## accepted by env but SILENTLY DROPPED by /bin/sh (dash) before exec -- each
      ## silently bypasses or de-fangs the call, the wrong-program/wrong-env class this
      ## exists to stop. The value after the first '=' stays unconstrained (may contain
      ## '=', spaces, newlines). Reject loud instead of running the wrong thing.
      _gmf_name="${1%%=*}"
      if [[ "$1" != *=* ]] || ! _gmf_is_shell_ident "${_gmf_name}"; then
         printf '%s\n' "FATAL: genmkfile_invoke: '$1' is not a NAME=VALUE assignment (genmkfile args go after --)." >&2
         exit 1
      fi
      _gmf_env+=( "$1" )
      shift
   done
   if [ "${1:-}" != '--' ]; then
      printf '%s\n' 'FATAL: genmkfile_invoke: missing -- separator before genmkfile args.' >&2
      exit 1
   fi
   shift
   ## Absolute /bin/sh: a caller-set PATH (e.g. cowbuilder_argv's stub dir) must not
   ## pick which 'sh' the trampoline runs, nor be able to make env fail to find it --
   ## the pre-'env' native-prefix form ran the binary by absolute path, PATH-independent.
   env "${_gmf_env[@]}" /bin/sh -c 'exec "$@"' _ "${genmkfile_bin_path}" "$@"
}

## Scan a directory of sibling *_test.sh suites for the ONE forbidden shape: an 'env ...'
## line that references the genmkfile binary variable (braced or unbraced) -- the launcher
## form GNU env MISPARSES (see genmkfile_invoke above). The safe path is genmkfile_invoke;
## reintroducing this trap must fail a gate, not pass green-but-wrong. Sourceable so a
## suite can call it over its real siblings AND a canary can unit-test it on a crafted dir.
##
## Args: $1 = directory to scan; $2 = canonical path of the CALLING suite to exclude (it
##       legitimately holds the pattern text and/or a deliberate naive canary form).
## Output: 'file:lineno:content' for every offending NON-comment line, to stdout.
## Return: 2 if the scan dir or ANY sibling could not be read (caller MUST treat as FATAL,
##         never a silent pass); 0 otherwise.
## Defeats the fail-open class a crafted sibling could exploit while STILL running in bash:
##   - 'tr -d' strips NUL bytes first: bash discards a NUL past its first ~80 bytes and runs
##     the line anyway, so a NUL inside a token ('e<NUL>nv', 'genmkfile_<NUL>bin_path') would
##     split the match yet still exec. Stripping makes the scan see what bash executes; it
##     also removes the byte GNU grep uses to declare a file binary and suppress stdout.
##   - 'grep -a' keeps any OTHER non-text byte (e.g. 0xE9) from tripping binary mode.
##   - 'LC_ALL=C grep' runs the match byte-wise, not in the caller's locale: a UTF-8
##     locale would otherwise break '.*' / the char classes on an invalid multibyte byte
##     (miss a forbidden line) and misclassify Unicode whitespace as [[:blank:]].
##   - readability is checked with '[ -r ]' (a dangling symlink / unreadable sibling -> rc=2),
##     and the file is fed via REDIRECT (no '-'-leading filename reaching grep as an option).
genmkfile_scan_forbidden_env_shape() {
   local _scan_dir="$1" _self_real="$2"
   local _f _canon _raw _line _rc=0
   ## A missing / unreadable / non-searchable scan dir is a read error, not "nothing found".
   if [ ! -d "${_scan_dir}" ] || [ ! -r "${_scan_dir}" ] || [ ! -x "${_scan_dir}" ]; then
      printf '%s\n' "genmkfile_scan_forbidden_env_shape: scan dir not a readable directory: '${_scan_dir}'" >&2
      return 2
   fi
   for _f in "${_scan_dir}"/*_test.sh; do
      ## Skip ONLY the nullglob literal (no *_test.sh present): neither a file nor a symlink.
      [ -e "${_f}" ] || [ -L "${_f}" ] || continue
      ## Exclude the CALLING suite. readlink of a symlink loop / dangling-deep link echoes ''
      ## and exits 1; '|| _canon=""' keeps that non-zero exit from aborting the function under
      ## 'set -o errexit' (a bare call outside a conditional) -- the empty _canon then falls
      ## through to the '[ ! -f ]' read-error branch (rc 2, diagnostic), never a silent skip.
      ## The '[ -n ]' guard also stops an empty _self_real from making '[ "" = "" ]' skip it.
      _canon="$(readlink --canonicalize -- "${_f}")" || _canon=""
      [ -n "${_canon}" ] && [ "${_canon}" = "${_self_real}" ] && continue
      ## A sibling that is not a READABLE REGULAR file is a FATAL read error, never a silent
      ## skip (that would fail OPEN). '[ -f ]' (follows symlinks) excludes a DIRECTORY named
      ## like a sibling (a glob matches it, '[ -r ]' alone passes, then the read below fails
      ## 'Is a directory'), a dangling symlink, and a symlink loop; '[ -r ]' excludes an
      ## unreadable regular file.
      if [ ! -f "${_f}" ] || [ ! -r "${_f}" ]; then
         printf '%s\n' "genmkfile_scan_forbidden_env_shape: cannot read sibling '${_f}'" >&2
         _rc=2
         continue
      fi
      ## Strip NULs in a SEPARATE step so a read failure (e.g. an I/O error the check above
      ## cannot foresee) propagates as a read error (rc 2) instead of being masked by the
      ## '|| true' on the grep -- '|| true' would leave empty output read as a CLEAN scan.
      ## (bash runs a NUL-split token; stripping makes the scan see what bash executes.)
      _denul=""
      if ! _denul="$(tr -d '\000' < "${_f}")"; then
         printf '%s\n' "genmkfile_scan_forbidden_env_shape: read failed for sibling '${_f}'" >&2
         _rc=2
         continue
      fi
      ## grep on the de-NUL'd STRING: 0=match, 1=no match. Capture the status EXPLICITLY (not
      ## '|| true') and fail CLOSED on >=2 so the "any scan error -> rc 2" contract is uniform,
      ## not resting on "grep cannot fail on a herestring with a constant regex" (true today).
      _raw=""
      _grc=0
      ## LC_ALL=C: run byte-wise, not in the caller's locale. Under a UTF-8 locale an
      ## invalid multibyte byte breaks '.*' / the char classes, so a forbidden line
      ## carrying a non-UTF-8 byte is MISSED (fail-open). C makes every byte a 1-byte
      ## char, so the scan sees exactly what bash executes.
      _raw="$(LC_ALL=C grep -anE '(^|[^[:alnum:]_])env[[:space:]].*\$\{?genmkfile_bin(_path)?([^[:alnum:]_]|$)' <<< "${_denul}")" || _grc=$?
      if [ "${_grc}" -ge 2 ]; then
         printf '%s\n' "genmkfile_scan_forbidden_env_shape: scan failed for sibling '${_f}' (grep exit ${_grc})" >&2
         _rc=2
         continue
      fi
      [ -n "${_raw}" ] || continue
      ## Drop '#'-comment lines on the 'lineno:content' form BEFORE prefixing the filename, so
      ## a ':' in the path cannot break the comment anchor. [[:blank:]] (space/tab) NOT
      ## [[:space:]]: bash treats only blanks as comment-leading, so a '\f#'/'\v#'/'\r#' line
      ## is RUNNABLE and must not be filtered as a comment. LC_ALL=C + -a: byte-wise so
      ## [[:blank:]] is EXACTLY space/tab (a Unicode-whitespace-led runnable line must not
      ## be classed as a comment) and a non-UTF-8 byte in a matched line cannot trip grep's
      ## binary-mode and suppress it (both fail-open). Reads a string (no file I/O); 1 = all
      ## lines filtered, which is fine.
      while IFS= read -r _line; do
         [ -n "${_line}" ] && printf '%s\n' "${_f}:${_line}"
      done < <(LC_ALL=C grep -avE '^[0-9]+:[[:blank:]]*#' <<< "${_raw}" || true)
   done
   return "${_rc}"
}
