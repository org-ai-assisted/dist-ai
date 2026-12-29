## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Shell-structure rules, each a Rule object. detect() answers a command-position
/ quote / heredoc question from the shfmt AST; the three mechanically-fixable
rules (R-161, R-172, R-200) also carry fix(), sharing the very constants their
detect() uses -- so the detector and the rewriter cannot drift."""

import ast
import bisect
import re
from typing import Any

from dist_ai import bash_ast
from dist_ai import model
from dist_ai.model import Edit, Rule
from dist_ai.rules import _helpers as h


def _fail(ctx, rule, message, node):
    return model.fail(rule, message, ctx.path, node)


def _note(ctx, rule, message, line):
    return model.note(rule, message, ctx.path, line)


def _long_name(text):
    """The long-option NAME of a '--foo' / '--foo=bar' token (no leading '--',
    no '=value'), or None when TEXT is not a '--' long option (a short flag, an
    operand, or the bare '--' end-of-options marker). Feed the result to
    bash_ast.resolve_long so a rule matches an abbreviated long option
    ('--kill-af' for '--kill-after') exactly as getopt_long does."""
    if not text.startswith("--") or text == "--":
        return None
    return text[2:].split("=", 1)[0]


## --- command-position rules -----------------------------------------------


class CommandV(Rule):
    """R-090: 'command -v' (prefer helper-scripts 'has' / 'type -P')."""

    id = "R-090"
    waiver_tag = "no-has"
    _exempt = (".github/actions/install-deps/install-helper-scripts.sh",)

    def applies(self, ctx):
        return (super().applies(ctx)
                and not ctx.is_posix_sh
                and ctx.path not in self._exempt)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if bash_ast.command_name(call) != "command":
                continue
            ## Any short-option run carrying 'v' is the 'command -v' describe
            ## mode: '-v', '-pv', '-p -v'. word_string (quote-aware): 'command
            ## "-v" foo' counts too. Stop at the first non-option (the name).
            for word in bash_ast.args(call)[1:]:
                opt = bash_ast.word_string(word)
                if opt is None or not opt.startswith("-"):
                    break
                if opt == "--":
                    break  ## end of options; 'command -- -v' RUNS '-v', not -v mode
                if not opt.startswith("--") and "v" in opt[1:]:
                    yield _fail(ctx, "R-090", "R-090 command -v", call)
                    break


class ChrootDetection(Rule):
    """R-094: 'ischroot' or 'systemd-detect-virt --chroot' (use helper-scripts
    'in-chroot-check')."""

    id = "R-094"
    waiver_tag = "allow-chroot-detection"

    _CHROOT_OPTION = re.compile(r'--chroot|-[A-Za-qs-z]*r[A-Za-z]*')

    def detect(self, ctx):
        for raw_call in bash_ast.call_exprs(ctx.tree):
            ## Without the options of a wrapper such as 'sudo -r role'.
            call = h.effective_call(raw_call, ctx.source)
            if call is None:
                continue
            command = h.effective_command(raw_call, ctx.source)
            if (command == "ischroot"
                    or (command == "systemd-detect-virt"
                        and any(self._CHROOT_OPTION.fullmatch(
                                    bash_ast.word_string(word) or "")
                                for word in bash_ast.args(call)[1:]))):
                yield _fail(ctx, "R-094",
                            "R-094 chroot detection not by 'in-chroot-check'",
                            raw_call)


class DebhelperPipefail(Rule):
    """R-095: 'pipefail' active at '#DEBHELPER#'. The config-package-dev snippet
    'dpkg-divert --list | grep -xFq' then randomly reports an existing diversion
    as missing. Matches only the whole-line directives that R-010 requires."""

    id = "R-095"

    def detect(self, ctx):
        pipefail = False
        for number, line in enumerate(ctx.source.split("\n"), 1):
            text = line.strip()
            if text in ("set -o pipefail", "set +o pipefail"):
                pipefail = text == "set -o pipefail"
            elif text == "#DEBHELPER#" and pipefail:
                yield model.fail(
                    "R-095", "R-095 'set +o pipefail' missing before #DEBHELPER#",
                    ctx.path, number)


class Exec(Rule):
    """R-103: process-replacement 'exec <command>'. An fd-redirection exec
    ('exec 9>lock') has no command argument, so it is not matched."""

    id = "R-103"
    waiver_tag = "allow-exec"

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if bash_ast.command_name(call) != "exec":
                continue
            call_args = bash_ast.args(call)
            if len(call_args) < 2:
                continue
            first = bash_ast.word_lit(call_args[1])
            if first is not None and first.startswith("["):
                ## Usage TEXT describing an 'exec' subcommand ('exec [--workdir
                ## DIR] -- CMD'); no real script execs the '[' builtin.
                continue
            yield _fail(ctx, "R-103", "R-103 process-replacement exec", call)


class Rm(Rule):
    """R-120: 'rm' (use safe-rm). 'git rm'/'shred' differ; 'sudo rm' is caught."""

    id = "R-120"
    waiver_tag = "no-safe-rm"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if h.effective_command(call, ctx.source) == "rm":
                yield _fail(ctx, "R-120", "R-120 rm not safe-rm", call)


class HelperScriptsPathBin(Rule):
    """R-221: call a helper-scripts /usr/bin (or /usr/sbin) tool by BARE NAME, not
    through a '${HELPER_SCRIPTS_PATH...}/usr/bin/<tool>' command word. An absolute
    command word bypasses PATH, so a hardened /usr/local/bin drop-in can never
    shadow it; a bare name resolves via PATH (the build set-sites + run-via-helper-
    scripts prepend the in-tree bin through helper-scripts-env.bsh, production uses
    the installed copy, and /usr/local/bin wins in both). Keep
    '${HELPER_SCRIPTS_PATH:-}' ONLY for SOURCING /usr/libexec helpers -- libexec is
    off PATH by design, so a /usr/libexec command word is not flagged.
    SCOPE (honest partial check, not a path parser): only a HELPER_SCRIPTS_PATH-
    prefixed COMMAND-WORD whose literal segments contain '/usr/bin/' or '/usr/sbin/'
    is caught -- the common, realistic anti-pattern. Deliberately OUT of scope, to
    avoid reinventing a path parser that reconstructs runtime expansion:
    - an exec-wrapper command word (sudo/env/command/doas '${HELPER_SCRIPTS_PATH}
      /usr/bin/<tool>') -- the command word is the wrapper, the path an argument;
    - an assignment-then-invoke (a var holding the path, e.g. the run-via-helper-
      scripts wrapper reference) and a plain hardcoded '/usr/bin/<tool>' (the latter
      has legitimate test-subject and safe-rm uses a name-blind match cannot tell);
    - a variable embedded mid-path ('/usr/${sub}bin/') or a ':+' alternate: literal
      letters are concatenated across expansions, so these can false-match either
      way. Rare and absent from our tree (a full HSP-file sweep found none); the
      realistic literal '/usr/bin/<tool>' form is exact.
    Keep '${HELPER_SCRIPTS_PATH:-}' ONLY for SOURCING /usr/libexec helpers (above)."""

    id = "R-221"
    waiver_tag = "allow-helper-abspath"

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            word = bash_ast.command_word(call)
            if word is None:
                continue
            if "HELPER_SCRIPTS_PATH" not in bash_ast.word_param_names(word):
                continue
            letters = bash_ast.word_literal_letters(word)
            if "/usr/bin/" in letters or "/usr/sbin/" in letters:
                yield _fail(
                    ctx, "R-221",
                    "R-221 call helper-scripts bin tool by bare name, not "
                    "${HELPER_SCRIPTS_PATH}/usr/bin/<tool>", call)


class Echo(Rule):
    """R-034: 'echo' as a command (use printf)."""

    id = "R-034"
    waiver_tag = "allow-echo"

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if h.effective_command(call, ctx.source) == "echo":
                yield _fail(ctx, "R-034", "R-034 echo not printf", call)


class PrintfVUnchecked(Rule):
    """R-063: a 'printf -v <name>' whose target NAME is dynamic must be guarded
    by 'check_variable_name' on that name earlier in the enclosing function -- an
    unchecked name of the form 'x[$(cmd)]' RUNS cmd. A literal target is spared.
    The guard must be same-scope, textually before, and cover every parameter of
    the target name (bash evaluates the whole subscript)."""

    id = "R-063"
    waiver_tag = "allow-unchecked-printf-v"

    def detect(self, ctx):
        tree = ctx.tree
        guards = h.check_variable_name_sites(tree)
        boundaries = h.boundary_spans(tree)
        for call in bash_ast.call_exprs(tree):
            if bash_ast.command_basename(call) != "printf":
                continue
            name_word = h.printf_v_target(call)
            if name_word is None:
                continue
            if bash_ast.word_string(name_word) is not None:
                ## Statically-known name: no injectable subscript.
                continue
            target_params = bash_ast.word_param_names(name_word)
            offset = call["Pos"]["Offset"]
            ## A guard counts only when its ENFORCING container reaches THIS printf:
            ## guard_span contains the printf, the guard is textually before it, AND no
            ## execution-region boundary (a later function body, or a subshell/subst)
            ## separates them -- byte-span containment equals reachability only WITHIN one
            ## region (a top-level guard cannot gate a printf inside a later function; a
            ## guard cannot reach across a subshell). Decoys never satisfy all three.
            covered = set()
            for guard_offset, guard_span, guard_params in guards:
                if guard_span[0] <= offset < guard_span[1] and guard_offset < offset \
                        and h.no_boundary_between(guard_offset, offset, boundaries):
                    covered |= guard_params
            ## A command substitution / arithmetic in the target name is never
            ## made safe by a guard (it runs when bash evaluates the subscript),
            ## so a name mixing a checked param with a '$(...)' must still flag.
            if not h.word_has_command_expansion(name_word) \
                    and target_params and target_params <= covered:
                continue
            yield _fail(
                ctx, "R-063",
                "R-063 printf -v dynamic name unguarded by check_variable_name "
                "(an unchecked name runs the command in name[$(...)])", call)


class NullCommand(Rule):
    """R-130: ':' used as a command -- a bare filler ':' statement, or the
    ': > file' truncation idiom. Spares ': "${var:=default}"' and 'while :'."""

    id = "R-130"

    def detect(self, ctx):
        for stmt, context in h.statements(ctx.tree):
            cmd = stmt.get("Cmd")
            if not isinstance(cmd, dict) or cmd.get("Type") != "CallExpr":
                continue
            if bash_ast.command_name(cmd) != ":":
                continue
            has_redirect = bool(stmt.get("Redirs"))
            only_colon = len(bash_ast.args(cmd)) == 1
            if not only_colon:
                continue
            if has_redirect:
                yield _fail(ctx, "R-130", "R-130 ':' used as a command", cmd)
            elif context == h.CONTEXT_STMT and h.line_is_bare_colon(
                    ctx.source, cmd):
                yield _fail(ctx, "R-130", "R-130 ':' used as a command", cmd)


## --- grep (detect both halves; fix the short-cluster half) -----------------

## grep options that take a SEPARATE value; a value-taker's value must not be
## read as a flag ('grep -e -q' -- the '-q' is '-e's pattern).
GREP_VALUE_SHORT = frozenset("efmABCdD")
GREP_VALUE_LONG = frozenset({
    "regexp", "file", "max-count", "after-context", "before-context",
    "context", "color", "colour", "binary-files", "devices", "directories",
    "label", "group-separator", "exclude", "exclude-dir", "exclude-from",
    "include"})

## The long spelling of each NO-ARG short grep option, for the R-161 fix. A
## cluster containing any letter outside this map is left as-is.
GREP_LONG = {
    "i": "--ignore-case", "q": "--quiet", "v": "--invert-match",
    "n": "--line-number", "c": "--count", "l": "--files-with-matches",
    "L": "--files-without-match", "w": "--word-regexp", "x": "--line-regexp",
    "E": "--extended-regexp", "F": "--fixed-strings", "G": "--basic-regexp",
    "P": "--perl-regexp", "o": "--only-matching", "s": "--no-messages",
    "h": "--no-filename", "H": "--with-filename", "r": "--recursive",
    "R": "--dereference-recursive", "a": "--text", "z": "--null-data",
    "Z": "--null", "b": "--byte-offset",
}
## The quiet synonyms, matched by getopt_long prefix ('--q' -> '--quiet') so an
## abbreviated quiet flag is still recognized.
GREP_QUIET = frozenset({"quiet", "silent"})


def _grep_quiet(call, source):
    """(is_quiet, is_short_quiet) for a grep CALL. Shared scanner skips a
    value-taker's value."""
    is_quiet = False
    is_short = False
    for kind, word, text in bash_ast.command_tokens(
            call, source, GREP_VALUE_SHORT, GREP_VALUE_LONG):
        if kind != "opt":
            continue
        name = _long_name(text)
        if name is not None:
            if bash_ast.resolve_long(name, GREP_QUIET) is not None:
                is_quiet = True
        elif text.startswith("-") and not text.startswith("--"):
            ## Scan the LITERAL flag letters (word_literal_letters), never raw
            ## source -- else a 'q' inside an expansion NAME ('-"$opts"') reads
            ## as the short -q flag. See _mkdir_parents_flag for the idiom.
            cluster = bash_ast.word_literal_letters(word)[1:]
            flags = cluster
            for position, letter in enumerate(cluster):
                if letter in GREP_VALUE_SHORT:
                    flags = cluster[:position]
                    break
            if "q" in flags:
                is_quiet = True
                is_short = True
    return is_quiet, is_short


def _grep_option_words(call):
    """The leading option Words of a grep CALL (Args[1:] up to the first operand
    or '--'). Declines (stops) at a quoted/expanded word it cannot classify."""
    options: list[tuple[Any, str]] = []
    for word in bash_ast.args(call)[1:]:
        lit = bash_ast.word_lit(word)
        if lit is None:
            return options
        if lit == "--":
            break
        if not lit.startswith("-") or lit == "-":
            break
        options.append((word, lit))
    return options


def _grep_has_arg_taker(options):
    """True if any grep option expects a separate value -- then a following
    '-q'-shaped token is ambiguous and the whole grep is left for the gate."""
    for _word, lit in options:
        name = _long_name(lit)
        if name is not None:
            if "=" not in lit \
                    and bash_ast.resolve_long(name, GREP_VALUE_LONG) is not None:
                return True
        elif lit.startswith("-"):
            if set(lit[1:]) & GREP_VALUE_SHORT:
                return True
    return False


class GrepQuiet(Rule):
    """R-161: (1) a quiet grep CONSUMING a pipe (pipefail/SIGPIPE bug -- NOT
    fixable, relocating a redirect is multi-token) and (2) a grep with a SHORT
    quiet cluster (fixable: expand to long options). A grep reported by (1) is
    not re-reported by (2)."""

    id = "R-161"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        tree = ctx.tree
        pipe_reported = set()
        for pipe in bash_ast.pipe_binary_cmds(tree):
            right = pipe.get("Y")
            raw_cmd = right.get("Cmd") if isinstance(right, dict) else None
            if not isinstance(raw_cmd, dict) or raw_cmd.get("Type") != "CallExpr":
                continue
            ## Rebase past a leading exec wrapper so 'x | sudo grep -q' is read as
            ## a quiet grep pipe consumer (else the wrapper basename bypasses it).
            ## Dedup is keyed on the ORIGINAL node, which is what call_exprs yields.
            cmd = h.effective_call(raw_cmd, ctx.source)
            if cmd is None or bash_ast.command_basename(cmd) != "grep":
                continue
            is_quiet, _ = _grep_quiet(cmd, ctx.source)
            if is_quiet:
                pipe_reported.add(id(raw_cmd))
                yield _fail(ctx, "R-161", "R-161 quiet grep consuming a pipe",
                            cmd)
        for raw_call in bash_ast.call_exprs(tree):
            if id(raw_call) in pipe_reported:
                continue
            call = h.effective_call(raw_call, ctx.source)
            if call is None or bash_ast.command_basename(call) != "grep":
                continue
            _, is_short = _grep_quiet(call, ctx.source)
            if is_short:
                yield _fail(ctx, "R-161",
                            "R-161 grep short quiet flag (use --quiet)", call)

    def fix(self, ctx):
        for raw_call in h.editable_calls(ctx.tree):
            call = h.effective_call(raw_call, ctx.source)
            if call is None or bash_ast.command_basename(call) != "grep":
                continue
            options = _grep_option_words(call)
            if _grep_has_arg_taker(options):
                continue
            for word, lit in options:
                cluster = lit[1:]
                if "q" not in cluster:
                    continue
                if not all(char in GREP_LONG for char in cluster):
                    continue
                start, end = bash_ast.word_span(word)
                yield Edit(start, end,
                           " ".join(GREP_LONG[char] for char in cluster),
                           "R-161")


## --- mkdir temp-dir mode (detect; fix the short-'-m' half) ------------------

## Temp-dir parameter names whose mkdir operand makes R-172 apply.
TMP_PARAMS = {"TMPDIR", "TEMPDIR", "TEMP", "TMP"}

## coreutils 'mkdir' long options -- the KNOWN set resolve_long disambiguates a
## prefix against, so '--mod' resolves to '--mode' and '--p' to '--parents' as
## getopt_long does.
MKDIR_LONG = frozenset({
    "mode", "parents", "verbose", "context", "help", "version"})

## A jammed short '-m' mode, possibly BUNDLED behind other short flags
## ('-pm700' = -p -m 700). GNU mkdir gives the FIRST 'm' in the cluster the rest as
## its argument, so the prefix EXCLUDES a lowercase 'm': else a greedy match on
## '-mpm700' picks the LAST m and rewrites an INVALID mode ('-m pm700', mkdir fails)
## into a VALID one ('-mp --mode=700', mkdir succeeds), silencing R-172.
## group(1) = the preceding flags, group(2) = the octal mode.
MKDIR_M_JAMMED = re.compile(r'^-([a-ln-zA-Z]*)m([0-7]{3,4})$')

## The atomic 'mkdir --parents ... --mode=' form trips shellcheck SC2174 by
## design; insert the disable so the preferred atomic form stays
## shellcheck-clean -- for R-172's mandated temp-dir mkdir AND any other mkdir
## that chooses the atomic spelling (e.g. '/run/user/0' for a lock dir).
SC2174_DISABLE = re.compile(
    r'#[ \t]*shellcheck[ \t]+disable=[A-Z0-9, ]*SC2174(?![0-9])')
SC2174_DIRECTIVE = "# shellcheck disable=SC2174"


class MkdirTmpMode(Rule):
    """R-172: a temp-dir mkdir must set the mode ATOMICALLY via long '--mode'. A
    short '-m' fails (fix upgrades it); no mode at all fails as a TOCTOU hole
    (not fixable -- a mode value cannot be guessed)."""

    id = "R-172"
    waiver_tag = "allow-mkdir-no-mode"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        ## A temp mkdir whose mode is supplied by an immediately-following same-dir
        ## chmod is R-173's domain: that rule carries a concrete 'install -d -m'
        ## fix, so defer the weaker "cannot guess the mode" finding to it rather
        ## than double-report. Keyed on the raw mkdir CallExpr offset, the same node
        ## R-173 pairs on. Defer ONLY when R-173 will actually report: if R-173 is
        ## waived ('## style-ok: allow-mkdir-then-chmod' or '## style-ok: R-173'),
        ## suppressing R-172 too would silently drop the TOCTOU finding -- strictly
        ## worse than before R-173 existed. MkdirThenChmod.applies() is the single
        ## source of truth for that suppression.
        deferred = (
            {record["mkdir_offset"] for record in _mkdir_then_chmod_pairs(ctx)}
            if MkdirThenChmod().applies(ctx) else set())
        for raw_call in bash_ast.call_exprs(ctx.tree):
            ## Rebase past a leading exec wrapper so 'sudo mkdir ...' is read as
            ## 'mkdir ...' (else the wrapper basename bypasses R-172).
            call = h.effective_call(raw_call, ctx.source)
            if call is None or bash_ast.command_basename(call) != "mkdir":
                continue
            is_temp = any(bash_ast.word_param_names(word) & TMP_PARAMS
                          for word in bash_ast.args(call)[1:])
            if not is_temp:
                continue
            has_long = False
            has_short_m = False
            for kind, word, text in bash_ast.command_tokens(
                    call, ctx.source, frozenset("m"), frozenset({"mode"})):
                if kind != "opt":
                    continue
                name = _long_name(text)
                if name is not None:
                    if bash_ast.resolve_long(name, MKDIR_LONG) == "mode":
                        has_long = True
                elif text.startswith("-") and not text.startswith("--") \
                        and "m" in bash_ast.word_literal_letters(word)[1:]:
                    has_short_m = True
            if has_long:
                continue
            if has_short_m:
                yield _fail(ctx, "R-172",
                            "R-172 mkdir temp dir: use --mode not -m", call)
            elif (raw_call.get("Pos") or {}).get("Offset") not in deferred:
                yield _fail(
                    ctx, "R-172",
                    "R-172 mkdir temp dir missing --mode (TOCTOU; set perms "
                    "atomically, not via a later chmod)", call)

    def fix(self, ctx):
        text = ctx.source
        data = text.encode("utf-8")
        disabled_lines: set[int] = set()
        for raw_call in h.editable_calls(ctx.tree):
            call = h.effective_call(raw_call, text)
            if call is None or bash_ast.command_basename(call) != "mkdir":
                continue
            call_args = bash_ast.args(call)
            ## The short '-m' -> long '--mode' upgrade is R-172's TOCTOU fix,
            ## scoped to the temp-dir mkdir the rule governs. The SC2174-disable
            ## insertion below is NOT so scoped: the atomic '--parents --mode='
            ## form trips SC2174 on ANY mkdir, so pair the disable with it
            ## wherever it appears -- the preferred atomic spelling must never be
            ## blocked, and no one should hand-type the directive.
            is_temp = any(bash_ast.word_param_names(word) & TMP_PARAMS
                          for word in call_args[1:])
            has_parents = False
            has_mode = False
            tokens = list(bash_ast.command_tokens(
                call, text, frozenset("m"), frozenset({"mode"})))
            for index, (kind, word, lit) in enumerate(tokens):
                if kind != "opt":
                    continue
                name = _long_name(lit)
                if name is not None:
                    resolved = bash_ast.resolve_long(name, MKDIR_LONG)
                    if resolved == "mode":
                        has_mode = True
                    elif resolved == "parents" and "=" not in lit:
                        ## '--parents' takes NO argument; GNU rejects
                        ## '--parents=x', so an attached '=value' is not a valid
                        ## parents flag.
                        has_parents = True
                    continue
                if not lit.startswith("--"):
                    cluster = lit[1:]
                    if "p" in cluster:
                        has_parents = True
                    if not is_temp:
                        ## Only the atomic long form is auto-disabled off-temp;
                        ## a short '-m' is upgraded only for the temp-dir rule.
                        continue
                    jammed = MKDIR_M_JAMMED.match(lit)
                    if jammed:
                        prefix, mode = jammed.group(1), jammed.group(2)
                        start, end = bash_ast.word_span(word)
                        ## keep any flags bundled before the '-m' (e.g. '-pm700'
                        ## -> '-p --mode=700'); a bare '-m700' -> '--mode=700'.
                        replacement = ("-" + prefix + " " if prefix else "") \
                            + "--mode=" + mode
                        yield Edit(start, end, replacement, "R-172")
                        has_mode = True
                    elif lit == "-m" and index + 1 < len(tokens) \
                            and tokens[index + 1][0] == "value":
                        mode_word = tokens[index + 1][1]
                        mode_lit = bash_ast.word_lit(mode_word)
                        start, m_end = bash_ast.word_span(word)
                        mode_start, end = bash_ast.word_span(mode_word)
                        ## Splice '-m ... 700' -> '--mode=700' ONLY when nothing
                        ## but whitespace sits between the flag and its value. A
                        ## redirection ('mkdir -m >/dev/null 700 ...') lives on
                        ## the Stmt, not in Args, so it falls in this gap -- and a
                        ## span from '-m' to the mode word would DELETE it. Leave
                        ## that (rare) shape for the gate.
                        between = data[m_end:mode_start]
                        if mode_lit and re.fullmatch(r'[0-7]{3,4}', mode_lit) \
                                and between.strip() == b'':
                            yield Edit(start, end, "--mode=" + mode_lit,
                                       "R-172")
                            has_mode = True
            if has_parents and has_mode:
                edit = self._sc2174_edit(data, call, disabled_lines)
                if edit is not None:
                    yield edit

    @staticmethod
    def _sc2174_edit(data, call, disabled_lines):
        """The '# shellcheck disable=SC2174' insertion above an atomic
        '--parents ... --mode' mkdir, or None when it is already present or the
        line is an odd-backslash continuation. All offsets are BYTE offsets."""
        line_start = data.rfind(b"\n", 0, call["Pos"]["Offset"]) + 1
        if line_start in disabled_lines:
            return None
        line_end = data.find(b"\n", line_start)
        line = data[line_start:(line_end if line_end != -1 else len(data))] \
            .decode("utf-8", "replace")
        prev_start = data.rfind(b"\n", 0, line_start - 1) + 1 \
            if line_start > 0 else 0
        prev_line = data[prev_start:max(line_start - 1, 0)] \
            .decode("utf-8", "replace").rstrip("\r")
        if SC2174_DISABLE.search(line) or SC2174_DISABLE.search(prev_line):
            return None
        trailing = len(prev_line) - len(prev_line.rstrip("\\"))
        if trailing % 2 == 1:
            return None
        indent = line[:len(line) - len(line.lstrip())]
        disabled_lines.add(line_start)
        return Edit(line_start, line_start,
                    indent + SC2174_DIRECTIVE + "\n", "R-172")


## --- mkdir-then-chmod: one atomic 'install -d -m' (detect; fix the clean form) -

## GNU 'chmod' long options -- the KNOWN set resolve_long disambiguates a prefix
## against, so '--rec' resolves to '--recursive'. Only 'recursive' matters to the
## rule (it makes 'install -d' non-equivalent); the rest are listed so an
## abbreviation is resolved exactly as getopt_long does, not misread.
CHMOD_LONG = frozenset({
    "changes", "silent", "quiet", "verbose", "no-preserve-root",
    "preserve-root", "reference", "recursive", "help", "version",
    "dereference", "no-dereference"})

## A plain numeric octal mode ('700', '0755', '1777') -- the only chmod mode the
## autofix carries into 'install -m'. A symbolic mode ('u+rwx', '+x') is detected
## but NOT auto-fixed: chmod applies it relative to the EXISTING bits while
## 'install -m' sets ABSOLUTE bits, so the rewrite would not be equivalent.
NUMERIC_MODE = re.compile(r'[0-7]{3,4}')
## A dash-led chmod MODE ('-w', '-rx', '-700', '-u', '-w,u+x', '-=700') looks like an
## option to command_tokens (leading '-'). After that '-' a mode-START char -- a perm
## bit [rwxXst], a permcopy source [ugo], an octal digit [0-7], or an operator/
## separator [+=,] opening a who-less clause -- is unambiguously a mode: chmod's flag
## letters (c/f/v/R/H/L/P) are DISJOINT from that set. What a mode START char is NOT:
## another '-' (that is a '--long' option) or a bare who 'a' ('-a' alone is an invalid
## mode chmod rejects; 'a' is valid only in a TAIL clause, e.g. '-w,a+x'). A dash mode
## is never numeric (NUMERIC_MODE needs no leading '-'), so this classification only
## ever makes the pair DETECTED, never auto-fixed.
CHMOD_DASH_MODE = re.compile(r'-[rwxXst0-7ugo+=,][rwxXst0-7ugoa,+=-]*')


def _command_operands(call, source, value_short=frozenset(),
                      value_long=frozenset()):
    """The operand WORDS of CALL (everything past its options and any '--'), the
    bare '--' marker dropped. value_short/value_long declare the call's
    value-taking options so a separate value ('mkdir -m 700' -> '700' with
    value_short={'m'}) is consumed as that option's value, not mis-read as an
    operand."""
    return [word for kind, word, text
            in bash_ast.command_tokens(call, source, value_short, value_long)
            if kind == "operand" and text != "--"]


def _chmod_mode_target(call, source):
    """CALL's (mode_word, target_word, target_protected) for R-173's 'chmod MODE
    DIR' shape, or None when CALL is not that shape (target_protected is True when a
    '--' preceded the target, so GNU cannot permute it into an option). Two
    chmod-specific reads a generic operand scan gets wrong:
      - '--reference' (ANY spelling: space form, '=' form, an abbreviation) takes
        the mode FROM A FILE, so chmod has NO mode operand and every following word
        is a file -- never R-173. GNU permutes options PAST operands, so it can sit
        in operand position too ('chmod 700 --reference=ref'); check the token TEXT,
        not command_tokens' kind, up to a '--' (after which it is a literal file).
      - a dash-led mode ('-w', '-700', '-u', and repeated '-w -x' which chmod folds
        into ONE mode) is classed 'opt' by command_tokens; treat such tokens as the
        mode so the pair is still DETECTED (a dash mode is non-numeric, so never
        auto-fixed). With a dash mode the SINGLE remaining operand is the target.
    Otherwise the operands are exactly [mode, target]."""
    dash_modes = []
    operands = []
    after_ddash = False
    for kind, word, text in bash_ast.command_tokens(call, source):
        ## The first '--' ends options AND option permutation, so every later word
        ## is a literal file -- even a '--reference=...'-named one. command_tokens
        ## labels a '--' past the first operand 'operand', not 'opt', so match on the
        ## TEXT, not the kind. SCOPE: this assumes default GNU getopt; under
        ## POSIXLY_CORRECT option parsing stops at the first operand, so a later '--'
        ## is itself a file -- an exotic env with option-named files, out of scope.
        if text == "--":
            after_ddash = True
            continue
        if not after_ddash:
            name = _long_name(text)
            if name is not None \
                    and bash_ast.resolve_long(name, CHMOD_LONG) == "reference":
                return None
        if kind == "opt":
            if CHMOD_DASH_MODE.fullmatch(text):
                dash_modes.append(word)
            continue
        if kind == "operand":
            ## pair each operand with whether a '--' preceded it: a target past the
            ## end-of-options marker is a LITERAL file GNU cannot permute into an
            ## option, so the autofix may safely reconstruct it even if dash-led.
            operands.append((word, after_ddash))
    if dash_modes:
        ## repeated dash modes are ONE mode -> exactly one operand (the target).
        if len(operands) != 1:
            return None
        return (dash_modes[0],) + operands[0]
    if len(operands) != 2:
        return None
    return (operands[0][0],) + operands[1]


def _mkdir_fix_shape(call, source):
    """True iff the mkdir is EXACTLY 'mkdir -p|--parents [--] DIR' -- its ONLY
    option is parents. The autofix RECONSTRUCTS 'install -d -m MODE -- DIR' from
    scratch, so any option it does not reproduce is silently DROPPED -- including
    '-Z'/'--context=' (the SELinux/SMACK security context) and '-m' (a mode that
    would also collide with R-172's '-m'->'--mode' fixer). Requiring parents-only
    makes the rewrite provably COMPLETE (every original token is reproduced) and
    behavior-preserving: '-p' is idempotent like 'install -d', whereas a PLAIN
    'mkdir DIR' FAILS if DIR exists (the lock-dir idiom relies on that) so is
    excluded too. Anything else leaves the pair detect-only, per fix()'s
    provably-structure-preserving contract."""
    has_parents = False
    for kind, _word, text in bash_ast.command_tokens(
            call, source, frozenset("m"), frozenset({"mode"})):
        if kind != "opt" or text == "--":
            continue
        name = _long_name(text)
        if name is not None and bash_ast.resolve_long(name, MKDIR_LONG) \
                == "parents":
            has_parents = True
        elif text == "-p":
            has_parents = True
        else:
            ## any other option ('-Z', '--context=', '-m', '-v', a bundled '-pv')
            ## would be dropped by the reconstruction -- decline the fix.
            return False
    return has_parents


def _mkdir_parents_flag(call, source):
    """True if the mkdir carries a parents flag ('-p'/'--parents') at all,
    regardless of any OTHER option. Distinguishes a plain 'mkdir DIR' (the lock-dir
    idiom, which relies on mkdir FAILING when DIR exists) from an idempotent
    '--parents' create, so detect() can steer a plain mkdir to 'mkdir --mode=' (NOT
    'install -d', which reuses an existing dir). _mkdir_fix_shape is the stricter
    parents-ONLY gate the autofix itself needs."""
    for kind, word, text in bash_ast.command_tokens(
            call, source, frozenset("m"), frozenset({"mode"})):
        if kind != "opt" or text == "--":
            continue
        name = _long_name(text)
        if name is not None and bash_ast.resolve_long(name, MKDIR_LONG) \
                == "parents":
            return True
        ## A bundled short-option cluster ('-pv', '-vp', '-pm700') is one opt
        ## token. Scan the word's LITERAL PREFIX -- the flag letters known before
        ## any expansion: '-p"$x"' keeps its literal '-p', while '-$opt' yields
        ## just '-' (its 'p' lives in the var NAME, not the runtime flags), so an
        ## unknown flag stays conservative and falls through to the lock-dir
        ## default. '-m' consumes the REST of a cluster as its mode value (bash_ast
        ## cluster rule), so a 'p' after an 'm' is mode text; 'p' is never a valid
        ## mode char, so that case differs only on a broken mkdir.
        ## SCOPE (accident, not adversary, as bash_ast): the prefix is the literal
        ## SPELLING, not validated against getopt, so a word that QUOTES an invalid
        ## option char ahead of a 'p' (e.g. a quoted backslash or dollar before 'p')
        ## is misread -- but such a word is an invalid mkdir that errors before any
        ## dir exists, so the message is moot. No getopt letter-set parser here;
        ## that is the crafted case the module's threat model excludes.
        if not text.startswith("--"):
            for letter in bash_ast.word_literal_letters(word)[1:]:
                if letter == "p":
                    return True
                if letter == "m":
                    break
    return False


def _chmod_fix_shape(call, source):
    """True iff the chmod carries NO option flag (just MODE and the target,
    optional '--'). The reconstruction reproduces only the mode and dir, so any
    chmod flag ('-v'/'-c'/'-f', '-R' already declined at match) would be dropped;
    require none for a provably complete rewrite."""
    for kind, _word, text in bash_ast.command_tokens(call, source):
        if kind == "opt" and text != "--":
            return False
    return True


def _chmod_is_recursive(call, source):
    """True if the chmod CALL is recursive ('-R'/'--recursive'): 'install -d -m'
    modes only the directory itself, so a recursive chmod is NOT equivalent and
    the pair is not matched at all."""
    for kind, word, text in bash_ast.command_tokens(call, source):
        if kind != "opt":
            continue
        name = _long_name(text)
        if name is not None:
            if bash_ast.resolve_long(name, CHMOD_LONG) == "recursive":
                return True
        ## Scan the LITERAL flag letters (word_literal_letters), never raw source
        ## -- else an 'R' inside an expansion NAME ('-"$Ropt"') reads as the
        ## short -R recursive flag. See _mkdir_parents_flag for the idiom.
        elif not text.startswith("--") \
                and "R" in bash_ast.word_literal_letters(word)[1:]:
            return True
    return False


def _plain_stmt(stmt):
    """True if STMT carries no modifier that the collapse would silently drop or
    mis-scope. shfmt attaches each of these to the STATEMENT (not the command),
    and the fix rewrites only the command text between the two offsets, so any of
    them would be lost or wrongly re-applied to the combined 'install':
      - Background ('&'): 'mkdir a; chmod M a &' would background the WHOLE create
        (a race), and 'mkdir a & chmod M a' would DROP the '&' (job-control change).
      - Negated ('!'): the '!' sits before the command and would be dropped.
      - Coprocess ('coproc'), Redirs ('>f'): likewise statement-scoped.
    Any of these leaves the pair detect-only (still reported, not auto-fixed)."""
    return not (stmt.get("Background") or stmt.get("Negated")
                or stmt.get("Coprocess") or stmt.get("Redirs"))


def _mkdir_then_chmod_pairs(ctx):
    """Yield a record dict per 'mkdir DIR' IMMEDIATELY followed by a same-dir
    'chmod MODE DIR' -- both the sibling-statement form ('mkdir ...; chmod ...' or
    on two lines) and the '&&' form ('mkdir ... && chmod ...'). Adjacency is
    STRICT: the chmod must be the very next command in the SAME statement list (an
    intervening command breaks the pair, and an if-branch cannot pair with its
    sibling branch), and the two operands must be the TEXTUALLY same directory.

    Shared by R-173 (detect + fix) and R-172 (which defers its missing-mode
    finding to R-173 for this shape), so the three readings cannot drift.

    Each record carries: mkdir_offset (the raw mkdir CallExpr's byte offset, for
    R-172 correlation and the finding line), mkdir_call (for the finding),
    span_start/span_end (the collapse span), mode_lit, dir_source, dir_multi (the
    target is a multi-component path -- contains '/'), mkdir_parents (a '-p'/
    '--parents' flag is present; detect() steers its guidance by these two), and
    fixable (the mechanical subset: unwrapped, no redirection, numeric mode, the
    mkdir has no mode option of its own, a SINGLE-component target, nothing but a
    plain separator between the two, and not inside a here-document body)."""
    source = ctx.source
    tree = ctx.tree
    data = source.encode("utf-8")
    heredocs = list(bash_ast.heredoc_spans(tree))

    def match(s1, s2):
        if not isinstance(s1, dict) or not isinstance(s2, dict):
            return None
        c1 = s1.get("Cmd")
        c2 = s2.get("Cmd")
        if not isinstance(c1, dict) or c1.get("Type") != "CallExpr":
            return None
        if not isinstance(c2, dict) or c2.get("Type") != "CallExpr":
            return None
        eff1 = h.effective_call(c1, source)
        eff2 = h.effective_call(c2, source)
        if eff1 is None or eff2 is None:
            return None
        if bash_ast.command_basename(eff1) != "mkdir" \
                or bash_ast.command_basename(eff2) != "chmod":
            return None
        dirs = _command_operands(eff1, source, frozenset("m"),
                                 frozenset({"mode"}))
        if len(dirs) != 1 or _chmod_is_recursive(eff2, source):
            return None
        ## chmod must be the one-dir 'chmod MODE DIR' shape 'install -d' replaces;
        ## no target, a second target, or a '--reference' mode-from-file is not it.
        mode_target = _chmod_mode_target(eff2, source)
        if mode_target is None:
            return None
        dir_word = dirs[0]
        mode_word, target_word, target_protected = mode_target
        dir_src = bash_ast.word_source(dir_word, source)
        if dir_src != bash_ast.word_source(target_word, source):
            return None
        s1_start = (s1.get("Pos") or {}).get("Offset")
        s1_end = (s1.get("End") or {}).get("Offset")
        s2_start = (s2.get("Pos") or {}).get("Offset")
        ## End the collapse span at the chmod's LAST operand (the target dir), NOT
        ## the chmod STATEMENT: a Stmt.End includes the trailing ';' separator, so
        ## a following command ('mkdir d; chmod M d; echo x') would be swallowed
        ## into the 'install -d' operand list and silently never run. The target
        ## word's End stops before any separator, keeping what follows intact.
        span_end = (target_word.get("End") or {}).get("Offset")
        if None in (s1_start, s1_end, s2_start, span_end):
            return None
        ## Only a plain separator (newline, ';', '&&') may sit between the two
        ## commands -- a trailing comment or a line-continuation would be
        ## swallowed by the collapse, so that leaves the pair detect-only.
        between = data[s1_end:s2_start].decode("utf-8", "replace").strip()
        mode_lit = bash_ast.word_string(mode_word)
        dir_lit = bash_ast.word_string(dir_word)
        fixable = (
            eff1 is c1 and eff2 is c2
            ## An env-assignment prefix ('UMASK=077 mkdir a') lives on the CallExpr,
            ## not the Stmt (so _plain_stmt cannot see it), and s1.Pos spans it, so
            ## the collapse would silently DROP it -- leave such a pair detect-only.
            and not c1.get("Assigns") and not c2.get("Assigns")
            and _plain_stmt(s1) and _plain_stmt(s2)
            and between in ("", ";", "&&")
            and bool(mode_lit) and bool(NUMERIC_MODE.fullmatch(mode_lit))
            ## Only auto-fix when the collapse PROVABLY modes the dir. GNU chmod
            ## permutes an option-shaped word ('-v', '--reference=x') in operand
            ## position back into an option, so 'chmod 700 "-v"' does NOT mode dir
            ## '-v' while 'install -d -m 700 -- "-v"' would. Safe iff the dir VALUE is
            ## a known non-dash word, OR a '--' preceded the target (then it is a
            ## literal operand, dash-led or not). A dir known only at RUNTIME
            ## ('"$dir"') and NOT '--'-guarded could expand to an option, so it stays
            ## detect-only.
            and ((dir_lit is not None and not dir_lit.startswith("-"))
                 or target_protected)
            ## A MULTI-COMPONENT target ('a/b/c', '/run/x/y') is NOT auto-fixed:
            ## 'install -d -m' modes only the FINAL component and makes any PARENT
            ## it creates 0755 (ignoring -m AND the umask), so collapsing 'mkdir
            ## --parents a/b/c; chmod 0700 a/b/c' whose parents were umask-private
            ## (0700) would silently EXPOSE them. Discriminator: a literal '/' in the
            ## operand SOURCE -- a path separator, which a single filename component
            ## never has. Even a '--'-guarded 'mkdir -p -- a/b/c' declines; the
            ## exposure is independent of dash-guarding. ACCEPTED limitation (accident-
            ## not-adversary, mirroring bash_ast NOT decoding $'...'): an opaque
            ## expansion ('"$dir"') or an ANSI-C-encoded separator ($'\x2f') carries
            ## no literal '/' in its source and stays fixable -- the tool cannot see
            ## the runtime arity; R-173's style-guide entry carries the caveat for the
            ## author.
            and "/" not in dir_src
            and _mkdir_fix_shape(eff1, source)
            and _chmod_fix_shape(eff2, source)
            and not any(a <= s1_start < b for a, b in heredocs))
        return {
            "mkdir_offset": (c1.get("Pos") or {}).get("Offset"),
            "mkdir_call": c1,
            "span_start": s1_start,
            "span_end": span_end,
            "mode_lit": mode_lit,
            "dir_source": dir_src,
            "dir_multi": "/" in dir_src,
            "mkdir_parents": _mkdir_parents_flag(eff1, source),
            "fixable": fixable,
        }

    ## Two adjacency traversals: consecutive sibling statements, and the leaves of
    ## an '&&' chain. SCOPE BOUNDARY (safe under-report): a pair SPLIT across a
    ## mixed BinaryCmd sibling boundary -- a chmod that is the X of a sibling
    ## '&&'/pipe ('mkdir -p a' then 'chmod 700 a && echo x'), or a mkdir that is
    ## the Y-tail of a leading chain -- is not matched. Chasing every BinaryCmd
    ## nesting is open-ended; missing one only UNDER-reports a lint violation (no
    ## wrong rewrite), so these exotic shapes are left for a later pass.
    for group in h.statement_lists(tree):
        for prev, cur in zip(group, group[1:]):
            record = match(prev, cur)
            if record is not None:
                yield record
    and_ops = bash_ast.and_op()

    def last_and_leaf(stmt):
        """The RIGHTMOST leaf command of an '&&' chain. Bash '&&' is
        left-associative, so 'A && B && C' parses as '(A && B) && C': the pair
        'B && C' is never a single BinaryCmd's X/Y. For the node whose Y is C,
        X is '(A && B)', whose own Y is the leaf B that actually precedes C --
        so pair THAT with C, else a later mkdir/chmod pair in the chain is
        missed."""
        cmd = (stmt or {}).get("Cmd") or {}
        if cmd.get("Type") == "BinaryCmd" and cmd.get("Op") in and_ops:
            return cmd.get("Y")
        return stmt

    for node in bash_ast.nodes_of_type(tree, "BinaryCmd"):
        if node.get("Op") in and_ops:
            record = match(last_and_leaf(node.get("X")), node.get("Y"))
            if record is not None:
                yield record


class MkdirThenChmod(Rule):
    """R-173: a 'mkdir DIR' immediately followed by a same-dir 'chmod MODE DIR'
    must be one atomic 'install -d -m MODE -- DIR'. The split leaves a TOCTOU
    window (the directory exists with the umask-default, potentially
    world-traversable mode until the chmod lands) and takes two processes;
    'install -d -m' creates and modes in one call, re-modes an existing directory
    (fixing messed-up perms), and -- being 'install', not 'mkdir --parents
    --mode=' -- never trips SC2174, so no '# shellcheck disable' is needed. The
    unwrapped, numeric-mode, single-component, cleanly-adjacent subset is
    auto-fixed; a symbolic mode, a wrapper ('sudo mkdir; sudo chmod'), a
    redirection, an intervening comment, or a mkdir that already carries its own
    mode leaves the pair for a human. So does a MULTI-COMPONENT target ('a/b/c'):
    'install -d -m' makes any parent it creates 0755 regardless of -m/umask, which
    would expose a private path -- and a PLAIN 'mkdir DIR' (no --parents), whose
    atomic form is 'mkdir --mode=', not 'install -d'. detect() tailors its guidance
    to each; fix() only rewrites the auto-fixable subset."""

    id = "R-173"
    waiver_tag = "allow-mkdir-then-chmod"

    def detect(self, ctx):
        for record in _mkdir_then_chmod_pairs(ctx):
            if not record["mkdir_parents"]:
                ## A plain 'mkdir DIR' (no --parents) is the lock-dir idiom: it must
                ## FAIL if DIR exists. 'install -d' reuses an existing dir, so steer
                ## to 'mkdir --mode=' (atomic, same fail-on-exists), never install.
                message = (
                    "R-173 mkdir then chmod of the same dir: set the mode "
                    "atomically with 'mkdir --mode=MODE -- DIR' (a plain mkdir "
                    "fails if DIR exists -- the lock-dir idiom; 'install -d' would "
                    "reuse it)")
            elif record["dir_multi"]:
                ## 'install -d -m' modes only the final component and makes any
                ## PARENT it creates 0755 (ignoring -m and the umask), so blindly
                ## recommending it for a multi-component private path would expose
                ## the parents -- the exact bug. Leave it to a human.
                message = (
                    "R-173 mkdir then chmod of the same dir: a multi-component "
                    "target is left for a human -- 'install -d -m' modes only the "
                    "final component and makes any PARENT it creates 0755 "
                    "(ignoring -m and the umask), exposing a private path; set the "
                    "parents' perms deliberately")
            else:
                message = (
                    "R-173 mkdir then chmod of the same dir: create and set the "
                    "mode atomically with 'install -d -m MODE -- DIR' (install -d "
                    "is SC2174-free and re-modes an existing dir)")
            yield _fail(ctx, "R-173", message, record["mkdir_call"])

    def fix(self, ctx):
        for record in _mkdir_then_chmod_pairs(ctx):
            if not record["fixable"]:
                continue
            replacement = "install -d -m %s -- %s" % (
                record["mode_lit"], record["dir_source"])
            yield Edit(record["span_start"], record["span_end"],
                       replacement, "R-173")


## --- timeout kill-after (detect; fix the bare literal-duration form) --------

## A zero (no-op) GNU timeout duration -- bounds nothing, no SIGTERM to back.
ZERO_DURATION = re.compile(r'^(?:0+(?:\.0*)?|\.0+)[smhd]?$')
## A POSITIVE literal duration (strtod-style, optional [smhd] unit) -- the only
## form the fix rewrites (a zero duration would emit a disabled '--kill-after=0').
TIMEOUT_DURATION = re.compile(
    r'^(?:[0-9]*[1-9][0-9]*(?:\.[0-9]*)?|[0-9]*\.[0-9]*[1-9][0-9]*)[smhd]?$')
TIMEOUT_WAIVER = "allow-bare-timeout"
## coreutils 'timeout' long options -- the KNOWN set resolve_long disambiguates a
## prefix against, so '--kill-af' resolves to '--kill-after' and '--sig' to
## '--signal' as getopt_long does, while an ambiguous '--v' (verbose/version)
## resolves to neither.
TIMEOUT_LONG = frozenset({
    "preserve-status", "foreground", "kill-after", "signal", "verbose",
    "help", "version"})
## timeout's value-taking SHORT options: -k (kill-after) and -s (signal). Shared
## by the command_tokens call (skip their value) and the -k cluster scan.
TIMEOUT_VALUE_SHORT = frozenset("ks")


def _timeout_shadowed_by_local_func(tree, call, defines):
    """A BARE 'timeout' call resolves to a script-defined timeout() function, so
    R-200 (a coreutils-only concern) does not apply to it. A PATH-QUALIFIED
    spelling ('/usr/bin/timeout') bypasses the function and always reaches
    coreutils, so it stays subject to R-200 even in a file that defines its own
    timeout(). A '/' in the command word is the ONLY thing that makes bash skip a
    function (quoting/backslash suppress alias, not function, expansion; a
    'command'/'env' wrapper carries that basename, not 'timeout', so it never
    reaches here)."""
    ## CALL is the ORIGINAL (pre-unwrap) call: only a bare, unqualified 'timeout'
    ## command word resolves to the function. A wrapped 'sudo/command/env timeout'
    ## execs coreutils (command word is the wrapper) and a '/usr/bin/timeout' names
    ## the binary -- neither is shadowed, both stay subject to R-200.
    return defines and bash_ast.command_name(call) == "timeout"


def _timeout_cluster_has_kill(cluster):
    """True if a short-option CLUSTER (no leading '-') activates timeout's -k. A
    value-taking short option consumes the REST of the cluster as its value, so
    scan left-to-right: a 'k' reached before any other value-taker IS -k (valid
    GNU bundling '-vk'/'-vk5'); an 's' first makes a following 'k' the SIGNAL's
    value ('-sk'), not -k."""
    for letter in cluster:
        if letter == "k":
            return True
        if letter in TIMEOUT_VALUE_SHORT:
            return False
    return False


class TimeoutKillAfter(Rule):
    """R-200: a bare 'timeout N cmd' (SIGTERM only) must carry '--kill-after'/'-k'
    so a wedged child still gets SIGKILL. Spares an informational 'timeout
    --help', a no-op zero duration, and a script defining its own timeout()."""

    id = "R-200"

    def detect(self, ctx):
        tree = ctx.tree
        if ctx.has_waiver(TIMEOUT_WAIVER):
            yield _note(ctx, "R-200",
                        "R-200 skipped: 'style-ok: allow-bare-timeout' waiver "
                        "in '%s'" % ctx.path, 1)
            return
        defines = bash_ast.defines_function(tree, "timeout")
        if defines:
            yield _note(ctx, "R-200",
                        "R-200: '%s' defines its own timeout() -- a BARE 'timeout' "
                        "call targets it, but a path-qualified '/usr/bin/timeout' "
                        "still bypasses it to coreutils and is checked" % ctx.path,
                        1)
        for raw_call in bash_ast.call_exprs(tree):
            ## Rebase past a leading exec wrapper so 'sudo timeout 5 cmd' is read
            ## as 'timeout 5 cmd' (else the wrapper basename bypasses R-200).
            call = h.effective_call(raw_call, ctx.source)
            if call is None or bash_ast.command_basename(call) != "timeout":
                continue
            if _timeout_shadowed_by_local_func(tree, raw_call, defines):
                continue
            call_args = bash_ast.args(call)
            if len(call_args) < 2:
                continue
            has_kill = False
            informational = False
            duration = None
            for kind, word, text in bash_ast.command_tokens(
                    call, ctx.source, TIMEOUT_VALUE_SHORT,
                    frozenset({"kill-after", "signal"})):
                if kind == "value":
                    continue
                if kind == "operand":
                    duration = bash_ast.word_lit(word)
                    break
                long_name = _long_name(text)
                if long_name is not None:
                    resolved = bash_ast.resolve_long(long_name, TIMEOUT_LONG)
                    if resolved == "kill-after":
                        has_kill = True
                    elif resolved in ("help", "version"):
                        informational = True
                elif text.startswith("-") and _timeout_cluster_has_kill(
                        bash_ast.word_literal_letters(word)[1:]):
                    has_kill = True
            if has_kill or informational:
                continue
            if duration is not None and ZERO_DURATION.match(duration):
                continue
            yield _fail(
                ctx, "R-200",
                "R-200 timeout without --kill-after= (SIGTERM alone can be "
                "ignored)", call)

    def fix(self, ctx):
        tree = ctx.tree
        ## In lockstep with detect's exemptions: a waived file is not rewritten,
        ## and a BARE 'timeout' call in a file defining its own timeout() targets
        ## that function -- but a path-qualified '/usr/bin/timeout' still reaches
        ## coreutils and IS rewritten (per-call, mirroring detect).
        if ctx.has_waiver(TIMEOUT_WAIVER):
            return
        defines = bash_ast.defines_function(tree, "timeout")
        for raw_call in h.editable_calls(tree):
            call = h.effective_call(raw_call, ctx.source)
            if call is None or bash_ast.command_basename(call) != "timeout":
                continue
            if _timeout_shadowed_by_local_func(tree, raw_call, defines):
                continue
            if len(bash_ast.args(call)) < 3:
                ## Need a duration and at least one wrapped command word.
                continue
            ## Find the duration the SAME way detect() does -- the first OPERAND,
            ## never a fixed Args[1]. A leading option ('timeout --foreground 5
            ## cmd') shifts the duration off Args[1], and assuming Args[1] made
            ## fix() emit NO edit while detect() still flagged R-200 -- a fixer
            ## whose silent failure reads as a pass. Mirror detect's exemptions
            ## (kill-after already present, informational, zero duration) too.
            has_kill = False
            informational = False
            duration_word = None
            duration = None
            for kind, word, text in bash_ast.command_tokens(
                    call, ctx.source, TIMEOUT_VALUE_SHORT,
                    frozenset({"kill-after", "signal"})):
                if kind == "value":
                    continue
                if kind == "operand":
                    duration_word = word
                    duration = bash_ast.word_lit(word)
                    break
                long_name = _long_name(text)
                if long_name is not None:
                    resolved = bash_ast.resolve_long(long_name, TIMEOUT_LONG)
                    if resolved == "kill-after":
                        has_kill = True
                    elif resolved in ("help", "version"):
                        informational = True
                elif text.startswith("-") and _timeout_cluster_has_kill(
                        bash_ast.word_literal_letters(word)[1:]):
                    has_kill = True
            if has_kill or informational or duration_word is None:
                continue
            if not duration or not TIMEOUT_DURATION.match(duration):
                continue
            start, _ = bash_ast.word_span(duration_word)
            yield Edit(start, start, "--kill-after=%s " % duration, "R-200")


## --- embedded interpreter programs -----------------------------------------

## python is handled at ANY size (and in every form) by R-193, so it is NOT in
## this set -- else a python heredoc double-flags R-190 and R-193.
INTERPRETERS = {"perl", "ruby", "node", "php"}


class InlineInterpreter(Rule):
    """R-190: a substantial interpreter program (>5 body lines) in a shell
    heredoc belongs in its own file. python is owned by R-193 (any size)."""

    id = "R-190"
    waiver_tag = "allow-inline-interpreter"

    def detect(self, ctx):
        for stmt in bash_ast.iter_stmts(ctx.tree):
            cmd = stmt.get("Cmd")
            if not isinstance(cmd, dict) or cmd.get("Type") != "CallExpr":
                continue
            if bash_ast.command_basename(cmd) not in INTERPRETERS:
                continue
            for _redirect, lines in bash_ast.heredoc_bodies(stmt):
                if lines > 5:
                    yield model.fail(
                        "R-190",
                        "R-190 inline interpreter program (%d lines) belongs in "
                        "its own file" % lines, ctx.path, cmd["Pos"]["Line"])


class PythonInterpreter(Rule):
    """R-193: no explicit python interpreter in command position. Run a script
    via its shebang + exec bit, not through 'python3 ...'; move an embedded
    program ('-c', a heredoc/stdin program) into its own executable file. The one
    exception is an UNPINNED 'python3 -m MODULE' -- an installed module has no
    shebang -- and a version pin ('python3.11') is refused even there. Override a
    deliberate PATH/venv python with the per-file waiver. Command position only
    (a python name in a quoted string or comment is data), and the interpreter is
    read unwrapped -- 'sudo python3 x.py' is out of scope, like R-190/R-192."""

    id = "R-193"
    waiver_tag = "allow-python-interpreter"

    def detect(self, ctx):
        for call, message in h.python_interpreter_calls(ctx.tree, ctx.source):
            yield _fail(ctx, "R-193", message, call)


class ShellInlineShellC(Rule):
    """R-192: an inline shell program passed to a shell '-c' from a shell script
    belongs in its own file when it is multi-statement (strict: ';', a pipe,
    '&&'/'||', a control keyword, or a >1-statement group) OR substantial (>5
    lines). The shell-script sibling of R-191 (systemd units): the '-c' body is
    hidden from shellcheck, has no importable home a test can reach, and no
    coverage tool sees it. A single-command wrapper ('bash -c "touch /run/x"') is
    glue, not a program, and is spared."""

    id = "R-192"
    waiver_tag = "allow-embedded-script"

    def detect(self, ctx):
        ## An explicit 'sh'/'bash'/'dash -c PROG', directly or behind an
        ## allowlisted wrapper ('ssh host -- bash -lc PROG', 'timeout bash -c
        ## PROG'). An implicit-shell form ('su -c PROG', 'ssh host PROG') carries
        ## no shell token and is a documented follow-up in shell_c_programs.
        for call, program, line_count in h.shell_c_programs(
                ctx.tree, ctx.source):
            if h.embeds_multi_statement(program, strict=True):
                yield _fail(
                    ctx, "R-192",
                    "R-192 inline shell program passed to a shell '-c' embeds a "
                    "multi-statement script; move the logic to a dedicated "
                    "script (shebang) and call it", call)
            elif line_count > 5:
                yield _fail(
                    ctx, "R-192",
                    "R-192 inline shell program (%d lines) passed to a shell "
                    "'-c' belongs in its own file" % line_count, call)


## --- unauthorized skip ------------------------------------------------------

ALLOW_SKIP = re.compile(r'##[ \t]*style-ok:[ \t]*allow-skip:[ \t]*\S')
## A SIGNED decimal literal: bash tolerates a leading '+' or '-' on an exit/return
## code, so a bare '[0-9]+' would miss 'exit +77' / 'exit -179' and leave them
## ungated.
_DECIMAL_INT = re.compile(r'[+-]?[0-9]+')

## The test-skip exit codes R-220 gates (both mod 256), kept in sync with
## dist-ai-tests-common/suite-exit.bash: 77 SKIP:target-absent, 78 SKIP:env-unmet.
## Both are skips that must carry an 'allow-skip' waiver; neither may be an
## unwaived silent green.
_SKIP_CODES = frozenset({77, 78})


## Statically evaluate a CONSTANT '$(( ))' exit code, so a skip disguised as
## 'exit $((70+7))' (runs 77) is caught. Kept to plain constant arithmetic
## ('+ - * / %', literals, parens) -- shifts/bitwise/power, whose bash edge
## semantics or huge intermediates are not worth matching, and any variable or
## command expansion, DECLINE (return None), the 'guess nothing' safe direction.
_ARITH_CONST_CHARS = re.compile(r'\A[0-9+\-*/%() \t]+\Z')


def _trunc_div(dividend, divisor):
    """Integer division truncated toward zero (bash '/' semantics; Python '//'
    floors). Integer-only: a float '/' OverflowErrors past ~1e308 and loses
    precision above 2**53, so a huge constant would crash or misevaluate."""
    quotient = abs(dividend) // abs(divisor)
    return -quotient if (dividend < 0) != (divisor < 0) else quotient


def _eval_const_arith(node):
    """The int value of an ast arithmetic node built from integer literals and the
    shared '+ - * / %' operators, else None. bash truncates '/' toward zero and takes
    '%' with the dividend's sign, so both are matched rather than using Python's
    flooring operators.

    Evaluated with an EXPLICIT stack, not recursion: a long operator chain
    ('1+1+1+...') parses as a deeply left-nested BinOp, and a recursive walk
    overflows the interpreter stack (uncaught RecursionError) on the very
    anti-evasion path R-220 relies on. Iterative, like the module's other
    deliberately-non-recursive tree walkers."""
    if isinstance(node, ast.Expression):
        node = node.body
    _mod_ops = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)
    computed = {}
    stack = [(node, False)]
    while stack:
        cur, expanded = stack.pop()
        if isinstance(cur, ast.Constant):
            if isinstance(cur.value, int) and not isinstance(cur.value, bool):
                computed[id(cur)] = cur.value
                continue
            return None
        if isinstance(cur, ast.UnaryOp) and isinstance(cur.op, (ast.UAdd, ast.USub)):
            if not expanded:
                stack.append((cur, True))
                stack.append((cur.operand, False))
                continue
            val = computed.get(id(cur.operand))
            if val is None:
                return None
            computed[id(cur)] = val if isinstance(cur.op, ast.UAdd) else -val
            continue
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, _mod_ops):
            if not expanded:
                stack.append((cur, True))
                stack.append((cur.left, False))
                stack.append((cur.right, False))
                continue
            left = computed.get(id(cur.left))
            right = computed.get(id(cur.right))
            if left is None or right is None:
                return None
            op = cur.op
            if isinstance(op, ast.Add):
                computed[id(cur)] = left + right
            elif isinstance(op, ast.Sub):
                computed[id(cur)] = left - right
            elif isinstance(op, ast.Mult):
                computed[id(cur)] = left * right
            elif isinstance(op, (ast.Div, ast.FloorDiv)):
                if right == 0:
                    return None
                computed[id(cur)] = _trunc_div(left, right)
            else:
                if right == 0:
                    return None
                computed[id(cur)] = left - right * _trunc_div(left, right)
            continue
        return None
    return computed.get(id(node))


def _const_arith_exit_value(word, source):
    """The int value of WORD when it is a single, purely-CONSTANT '$(( ))' arithmetic
    expansion, else None. A dynamic '$((rc+1))' or an exotic base/operator DECLINES,
    the same safe direction as word_string returning None for a real expansion.
    A DOUBLE-QUOTED constant ('exit "$((70+7))"') runs exactly as 'exit 77', so it is
    unwrapped too -- else an unwaived skip slips R-220."""
    parts = word.get("Parts") or []
    if len(parts) != 1:
        return None
    part = parts[0]
    if part.get("Type") == "DblQuoted":
        ## exit "$((70+7))": one DblQuoted part wrapping the single ArithmExp.
        inner_parts = part.get("Parts") or []
        if len(inner_parts) != 1 or inner_parts[0].get("Type") != "ArithmExp":
            return None
    elif part.get("Type") != "ArithmExp":
        return None
    inner = bash_ast.word_source(word, source).strip()
    ## Strip one surrounding double-quote layer for the "$((...))" spelling.
    if len(inner) >= 2 and inner[0] == '"' and inner[-1] == '"':
        inner = inner[1:-1].strip()
    if not (inner.startswith("$((") and inner.endswith("))")):
        return None
    ## Strip inner whitespace: ast.parse(mode="eval") rejects a LEADING space as
    ## indentation ('$(( 70 + 7 ))' would else raise IndentationError and decline).
    inner = inner[3:-2].strip()
    if not _ARITH_CONST_CHARS.match(inner):
        return None
    try:
        return _eval_const_arith(ast.parse(inner, mode="eval"))
    except (SyntaxError, ValueError):
        return None


def _is_skip_code(word):
    """True if WORD is an 'exit'/'return' argument that RUNS AS a test-skip code
    (77 SKIP:target-absent or 78 SKIP:env-unmet). Bash truncates the code to 8 bits
    and parses it as a signed decimal (leading zeros / '+' / '-' included), so
    'exit 077', 'exit +77', 'exit 333' (333 mod 256) and 'exit -179' (-179 mod 256)
    ALL exit 77 -- a literal '== 77' misses every one and lets an unwaived skip
    slip. Normalize mod 256 (Python's floored '%' is non-negative, so a negative
    code lands right) and test membership in the skip-code set; a non-literal
    (expansion, or a quoted non-number) is not a recognizable skip. Bash parses the
    code with strtol -- LEADING whitespace is skipped and TRAILING whitespace
    tolerated -- so 'exit "  78  "' really exits 78; strip before matching or a
    whitespace-padded quoted code is a silent skip. Whitespace BETWEEN digits
    ('7 7') stays illegal (bash rejects it)."""
    if word is None:
        return False
    word = word.strip()
    if _DECIMAL_INT.fullmatch(word) is None:
        return False
    return int(word, 10) % 256 in _SKIP_CODES


## Prefixes bash treats as running the SAME exit/return builtin: '\exit' (alias
## lookup suppressed) is the command word itself; 'builtin'/'command' are a
## separate leading word that shifts the code one argument right. Unwrapping them
## keeps a skip from evading the gate by an honest alternate spelling -- the same
## reason the apt/dpkg rules unwrap sudo/doas via effective_command.
_EXIT_CALL_WRAPPERS = ("builtin", "command")


_DECIMAL_LITERAL = re.compile(r'\A[+-]?[0-9]+\Z')


def _single_param_name(word):
    """The variable name if WORD is exactly a plain '$VAR'/'${VAR}' expansion
    (optionally double-quoted), with NO default/modifier ('${VAR:-x}', which has
    an 'Exp') and no other text ('${VAR}x', two parts); else None."""
    parts = word.get("Parts") or []
    if len(parts) != 1:
        return None
    part = parts[0]
    if part.get("Type") == "DblQuoted":
        inner = part.get("Parts") or []
        if len(inner) != 1:
            return None
        part = inner[0]
    if part.get("Type") == "ParamExp" and not part.get("Exp"):
        return (part.get("Param") or {}).get("Value")
    return None


def _constant_int_vars(tree):
    """{name: value_str} for a variable assigned EXACTLY ONE literal integer
    constant at command position ('SKIP=77') and never otherwise -- so 'exit
    "${SKIP}"' resolves to the constant it always runs as. EXCLUDED (declined,
    the safe direction): a second assignment, any non-literal assignment, and any
    name a scope command (local/declare/readonly/export/typeset) binds, since
    that can rebind it dynamically inside a function."""
    values: dict[str, str] = {}
    excluded = set()

    def drop(name):
        excluded.add(name)
        values.pop(name, None)

    ## local/declare/readonly/export/typeset are DeclClause nodes (not CallExpr):
    ## a name any of them binds can be rebound dynamically (a function's 'local'),
    ## so never treat it as a file-wide constant.
    for decl in bash_ast.nodes_of_type(tree, "DeclClause"):
        for arg in decl.get("Args") or []:
            declared = (arg.get("Name") or {}).get("Value")
            if declared:
                drop(declared)

    for call in bash_ast.call_exprs(tree):
        for assign in bash_ast.assigns(call):
            name = bash_ast.assign_name(assign)
            if name is None:
                continue
            if name in values or name in excluded:
                drop(name)
                continue
            value_word = bash_ast.assign_value(assign)
            literal = (bash_ast.word_string(value_word)
                       if value_word is not None else None)
            if literal is not None and _DECIMAL_LITERAL.match(literal):
                values[name] = literal
            else:
                excluded.add(name)
    return values


def _skip_exit_code_word(call, source, const_ints=None):
    """The exit/return CODE word for CALL if it is a test skip, else None.
    Resolves the spellings bash runs identically as the exit/return builtin:
      - a leading-backslash or QUOTED name ('\\exit 77', '"exit" 77') -- word_string
        (quote-aware) is used throughout, since command_name drops a quoted word;
      - a 'builtin'/'command' prefix, including its options and a '--'
        ('builtin -- exit 77', 'command -p exit 77'); but 'command -v'/'-V' only
        DESCRIBE the command and do not run it, so those are NOT a skip;
      - a '--' end-of-options before the code ('exit -- 77');
      - a purely-CONSTANT arithmetic code ('exit $((70+7))' runs 77).
    None (not exit/return, or the code word is missing/dynamically expanded) is the
    safe direction -- the caller declines rather than guesses. KNOWN SCOPE GAP: an
    ANSI-C code ('exit $'\\067\\067'' runs 77) reads through word_string undecoded
    (its documented non-decoding of $'...'), so it is NOT recognized -- an
    adversarial spelling no session writes by accident (guards target the accident,
    not the adversary), out of scope like the sibling word_string note."""
    words = bash_ast.args(call)
    if not words:
        return None
    name = bash_ast.word_string(words[0])
    if name is None:
        return None
    name = name.lstrip("\\")
    index = 1
    while name in _EXIT_CALL_WRAPPERS:
        ## Unwrap EACH builtin/command layer -- bash runs a NESTED wrap like
        ## 'command builtin exit 77' through all of them, so a single 'if' unwrap
        ## would let the double-wrapped skip slip R-220. Skip this wrapper's options
        ## and a '--' to reach the wrapped word, then loop for a further wrapper.
        while index < len(words):
            word = bash_ast.word_string(words[index])
            if word is None:
                return None
            if word == "--":
                index += 1
                break
            if len(word) > 1 and word[0] == "-":
                opts = word[1:]
                if name == "command":
                    ## 'command -v'/'-V' prints a description instead of running -> not a skip.
                    if "v" in opts or "V" in opts:
                        return None
                    ## Only '-p' is a real run modifier; any OTHER option char is one
                    ## bash rejects ('command -x: invalid option') before exit runs, so
                    ## the whole word is not a skip.
                    if opts.strip("p"):
                        return None
                else:
                    ## 'builtin' takes NO options: 'builtin -p exit ...' is a bash usage
                    ## error (exit never runs), so a leading '-word' is not a skip.
                    return None
                index += 1
                continue
            break
        if index >= len(words):
            return None
        name = (bash_ast.word_string(words[index]) or "").lstrip("\\")
        index += 1
    if name not in ("exit", "return"):
        return None
    ## exit/return: a '--' ends its options before the numeric code.
    if index < len(words) and bash_ast.word_string(words[index]) == "--":
        index += 1
    if index >= len(words):
        return None
    ## word_string resolves a literal/quoted code; a CONSTANT '$(( ))' has no literal
    ## value (word_string is None) yet still runs as a fixed code, so evaluate it --
    ## 'exit $((70+7))' is the same 77 skip as 'exit 77'. Return it as a decimal string
    ## so _is_skip_code applies the same mod-256 normalization.
    code = bash_ast.word_string(words[index])
    if code is not None:
        return code
    ## A variable that ALWAYS holds one constant int ('SKIP=77; exit "${SKIP}"')
    ## runs the same skip as the literal -- resolve it so the indirection does
    ## not evade R-220.
    if const_ints:
        var = _single_param_name(words[index])
        if var is not None and var in const_ints:
            return const_ints[var]
    value = _const_arith_exit_value(words[index], source)
    return None if value is None else str(value)


def _skip_waived(comment_by_line, line):
    """True if an 'allow-skip' waiver STARTS the real comment on the skip's own
    line or the line directly above. COMMENT_BY_LINE maps a line number to that
    line's shfmt comment TEXT (reconstructed with its leading '#'); the waiver is
    matched anchored at the comment start, NEVER against the raw source line. That
    is the only spoof-proof form: a '## style-ok: allow-skip:' string inside a
    quoted value cannot authorize a skip even when it shares the line with an
    UNRELATED real comment ('echo "...allow-skip..." && exit 77  # note'), because
    the string is not the comment's own text. Mirrors has_waiver, which likewise
    requires the waiver to start the comment (a trailing 'cmd ## style-ok:' still
    counts -- the comment text begins at its '##', whatever code precedes it)."""
    for number in (line, line - 1):
        comment = comment_by_line.get(number)
        if comment is not None and ALLOW_SKIP.match(comment):
            return True
    return False


class UnauthorizedSkip(Rule):
    """R-220: a test SKIP ('exit 77' SKIP:target-absent / 'exit 78'
    SKIP:env-unmet, and the return forms) must be authorized by a per-skip
    '## style-ok: allow-skip: <why>' waiver on the line or the line above. A
    required-dep absence must be 'exit 1' (FATAL), never a skip."""

    id = "R-220"

    def detect(self, ctx):
        ## Map each line to its REAL comment text (leading '#' restored), so the
        ## waiver is matched against the comment itself, not the raw line: a
        ## '## style-ok: allow-skip:' string in a quoted value cannot spoof a skip,
        ## the same spoof has_waiver guards against.
        comment_by_line = {}
        for comment in bash_ast.comments(ctx.tree):
            number = comment.get("Hash", {}).get("Line")
            if number:
                comment_by_line[number] = "#" + comment.get("Text", "")
        const_ints = _constant_int_vars(ctx.tree)
        for call in bash_ast.call_exprs(ctx.tree):
            ## _skip_exit_code_word resolves exit/return incl. the '\exit' /
            ## 'builtin exit' / 'command exit' spellings, then word_string
            ## (quote-aware) so 'exit "77"' is the same skip as 'exit 77';
            ## _is_skip_code normalizes a leading '+' and decimal leading zeros
            ## ('exit +77' / 'exit 077' both run as 77); const_ints resolves a
            ## constant-var indirection ('SKIP=77; exit "${SKIP}"').
            code_word = _skip_exit_code_word(call, ctx.source, const_ints)
            if code_word is None or not _is_skip_code(code_word):
                continue
            ## Check the statement's START line (and the line above) AND its END
            ## line: a backslash-continued 'exit \<nl>77  ## style-ok: allow-skip'
            ## carries the waiver on the END line, not the 'exit' keyword's line.
            line = call["Pos"]["Line"]
            end = call["End"]["Line"]
            if _skip_waived(comment_by_line, line) \
                    or _skip_waived(comment_by_line, end):
                continue
            yield _fail(
                ctx, "R-220",
                "R-220 unauthorized skip: 'exit 77'/'exit 78' without "
                "'## style-ok: allow-skip: <reason>' -- a required-dep absence must "
                "be 'exit 1' (FATAL); only an optional target may skip, and must say why",
                call)


## --- apt / dpkg advisories --------------------------------------------------

DPKG_STATE_ACTIONS = {
    "--install", "--unpack", "--configure", "--remove", "--purge",
    "--record-avail", "--set-selections", "--clear-selections",
    "--update-avail", "--merge-avail", "--forget-old-unavail",
    "--triggers-only", "-i", "-r", "-P", "-A",
}
_NONINTERACTIVE = ("apt-get-noninteractive", "dpkg-noninteractive")


class AptGet(Rule):
    """R-210 (ADVISORY): 'apt-get' in command position -- prefer
    'apt-get-noninteractive'."""

    id = "R-210"
    advisory = True
    waiver_tag = "allow-apt-get"

    def applies(self, ctx):
        import os
        return (super().applies(ctx)
                and os.path.basename(ctx.path) not in _NONINTERACTIVE)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if h.effective_command(call, ctx.source) == "apt-get":
                line = call["Pos"]["Line"]
                yield _note(
                    ctx, "R-210",
                    "R-210 (ADVISORY): 'apt-get' in command position -- prefer "
                    "'apt-get-noninteractive' ('## style-ok: allow-apt-get' to "
                    "silence): '%s:%d'" % (ctx.path, line), line)


class Dpkg(Rule):
    """R-211 (ADVISORY): a STATE-CHANGING 'dpkg' -- prefer 'dpkg-noninteractive'.
    A read-only query ('dpkg -l') and the 'dpkg-*' tools are spared."""

    id = "R-211"
    advisory = True
    waiver_tag = "allow-dpkg"

    def applies(self, ctx):
        import os
        return (super().applies(ctx)
                and os.path.basename(ctx.path) not in _NONINTERACTIVE)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if h.effective_command(call, ctx.source) != "dpkg":
                continue
            args_after = bash_ast.args(call)
            wrapped = bash_ast.command_name(call) in h.EXEC_WRAPPERS
            start = 1
            if wrapped:
                for index in range(1, len(args_after)):
                    if bash_ast.word_string(args_after[index]) == "dpkg":
                        start = index + 1
                        break
            ## word_string (quote-aware): 'dpkg "--install" pkg' is state-changing.
            state_changing = any(
                bash_ast.word_string(word) in DPKG_STATE_ACTIONS
                for word in args_after[start:])
            if state_changing:
                line = call["Pos"]["Line"]
                yield _note(
                    ctx, "R-211",
                    "R-211 (ADVISORY): state-changing 'dpkg' in command "
                    "position -- prefer 'dpkg-noninteractive' ('## style-ok: "
                    "allow-dpkg' to silence): '%s:%d'" % (ctx.path, line), line)


## apt's truthy tokens (case-insensitive); every other value -- 'false', 'no',
## '0', 'off', '2', an unknown word, empty -- reads FALSE. Verified empirically
## with 'apt-config -o OPT=<v> shell RET OPT/b'.
_APT_TRUE = frozenset({"true", "yes", "on", "1", "with", "enable"})


def _enables_allow_downgrades(text):
    """True if TEXT is an '--allow-downgrades' argument that ENABLES downgrades:
    the bare flag, or '=<value>' whose value is an apt truthy token. A disabling
    value ('=false'/'=0'/...) is a harmless no-op and is NOT the risk this rule
    guards, so it must not be flagged."""
    if text is None:
        return False
    ## apt resolves the option NAME case-insensitively (config-key lookup), so
    ## '--ALLOW-DOWNGRADES' / '--Allow-Downgrades' enable downgrades at runtime too.
    ## Lowercase only the NAME; the value keeps its own truthy-token check below.
    name, sep, value = text.partition("=")
    if name.lower() != "--allow-downgrades":
        return False
    if not sep:
        return True
    return value.lower() in _APT_TRUE


class AllowDowngrades(Rule):
    """R-212: enabling '--allow-downgrades' is forbidden (bare flag, or
    '=<truthy>'); the disabling forms are a no-op and are spared."""

    id = "R-212"
    waiver_tag = "allow-downgrades"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            for word in bash_ast.args(call):
                if _enables_allow_downgrades(bash_ast.word_string(word)):
                    yield _fail(ctx, "R-212",
                                "R-212 --allow-downgrades forbidden", word)


class LintianDisabled(Rule):
    """R-213: 'make_use_lintian=false' disables the lintian gate; forbidden
    without authorization -- fix the lintian findings instead."""

    id = "R-213"
    waiver_tag = "allow-lintian-disable"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        ## A bare / env-prefix assignment ('make_use_lintian=false [cmd]') is a
        ## CallExpr's Assign; an 'export'/'declare make_use_lintian=false' is a
        ## DeclClause whose Args carry the Assign -- shfmt models the two
        ## differently, so BOTH are scanned (a non-Assign flag word in Args, e.g.
        ## 'declare -r', yields no name and is skipped).
        assigns = []
        for call in bash_ast.call_exprs(ctx.tree):
            assigns.extend(bash_ast.assigns(call))
        for decl in bash_ast.nodes_of_type(ctx.tree, "DeclClause"):
            assigns.extend(decl.get("Args") or [])
        for assign in assigns:
            if bash_ast.assign_name(assign) == "make_use_lintian" \
                    and bash_ast.word_string(
                        bash_ast.assign_value(assign)) == "false":
                yield _fail(
                    ctx, "R-213",
                    "R-213 lintian disabled (make_use_lintian=false) "
                    "without authorization", assign)


def _set_option_words(call):
    """The option tokens of a 'set' call, up to a bare '--' (after which the
    tokens are POSITIONAL parameters, not options). Yields (lit, is_short_cluster,
    is_o_group): lit is the token text; is_short_cluster True for a '-xxx' bundle;
    is_o_group True for a '-o'/'+o' (its name argument is consumed and skipped)."""
    words = bash_ast.args(call)[1:]
    i = 0
    while i < len(words):
        lit = bash_ast.word_string(words[i])
        if lit is None:
            i += 1
            continue
        if lit == "--":
            return
        if lit in ("-o", "+o"):
            yield lit, False, True
            i += 2  ## skip the option NAME argument
            continue
        if len(lit) > 1 and lit[0] in "-+":
            yield lit, True, False
        i += 1


class ErrexitToggle(Rule):
    """R-011: 'set +e' / 'set +o errexit' (or a '+' cluster containing 'e')
    disables errexit -- forbidden. A '+u'/'+x' with no 'e' is not this rule."""

    id = "R-011"
    waiver_tag = "allow-errexit-toggle"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if bash_ast.command_name(call) != "set":
                continue
            words = bash_ast.args(call)[1:]
            for i, word in enumerate(words):
                lit = bash_ast.word_string(word)
                if lit is None or lit == "--" or not lit.startswith("+"):
                    if lit == "--":
                        break
                    continue
                if lit == "+o":
                    nxt = (bash_ast.word_string(words[i + 1])
                           if i + 1 < len(words) else None)
                    if nxt == "errexit":
                        yield _fail(ctx, "R-011", "R-011 errexit toggle", call)
                        break
                elif "e" in lit[1:]:
                    yield _fail(ctx, "R-011", "R-011 errexit toggle", call)
                    break


class SetOptions(Rule):
    """R-013: shell options must be set by long '-o <name>', ONE per line. A short
    enable of errexit/nounset ('set -e', 'set -eu', 'set -euo pipefail') and more
    than one option group on a single 'set' line ('set -o a -o b') are flagged; a
    lone 'set -o <name>', a 'set --' positional form, and a bare 'set -x'/'set -E'
    (no e/u) are spared. Scanning stops at a bare '--' (rest positional)."""

    id = "R-013"
    waiver_tag = "allow-short-set"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if bash_ast.command_name(call) != "set":
                continue
            short_eu = False
            o_groups = 0
            for lit, is_short, is_o in _set_option_words(call):
                if is_o:
                    o_groups += 1
                elif is_short and lit[0] == "-" and (
                        "e" in lit[1:] or "u" in lit[1:]):
                    short_eu = True
            if short_eu or o_groups > 1:
                yield _fail(
                    ctx, "R-013",
                    "R-013 set options long-form one-per-line", call)


## A shellcheck directive comment: '# shellcheck <body>'. bash_ast.comments()
## yields the text AFTER the '#', so the leading '#' is not in the match.
_SC_SOURCE = re.compile(r'^\s*shellcheck\s+source=(\S+)')
_SC_DEVNULL = re.compile(r'^\s*shellcheck\s+source=/dev/null(?:\s|$)')
_SC_SC1091 = re.compile(r'^\s*shellcheck\s+disable=(?:[A-Z0-9]+,)*SC1091(?![0-9])')


class ShellcheckSourceRelative(Rule):
    """R-080: a 'shellcheck source=' directive path must be script-RELATIVE
    (start with './' or '../') so shellcheck resolves it from the script's own
    directory. An absolute or bare path is flagged."""

    id = "R-080"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for comment in bash_ast.comments(ctx.tree):
            match = _SC_SOURCE.match(comment.get("Text", ""))
            if match and not match.group(1).startswith("."):
                yield _fail(
                    ctx, "R-080",
                    "R-080 shellcheck source= must be relative (start with ./ "
                    "or ../)", comment.get("Pos"))


class ShellcheckSourceDevNull(Rule):
    """R-081: 'shellcheck source=/dev/null' silences SC1091 without letting
    shellcheck follow the real file -- point source= at the file instead."""

    id = "R-081"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for comment in bash_ast.comments(ctx.tree):
            if _SC_DEVNULL.match(comment.get("Text", "")):
                yield _fail(ctx, "R-081", "R-081 source=/dev/null",
                            comment.get("Pos"))


class Sc1091Disable(Rule):
    """R-085 (advisory): a '# shellcheck disable=...SC1091...' on a line
    IMMEDIATELY above or below a '# shellcheck source=' directive is DEAD --
    shellcheck follows the source and never raises SC1091. A disable with no
    adjacent source= is load-bearing (a runtime path shellcheck cannot follow),
    so it is spared. Advisory, waivable with 'allow-sc1091-disable'. The location
    is embedded in the message because a NOTE carries no separate location field."""

    id = "R-085"
    waiver_tag = "allow-sc1091-disable"
    advisory = True

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        comments = list(bash_ast.comments(ctx.tree))
        source_lines = set()
        for comment in comments:
            if _SC_SOURCE.match(comment.get("Text", "")):
                line = (comment.get("Pos") or {}).get("Line")
                if line is not None:
                    source_lines.add(line)
        for comment in comments:
            if not _SC_SC1091.match(comment.get("Text", "")):
                continue
            line = (comment.get("Pos") or {}).get("Line")
            if line is None:
                continue
            if (line - 1) in source_lines or (line + 1) in source_lines:
                directive = ("#" + comment.get("Text", "")).strip()
                yield _note(
                    ctx, "R-085",
                    "R-085 dead SC1091 disable adjacent to a source= directive "
                    "at '%s:%d': %s" % (ctx.path, line, directive), line)


class DoubleSemi(Rule):
    """R-070: a case-arm ';;' terminator ENDING a line must be on its own line,
    not glued to the arm's last command ('foo ;;' / 'foo;;' as the whole line).
    Read from the CaseItem terminator position in the AST, so a ';;' inside a
    string or a '#' comment is never a terminator. The fully-inline arm form
    'case ... ) cmd ;; esac' (real code AFTER the ';;' on the same physical line)
    is EXEMPT (style guide): the rule only targets a ';;' at END-OF-LINE, matching
    the former EOL grep -- so a compact one-line case stays as-is."""

    id = "R-070"

    def applies(self, ctx):
        return super().applies(ctx)

    @staticmethod
    def _at_end_of_line(data, offset):
        """True if only whitespace (or a '#' comment) follows the ';;' whose
        first byte is at OFFSET, up to the newline. Real code after it (the
        fully-inline 'esac' / next pattern) means the ';;' is not end-of-line."""
        index = offset + 2  ## past the ';;'
        length = len(data)
        while index < length and data[index:index + 1] != b"\n":
            char = data[index:index + 1]
            if char in (b" ", b"\t", b"\r"):
                index += 1
                continue
            return char == b"#"  ## a trailing comment counts as end-of-line
        return True

    def _glued_items(self, ctx, data):
        for clause in bash_ast.nodes_of_type(ctx.tree, "CaseClause"):
            dblsemi_ops = bash_ast.case_dblsemi_ops()
            for item in clause.get("Items", []):
                if item.get("Op") not in dblsemi_ops:
                    continue
                pos = item.get("OpPos") or {}
                op_line = pos.get("Line")
                op_offset = pos.get("Offset")
                stmts = item.get("Stmts") or []
                if op_line is None or op_offset is None or not stmts:
                    continue
                if (stmts[-1].get("End") or {}).get("Line") != op_line:
                    continue  ## ';;' already on its own line
                if self._at_end_of_line(data, op_offset):
                    yield item

    def detect(self, ctx):
        data = ctx.source.encode("utf-8")
        for item in self._glued_items(ctx, data):
            yield _fail(ctx, "R-070", "R-070 ';;' on own line", item.get("OpPos"))


class FlowChaining(Rule):
    """R-074: a control-flow keyword (break / continue / return) must not be
    glued onto a preceding statement with ';' ('foo; break'). Detected from a
    COMMAND-position break/continue/return (so a 'return_value=...' assignment is
    not it) whose keyword is preceded, on the same physical line, by a ';'. exit
    is deliberately excluded (a frequent separator inside awk/sed program strings
    and the tolerated one-liner guard idiom)."""

    id = "R-074"
    _KEYWORDS = frozenset({"break", "continue", "return"})

    def applies(self, ctx):
        return super().applies(ctx)

    def _chained_calls(self, ctx, data):
        for call in bash_ast.call_exprs(ctx.tree):
            if bash_ast.command_name(call) not in self._KEYWORDS:
                continue
            start = (call.get("Pos") or {}).get("Offset")
            if start is None:
                continue
            ## Walk back over HORIZONTAL whitespace only (never a newline, so a
            ## keyword on its own line whose previous line ends in ';' is spared).
            i = start - 1
            while i >= 0 and data[i:i + 1] in (b" ", b"\t"):
                i -= 1
            if i >= 0 and data[i:i + 1] == b";":
                yield call, i

    def detect(self, ctx):
        data = ctx.source.encode("utf-8")
        for call, _semi in self._chained_calls(ctx, data):
            yield _fail(
                ctx, "R-074", "R-074 ';'-chained break/continue/return", call)


class InterpreterPrepend(Rule):
    """R-102: run a script by its shebang, not by prepending 'bash'/'sh' ('bash
    ci/build', 'sh foo.sh'). Command position comes from the AST, so 'du -sh
    /path' (command is du) and 'wrapper.sh /etc/x' (command is wrapper.sh) are
    not mistaken for an 'sh' prepend. Flags when the FIRST operand is a script:
    a literal path with a '.sh'/'.bsh'/'.bash' extension or containing a '/'. A
    flag ('bash -c', 'bash --norc') or a variable/quoted operand is spared.

    (Shell files only for now; the embedded shell of a workflow 'run:' block --
    the former grep also scanned .yml -- is a follow-up on WorkflowInlineShell.)"""

    id = "R-102"
    _SCRIPT_EXT = (".sh", ".bsh", ".bash")
    ## Long options whose VALUE is the next word (a config path, not the script).
    _VALUE_OPTS = frozenset({"--rcfile", "--init-file"})

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if bash_ast.command_basename(call) not in ("bash", "sh"):
                continue
            ## Skip leading OPTIONS to reach the script operand, so 'bash -x
            ## build.sh' is caught, not just 'bash build.sh'. Handle the forms
            ## that would otherwise misfire: '--' ends options (the next word IS
            ## the script); a '-c' cluster is an inline PROGRAM (R-192) and a
            ## '-n' cluster is a noexec syntax-check -- neither runs the script;
            ## '-s' reads the script from STDIN; '-o'/'-O'/'--rcfile' take a
            ## VALUE word that is not the script.
            script = None
            skip_next = False
            after_ddash = False
            for word in bash_ast.args(call)[1:]:
                operand = bash_ast.word_string(word)
                if operand is None:
                    break  ## a variable/expanded operand -> spared
                if skip_next:
                    skip_next = False
                    continue
                if after_ddash:
                    script = operand
                    break
                if operand == "--":
                    after_ddash = True
                    continue
                if operand[:1] in ("-", "+") and len(operand) > 1:
                    cluster = operand[1:]
                    is_long = operand[:2] in ("--", "++")
                    if not is_long and ("c" in cluster or "n" in cluster):
                        script = None
                        break
                    if not is_long and "s" in cluster:
                        break  ## '-s' -> script comes from stdin, no file
                    ## '-o'/'-O' take the NEXT WORD as their option-name argument
                    ## ('set -o pipefail'); bash consumes that word regardless of
                    ## where o/O sits in a short cluster -- '-oe pipefail' and '-eo
                    ## pipefail' BOTH eat 'pipefail', leaving the other letters as
                    ## their own flags (verified against stock bash). So any short
                    ## cluster carrying o/O skips the next word; the script follows.
                    if operand in self._VALUE_OPTS \
                            or (not is_long and ("o" in cluster or "O" in cluster)):
                        skip_next = True
                    continue
                script = operand
                break
            if script is not None and (
                    script.endswith(self._SCRIPT_EXT) or "/" in script):
                yield _fail(ctx, "R-102",
                            "R-102 interpreter prepend (use shebang)", call)


class TrapInline(Rule):
    """R-051: a 'trap' handler must be a named function, not an inline command
    string ('trap "rm -f ${t}" EXIT'). Spared: an unquoted name ('trap cleanup
    EXIT'), an empty handler ('trap "" EXIT' clears it), and the parameterized
    dispatch idiom -- a quoted string that is exactly ONE name (function or
    '${var}') followed by VARIABLE-expansion arguments only ('trap "$h $sig"
    "$sig"'), since bash passes the handler no signal argument. A literal
    argument anywhere ('${cmd} -f x') keeps it flagged. Scoped to real 'trap'
    calls from the AST, so a 'trap' in a comment or a string is not a live trap."""

    id = "R-051"
    ## Opening quote, one name (function or ${var}/$var/name), then variable
    ## arguments only, then the matching closing quote. Anchored to the WHOLE
    ## handler so any literal argument breaks the match and the trap is flagged.
    _ALLOW = re.compile(
        r"""^(['"])(?:\$\{[A-Za-z_]\w*\}|\$?[A-Za-z_]\w*)"""
        r"""(?:\s+\$\{?[A-Za-z_]\w*\}?)*\1$""")

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if bash_ast.command_name(call) != "trap":
                continue
            call_args = bash_ast.args(call)
            if len(call_args) < 2:
                continue
            raw = bash_ast.word_source(call_args[1], ctx.source)
            if not raw or raw[0] not in "'\"":
                continue  ## unquoted -> a named function/reset, spared
            if len(raw) >= 2 and not raw[1:-1]:
                continue  ## empty handler ('' / "") clears the trap, spared
            if self._ALLOW.match(raw):
                continue  ## name + variable args -> dispatch idiom, spared
            yield _fail(ctx, "R-051", "R-051 trap inline command", call)


def _printf_calls(tree):
    """(stmt, call) for every COMMAND-position printf. From the AST, so a printf
    inside a single-quoted awk program, inside another printf's data string, or
    in a '#' comment is not a shell printf and is never yielded -- the quote/
    comment tracking the former line walker hand-rolled is free here."""
    for stmt in bash_ast.iter_stmts(tree):
        cmd = stmt.get("Cmd")
        if (isinstance(cmd, dict) and cmd.get("Type") == "CallExpr"
                and bash_ast.command_basename(cmd) == "printf"):
            yield stmt, cmd


def _format_interpolates(raw):
    """True if a printf format word's SOURCE can interpolate a '$' or backtick --
    one appears OUTSIDE a single-quoted '...' segment. Single quotes suppress ALL
    expansion and cannot be escaped inside, so a '$' within '...' is literal;
    adjacent segments simply concatenate ('x''$y' is two literal segments, 'x'$y
    interpolates $y). A backslash outside single quotes escapes the next char.

    Double-quote context is tracked: inside a "..." segment a "'" is a LITERAL
    apostrophe (an English contraction, 'don''t'), NOT a quote opener, while '$'
    and backtick STILL interpolate. Ignoring this read a stray apostrophe as
    opening a single-quoted run and skipped a real '$var' after it -- a
    format-injection false NEGATIVE (printf "don't $x")."""
    i, n = 0, len(raw)
    in_double = False
    while i < n:
        c = raw[i]
        if in_double:
            if c == "\\":
                i += 2
            elif c == '"':
                in_double = False
                i += 1
            elif c in "$`":
                return True
            else:
                i += 1
        elif c == "'":
            close = raw.find("'", i + 1)
            i = n if close == -1 else close + 1
        elif c == '"':
            in_double = True
            i += 1
        elif c == "\\":
            i += 2
        elif c == "$" and i + 1 < n and raw[i + 1] == "'":
            ## ANSI-C '$'...'': backslash-escape DECODING only, NO parameter/command
            ## expansion, so a '$' or backtick inside is literal and it never
            ## interpolates. Skip to the closing UNESCAPED "'" (a "\\'" is escaped).
            i += 2
            while i < n:
                if raw[i] == "\\":
                    i += 2
                elif raw[i] == "'":
                    i += 1
                    break
                else:
                    i += 1
        elif c in "$`":
            return True
        else:
            i += 1
    return False


def _printf_format(call, source):
    """(inner, single_quoted) for a printf CALL's format argument, or (None,
    False) if it has none. The format operand is found via the SHARED robust option
    scan (h.printf_format_word, the same scan R-063 uses for the -v target): '-v
    NAME', attached '-vNAME', a quoted/escaped '-v', and '--' are all skipped -- so
    a spelled '-v' can no longer smuggle the real format past R-030. inner is the
    format with its surrounding quotes stripped; single_quoted marks a format that
    cannot interpolate (see the quote-segment scan below)."""
    word = h.printf_format_word(call)
    if word is None:
        return None, False
    raw = bash_ast.word_source(word, source)
    if not raw:
        return None, False
    ## Strip the outer quotes for the display / allowed-verb comparison when the
    ## whole word is ONE quoted string; a concatenation keeps its raw form.
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        inner = raw[1:-1]
    else:
        inner = raw
    ## single_quoted := the format cannot interpolate. Parse quote SEGMENTS, not the
    ## outer chars: 'x'$name'y' interpolates $name (concatenated UNQUOTED), but
    ## 'x''$name' is two single-quoted segments where $name stays literal.
    return inner, not _format_interpolates(raw)


class BareNewlinePrintf(Rule):
    """R-031: a printf that emits a newline must pass the data explicitly --
    'printf \\n' (newline baked into the format) or a bare 'printf %s\\n' with the
    data argument omitted must be 'printf %s\\n' "". Flags a printf whose format
    is '(%s)?\\n+' and that carries NO data argument (a trailing '#' comment is
    not a data argument)."""

    id = "R-031"
    waiver_tag = "printf-format"
    ## finding is DISPLAYED as the composite "R-030/R-031"; honor that spelling as
    ## an override too, so the tag a user copies from the finding actually works.
    override_ids = ("R-030/R-031",)
    _NEWLINE_ONLY = re.compile(r'^(?:%s)?(?:\\n)+$')

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for _stmt, call in _printf_calls(ctx.tree):
            call_args = bash_ast.args(call)
            fmt_word = h.printf_format_word(call)
            ## Skip when: no format; a '-v' target (writes to a var, emits nothing);
            ## or a DATA argument follows the format. '--' / '-v NAME' are OPTIONS,
            ## not the data arg -- 'printf -- \n' still needs the explicit "" (the old
            ## 'len(args) != 2' missed it by counting '--' as a data argument).
            if fmt_word is None or h.printf_v_target(call) is not None \
                    or call_args[-1] is not fmt_word:
                continue
            inner, _single = _printf_format(call, ctx.source)
            if inner is not None and self._NEWLINE_ONLY.match(inner):
                yield _fail(
                    ctx, "R-030/R-031",
                    'R-030/R-031 newline printf needs explicit "" arg', call)


## A '$' or backtick in a double-quoted / unquoted format is the ONLY way data
## reaches the format at runtime (a '$var' / '$(...)' / '`...`' expansion). A
## format with neither is a fixed literal that interpolates nothing, whatever
## printf verbs it spells. (A backslash-escaped '\$' is still matched -- a rare
## conservative over-flag whose fix is the same trivial single-quote.)
_PRINTF_EXPANSION = re.compile(r'[$`]')


_R030_REDIR_OPS = None


def _r030_redir_ops():
    """{op_code: kind} for the output redirections the numeric-probe exemption
    tracks, learned from shfmt itself (op codes are not a stable public API).
    kind: 'file' ('>' '>>' '>|' write fd N), 'all' ('&>' '&>>' write fds 1+2),
    'dup' ('>&' copies another fd). Cached."""
    global _R030_REDIR_OPS
    if _R030_REDIR_OPS is None:
        ops = {}
        for snippet, kind in (("a > f", "file"), ("a >> f", "file"),
                              ("a >| f", "file"), ("a &> f", "all"),
                              ("a &>> f", "all"), ("a 2>&1", "dup")):
            for stmt in bash_ast.iter_stmts(bash_ast.parse(snippet)):
                for redirect in stmt.get("Redirs") or []:
                    ops[redirect.get("Op")] = kind
        _R030_REDIR_OPS = ops
    return _R030_REDIR_OPS


def _discards_stdout_and_stderr(stmt):
    """True if STMT's redirections, applied left to right as bash does, leave
    BOTH fd 1 and fd 2 pointing at /dev/null ('>/dev/null 2>&1', '&>/dev/null').
    '2>&1 >/dev/null' leaves stderr on the original stdout -> False."""
    ops = _r030_redir_ops()
    fds = {1: "out", 2: "err"}
    for redirect in stmt.get("Redirs") or []:
        kind = ops.get(redirect.get("Op"))
        if kind is None:
            continue
        number = (redirect.get("N") or {}).get("Value")
        target = bash_ast.word_string(redirect.get("Word"))
        dest = "null" if target == "/dev/null" else "other"
        if kind == "all":
            fds[1] = fds[2] = dest
        elif kind == "file":
            fds[int(number) if number else 1] = dest
        elif number is None and target is not None and not target.isdigit():
            fds[1] = fds[2] = dest  ## '>&FILE' is the '&>FILE' spelling
        else:
            source_fd = int(target) if target and target.isdigit() else None
            ## source_fd None (a non-numeric dup target) is not an fd we track, so
            ## it resolves to "other" -- the same value fds.get(None, ...) returned,
            ## now without handing dict.get an int|None key (mypy arg-type).
            fds[int(number) if number else 1] = (
                fds.get(source_fd, "other") if source_fd is not None else "other")
    return fds[1] == "null" and fds[2] == "null"


class PrintfFormatString(Rule):
    """R-030: a printf format is exactly '%s\\n', '%s' or '%s\\0'; all text goes
    in the data argument. Two checks, one finding per call:
      - INJECTION (any printf, '-v' included): a double-quoted / unquoted format
        with a '$' or backtick reads data INTO the format.
      - FIXED FORMAT: any other literal format ('%d', '%-12s', 'x: %s\\n') is
        flagged. Exempt: 'printf -v' (R-041, builds a string, emits nothing);
        a '%q'-only format (shell-escaping); the numeric probe, a '%d'-only format
        whose stdout AND stderr go to /dev/null (its failure IS the check); a
        newline-only format with no data argument (R-031 reports that one).
    Judged from the AST format word (word_string), so '%s\\n', "%s\\n", %s\\\\n and
    $'%s\\n' are the same allowed format."""

    id = "R-030"
    waiver_tag = "printf-format"
    _ALLOWED = frozenset({
        "%s", "%s\\n", "%s\\0", "%q", "%q\\n", "%b", "%b\\n", "0x%x", "%x"})
    _FIXED_OK = frozenset({"%s\\n", "%s", "%s\\0", "%q", "%q ", "%q\\n"})
    _NUMERIC_PROBE = re.compile(r'^(?:%d)+$')

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        for stmt, call in _printf_calls(ctx.tree):
            inner, single_quoted = _printf_format(call, ctx.source)
            if inner is None:
                continue
            if (not single_quoted and inner not in self._ALLOWED
                    and _PRINTF_EXPANSION.search(inner) is not None):
                yield _fail(
                    ctx, "R-030",
                    "R-030 printf format string must not interpolate data "
                    "('$'/'`') -- put the data in the argument, not the format",
                    call)
                continue
            if h.printf_v_target(call) is not None:
                continue
            fmt_word = h.printf_format_word(call)
            literal = bash_ast.word_string(fmt_word)
            if literal is None or literal in self._FIXED_OK:
                continue
            if (self._NUMERIC_PROBE.match(literal)
                    and _discards_stdout_and_stderr(stmt)):
                continue
            if (bash_ast.args(call)[-1] is fmt_word
                    and BareNewlinePrintf._NEWLINE_ONLY.match(literal)):
                continue
            shown = literal.replace("\n", "\\n")
            if len(shown) > 40:
                shown = shown[:37] + "..."
            yield _fail(
                ctx, "R-030",
                "R-030 printf format string must be '%s\\n' (or '%s' / '%s\\0'), "
                "not '" + shown + "' -- put the text in the data: "
                "printf '%s\\n' \"prefix ${var} suffix\"", call)


class HeaderFirst(Rule):
    """R-002: a '## style-ok:' waiver must sit BELOW the '## Copyright' header,
    not above it. Flag when the first header-comment 'style-ok:' line precedes
    the first '## Copyright' line (both anchored to a real '##' header comment,
    so a mention inside a string or echo does not count)."""

    id = "R-002"
    _STYLE = re.compile(r'^[ \t]*##[ \t]*style-ok:')
    _COPYRIGHT = re.compile(r'^[ \t]*##[ \t]+Copyright')

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        style_line = copyright_line = None
        for number, line in enumerate(ctx.source.split("\n"), 1):
            if style_line is None and self._STYLE.match(line):
                style_line = number
            if copyright_line is None and self._COPYRIGHT.match(line):
                copyright_line = number
        if (style_line is not None and copyright_line is not None
                and style_line < copyright_line):
            yield model.fail(
                "R-002",
                "R-002 header: '## style-ok' at line %d precedes '## Copyright' "
                "at line %d; move the waiver below the header"
                % (style_line, copyright_line), ctx.path, style_line)


## The seven strict-mode directives R-010 requires, matched WHOLE-LINE at column
## zero (a directive repeated seven times must not satisfy the block).
_STRICT_DIRECTIVES = (
    "set -o errexit", "set -o nounset", "set -o pipefail", "set -o errtrace",
    "shopt -s inherit_errexit", "shopt -s shift_verbose", "export LC_ALL=C",
)
_STRICT_HEADER_LINES = 160
_GUARD_ERREXIT = re.compile(r'^[ \t]+set -o errexit[ \t]*$', re.MULTILINE)
_INDENTED_NOUNSET = re.compile(r'^[ \t]+set -o nounset[ \t]*$', re.MULTILINE)
_INDENTED_PIPEFAIL = re.compile(r'^[ \t]+set -o pipefail[ \t]*$', re.MULTILINE)
_INDENTED_ERRTRACE = re.compile(r'^[ \t]+set -o errtrace[ \t]*$', re.MULTILINE)
_INHERIT_ERREXIT = re.compile(r'^[ \t]*shopt -s inherit_errexit[ \t]*$',
                              re.MULTILINE)
_SHIFT_VERBOSE = re.compile(r'^[ \t]*shopt -s shift_verbose[ \t]*$',
                            re.MULTILINE)
_INDENTED_LC_ALL = re.compile(r'^[ \t]+export LC_ALL=C[ \t]*$', re.MULTILINE)
## A call to the sanctioned helper enable_lc_all_c (helper-scripts
## manage_lc_all_c.bsh) exports LC_ALL=C, so an indented call satisfies the LC_ALL
## directive in a dual-mode script's in-main() strict block, same as the literal.
_INDENTED_ENABLE_LC_ALL = re.compile(r'^[ \t]+enable_lc_all_c[ \t]*$',
                                     re.MULTILINE)
## enable_lc_all_c pins LC_ALL only when its DEFINING helper is actually sourced:
## the call is the sole directive whose presence does not imply its own effect
## (the six set/shopt builtins and the literal 'export LC_ALL=C' are self-contained;
## an UNSOURCED enable_lc_all_c is 'command not found', LC_ALL left unpinned). So
## the credit below requires manage_lc_all_c.bsh to be the FILE actually sourced:
## the first token after 'source'/'.' ENDS in that name (then a token boundary --
## whitespace, EOL, quote, redirect or a shell operator). The operand class stops
## at a statement/redirect operator (';' '|' '&' '<' '>' '(' ')'), so the name
## cannot be reached across one into a separate command or comment. This rejects
## the name appearing as a later argument ('source other.sh manage_lc_all_c.bsh'),
## in a trailing comment -- spaced ('source /dev/null # manage_lc_all_c.bsh') OR
## operator-joined ('source /dev/null;#manage_lc_all_c.bsh') -- past a pipe
## ('source /dev/null|cat manage_lc_all_c.bsh'), as a filename PREFIX
## ('...manage_lc_all_c.bsh.bak'), and the '# shellcheck source=' directive line.
## Fail-safe UNDER-credit (R-010 stays over-strict, never a false green): a quoted
## path CONTAINING SPACES ('source "/opt/my helpers/manage_lc_all_c.bsh"') is not
## matched -- recognizing it needs quote-state parsing (the bash parser the gate
## deliberately will not build), and helper paths have no spaces.
_SOURCES_MANAGE_LC_ALL = re.compile(
    r'^[ \t]*(?:source|\.)[ \t]+[^\s;|&<>()]*manage_lc_all_c\.bsh["\']?'
    r'(?=[ \t;|&#)<>]|$)',
    re.MULTILINE)
## A source-able guarded script keeps its strict block inside main() (so sourcing
## does not leak it); top-level errexit must then come from the '#!/bin/bash -e'
## shebang -- the sourceable skill's canonical skeleton. _SHEBANG_BASH_FLAG captures a
## '#!...bash <bundle>' whose single post-interpreter word is a short-flag bundle: a
## Linux shebang passes the WHOLE post-interpreter tail as ONE argv word, so only a
## single bundle counts -- a split '-u -e', a long '-o errexit', a trailing word
## ('-e extra') or a CRLF ('-e\r') leaves more than one word / a stray byte at end of
## line and does not match. Optional whitespace after '#!' is allowed (the kernel skips
## it, so '#! /bin/bash -e' counts). The match anchors to the bash INTERPRETER token,
## so '#!/usr/bin/env bash -e' (env is the interpreter, 'bash -e' its single broken arg)
## does not match -- the no-whitespace run before 'bash' cannot cross the space after
## env. (An '#!/usr/bin/env -S bash -e', which env -S would split, is likewise not
## modelled and stays flagged: no sourceable script uses it, and it is not a regression.)
_SHEBANG_BASH_FLAG = re.compile(r'^#![ \t]*[^ \t]*bash[ \t]+-([A-Za-z]+)[ \t]*$')


def _shebang_enables_errexit(first_line):
    """True if FIRST_LINE is a '#!...bash' shebang whose single short-flag bundle turns
    errexit on. The bundle must contain 'e' AND no value-taking flag ('-o'/'-c'/'-O'
    would consume the absent next word, so bash aborts 'invalid option' and errexit is
    never set, e.g. '#!/bin/bash -euo'). The top-level 'source' guard is read off the
    AST (_guarded_source_spans), not a regex a comment / continuation / CRLF could fool."""
    match = _SHEBANG_BASH_FLAG.match(first_line)
    if match is None:
        return False
    bundle = match.group(1)
    return "e" in bundle and not set("ocO") & set(bundle)


def _toplevel_calls(tree, names, spans):
    """Yield (call, line) for every CallExpr whose command name is in NAMES and whose
    offset is OUTSIDE every (start, end) in SPANS -- the regions whose calls do not
    count for the CALLER's question (the two detect() scans pass different sets; see
    there). A name appearing only inside a quoted string or here-document is not a
    CallExpr, so it is never yielded (no text-scan false positives)."""
    for call in bash_ast.call_exprs(tree):
        if bash_ast.command_name(call) not in names:
            continue
        pos = call.get("Pos") or {}
        offset = pos.get("Offset")
        if offset is None or any(s <= offset < e for s, e in spans):
            continue
        yield call, pos.get("Line")


def _was_executed_guard_body_spans(tree):
    """(start, end) spans of the then/elif/else bodies of every TOP-LEVEL `if` that
    both (a) carries a was_executed/was_sourced guard CALL in the cond of ANY branch
    of its if/elif chain AND (b) is the TERMINAL top-level construct -- no further
    top-level statement runs after it. Such a guard gates the script's executed block
    from WITHIN: a 'source' in its body sits beside the main() the guard reaches, not
    as a load that falls THROUGH the guard into a main() run unconditionally AFTER the
    block. When top-level code DOES follow the guarded if ('if was_sourced ...; then
    ...; else source x; fi' then 'main "$@"'), the branch that runs on direct
    EXECUTION falls through to it on a failed source -- the R-010 hazard -- so the body
    is NOT excluded. A source in a NON-guard conditional ('[ -f x ] && source x',
    'if [ -f x ]; then source x; fi') also stays in scope; only the guard body is
    excluded, NOT the whole conditional-span set the errexit scan uses. A guard nested
    in a function never reaches here -- the whole function is already a boundary span
    the source scan excludes."""
    guard_offsets = [
        offset
        for call in bash_ast.call_exprs(tree)
        if bash_ast.command_name(call) in ("was_executed", "was_sourced")
        for offset in [(call.get("Pos") or {}).get("Offset")]
        if offset is not None]
    if not guard_offsets:
        return []

    def flatten(stmts):
        ## A top-level brace group '{ ...; }' (Type Block) runs UNCONDITIONALLY in
        ## the parent shell, so its statements are top-level for fall-through: a
        ## guarded if there, and any code after it, count the same as if unwrapped.
        ## A subshell '( ... )' is NOT flattened -- it is already a boundary span.
        out = []
        for stmt in stmts or []:
            cmd = stmt.get("Cmd")
            if isinstance(cmd, dict) and cmd.get("Type") == "Block":
                out.extend(flatten(cmd.get("Stmts")))
            else:
                out.append(stmt)
        return out

    top_stmts = flatten(tree.get("Stmts"))
    spans = []

    def add(stmts):
        span = h.stmt_list_span(stmts)
        if span is not None:
            spans.append(span)

    def cond_has_guard(cond):
        span = h.stmt_list_span(cond)
        return span is not None and any(span[0] <= o < span[1] for o in guard_offsets)

    for stmt in top_stmts:
        cmd = stmt.get("Cmd")
        if not (isinstance(cmd, dict) and cmd.get("Type") == "IfClause"):
            continue
        guarded = cond_has_guard(cmd.get("Cond"))
        els = cmd.get("Else")
        while isinstance(els, dict):
            guarded = guarded or cond_has_guard(els.get("Cond"))
            els = els.get("Else")
        if not guarded:
            continue
        end = (stmt.get("End") or {}).get("Offset")
        if end is not None and any(
                (other.get("Pos") or {}).get("Offset", -1) >= end
                for other in top_stmts):
            ## Top-level code runs after the guarded if -> a source in ANY branch
            ## can fall through to it on direct execution, so it stays flagged.
            continue
        add(cmd.get("Then"))
        els = cmd.get("Else")
        while isinstance(els, dict):
            add(els.get("Then"))
            add(els.get("Stmts"))
            els = els.get("Else")
    return spans


## Command names whose simple '|| <name>' tail keeps a failed top-level source from
## SILENTLY reaching main(): 'true'/':' mark it optional, 'exit' aborts. 'return' is
## NOT a guard: a top-level 'return' in an EXECUTED script (the path the was_executed
## guard gates) only warns and CONTINUES -- it aborts a function or a sourced file,
## not the executed top level -- so a failed 'source || return' still reaches main().
## '|| echo warn' is NOT a guard either (execution continues with the source failed,
## the R-010 hazard). A COMPOUND handler ('|| { ...; }', '|| ( ... )') is
## conservatively treated as none -- no in-tree guard uses one, and a subshell
## '( exit )' would not abort the parent anyway.
_SOURCE_GUARD_HANDLERS = frozenset(("true", ":", "exit"))


def _toplevel_source_offsets(tree):
    """SORTED byte offsets of every 'source'/'.' CallExpr in TREE, computed ONCE so the
    guard scan can test 'does this operand hold a source' by a binary search over a span
    instead of re-walking each nested subtree -- which turned a long '|| '-chain, or many
    separate 'source || exit' statements, into O(n^2) work (a DoS on contributor shell)."""
    return sorted(
        off
        for call in bash_ast.call_exprs(tree)
        if bash_ast.command_name(call) in ("source", ".")
        for off in [(call.get("Pos") or {}).get("Offset")]
        if off is not None)


def _stmt_has_source(stmt, src_offsets):
    """True if a precomputed (SORTED) source offset falls within STMT's byte span --
    equivalent to 'STMT's subtree holds a source' but via a binary search, not a subtree
    walk and not a linear scan of the offsets (so the whole guard scan stays near-linear
    even with many sources)."""
    start = (stmt.get("Pos") or {}).get("Offset")
    end = (stmt.get("End") or {}).get("Offset")
    if start is None or end is None:
        return False
    index = bisect.bisect_left(src_offsets, start)
    return index < len(src_offsets) and src_offsets[index] < end


def _failure_propagates(stmt, src_offsets):
    """True if a failed 'source' inside STMT makes STMT's exit status non-zero, so an
    outer '|| <handler>' observes the failure (the source cannot silently fall through
    to main()). Models bash's status rules:
      - '!' negation flips a failure to success -> masks.
      - 'X && Y': a source failure in EITHER operand becomes the list status (X by
        short-circuit, Y by being last), so both sides must propagate; a side holding no
        source (a '[[ ]]' TestClause / '(( ))' ArithmCmd test) propagates trivially.
      - 'X || Y': Y runs only when X failed, so a source in X is MASKED (Y may succeed);
        only a source in Y (whose status IS the list status) propagates.
      - a pipe ('source | cmd', no pipefail) yields the last stage's status -> masks.
      - a brace group / subshell / other compound can end in a later command -> masks.
    Iterative down the left spine so a deep '&&'/'||' chain cannot overflow the stack
    (bash_ast.iter_nodes is iterative for the same reason). Source membership is tested
    against SRC_OFFSETS (precomputed once) so the walk stays linear."""
    and_ops = bash_ast.and_op()
    or_ops = bash_ast.or_op()
    while isinstance(stmt, dict):
        ## '!' masks only when it negates a SOURCE (flipping that source's failure to
        ## success). A negation with no source ('! false && source') does not swallow a
        ## later source failure, so it must not disqualify the guard.
        if stmt.get("Negated") and _stmt_has_source(stmt, src_offsets):
            return False
        cmd = stmt.get("Cmd") or {}
        kind = cmd.get("Type")
        op = cmd.get("Op")
        if kind == "BinaryCmd" and op in and_ops:
            if not _failure_propagates(cmd.get("Y"), src_offsets):
                return False
            stmt = cmd.get("X")
            continue
        if kind == "BinaryCmd" and op in or_ops:
            if _stmt_has_source(cmd.get("X"), src_offsets):
                return False
            stmt = cmd.get("Y")
            continue
        if kind == "BinaryCmd":
            return False          # pipe: the status is the last stage, not the source
        if kind == "CallExpr":
            return True
        ## A leaf command that cannot hold a top-level 'source' (a '[[ ]]' test, a
        ## '(( ))' arithmetic command, a declaration) propagates trivially; a compound
        ## that CAN end in a later command (brace group, subshell, if/case/loop) masks.
        return not _stmt_has_source(stmt, src_offsets)
    return False


def _guarded_source_spans(tree):
    """(start, end) spans of the LEFT operand of every '|| <handler>' that genuinely
    aborts/marks a failed top-level 'source' -- so the failure cannot silently fall
    through the was_executed guard into main(). A span is taken only when:
      - the handler (right operand) names a command in _SOURCE_GUARD_HANDLERS;
      - the handler stmt carries NO redirection (one that fails to open would run
        BEFORE the handler, so bash never reaches it);
      - the handler is not negated ('! exit' terminates only with valid args, and no
        real guard is negated) and, for 'exit', carries at most one argument ('exit 1 2'
        is "too many arguments" and RETURNS without terminating); and
      - the left operand PROPAGATES the source's failure status (_failure_propagates):
        a left that MASKS it ('source || echo', 'source | cmd', '! source',
        '{ source; cmd; }', a subshell) is NOT a guard.
    AST-based, so a trailing comment, a line-continuation, or a CRLF before the '||'
    cannot hide the guard. A 'cond || source || <handler>' (source as the LAST operand)
    is a deliberate conditional load ('[ -f cached ] || source regen || exit'): the
    source runs only when cond fails, and its own failure then reaches the handler, so
    it is spared."""
    or_ops = bash_ast.or_op()
    src_offsets = _toplevel_source_offsets(tree)
    if not src_offsets:
        return []        # no source anywhere -> no span can ever be consulted
    spans = []
    for node in bash_ast.iter_nodes(tree):
        if not isinstance(node, dict):
            continue
        ## NODE is the STATEMENT wrapping the '|| <handler>' list (its Cmd is the
        ## BinaryCmd), read via Cmd so the statement's own modifiers are in reach.
        binary = node.get("Cmd")
        if not (isinstance(binary, dict) and binary.get("Type") == "BinaryCmd"
                and binary.get("Op") in or_ops):
            continue
        ## A backgrounded list ('source || exit &') runs the whole AND-OR list in a
        ## subshell: 'exit' cannot abort the parent and the source never loads into it,
        ## so it is not a guard.
        if node.get("Background"):
            continue
        right = binary.get("Y") or {}
        ## A redirection on the handler can fail to open BEFORE the handler runs.
        if right.get("Redirs"):
            continue
        handler_cmd = right.get("Cmd") or {}
        handler = bash_ast.command_name(handler_cmd)
        if handler not in _SOURCE_GUARD_HANDLERS:
            continue
        ## A negated handler is NOT a reliable abort: '! true'/'! :' continue, and
        ## '! exit' terminates only when exit's args are valid -- '! exit 1 2' hits
        ## "too many arguments", RETURNS, and the '!' flips that to success. No real
        ## guard is negated, so none count.
        if right.get("Negated"):
            continue
        ## 'exit' aborts only with at most one argument: 'exit 1 2' is "too many
        ## arguments" and RETURNS without terminating, so a multi-arg exit is not a
        ## guard ('true'/':' mark the source optional regardless of args). A single arg
        ## that WORD-SPLITS at runtime ('exit $VAR' with VAR="1 2") is deliberately NOT
        ## modelled: exit codes are not multi-word, an unquoted expansion is already an
        ## SC2086 lint, and separating it from the valid 'exit $?' / 'exit "$rc"' would
        ## mean reimplementing bash word-splitting -- do NOT add that here.
        if handler == "exit" and len(bash_ast.args(handler_cmd)) > 2:
            continue
        left = binary.get("X") or {}
        ## No source in the left operand -> nothing to guard and the span would never be
        ## consulted; skip it (so a long sourceless '|| '-chain is not re-walked).
        if not _stmt_has_source(left, src_offsets):
            continue
        if not _failure_propagates(left, src_offsets):
            continue
        start = (left.get("Pos") or {}).get("Offset")
        end = (left.get("End") or {}).get("Offset")
        if start is not None and end is not None:
            spans.append((start, end))
    return spans


def _set_enables_errexit(call):
    """True if a 'set' CallExpr turns errexit ON -- 'set -o errexit' or a
    short-flag bundle carrying 'e' (-e, -eu, -euo ...). Scans up to a bare '--'
    (end-of-options makes the rest positional)."""
    toks = [bash_ast.word_lit(word) for word in bash_ast.args(call)][1:]
    index = 0
    while index < len(toks):
        tok = toks[index]
        if tok is None:
            index += 1
            continue
        if tok == "--":
            break
        if tok == "-o":
            if index + 1 < len(toks) and toks[index + 1] == "errexit":
                return True
        elif tok.startswith("-") and not tok.startswith("--") and "e" in tok[1:]:
            return True
        index += 1
    return False


class StrictModeBlock(Rule):
    """R-010: an executed script must enable the seven-directive strict-mode
    block (set -o errexit/nounset/pipefail/errtrace, shopt -s inherit_errexit/
    shift_verbose, export LC_ALL=C) at column zero in its first 160 lines.

    Exempt: '## style-ok: no-strict' (a sourced-only fragment must not leak
    strict mode into the sourcing shell). Source-able DUAL-mode scripts keep zero
    column-zero strict lines and guard the block behind a was_executed()/
    was_sourced() check -- those are exempt from the all-seven rule, but when an
    indented 'set -o errexit' is present, the rest of the block
    (nounset/pipefail/errtrace, inherit_errexit, shift_verbose, export LC_ALL=C) is
    still required -- the copied-in lines authors forget. That presence check is
    whole-file (the block may live in the guard body OR in a main()/helper it
    calls), a deliberate approximation -- see the note in detect(). A partial
    top-level block (1..6) is not clean and stays subject to the all-seven
    check."""

    id = "R-010"
    waiver_tag = "no-strict"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        source = ctx.source
        header = "\n".join(source.split("\n")[:_STRICT_HEADER_LINES])
        header_lines = set(line.strip("\r") for line in header.split("\n"))
        ## A call to the sanctioned helper enable_lc_all_c (helper-scripts
        ## manage_lc_all_c.bsh) exports LC_ALL=C deterministically, so it satisfies
        ## the LC_ALL directive wherever a literal 'export LC_ALL=C' is required --
        ## the literal is NOT the only accepted way to pin the locale. Matched at the
        ## SAME indentation the block lives at: COLUMN ZERO here, so a non-dual-mode
        ## script's enable_lc_all_c counts toward the all-seven header total but an
        ## indented one (a dual-mode script's, inside main()) does NOT inflate the
        ## column-zero total that keeps `present == 0` -- the indented form is
        ## accepted in the dual-mode branch below instead.
        ##
        ## SCOPE (settled -- a recurring ai-review finding): enable_lc_all_c is
        ## credited by RAW TEXT like every other strict directive, NOT the AST
        ## command-position check used for the was_executed guard below (that is
        ## reserved for the guard, where a false match EXEMPTS the whole script; a
        ## directive-presence count credits text, so a contrived heredoc/comment
        ## line over-credits EXACTLY as a literal 'export LC_ALL=C' in the same
        ## position already does -- a rule-wide property, no author writes it).
        ## BUT enable_lc_all_c is the ONE directive whose presence does not imply
        ## its effect: the six set/shopt builtins and literal 'export LC_ALL=C' are
        ## self-contained, while an UNSOURCED enable_lc_all_c is 'command not found'
        ## (LC_ALL left unpinned -- a realistic accident, not a forge). So the
        ## credit additionally requires manage_lc_all_c.bsh to be sourced
        ## (_SOURCES_MANAGE_LC_ALL): a raw co-presence text check, NOT AST, so the
        ## raw-text model holds. A shadowing redefinition is the same sourced-helper
        ## trust the gate places in every helper; that contrived case is accepted.
        sources_lc_all_helper = bool(_SOURCES_MANAGE_LC_ALL.search(source))
        present = sum(
            1 for directive in _STRICT_DIRECTIVES
            if directive in header_lines
            or (directive == "export LC_ALL=C"
                and "enable_lc_all_c" in header_lines
                and sources_lc_all_helper))
        ## COMMAND-POSITION check, not a substring scan: only a real
        ## was_executed()/was_sourced() CALL exempts the script. A mention in a
        ## string ('echo "was_executed"') or elsewhere must NOT disable the
        ## strict-mode requirement (the substring form did, a silent bypass).
        guarded = any(
            bash_ast.command_name(call) in ("was_executed", "was_sourced")
            for call in bash_ast.call_exprs(ctx.tree))
        ## Source-able shebang: a guarded script runs its TRUE top level with errexit
        ## OFF unless '#!/bin/bash -e' supplies it (a top-level 'set -o errexit' would
        ## leak into a sourcing shell, which the strict-in-main pattern avoids). An
        ## UNGUARDED top-level 'source' is then a fallible command whose failure falls
        ## through the was_executed guard into main() -- the repair-torrc authdir
        ## regression. Scope is AST, not column (a legacy port keeps main()'s body at
        ## column 0). The two scans use DIFFERENT exclusions:
        ##   errexit scan -- a 'set -o errexit' counts only when it runs
        ##     UNCONDITIONALLY at top level, so exclude functions, subshells/
        ##     substitutions AND every conditional branch (conditional_or_deferred_
        ##     spans): one inside 'if was_executed; then ...' never runs on source and
        ##     runs only AFTER the top-level source on exec.
        ##   source scan -- a 'source' is dangerous wherever it runs in the parent
        ##     shell and can fall through to main(), so exclude ONLY functions,
        ##     subshells/substitutions (boundary_spans) and the body of a TERMINAL
        ##     was_executed/was_sourced guarded if (a source there sits beside the
        ##     main() the guard reaches, not above a main() that runs after the
        ##     block). A source in any other conditional ('[ -f x ] && source x'), or
        ##     in a guarded if that top-level code runs after, still falls through on
        ##     failure, so it is NOT excluded.
        if guarded:
            source_lines = source.split("\n")
            toplevel_errexit = _shebang_enables_errexit(
                source_lines[0]) or any(
                    _set_enables_errexit(call)
                    for call, _line in _toplevel_calls(
                        ctx.tree, ("set",),
                        h.conditional_or_deferred_spans(ctx.tree)))
            if not toplevel_errexit:
                source_exclude = (h.boundary_spans(ctx.tree)
                                  + _was_executed_guard_body_spans(ctx.tree))
                guarded_spans = _guarded_source_spans(ctx.tree)
                for call, line in _toplevel_calls(
                        ctx.tree, ("source", "."), source_exclude):
                    offset = (call.get("Pos") or {}).get("Offset")
                    if offset is not None and any(
                            s <= offset < e for s, e in guarded_spans):
                        continue
                    yield model.fail(
                        "R-010",
                        "R-010 sourceable shebang: a source-able "
                        "(was_executed) script with an unguarded top-level "
                        "'source' must use '#!/bin/bash -e' so a failed "
                        "top-level source aborts before the was_executed "
                        "guard reaches main() (top-level errexit is off -- "
                        "the strict block runs only inside main)",
                        ctx.path, line or 1)
                    break
        if present == 0 and guarded:
            ## Source-able guarded script: exempt from the all-seven column-zero
            ## rule (a guard CALL alone exempts -- a sourced-only lib that defines
            ## or invokes was_executed must not be forced to carry strict mode).
            ## When an indented 'set -o errexit' is present, enforce the REST of the
            ## block (nounset/pipefail/errtrace, the shopt pair, LC_ALL) -- the
            ## copied-in lines authors forget.
            ##
            ## PRESENCE is checked WHOLE-FILE, not scoped to the guarded if-body, ON
            ## PURPOSE: the block legitimately lives EITHER directly in the guard
            ## body OR in a main()/helper the guard calls (the `sourceable` skill's
            ## pattern). Distinguishing the executed path from unrelated code needs
            ## call-graph analysis; a guard-body-only scope would false-flag every
            ## block-in-main() dual-mode script. The tradeoff: a directive sitting
            ## in a wholly unrelated function can satisfy the check, and a stray
            ## indented errexit outside any guard can trigger it. Both require an
            ## unusual hand-crafted shape and are accepted (no real script hits them).
            if _GUARD_ERREXIT.search(source):
                missing = []
                if not _INDENTED_NOUNSET.search(source):
                    missing.append("set -o nounset")
                if not _INDENTED_PIPEFAIL.search(source):
                    missing.append("set -o pipefail")
                if not _INDENTED_ERRTRACE.search(source):
                    missing.append("set -o errtrace")
                if not _INHERIT_ERREXIT.search(source):
                    missing.append("shopt -s inherit_errexit")
                if not _SHIFT_VERBOSE.search(source):
                    missing.append("shopt -s shift_verbose")
                if not _INDENTED_LC_ALL.search(source) and not (
                        _INDENTED_ENABLE_LC_ALL.search(source)
                        and sources_lc_all_helper):
                    missing.append("export LC_ALL=C")
                if missing:
                    yield model.fail(
                        "R-010",
                        "R-010 shopt block: source-able guarded script enables "
                        "errexit but its was_executed block is missing: "
                        + ", ".join(missing), ctx.path, 1)
            return
        if present < len(_STRICT_DIRECTIVES):
            yield model.fail(
                "R-010",
                "R-010 strict-mode block: only %d/%d distinct strict-mode "
                "directives in the first %d lines"
                % (present, len(_STRICT_DIRECTIVES), _STRICT_HEADER_LINES),
                ctx.path, 1)


class TmpHardcode(Rule):
    """R-170: a hardcoded '/tmp' path (use the ${TMP} temp dir). '/tmp' as an
    absolute path -- not preceded by a path/word char (so 'debian/tmp',
    '${d}/tmp', '~/tmp' are subdirectories, not the system path) and not followed
    by one (so '/tmpfs', '/tmp.bak' are other names; a following '/' IS a real
    path). Comment lines are skipped. The temp-dir variable INITIALISATIONS
    ('TMP=/tmp', 'export TMPDIR=/tmp', the bwrap '--setenv TMPDIR /tmp'), the one
    place the literal must appear, are spared -- whole-line, so a line carrying
    both an init and a real hardcode is a narrow accepted residual."""

    id = "R-170"
    waiver_tag = "no-tmp-hardcode"
    ## No '^[^#]*' comment skip here -- comments are stripped up front by
    ## code_only_lines (AST-aware), so a '${var#pat}' '#' no longer hides a real
    ## '/tmp' later on the same line.
    _MATCH = re.compile(
        r'(?:^|[^A-Za-z0-9._/}~)])/tmp(?:$|[^A-Za-z0-9._-])')
    _SPARE = re.compile(
        r"(?:^|[ \t;&|(:])(?:export|readonly|local|declare)?[ \t]*"
        r"(?:TMP|TMPDIR|TEMP|TEMPDIR)=['\"]?/tmp['\"]?(?:[ \t;&|)]|$)"
        r"|--setenv[ \t]+(?:TMP|TMPDIR|TEMP|TEMPDIR)[ \t]+"
        r"['\"]?/tmp['\"]?(?:[ \t;&|)]|$)")
    ## Per-LINE waiver: a TRAILING inline '## style-ok: R-170' (or 'no-tmp-hardcode')
    ## on the flagged line ITSELF. Distinct from the file-wide waiver, which base
    ## applies() matches only LINE-LEADING -- so an inline trailing tag clears ONE
    ## legitimate /tmp (e.g. a literal /tmp HOME in a test) without freezing the file
    ## against NEW /tmp debt. SAME line only: a standalone tag on the line above is
    ## already line-leading -> file-wide (applies suppresses the whole file), and
    ## honoring 'line above' would let line N's trailing waiver also clear line N+1.
    ## Matched against the shfmt comment TEXT (spoof-proof), as R-220's allow-skip is. Require
    ## exactly '##' (the shell waiver grammar has_waiver enforces) -- a single '#' is NOT a valid
    ## 'no-tmp-hardcode'/'R-170' waiver and must not clear the line.
    _LINE_WAIVER = re.compile(
        r'^##[ \t]*style-ok:[ \t]*(?:R-170|no-tmp-hardcode)(?:[ \t\r]|$)')

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        comment_by_line = {}
        for comment in bash_ast.comments(ctx.tree):
            number = comment.get("Hash", {}).get("Line")
            if number:
                comment_by_line[number] = "#" + comment.get("Text", "")
        for number, line in enumerate(
                h.code_only_lines(ctx.source, ctx.tree), 1):
            if self._MATCH.search(line) and not self._SPARE.search(line):
                waiver = comment_by_line.get(number)
                if waiver is not None and self._LINE_WAIVER.match(waiver):
                    continue
                yield model.fail(
                    "R-170", "R-170 hardcoded /tmp (use ${TMP})", ctx.path,
                    number)


class TmpSetnessInit(Rule):
    """R-171: a temp-dir fallback guarded by '-v' (set-ness) instead of '-n'
    (non-empty). An EXPORTED-EMPTY value ('TMP=') passes '[ -v TMP ]', so the
    fallback is skipped and a later 'mktemp -- \"${TMP}/...\"' targets '/' (EACCES
    unprivileged, or temp dirs dropped in / as root). The init must treat an empty
    value like unset: '[ -n \"${TMP:-}\" ] || TMP=/tmp'. NARROW -- only the temp-dir
    names (TMP/TMPDIR/TEMP/TEMPDIR) with a matching '|| <same var>=' fallback; a
    general '[ -v FOO ]' set-check, where empty is a meaningful distinct state, is
    NOT flagged. Comment lines are skipped (code_only_lines)."""

    id = "R-171"
    waiver_tag = "allow-tmp-setness"
    ## group(1) is the var, backreferenced on the assignment so '[ -v TMP ] || OTHER='
    ## is spared. SCOPE (line-based over code_only_lines, matching sibling R-170): the
    ## plain single-line '[ -v VAR ] || [export] VAR=' form only. A quoted var name, a
    ## declaration builtin on the RHS (local/declare/readonly), a negated test, or a
    ## line-split '||' are NOT parsed -- full test-expression parsing is a non-goal.
    ## code_only_lines strips comments but NOT string/heredoc bodies, so a literal idiom
    ## inside one is a known residual (shared with R-170), cleared by a '## style-ok:
    ## R-171' waiver. The fixture test file relies on runtime-assembled literals (the
    ## idiom never appears as source), not on any string-boundary in this regex.
    _MATCH = re.compile(
        r'(?:^|[ \t;&|(])'
        r'(?:\[\[?[ \t]+|test[ \t]+)'
        r'-v[ \t]+(TMP|TMPDIR|TEMP|TEMPDIR)\b'
        r'(?:[ \t]+\]\]?)?'
        r'[ \t]*\|\|[ \t]*'
        r'(?:export[ \t]+)?'
        r'\1=')
    ## Per-LINE trailing waiver, mirroring R-170: '## style-ok: R-171' (or the
    ## 'allow-tmp-setness' tag) on the flagged line clears that one line.
    _LINE_WAIVER = re.compile(
        r'^##[ \t]*style-ok:[ \t]*(?:R-171|allow-tmp-setness)(?:[ \t\r]|$)')

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        comment_by_line = {}
        for comment in bash_ast.comments(ctx.tree):
            number = comment.get("Hash", {}).get("Line")
            if number:
                comment_by_line[number] = "#" + comment.get("Text", "")
        for number, line in enumerate(
                h.code_only_lines(ctx.source, ctx.tree), 1):
            if not self._MATCH.search(line):
                continue
            waiver = comment_by_line.get(number)
            if waiver is not None and self._LINE_WAIVER.match(waiver):
                continue
            yield model.fail(
                "R-171",
                'R-171 temp-dir init uses -v (set-ness); an exported-empty value '
                'resolves to "/". Use [ -n "${VAR:-}" ] || VAR=...',
                ctx.path, number)


## Node types whose CONTENTS are a SEPARATE command shfmt visits on its own; a
## word-level scan must NOT cross into them, or one command's anchor pairs with
## an unrelated command's self-reference (a false positive) -- the nested command
## is judged by itself anyway.
_R153_SUBST_TYPES = frozenset({"CmdSubst", "ProcSubst", "ArithmExp", "ExtGlob"})
## '$0' / '${0}' expand Param.Value '0'; '${BASH_SOURCE[...]}' expands
## 'BASH_SOURCE'. A ParamExp of either is the script self-reference a
## comment-scrape reads as its file operand.
_R153_SELF_PARAMS = frozenset({"0", "BASH_SOURCE"})


def _r153_shallow_nodes(word):
    """Yield WORD's OWN nodes -- descending through Lit / SglQuoted / DblQuoted --
    but NOT across a command/process/arith substitution boundary (its contents
    belong to a separate command that is judged on its own)."""
    stack = [word]
    while stack:
        current = stack.pop()
        if isinstance(current, list):
            stack.extend(current)
            continue
        if not isinstance(current, dict):
            continue
        if current.get("Type") in _R153_SUBST_TYPES:
            continue
        yield current
        stack.extend(current.values())


def _word_has_comment_anchor(word):
    """True if WORD's OWN literal text carries a '^#'/'^##' comment-line anchor (a
    Lit part or the body of a '...' / "..." quote) -- the pattern a comment-scrape
    hands to grep/sed/awk. A '$'-expansion contributes no literal and a nested
    '$(...)' is a separate command, so neither forges the anchor."""
    for node in _r153_shallow_nodes(word):
        if node.get("Type") in ("Lit", "SglQuoted") \
                and "^#" in (node.get("Value") or ""):
            return True
    return False


def _word_has_self_ref(word):
    """True if WORD expands '$0' / '${0}' / '${BASH_SOURCE[...]}' -- optionally
    prefix/suffix-stripped or substituted -- as a REAL shell parameter naming the
    script's own path, used as a file operand. EXCLUDED, as they are not the
    script PATH: '${#0}' (its LENGTH, an integer) and '${!0}' (indirection). A
    '$0' typed inside a single-quoted awk/sed program is a SglQuoted LITERAL, not
    a ParamExp, so an awk FIELD reference ('awk "/^##/{x=$0}" file') is (correctly)
    not a self-reference -- the awk-field-vs-shell-operand call a line regex cannot
    make. SCOPE (accident, not adversary): an ANSI-C $'...' word and an
    'eval'-reparsed single-quoted program are not decoded, so a hex-encoded or
    eval-deferred self-ref is out of scope (same limit as word_string)."""
    for node in _r153_shallow_nodes(word):
        if node.get("Type") == "ParamExp" \
                and (node.get("Param") or {}).get("Value") in _R153_SELF_PARAMS \
                and not node.get("Length") and not node.get("Excl"):
            return True
    return False


_R153_READ_REDIR_OPS = None


def _r153_read_redir_ops():
    """Redir Op code(s) that READ the named file into the command -- input '<'
    and read-write '<>'. DERIVED by parsing (shfmt numbers Op and may renumber
    between versions), like bash_ast.pipe_ops. A '>' / '>>' write, a '<<<'
    here-string (whose WORD is the data, not a filename) and a here-document do
    NOT read the named file, so they are excluded -- else 'grep ^## > "$0"'
    (writes the script) or 'grep ^## <<< "$0"' (feeds the path STRING) would
    falsely read as a scrape. Cached."""
    global _R153_READ_REDIR_OPS
    if _R153_READ_REDIR_OPS is None:
        ops = set()
        for snippet in ("a < f", "a <> f"):
            for stmt in bash_ast.iter_stmts(bash_ast.parse(snippet)):
                for redirect in stmt.get("Redirs") or []:
                    ops.add(redirect.get("Op"))
        _R153_READ_REDIR_OPS = ops
    return _R153_READ_REDIR_OPS


def _r153_redirs_read_self(stmt):
    """True if any of STMT's redirections READS the script itself ('grep ... <
    "$0"'). Only an input redirection ('<' / '<>') counts; a write or here-string
    does not read the file. A redirect operand is a filename, never a grep
    pattern, so only the self-reference is looked for here."""
    read_ops = _r153_read_redir_ops()
    for redirect in stmt.get("Redirs") or []:
        if redirect.get("Op") not in read_ops:
            continue
        word = redirect.get("Word")
        if isinstance(word, dict) and _word_has_self_ref(word):
            return True
    return False


class HelpFromComments(Rule):
    """R-153: never build help/usage by scraping the script's OWN comments (e.g.
    a grep of a '^##' anchor over "$0"). Flags a command -- or a pipeline of them
    -- that BOTH reads the script itself (a real '$0' / '${BASH_SOURCE}' operand,
    an argument or a '< "$0"' redirect) AND filters it through a '^#'/'^##'
    comment-line anchor. Worked from the shfmt AST, not a line regex, so the calls
    a regex cannot make are ruled out:
      - a BARE '$0' inside a single-quoted awk/sed PROGRAM is an awk FIELD, not a
        shell expansion, so 'awk "/^##/{x=$0}" file' (no real self-ref operand) is
        SPARED, while 'awk "/^##/" "$0"' (the script itself IS the operand) flags;
      - an anchor and a self-ref that co-occur only in a COMMENT, or in unrelated
        nested substitutions ('echo "$(grep ^## notes)" "$0"'), are not one
        command's own read+filter, so they do not trip it;
      - the read and the filter may split across a pipe ('cat "$0" | grep ^##').
    A plain 'dirname "${BASH_SOURCE[0]}"' or 'head "$0"' has no anchor and is
    spared. SCOPE (accident, not adversary -- catching these either reintroduces
    the nested-substitution false positive or needs fragile dataflow, and no
    session writes them by accident): a scrape whose script-read is buried in a
    command/process substitution ('grep ^## $(echo "$0")', 'grep ^## <(cat
    "$0")') or whose pipeline stage is a compound ('{ cat "$0"; } | grep ^##') is
    NOT flagged; the plain forms above are."""

    id = "R-153"

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        tree = ctx.tree
        pipe_ops = bash_ast.pipe_ops()
        consumed = set()

        def stage_stmts(stmt):
            """Flatten a (possibly nested) pipeline STMT to its leaf stage
            statements; a non-pipe statement is its own single stage. Uses an
            EXPLICIT stack, not recursion: a very long pipeline ('a | b | ...')
            nests one BinaryCmd per stage, and a recursive walk overflows the
            interpreter stack (uncaught RecursionError) on valid input."""
            leaves = []
            work = [stmt]
            while work:
                cur = work.pop()
                cmd = cur.get("Cmd") if isinstance(cur, dict) else None
                if isinstance(cmd, dict) and cmd.get("Type") == "BinaryCmd" \
                        and cmd.get("Op") in pipe_ops:
                    ## Push Y then X so X's stages are emitted first (left to right).
                    work.append(cmd.get("Y"))
                    work.append(cmd.get("X"))
                elif isinstance(cur, dict):
                    leaves.append(cur)
            return leaves

        def scrape(stmts):
            """(anchor_command, reads_self) over a group of stage statements: the
            command carrying the comment anchor (the finding's location), and
            whether any stage reads the script (own args or a redirect)."""
            anchor_cmd = None
            reads_self = False
            for stmt in stmts:
                cmd = stmt.get("Cmd")
                if isinstance(cmd, dict) and cmd.get("Type") == "CallExpr":
                    consumed.add(id(cmd))
                    call_args = bash_ast.args(cmd)
                    if anchor_cmd is None and any(
                            _word_has_comment_anchor(w) for w in call_args):
                        anchor_cmd = cmd
                    if any(_word_has_self_ref(w) for w in call_args):
                        reads_self = True
                if _r153_redirs_read_self(stmt):
                    reads_self = True
            return anchor_cmd, reads_self

        ## Pipelines first: a scrape may split its script-read (a producer) from
        ## its comment-filter (a consumer) across a pipe. Group each MAXIMAL
        ## pipeline (a pipe not nested inside another) and judge its stages
        ## together; their commands are marked consumed so the single-command
        ## pass does not re-report them.
        pipes = list(bash_ast.pipe_binary_cmds(tree))
        nested = set()
        for pipe in pipes:
            for side in ("X", "Y"):
                side_stmt = pipe.get(side)
                side_cmd = side_stmt.get("Cmd") \
                    if isinstance(side_stmt, dict) else None
                if isinstance(side_cmd, dict) \
                        and side_cmd.get("Type") == "BinaryCmd" \
                        and side_cmd.get("Op") in pipe_ops:
                    nested.add(id(side_cmd))
        for pipe in pipes:
            if id(pipe) in nested:
                continue
            anchor_cmd, reads_self = scrape(
                stage_stmts(pipe.get("X")) + stage_stmts(pipe.get("Y")))
            if anchor_cmd is not None and reads_self:
                yield _fail(ctx, "R-153", "R-153 help scraped from comments",
                            anchor_cmd)

        ## Single commands (including a redirect-only scrape), skipping anything
        ## already judged as a pipeline stage.
        for stmt in bash_ast.iter_stmts(tree):
            cmd = stmt.get("Cmd")
            if not (isinstance(cmd, dict) and cmd.get("Type") == "CallExpr") \
                    or id(cmd) in consumed:
                continue
            anchor_cmd, reads_self = scrape([stmt])
            if anchor_cmd is not None and reads_self:
                yield _fail(ctx, "R-153", "R-153 help scraped from comments",
                            anchor_cmd)


## git global options (before the subcommand) whose VALUE is the next word.
_GIT_VALUE_OPTS = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix",
    "--config-env"})


def _git_subcommand_index(call_args):
    """Index of git's SUBCOMMAND, skipping global options before it ('git -C
    dir check-ref-format' puts it at 3, not 1). None if it cannot be resolved
    (a quoted/expanded option word)."""
    index = 1
    while index < len(call_args):
        word = bash_ast.word_string(call_args[index])
        if word is None:
            return None
        if not word.startswith("-"):
            return index
        if word in _GIT_VALUE_OPTS:
            index += 2  ## the option AND its separate value word
        else:
            index += 1  ## a flag, or an attached '--opt=value'
    return None


class DashDashDenylist(Rule):
    """R-062: a standalone '--' passed to a tool that does NOT accept the
    end-of-options marker (it becomes a literal operand and misbehaves).
    Denylisted caller: 'git check-ref-format'. fix() drops the '--'.
    Command position and the git subcommand are read from the AST, so a '--' that
    is a data operand of some OTHER command on the line is not mistaken for one of
    these (the former line-regex could not tell them apart).

    'stcat' is NOT denylisted: it implements the end-of-options marker (it drops a
    leading '--'), so 'stcat -- FILE' correctly reads FILE."""

    id = "R-062"
    ## (command-name, required-subcommand-or-None) that reject '--'.
    _DENY = (("git", "check-ref-format"),)

    def applies(self, ctx):
        return super().applies(ctx)

    def _denied_dashdash(self, call):
        """The standalone '--' word of a denylisted call, or None. A '--' is
        standalone when the whole word is exactly '--' (so '--branch' is spared)."""
        name = bash_ast.command_basename(call)
        call_args = bash_ast.args(call)
        for deny_name, sub in self._DENY:
            if name != deny_name:
                continue
            start = 1
            if sub is not None:
                idx = (_git_subcommand_index(call_args)
                       if deny_name == "git" else 1)
                if idx is None or not (idx < len(call_args)
                        and bash_ast.word_string(call_args[idx]) == sub):
                    return None
                start = idx + 1
            for word in call_args[start:]:
                if bash_ast.word_string(word) == "--":
                    return word
            return None
        return None

    def detect(self, ctx):
        for call in bash_ast.call_exprs(ctx.tree):
            if self._denied_dashdash(call) is not None:
                yield _fail(ctx, "R-062",
                            "R-062 '--' passed to a tool that rejects it", call)

    def fix(self, ctx):
        data = ctx.source.encode("utf-8")
        for call in h.editable_calls(ctx.tree):
            word = self._denied_dashdash(call)
            if word is None:
                continue
            start, end = bash_ast.word_span(word)
            ## Drop one leading space with the '--' so no double space is left.
            if start > 0 and data[start - 1:start] == b" ":
                start -= 1
            yield Edit(start, end, "", "R-062")


class EmptyArrayGuard(Rule):
    """R-026: the obsolete empty-array guard '${name[@]+"${name[@]}"}' (a
    workaround for bash < 4.4's nounset expanding an empty '[@]' to an error). On
    bash 4.4+ '"${name[@]}"' is safe, so the '+alternate' guard is dead syntax.
    Flags a '${name[@]+...}' (a bare '+' immediately after '[@]', NOT ':+' which
    is a different, still-meaningful operator). Not auto-fixed: collapsing the
    guard to its inner expansion needs the inner text, which is not always the
    plain '${name[@]}' -- left for a human."""

    id = "R-026"
    ## ${ name [@] + ...} -- bare '+' right after '[@]', no ':' before it.
    _GUARD = re.compile(r'\$\{[A-Za-z_][A-Za-z0-9_]*\[@\]\+')

    def applies(self, ctx):
        return super().applies(ctx)

    def detect(self, ctx):
        ## The guard lives INSIDE a word's parameter expansion; shfmt keeps the
        ## raw '${...}' text, so match it on the source but only where a real
        ## expansion node sits (never in a comment or a single-quoted literal).
        data = ctx.source.encode("utf-8")
        for node in bash_ast.nodes_of_type(ctx.tree, "ParamExp"):
            pos = node.get("Pos") or {}
            start_off = pos.get("Offset")
            end_off = (node.get("End") or {}).get("Offset")
            if start_off is None or end_off is None:
                continue
            raw = data[start_off:end_off]
            if self._GUARD.match(raw.decode("utf-8", "surrogateescape")):
                yield _fail(ctx, "R-026",
                            "R-026 obsolete empty-array guard (bash 4.4+; drop "
                            "the +alternate on [@])", pos)


## --- one argument parser per scope (detect-only) -------------------------

## Positional-parameter names a 'for' arg-parse loop iterates: '$@'/'$*', the
## whole argument vector. '$1' etc. are NOT here -- a 'for x in "$1" "$2"' is not
## the argv-scan spelling a model writes.
_ARGV_PARAMS = frozenset({"@", "*"})


def _case_has_option_pattern(case_clause):
    """True iff CASE has at least one OPTION-shaped arm -- a pattern whose literal
    starts with '-' ('-h', '--help', '--', '-*', '--*'). This is what tells an
    option parser from a subcommand dispatch ('case "$1" in start|stop)') or a
    value switch ('case "$f" in *.txt)'), both of which an arg-parse loop is not.
    A non-literal pattern (one built from an expansion) is skipped -- not a
    model's option-arm spelling. word_string (not word_lit) resolves a
    fully-literal pattern whatever its spelling -- single-/double-quoted
    ('--force'|"--help"), a mixed literal ('--out='*), or a multi-'Lit' glob
    (shfmt splits '-[a-z]' into parts) -- while still declining a real expansion,
    so a quoted option arm reads as the option it is (same resolution command_name
    uses). A bare '-' is NOT an option -- it is the POSIX stdin operand, so
    'case "$f" in -)' is a file loop, not an option parser (same 'text != "-"'
    carve-out the bash_ast option-word checks make)."""
    for item in case_clause.get("Items") or []:
        for pattern in item.get("Patterns") or []:
            lit = bash_ast.word_string(pattern)
            if lit is not None and lit.startswith("-") and lit != "-":
                return True
    return False


def _for_scans_argv(for_clause):
    """True iff FOR loops over the argument vector with an option case in its body
    -- 'for arg in "$@"; do case "$arg" in --foo) ...'. The WordIter Items are the
    iterated words; a '$@'/'$*' among them is the argv tell (a '"${@:2}"' slice
    still reports '@', still argv). Requiring the option case spares a plain
    'for f in "$@"; do process "$f"; done' iteration and a '*.txt' value switch.

    A bash 'select' menu is NOT an argv parser: shfmt encodes 'select x in "$@"'
    as a ForClause with 'Select': true (the parallel of 'until' being a WhileClause
    with 'Until': true), but it reads a CHOICE from stdin, it does not parse argv,
    so decline it -- same reason the scope note excludes it."""
    if for_clause.get("Select"):
        return False
    loop = for_clause.get("Loop") or {}
    if loop.get("Type") != "WordIter":
        return False
    ## direct_only: a '$@' that only feeds a command substitution
    ## ('for x in $(f "$@")') is NOT the loop iterating argv -- do not count it.
    if not any(bash_ast.word_param_names(word, direct_only=True) & _ARGV_PARAMS
               for word in loop.get("Items") or []):
        return False
    return any(_case_has_option_pattern(cc)
               for cc in bash_ast.nodes_of_type(for_clause.get("Do") or [],
                                                "CaseClause"))


def _while_drains_argv(while_clause):
    """True iff WHILE is the 'while [ "$#" -gt 0 ]; do case "$1" in --foo) ...;
    shift; done' drain parser: a condition reading '$#', a body with both an
    option case AND a 'shift'. The '$#' is found as a ParamExp Value '#' anywhere
    in Cond -- robust across the '[', 'test', and '(( ))' spellings (shfmt does
    not type a '[' operand as a Word, so word_param_names misses it). The 'shift'
    requirement is what the sub-agent audit showed separates a real drain parser
    from an incidental '$#' test.

    An 'until' loop is NOT a drain parser here: shfmt encodes it as a WhileClause
    with 'Until': true (not a distinct node), so it reaches this predicate -- but
    the rule's scope note excludes 'until' by design (rare), so decline it from the
    one place every caller shares."""
    if while_clause.get("Until"):
        return False
    cond = while_clause.get("Cond") or []
    if not any((pe.get("Param") or {}).get("Value") == "#"
               for pe in bash_ast.nodes_of_type(cond, "ParamExp")):
        return False
    do = while_clause.get("Do") or []
    if not any(bash_ast.command_name(call) == "shift"
               for call in bash_ast.call_exprs(do)):
        return False
    return any(_case_has_option_pattern(cc)
               for cc in bash_ast.nodes_of_type(do, "CaseClause"))


def _enclosing_func_key(offset, func_spans):
    """The byte offset of the INNERMOST function whose body contains OFFSET, or
    None for a top-level (no enclosing function) position -- the scope key a loop
    is grouped under. Innermost = the containing span with the greatest start, so
    a loop in a nested function keys to the nested one."""
    key = None
    best = -1
    for start, end in func_spans:
        if start <= offset < end and start > best:
            best = start
            key = start
    return key


def _outermost_loops(items):
    """Keep only the OUTERMOST arg-parse loop of each containment chain in a scope:
    drop any matched loop whose byte span is STRICTLY contained in another matched
    loop of the same scope.

    ITEMS is [(start, end, node), ...]. A loop NESTED inside another arg-parse loop
    is part of that outer loop's single parsing pass -- an inner 'while [ "$#" -gt
    0 ]' or a 'for arg in "$@"; do ...; shift; done' consuming variadic values in a
    '--files)' arm advances the SAME '$@' the outer loop re-tests; an inner loop
    that merely BORROWS an option case (the body walk in _for_scans_argv /
    _while_drains_argv sees nested case/shift) is likewise not a second top-level
    parser. Counting a nested loop separately is the over-fire R-230 must avoid.
    The real anti-pattern -- a '$@' prescan bolted ahead of the real parser -- is
    SIBLINGS at the same nesting level, which never contain each other, so the true
    positive still fires.

    ACCEPTED scope limits (atypical shapes, false NEGATIVE, not worth a bash-
    semantics analyzer -- see the rule's scope note): two genuinely independent
    parsers where one is lexically nested in the other collapse to one here -- an
    inline-subcommand parser inside a dispatcher's case arm, a parser whose '$@' is
    forked by a subshell/command-substitution so 'shift' does not reach the outer
    loop, or a while/for/while deep nesting. A node missing an End offset is kept
    (containment cannot be resolved)."""
    kept = []
    for start, end, node in items:
        if end is not None and any(
                other_start <= start and end <= other_end
                and (other_start < start or end < other_end)
                for other_start, other_end, _other in items
                if other_end is not None):
            continue
        kept.append((start, end, node))
    return kept


def arg_parser_loops_by_scope(tree):
    """{scope_key: [loop_node, ...]} grouping every command-line argument-parse
    LOOP in TREE by its enclosing scope (a function body's start offset, or None
    for top level), each list in source order. The two spellings an AI model
    actually writes (see _for_scans_argv / _while_drains_argv).

    SCOPING IS THE POINT, not an add-on: a dispatcher that delegates to
    subcommands, each parsing its OWN args in its OWN function ('cmd_start() {
    while [ $# ...]; ... }', 'cmd_stop() { ... }'), is the NORM -- one parser per
    scope -- and MUST NOT flag. Likewise two helper functions that each parse
    their own passed args. The anti-pattern is two+ parsers over the SAME argv in
    ONE scope: the usual case is a precedence pre-scan of "$@" bolted ahead of the
    real parser, both at top level or both in main().

    SCOPE of the check (deliberately narrow -- an AI-accident lint, NOT a bash CLI
    analyzer; do NOT grow it into one, that road is an endless review treadmill):
      - Only the two LOOP spellings above are counted. A one-shot 'case "$1" in
        --help)' with no loop, an if/elif option ladder, an 'until' loop, a bash
        'select' menu (stdin choice, not argv), an implicit-"$@" 'for arg; do' (the
        explicit 'for arg in "$@"' IS counted), and a hand-rolled index loop are
        OUT by design -- rarer, and a bare 'case "$1"' is so often a
        validator/dispatcher that counting it over-fires.
      - 'getopts' is NOT matched: absent from these codebases, so including it
        would only be covering a hypothetical.
      - A parser inside a function parses THAT function's '$@', a different vector,
        so cross-scope counting is wrong by construction -- hence the per-scope map.
      - A loop nested inside another arg-parse loop (variadic collection in a
        '--files)' arm, an inline subcommand parser, or one that only BORROWS a
        nested option case) is part of that outer parser, NOT a second one -- so a
        loop strictly contained in another of the same scope is dropped (see
        _outermost_loops). The prescan+parser anti-pattern is SIBLINGS, which never
        nest, so it still fires. Two genuinely independent parsers where one is
        lexically nested in the other (inline subcommand, or a '$@' forked by a
        subshell) collapse to one here -- an accepted false negative, not worth the
        bash shift-flow analysis this lint deliberately omits.
      - A function DEFINED inside a loop body is a rare shape left unhandled: its
        own 'case'/'shift' is read as the enclosing loop's, so such a nested
        definition can be miscounted. Accepted, not worth the complexity."""
    func_spans = []
    for decl in bash_ast.func_decls(tree):
        body = decl.get("Body") or {}
        start = (body.get("Pos") or {}).get("Offset")
        end = (body.get("End") or {}).get("Offset")
        if start is not None and end is not None:
            func_spans.append((start, end))
    groups: dict = {}
    for type_name, predicate in (("ForClause", _for_scans_argv),
                                 ("WhileClause", _while_drains_argv)):
        for node in bash_ast.nodes_of_type(tree, type_name):
            if predicate(node):
                start = (node.get("Pos") or {}).get("Offset") or 0
                end = (node.get("End") or {}).get("Offset")
                groups.setdefault(
                    _enclosing_func_key(start, func_spans), []).append(
                        (start, end, node))
    return {key: [node for _start, _end, node
                  in sorted(_outermost_loops(items), key=lambda e: e[0])]
            for key, items in groups.items()}


class MultipleArgParsers(Rule):
    """R-230: parse the command line in ONE place per scope. A second (third, ...)
    argument-parse loop over the SAME argv in one scope -- the usual excuse being
    that one option must take precedence, so a separate early scan of "$@" is
    bolted ahead of the real parser -- is reported so the option is folded into
    the single existing parser. Detect-only: merging two parsers is a judgment
    call, not a mechanical rewrite (so this belongs to the gate, not the fixer).

    NOT flagged (the norm): a dispatcher whose subcommands each parse their own
    args in their own function, and helper functions that each parse their passed
    args -- one parser per scope. See arg_parser_loops_by_scope for the per-scope
    grouping that makes that distinction, and for the deliberately narrow set of
    loop spellings matched.

    Human-only escape hatch for a genuine exception (e.g. a documented wrapper
    that must pre-dispatch one flag before delegating):
    '## style-ok: allow-multiple-arg-parsers' (or the universal
    '## style-ok: R-230'). A model should FOLD the second parser in, not waive."""

    id = "R-230"
    waiver_tag = "allow-multiple-arg-parsers"

    def detect(self, ctx):
        for loops in arg_parser_loops_by_scope(ctx.tree).values():
            ## The first loop in a scope is "the" parser; each later one is the
            ## redundant scan to fold in -- report it at its own line so the count
            ## reflects how many extra parsers the scope carries.
            for loop in loops[1:]:
                yield _fail(
                    ctx, "R-230",
                    "R-230 a second argument-parsing loop over the same args in "
                    "one scope -- fold this option scan into the single parser "
                    "(or, for a genuine exception a human has confirmed, waive "
                    "with '## style-ok: allow-multiple-arg-parsers')",
                    loop)


## In gate dispatch order (unchanged from the former SHELL_RULES tuple).
RULES = (
    ShellInlineShellC(),
    ErrexitToggle(),
    SetOptions(),
    ShellcheckSourceRelative(),
    ShellcheckSourceDevNull(),
    Sc1091Disable(),
    DoubleSemi(),
    FlowChaining(),
    InterpreterPrepend(),
    BareNewlinePrintf(),
    PrintfFormatString(),
    HeaderFirst(),
    StrictModeBlock(),
    TrapInline(),
    TmpHardcode(),
    TmpSetnessInit(),
    HelpFromComments(),
    DashDashDenylist(),
    EmptyArrayGuard(),
    UnauthorizedSkip(),
    CommandV(),
    ChrootDetection(),
    DebhelperPipefail(),
    Exec(),
    Rm(),
    HelperScriptsPathBin(),
    Echo(),
    PrintfVUnchecked(),
    NullCommand(),
    GrepQuiet(),
    MkdirTmpMode(),
    MkdirThenChmod(),
    InlineInterpreter(),
    PythonInterpreter(),
    TimeoutKillAfter(),
    MultipleArgParsers(),
    AptGet(),
    Dpkg(),
    AllowDowngrades(),
    LintianDisabled(),
)
