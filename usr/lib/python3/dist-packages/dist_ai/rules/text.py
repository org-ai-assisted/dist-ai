## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Text rules -- no shell parse needed. R-001 (non-ASCII confusables), trailing
whitespace, and the hardened python shebang. Each expresses BOTH detect and fix,
and its fix() yields byte-span Edits on the same apply_edits model the AST rules
use, so the whole engine has one edit representation.

The detect/fix asymmetry is real and preserved: detect() reports ANY non-ASCII
byte; fix() rewrites only the KNOWN confusable table (an intentional UTF-8
fixture is never silently mangled), so a residual non-ASCII still blocks."""

import ast
import os
import re

from dist_ai import gitdiff
from dist_ai import language_files
from dist_ai import model
from dist_ai.model import Edit, Rule

## Always-safe confusables: the ASCII form is never a quote or syntax character,
## so substituting changes string CONTENT only. Keys are \u escapes so THIS
## source stays ASCII (it must pass its own R-001).
CONFUSABLES = {
    "\u2014": "--",   ## em dash
    "\u2013": "-",    ## en dash
    "\u2026": "...",  ## horizontal ellipsis
    "\u2192": "->",   ## rightwards arrow
    "\u2190": "<-",   ## leftwards arrow
    "\u00a0": " ",    ## no-break space
    "\u2022": "-",    ## bullet
}

## Smart quotes -> ASCII quotes, and entity spellings of dashes. These ARE syntax
## in code, so applied to PROSE/MARKUP files only.
QUOTES = {
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
}
ENTITIES = {
    "&mdash;": "--", "&ndash;": "-", "&#8212;": "--", "&#8211;": "-",
    "&#x2014;": "--", "&#x2013;": "-", "&#X2014;": "--", "&#X2013;": "-",
}
MARKUP_EXTS = (".html", ".htm", ".md", ".markdown", ".css", ".txt", ".rst")

## The hardened python interpreter line: -B (write no .pyc, so a read-only or
## packaged tree gets no __pycache__ and no stale-bytecode surprise), -s (do NOT
## add the user site-packages dir -- the security-relevant flag: a per-user
## drop-in cannot shadow a stdlib/system import), -u (unbuffered stdout/stderr).
## Matches the helper-scripts convention (17/18 of its python helpers).
PYTHON_SHEBANG = "#!/usr/bin/python3 -Bsu"
PYTHON_SHEBANG_BYTES = PYTHON_SHEBANG.encode("ascii")
## Also accepted: isolated mode. -I implies -s and additionally ignores PYTHON*
## variables and the script's own directory, so replacing it would weaken the file.
PYTHON_SHEBANG_ISOLATED = "#!/usr/bin/python3 -IBu"
PYTHON_SHEBANGS_ACCEPTED = (
    PYTHON_SHEBANG_BYTES, PYTHON_SHEBANG_ISOLATED.encode("ascii"))
## Whole lines that the hardened line can replace without losing an option.
PYTHON_KEPT_OPTIONS_RE = re.compile(
    rb"#!\s*(\S*/env\s+(-S\s+)?)?(\S*/)?python[0-9.]*(\s+-[Bsu]+)*\s*"
)
## A basename that IS a python interpreter ('python', 'python3', 'python3.11').
PYTHON_NAME_RE = re.compile(rb'^python[0-9.]*$')

## The shell-invocation guard: a no-op string-literal statement under python3, but
## a command line under any shell. A python entry point run under a shell ('bash
## tool') has its shebang ignored and its 'import' line executed as the command
## 'import' -- ImageMagick's screen grabber, which XGrabServer()s and freezes the
## GUI. The guard, placed before the first import, makes a shell print an error
## naming the script and exit 1 -- refusing, rather than silently re-execing and
## masking the caller bug.
SHELL_GUARD_LINE = (
    "\"exec\" \"bash\" \"-c\" \"printf '%s\\n' "
    "'$0: ERROR: Do not execute this script with bash!' >&2; exit 1\""
)
## The single string value python sees for the guard (adjacent literals
## concatenated): the guard is DETECTED as a top-level string-expression
## statement holding this value -- so guard text sitting in a comment or a
## docstring is NOT mistaken for the real statement.
SHELL_GUARD_VALUE = ast.literal_eval(SHELL_GUARD_LINE)
SHELL_GUARD_BLOCK = (
    "## Shell-invocation guard.\n"
    + SHELL_GUARD_LINE + "\n\n"
)
## A model INVOKES a usr/bin tool by name, so a 'bash <tool>' typo is the realistic
## trap surface -- and the freeze already happened there. usr/libexec helpers and
## usr/share test probes are driven by their own harness (python3 X), and the
## interpreter-invocation PreToolUse guard backstops every location; so this rule
## is scoped to usr/bin entry points, where it is zero-churn (all already guarded).
_USR_BIN_ENTRY_RE = re.compile(r'(?:^|/)usr/bin/[^/]+$')

NON_ASCII_RE = re.compile(rb'[^\x00-\x7f]')
## Trailing blanks before any line end (LF, CR of a CRLF, or a bare CR -- old-Mac
## line ends, mid-file too, not only the last one) or end-of-file. Matching the
## bare CR via the '[\r\n]' class, not just '\r?\n', is what catches blanks before
## a mid-file '\r' (a '\r?\n' lookahead needs a following LF and misses it).
TRAILING_RE = re.compile(rb'[ \t]+(?=[\r\n]|\Z)')


def _line_of_byte(data, offset):
    """1-based line number of a byte OFFSET in DATA (bytes)."""
    return data.count(b"\n", 0, offset) + 1


def _substitution_edits(data, table, rule_id):
    """Byte-span Edits replacing every occurrence of each key in TABLE. Keys are
    str; matched by their UTF-8 encoding in DATA (bytes)."""
    for needle, repl in table.items():
        raw = needle.encode("utf-8")
        start = data.find(raw)
        while start != -1:
            yield Edit(start, start + len(raw), repl, rule_id)
            start = data.find(raw, start + len(raw))


class Confusables(Rule):
    """R-001: a non-ASCII byte, except the letters that language_files allows in a
    listed file. fix() substitutes the known confusable set (and,
    in prose/markup only, smart quotes + dash entities); any other non-ASCII is
    left for a human, so detect() still reports it. A unified diff is never
    auto-substituted -- its non-ASCII (e.g. an NBSP on a context/'-'/'+' line) may
    be the very bytes the patch encodes, so detect() BLOCKS it for a human
    instead."""

    id = "R-001"
    waiver_tag = "allow-non-ascii"

    def applies(self, ctx):
        ## detect works on RAW bytes (ctx.data), so a non-UTF-8 file's stray
        ## high byte is still caught -- source may be None here.
        return (super().applies(ctx) and ctx.data is not None
                and not ctx.is_binary)

    def detect(self, ctx):
        data = ctx.data
        match = NON_ASCII_RE.search(data)
        ## source is None for a commit message and for bytes that are not UTF-8:
        ## neither is covered by the language list.
        if match and ctx.source is not None:
            data = language_files.mask(ctx.source, ctx.abspath).encode("utf-8")
            match = NON_ASCII_RE.search(data)
        if match:
            yield model.fail(
                "R-001", "R-001 non-ASCII character(s)", ctx.path,
                _line_of_byte(data, match.start()))

    def fix(self, ctx):
        ## A diff's non-ASCII may be the change the patch encodes; substituting it
        ## silently corrupts the patch (and detect() would then see nothing left),
        ## so decline -- detect() still BLOCKS it, leaving the call to a human.
        if ctx.is_diff:
            return
        ## A confusable substitution rewrites decoded text; a file that does not
        ## decode as UTF-8 cannot be fixed here -- detect() still blocks it.
        if ctx.source is None:
            return
        data = ctx.source.encode("utf-8")
        yield from _substitution_edits(data, CONFUSABLES, "R-001")
        if ctx.path.lower().endswith(MARKUP_EXTS):
            ## Quote/entity rewrites are markup-only and tallied separately, so
            ## the summary distinguishes them (matching the former fixer).
            yield from _substitution_edits(data, QUOTES, "R-001-markup")
            yield from _substitution_edits(data, ENTITIES, "R-001-markup")


class TrailingWhitespace(Rule):
    """Trailing space/tab before end-of-line. Scoped to text files (matching the
    gate's is_text). CR and a final no-newline are preserved (the lookahead never
    consumes them). A .patch/.diff file is exempt (see ctx.is_diff): its trailing
    blanks are significant (a blank context line is a single space) and stripping
    them corrupts it."""

    id = "trailing-whitespace"

    def applies(self, ctx):
        return (super().applies(ctx) and ctx.data is not None and ctx.is_text
                and not ctx.is_diff)

    def detect(self, ctx):
        data = ctx.data
        for match in TRAILING_RE.finditer(data):
            yield model.fail(
                "trailing-whitespace", "trailing-whitespace", ctx.path,
                _line_of_byte(data, match.start()))

    def fix(self, ctx):
        ## A stripping edit rewrites the decoded source the engine writes back; a
        ## non-UTF-8 file has no source to rewrite, so decline (detect still
        ## reports its trailing blanks off the raw bytes).
        if ctx.source is None:
            return
        data = ctx.source.encode("utf-8")
        for match in TRAILING_RE.finditer(data):
            yield Edit(match.start(), match.end(), "", "trailing-whitespace")


def _first_line_span(data):
    """(first line WITHOUT its line ending, byte offset of its end). end is the
    position of the first LF *or* CR, or len(data) when the file has neither.
    Honoring CR too matters for the fixer: replacing [0, end) must never reach
    past the first line, or a CR-terminated ('\\r') or CRLF file would have its
    body swallowed by the shebang rewrite."""
    ends = [pos for pos in (data.find(b"\n"), data.find(b"\r")) if pos != -1]
    end = min(ends) if ends else len(data)
    return data[:end], end


def _python_interpreter_shebang(first):
    """True if the '#!' line `first` (bytes, no line ending) launches a python
    interpreter -- directly ('#!/usr/bin/python3', '#! /usr/bin/python3.11') or
    via '/usr/bin/env' with any leading options / VAR=val ('env -S FOO=bar
    python3'). Parses only the FIRST line's own tokens, so a 'python' word on a
    LATER line (or in the body) is never mistaken for the interpreter."""
    if not first.startswith(b"#!"):
        return False
    ## The kernel takes the first token after '#!' (a leading space is allowed)
    ## as the interpreter.
    tokens = first[2:].split()
    if not tokens:
        return False
    if PYTHON_NAME_RE.match(tokens[0].rsplit(b"/", 1)[-1]):
        return True
    ## '/usr/bin/env [options|VAR=val ...] CMD ...': env's command is the first
    ## token that is neither an option, an option's OPERAND, nor a VAR=val. '-u
    ## NAME' / '-C DIR' take a following operand, so skipping only the option word
    ## mistook its operand for the command ('env -S -u FOO python3' read FOO as the
    ## command and missed python3 -- a hardening bypass).
    if tokens[0].rsplit(b"/", 1)[-1] == b"env":
        command = _env_command(tokens[1:])
        return (command is not None
                and PYTHON_NAME_RE.match(command.rsplit(b"/", 1)[-1]) is not None)
    return False


## env short/long options that consume the FOLLOWING token as an operand (only
## when given space-separated -- '-uNAME' / '--unset=NAME' carry it in one token).
_ENV_OPERAND_OPTS = (b"-u", b"--unset", b"-C", b"--chdir", b"-a", b"--argv0")


def _env_command(tokens):
    """The command token env runs, given env's args (bytes list), or None. Skips
    options, their space-separated operands, VAR=val assignments, and '-S'/'--
    split-string' (whose content is simply the following tokens); '--' ends option
    processing. A small, fixed env-option skip -- not a general parser.

    OUT of scope, by design (never reinvent a parser -- and these are evasions, not
    shebangs a developer writes): env's '-S' split-string MINI-LANGUAGE with the
    command crammed into ONE token -- an attached arg ('-S-u FOO python3'), the
    '--split-string=python3' equals form, or a QUOTED body ('-S "FOO=bar python3"')
    whose quotes env strips but a plain '.split()' leaves attached. Emulating -S
    (attached args, '=', quote/escape stripping) is the treadmill the standing rule
    forbids; a real '-S' need uses the space-separated form (handled) or the
    'allow-python-shebang' waiver. Also out of scope: an interpreter CHAIN that
    reaches python INDIRECTLY ('env env python3', 'env sh -c python3') -- the
    command here is 'env'/'sh', not python, and chasing arbitrary indirection is
    unbounded and, like -S cramming, an evasion rather than a shebang a developer
    writes. The realistic env forms -- 'env python3', 'env -S python3 -flags', 'env
    VAR=val python3', 'env -u/-C/-a OPERAND python3' -- all resolve here."""
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == b"--":
            index += 1
            break
        if token in (b"-S", b"--split-string"):
            index += 1
            continue
        if token in _ENV_OPERAND_OPTS:
            index += 2  ## the option AND its separate operand
            continue
        if token.startswith(b"-") or b"=" in token:
            index += 1  ## a bundled/attached option or a VAR=val assignment
            continue
        break  ## the first plain word is the command
    return tokens[index] if index < len(tokens) else None


class PythonShebang(Rule):
    """A python shebang must be the hardened '#!/usr/bin/python3 -Bsu', or the
    stricter isolated '#!/usr/bin/python3 -IBu', which is left as it is. Any other
    python interpreter line -- the '/usr/bin/env' form, a bare '#!/usr/bin/python3',
    a partial flag set ('-su', '-u'), a versioned name -- is rewritten to it.

    Fires ONLY on a file that ALREADY declares a python interpreter on line 1: a
    shebang-less importable module is left untouched (adding a shebang would
    wrongly mark it an executable, against Debian policy). A file needing a
    different interpreter line (e.g. a deliberate venv path) opts out with the '## style-ok: allow-python-shebang' file waiver."""

    id = "python-shebang"
    waiver_tag = "allow-python-shebang"

    def applies(self, ctx):
        ## Detect off RAW bytes (like R-001) so an extensionless python tool under
        ## usr/bin is covered, not only a '.py' file. The interpreter is decided
        ## from LINE 1 alone.
        if not (super().applies(ctx) and ctx.data is not None
                and not ctx.is_binary):
            return False
        first, _end = _first_line_span(ctx.data)
        return _python_interpreter_shebang(first)

    def detect(self, ctx):
        first, _end = _first_line_span(ctx.data)
        if first not in PYTHON_SHEBANGS_ACCEPTED:
            yield model.fail(
                "python-shebang",
                "python-shebang: use the hardened '%s', or '%s' for isolated mode"
                % (PYTHON_SHEBANG, PYTHON_SHEBANG_ISOLATED),
                ctx.path, 1)

    def fix(self, ctx):
        ## A rewrite edits the decoded source the engine writes back; a file that
        ## does not decode as UTF-8 has no source to rewrite (detect still reports
        ## it off the raw bytes).
        if ctx.source is None:
            return
        data = ctx.source.encode("utf-8")
        first, end = _first_line_span(data)
        ## Any other option or variable may protect the file (-I, -E, -P), so leave the
        ## choice to a human.
        if first not in PYTHON_SHEBANGS_ACCEPTED and PYTHON_KEPT_OPTIONS_RE.fullmatch(first):
            yield Edit(0, end, PYTHON_SHEBANG, "python-shebang")


class PythonShellGuard(Rule):
    """A usr/bin python entry point must carry the shell-invocation guard as a
    top-level statement before its first import, so running it under a shell
    ('bash tool') errors and exits instead of running its 'import' line as
    ImageMagick's screen grabber (XGrabServer -> whole-GUI freeze).

    Fires only on a file whose LINE 1 is a python shebang AND which sits directly
    under a usr/bin directory (the model-invoked entry-point surface). Presence and
    ordering are judged from the PARSED module, so guard text in a comment or
    docstring is not mistaken for the real statement and a ';'-joined (or otherwise
    non-line-leading) import is still seen. fix() inserts the guard only into a file
    with NO module docstring (unambiguous, no __doc__ to demote); a docstring-
    bearing or unparseable file is reported for a human. Opts out with the
    '## style-ok: allow-shell-guard' file waiver (e.g. a deliberate demonstrator)."""

    id = "python-shell-guard"
    waiver_tag = "allow-shell-guard"

    def applies(self, ctx):
        if not (super().applies(ctx) and ctx.data is not None
                and not ctx.is_binary):
            return False
        if not _USR_BIN_ENTRY_RE.search(ctx.path or ""):
            return False
        first, _end = _first_line_span(ctx.data)
        return _python_interpreter_shebang(first)

    @staticmethod
    def _is_guard_stmt(node):
        ## A bare string-expression statement whose value is the guard's -- NOT the
        ## same text sitting in a comment or docstring, which is not this node.
        return (isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
                and node.value.value == SHELL_GUARD_VALUE)

    def _positions(self, source):
        ## ((guard body-index, lineno) | None, (first-import body-index, lineno) |
        ## None) from the PARSED module. Order is by STATEMENT POSITION in the body,
        ## NOT line number -- a same-line 'import os; <guard>' puts the import first
        ## though ast gives both the same lineno. Raises on a syntax error.
        tree = ast.parse(source)
        guard = first_import = None
        for index, node in enumerate(tree.body):
            if guard is None and self._is_guard_stmt(node):
                guard = (index, node.lineno)
            if first_import is None and isinstance(node, (ast.Import, ast.ImportFrom)):
                first_import = (index, node.lineno)
        return guard, first_import

    def _absent(self, ctx):
        return model.fail(
            "python-shell-guard",
            "python-shell-guard: add the guard line '%s' as the first statement "
            "(before any import) -- a shell running this file executes its imports "
            "as commands ('import' is ImageMagick -> XGrabServer -> GUI freeze)"
            % SHELL_GUARD_LINE,
            ctx.path, 1)

    def detect(self, ctx):
        if ctx.source is None:
            ## Non-decodable text cannot be parsed; only the guard's ABSENCE is
            ## decidable from raw bytes, and a missing guard reading as clean is the
            ## case worth catching. Flag it, else stay quiet.
            if SHELL_GUARD_LINE.encode("utf-8") not in ctx.data:
                yield self._absent(ctx)
            return
        try:
            guard, first_import = self._positions(ctx.source)
        except (SyntaxError, ValueError):
            ## Unparseable python has bigger problems; a raw check still flags a
            ## missing guard (ordering is not decidable without a parse).
            if SHELL_GUARD_LINE not in ctx.source:
                yield self._absent(ctx)
            return
        if guard is None:
            yield self._absent(ctx)
        elif first_import is not None and first_import[0] < guard[0]:
            yield model.fail(
                "python-shell-guard",
                "python-shell-guard: the guard must come BEFORE the first import "
                "(line %d)" % first_import[1],
                ctx.path, guard[1])

    def fix(self, ctx):
        if ctx.source is None:
            return
        try:
            tree = ast.parse(ctx.source)
        except (SyntaxError, ValueError):
            return  ## unparseable -> leave for a human
        if any(self._is_guard_stmt(node) for node in tree.body):
            return  ## already guarded
        ## A module docstring (any prefix / parenthesized form) as the first
        ## statement: inserting ahead of it would demote __doc__ -- leave it for a
        ## human; detect() still flags it.
        if ast.get_docstring(tree, clean=False) is not None:
            return
        ## Insert after the shebang + contiguous leading comment/blank lines.
        lines = ctx.source.splitlines(keepends=True)
        index = 0
        offset = 0
        if index < len(lines) and lines[index].startswith("#!"):
            offset += len(lines[index].encode("utf-8"))
            index += 1
        while index < len(lines):
            stripped = lines[index].strip()
            if stripped == "" or stripped.startswith("#"):
                offset += len(lines[index].encode("utf-8"))
                index += 1
                continue
            break
        yield Edit(offset, offset, SHELL_GUARD_BLOCK, "python-shell-guard")


class LibexecExecutableNeedsShebang(Rule):
    """A file shipped under usr/libexec/ is installed EXECUTABLE -- dh_fixperms / genmkfile force
    a+x on every regular file there, regardless of its committed mode -- so one that is neither an
    ELF binary nor a script (no '#!') trips lintian executable-not-elf-or-script and BREAKS the
    .deb build. The local gate otherwise passes it: check-executables-have-shebangs keys on the GIT
    exec bit (which a 0644-in-git file does not carry) and runs only in git mode. This rule is
    mode-agnostic, keyed on the install PATH + the file's leading BYTES. Fix: add a shebang, or move
    the file out of usr/libexec (installing it 0644 does NOT help -- dh forces +x there); a genuine
    non-exec payload that MUST live there opts out with the waiver."""

    id = "libexec-shebang"
    waiver_tag = "allow-libexec-no-shebang"

    def applies(self, ctx):
        ## Only a file whose FIRST 'usr' path component is immediately followed by 'libexec' ships
        ## to /usr/libexec: a NESTED usr/libexec (e.g. usr/share/<pkg>/fixtures/usr/libexec/...) is
        ## installed elsewhere and must NOT be flagged. data (not source) must be present, so a
        ## non-UTF-8 or NUL-containing payload is still inspected in detect() -- do NOT exempt
        ## ctx.is_binary (a NUL-containing non-ELF payload is exactly a case lintian flags).
        if not super().applies(ctx) or ctx.data is None:
            return False
        ## Cheap reject BEFORE any git call: a file installed to /usr/libexec has
        ## 'libexec' as a path component. The overwhelming majority of scanned
        ## files do not, so the repo-root lookup below runs only for candidates.
        if "libexec" not in ctx.abspath.split("/"):
            return False
        parts = self._install_parts(ctx)
        try:
            i = parts.index("usr")
        except ValueError:
            return False
        return i + 1 < len(parts) and parts[i + 1] == "libexec"

    @staticmethod
    def _install_parts(ctx):
        ## The install path decides this rule, and that is the REPO-RELATIVE path.
        ## ctx.path is the caller's spelling -- repo-relative in a gate/range run,
        ## but a command-line path (given_pairs) is the verbatim argument: an
        ## absolute path carrying an on-disk prefix that may itself contain a
        ## spurious 'usr' (a checkout under /usr/src), or a cwd-relative path run
        ## from inside usr/ that HIDES the leading 'usr'. ctx.abspath is always
        ## absolute, so re-anchor IT to the git top-level: the result is the true
        ## repo-relative install path in every mode. Outside a work tree the
        ## package root is unknowable -- fall back to the caller's spelling (the
        ## first 'usr' is correct when it carries no spurious prefix; a non-git
        ## tree with one -- a tarball extract -- is a documented best-effort gap).
        ## REALPATH the file: git's top-level is physically symlink-resolved, so a
        ## purely lexical abspath (os.path.abspath keeps symlinks) spelled through
        ## a symlinked checkout would diverge and os.path.relpath would emit a
        ## '../'-laden path, re-introducing a spurious 'usr'. Resolving both sides
        ## keeps the suffix clean.
        real = os.path.realpath(ctx.abspath)
        root = gitdiff.repo_toplevel(os.path.dirname(real))
        if root is not None:
            return os.path.relpath(real, root).split("/")
        return ctx.path.split("/")

    def detect(self, ctx):
        ## lintian executable-not-elf-or-script fires unless the file starts with ELF magic or a
        ## '#!' shebang. Test the RAW leading bytes: ctx.shebang is decoded (UTF-8-only) and would
        ## miss a non-UTF-8 script's real '#!', while ctx.is_binary (NUL/attr) is not an ELF test.
        data = ctx.data
        if data[:4] == b"\x7fELF" or data[:2] == b"#!":
            return
        yield model.fail(
            "libexec-shebang",
            "libexec-shebang: a file under usr/libexec is installed executable but is neither ELF "
            "nor a script (no '#!') -- lintian executable-not-elf-or-script breaks the .deb. Add a "
            "shebang, or move it out of usr/libexec (installing 0644 does NOT help; dh forces +x "
            "there), or waive with '## style-ok: allow-libexec-no-shebang'.",
            ctx.path, 1)


RULES = (
    Confusables(),
    TrailingWhitespace(),
    PythonShebang(),
    PythonShellGuard(),
    LibexecExecutableNeedsShebang(),
)
