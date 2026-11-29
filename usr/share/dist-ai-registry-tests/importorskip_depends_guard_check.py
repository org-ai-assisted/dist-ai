#!/usr/bin/python3 -Bsu

## Shell-invocation guard.
"exec" "bash" "-c" "printf '%s\n' '$0: ERROR: Do not execute this script with bash!' >&2; exit 1"

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Root guard: a test must never skip on a module a Depends already guarantees.

A 'pytest.importorskip("X")' (or a 'find_spec("X")' that gates a module-level
'pytest.skip') where X is provided by a declared debian/control Depends package
is a FALSE PASS: the dependency is install-guaranteed, so the skip can only fire
in a BROKEN environment -- and a skip reads as a green pass, hiding the gap
instead of failing loud. A missing REQUIRED dependency is a FATAL env bug.

The guard scans every test module under 'usr/share/*-tests*' (AST, so comments
and string literals never false-match) for these shapes against the forbidden
set (the import names of the python3-* packages actually in Depends, parsed
LIVE). X is matched by its top-level name ('PIL.Image' -> 'PIL'):

  Rule 1  importorskip("X") / importorskip(modname="X")          -> FAIL
          -- attribute (pytest.importorskip) OR bare name
             (from pytest import importorskip).
  Rule 2  if find_spec("X") is None: pytest.skip(...)            -> FAIL
          -- a DIRECT absence test (`is None` / `== None` / `not find_spec(X)`)
             with the skip in the if-BODY; also the decorator
             @pytest.mark.skipif(find_spec("X") is None, ...).

Rule 2 is POLARITY-AWARE and fires ONLY on a skip-on-missing. NOT matched (all
CORRECT): a 'find_spec("X")' that raises / exits on absence (the fail-closed
secure-terminal model) or names an apt package (check_static_deps); a
fail-closed 'if find_spec(X) is None: raise' beside an unrelated 'elif ...:
skip'; a skip-on-PRESENT test ('if find_spec(X) is not None: skip', or a
'@skipif(find_spec(X) is not None, ...)' fallback-only test). A
genuinely-optional module NOT in Depends (imagehash, playwright: pip-only,
deliberately out of Depends) is allowed to importorskip.

Documented false-NEGATIVE bounds (rare, no in-tree instances, would need
dataflow; the guard never emits a false POSITIVE on correct code): a find_spec
result bound to a variable before the test ('spec = find_spec(X); if spec is
None: skip'); an INVERTED test ('if find_spec(X) is not None: import; else:
skip'); a boolean combination UNDER a 'not' ('if not (find_spec(X) is None or
...): skip' -- would need De Morgan plus constant-folding, so left unanalyzed
rather than over-approximated); a 'try: import X; except ImportError:' optional
import. The widespread try/except-ImportError optional-property-layer idiom is a
SEPARATE pattern, deliberately out of scope here.

Anti-drift: the import-name map is EXPLICIT (python3- -> import name is not
derivable: python3-pil -> PIL, python3-pyqt5 -> PyQt5, python3-bs4 -> bs4), and a
self-check asserts its keys equal the python3-* names live in Depends. Adding a
python3-* Depends FAILS this guard until its import name is mapped; dropping one
FAILS until its stale entry is removed. A new Depends cannot silently escape.

Usage:
  importorskip_depends_guard_check.py [REPO]   scan REPO (or $DIST_AI_REPO)
  importorskip_depends_guard_check.py --selftest   run only the in-memory canary

Exit: 0 clean | 1 a finding, a map-drift, a scan error, or a failed self-test.
The self-test runs first on every invocation, so a broken guard cannot pass.
"""

import argparse
import ast
import os
import re
import subprocess
import sys


## python3-* Debian package (as it appears in debian/control Depends) -> the
## import name(s) it provides. Keys MUST equal the python3-* names in Depends
## (enforced by check_map_completeness). A package providing several top-level
## modules lists them all, so any of them importorskip'd is caught.
PKG_IMPORTS = {
    'python3-apt': ('apt', 'apt_pkg', 'aptsources'),
    'python3-bs4': ('bs4',),
    'python3-confusable-homoglyphs': ('confusable_homoglyphs',),
    'python3-coverage': ('coverage',),
    'python3-dateutil': ('dateutil',),
    'python3-dbus': ('dbus',),
    'python3-defusedxml': ('defusedxml',),
    'python3-evdev': ('evdev',),
    'python3-gi': ('gi',),
    'python3-html5lib': ('html5lib',),
    'python3-hypothesis': ('hypothesis',),
    'python3-lxml': ('lxml',),
    'python3-pexpect': ('pexpect',),
    'python3-pil': ('PIL',),
    'python3-psutil': ('psutil',),
    'python3-pyqt5': ('PyQt5',),
    'python3-pyqt6': ('PyQt6',),
    'python3-pyte': ('pyte',),
    'python3-pytest': ('pytest',),
    'python3-regex': ('regex',),
    'python3-requests': ('requests',),
    'python3-stem': ('stem',),
    'python3-venv': ('venv',),
    'python3-wcwidth': ('wcwidth',),
    'python3-yaml': ('yaml',),
    'python3-z3': ('z3',),
}


def import_to_pkg():
    """import name -> owning python3-* package, for reporting."""
    out: dict[str, str] = {}
    for pkg, names in PKG_IMPORTS.items():
        for name in names:
            out[name] = pkg
    return out


def top_module(name):
    """Top-level import name: 'PIL.Image' -> 'PIL', 'PyQt6.QtWidgets' -> 'PyQt6'."""
    return name.split('.', 1)[0]


def parse_depends(raw):
    """Bare package names from a grep-dctrl Depends/Pre-Depends dump: strip the
    version '(...)', arch '[...]', substvar '${...}' and multiarch ':qualifier',
    then split on commas / whitespace / '|' alternatives."""
    cleaned = raw.replace('\n', ' ')
    cleaned = re.sub(r'\([^)]*\)', ' ', cleaned)
    cleaned = re.sub(r'\[[^\]]*\]', ' ', cleaned)
    cleaned = re.sub(r'\$\{[^}]*\}', ' ', cleaned)
    cleaned = re.sub(r':[a-z0-9-]+', '', cleaned)
    return {token for token in re.split(r'[,\s|]+', cleaned) if token}


def read_depends(control_path):
    """Live Depends+Pre-Depends names via grep-dctrl (dctrl-tools, a declared
    Depends). Its absence is a broken test environment -> raise, never skip."""
    result = subprocess.run(
        ['grep-dctrl', '--show-field=Depends,Pre-Depends', '--no-field-names',
         '', control_path],
        check=True, capture_output=True, text=True)
    return parse_depends(result.stdout)


def check_map_completeness(depends_py3):
    """PKG_IMPORTS keys must equal the python3-* names in Depends. Any drift is a
    FAIL with an actionable message -- this is what stops the class recurring."""
    mapped = set(PKG_IMPORTS)
    errors: list[str] = []
    missing = sorted(depends_py3 - mapped)
    if missing:
        errors.append(
            'python3-* in Depends but not mapped in PKG_IMPORTS (add its import '
            'name so the guard can catch an importorskip of it): ' + ' '.join(missing))
    stale = sorted(mapped - depends_py3)
    if stale:
        errors.append(
            'PKG_IMPORTS entry no longer in Depends (remove the stale mapping): '
            + ' '.join(stale))
    return errors


def forbidden_from(depends_py3):
    """Import names to forbid: every import name of a python3-* package present in
    Depends. (With a complete map this is the union of all PKG_IMPORTS values.)"""
    out: set[str] = set()
    for pkg in depends_py3:
        out.update(PKG_IMPORTS.get(pkg, ()))
    return out


def _called_name(func):
    """The called function's own name, Attribute ('pytest.importorskip') or bare
    Name ('importorskip', via 'from pytest import importorskip')."""
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _first_str_arg(call, keyword_names):
    """The module-name string of a CALL: the first positional string, else a
    string passed by one of KEYWORD_NAMES (importorskip's 'modname', find_spec's
    'name'). Only those keywords -- never an unrelated 'reason='."""
    if call.args and isinstance(call.args[0], ast.Constant) \
            and isinstance(call.args[0].value, str):
        return call.args[0].value
    for keyword in call.keywords:
        if keyword.arg in keyword_names and isinstance(keyword.value, ast.Constant) \
                and isinstance(keyword.value.value, str):
            return keyword.value.value
    return None


def _find_spec_call_module(node):
    """If NODE is a `find_spec('X')` call, return 'X' (positional or name=
    keyword); else None."""
    if isinstance(node, ast.Call) and _called_name(node.func) == 'find_spec':
        return _first_str_arg(node, ('name',))
    return None


def _is_none(node):
    return isinstance(node, ast.Constant) and node.value is None


def _find_spec_none_compare(expr):
    """If EXPR is a single-op comparison of `find_spec('X')` against None, return
    (X, is_absence): `is`/`==` None -> is_absence True; `is not`/`!=` None ->
    False (a presence test). Either operand order. Else None."""
    if not (isinstance(expr, ast.Compare) and len(expr.ops) == 1):
        return None
    op = expr.ops[0]
    if isinstance(op, (ast.Is, ast.Eq)):
        is_absence = True
    elif isinstance(op, (ast.IsNot, ast.NotEq)):
        is_absence = False
    else:
        return None
    left, right = expr.left, expr.comparators[0]
    for first, second in ((left, right), (right, left)):
        mod = _find_spec_call_module(first)
        if mod is not None and _is_none(second):
            return (mod, is_absence)
    return None


def _collect_absence(expr, forbidden, negated, out):
    """Append forbidden modules X for which EXPR, under NEGATED enclosing `not`s,
    is truthy exactly when X is ABSENT. PARITY-AWARE: each `not` flips polarity,
    evaluated over the whole boolean context, never by inspecting a nested
    comparison in isolation (so `not find_spec(X) is None`, i.e. a PRESENCE test,
    is not mistaken for an absence test)."""
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        _collect_absence(expr.operand, forbidden, not negated, out)
        return
    if isinstance(expr, ast.BoolOp):
        ## A BoolOp UNDER negation needs De Morgan plus constant-folding to read
        ## correctly (`not (p or True)` is a dead branch, not an absence test). We
        ## do not constant-fold; rather than over-approximate a negated boolean
        ## combination (a FALSE POSITIVE risk), leave it unanalyzed -- a documented
        ## false-NEGATIVE bound, no realistic in-tree instance. At even parity each
        ## operand's own polarity is exact, so distribute into them.
        if negated:
            return
        for value in expr.values:
            _collect_absence(value, forbidden, negated, out)
        return
    compare = _find_spec_none_compare(expr)
    if compare is not None:
        module, is_absence = compare
        if top_module(module) in forbidden and (is_absence != negated):
            out.append(module)
        return
    ## A bare `find_spec(X)` in a boolean context is a PRESENCE test: an absence
    ## test only under an odd number of enclosing `not`s (`not find_spec(X)`).
    mod = _find_spec_call_module(expr)
    if mod is not None and top_module(mod) in forbidden and negated:
        out.append(mod)


def _absence_find_spec_modules(expr, forbidden):
    """Forbidden modules X whose find_spec EXPR tests for ABSENCE (EXPR truthy
    exactly when X is absent), parity-aware over `not`/boolean context. A presence
    test (`is not None`, `!= None`, a bare truthy `find_spec(X)`, or a
    `not`-cancelled absence test) is NOT an absence match, so a skip-on-PRESENT
    fallback test is never flagged. DIRECT only: a find_spec result bound to a
    variable first (`spec = find_spec(X); if spec is None:`) is not resolved -- a
    documented false-NEGATIVE bound, never a false positive (resolving it
    flow-insensitively misattributed an unrelated optional skip to a reused
    variable's earlier binding)."""
    out: list[str] = []
    _collect_absence(expr, forbidden, False, out)
    return list(dict.fromkeys(out))


def _contains_skip(stmts):
    """True if any pytest.skip(...) / skip(...) call appears under STMTS."""
    for stmt in stmts:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call) and _called_name(sub.func) == 'skip':
                return True
    return False


class _Scanner(ast.NodeVisitor):
    """Collect (line, module, kind) findings for the forbidden skip-on-Depends
    shapes, against FORBIDDEN (the import names of python3-* Depends packages).

    Matched:
      * importorskip('X') / importorskip(modname='X') -- attribute or bare name.
      * `if find_spec('X') is None: ... skip ...` -- DIRECT absence test, a skip
        in the if-BODY (the absence branch; an `elif`/`else` skip is not).
      * `@pytest.mark.skipif(find_spec('X') is None, ...)` -- DIRECT absence
        condition (skipif's first positional arg, or condition=).

    Polarity-aware, so a skip-on-PRESENT test is never flagged. Documented
    false-NEGATIVE bounds (rare, no in-tree instances, would need dataflow; never
    a false POSITIVE): a find_spec result bound to a variable before the test; an
    INVERTED test; a `try: import X except ImportError:` optional import."""

    def __init__(self, forbidden):
        self.forbidden = forbidden
        self.findings: list[tuple[int, str, str]] = []

    def visit_Call(self, node):
        name = _called_name(node.func)
        if name == 'importorskip':
            ## Rule 1: importorskip(X) -- attribute or bare name, positional or
            ## modname= keyword.
            module = _first_str_arg(node, ('modname',))
            if module is not None and top_module(module) in self.forbidden:
                self.findings.append((node.lineno, module, 'importorskip'))
        elif name == 'skipif':
            ## Rule 2 (decorator form): the condition is skipif's first positional
            ## arg (or condition=); flag only a DIRECT absence test of it.
            cond = node.args[0] if node.args else None
            if cond is None:
                for keyword in node.keywords:
                    if keyword.arg == 'condition':
                        cond = keyword.value
            if cond is not None:
                for module in dict.fromkeys(
                        _absence_find_spec_modules(cond, self.forbidden)):
                    self.findings.append((node.lineno, module, 'skipif+find_spec'))
        self.generic_visit(node)

    def visit_If(self, node):
        ## Rule 2 (statement form): the ABSENCE branch (body of `if find_spec(X)
        ## is None:`) skips. Only the body is the absence path, so an `elif`/`else`
        ## skip beside a fail-closed `raise` is NOT flagged; polarity-aware, so an
        ## `is not None` (skip-on-present) test is NOT flagged either.
        mods = _absence_find_spec_modules(node.test, self.forbidden)
        if mods and _contains_skip(node.body):
            for module in dict.fromkeys(mods):
                self.findings.append((node.lineno, module, 'find_spec+skip'))
        self.generic_visit(node)


def scan_source(source, filename, forbidden):
    """Parse SOURCE and return findings. A SyntaxError is raised to the caller: a
    test module that will not parse cannot be certified clean."""
    tree = ast.parse(source, filename=filename)
    scanner = _Scanner(forbidden)
    scanner.visit(tree)
    return list(dict.fromkeys(scanner.findings))


def _load_walk_tree(repo):
    """Reuse dist_ai.dm_tree.walk_tree (symlink/FIFO-safe) from REPO's checkout or
    the installed location."""
    candidate = os.path.join(repo, 'usr', 'lib', 'python3', 'dist-packages')
    if os.path.isdir(os.path.join(candidate, 'dist_ai')) and candidate not in sys.path:
        sys.path.insert(0, candidate)
    from dist_ai.dm_tree import walk_tree
    return walk_tree


SELF_BASENAME = os.path.basename(os.path.abspath(__file__))


def discover_test_files(repo):
    """(abs, rel) for every *.py under usr/share/*-tests*/, excluding this guard."""
    walk_tree = _load_walk_tree(repo)
    walk_errors: list[str] = []
    files: list[tuple[str, str]] = []
    for abs_path, rel_path in walk_tree(repo, walk_errors):
        parts = rel_path.split(os.sep)
        if len(parts) >= 3 and parts[0] == 'usr' and parts[1] == 'share' \
                and '-tests' in parts[2] and rel_path.endswith('.py') \
                and os.path.basename(rel_path) != SELF_BASENAME:
            files.append((abs_path, rel_path))
    return sorted(files), walk_errors


def resolve_repo(arg):
    if arg:
        return arg
    env = os.environ.get('DIST_AI_REPO', '')
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    candidate = os.path.abspath(os.path.join(here, '..', '..', '..'))
    if os.path.isfile(os.path.join(candidate, 'debian', 'control')) \
            and os.path.isdir(os.path.join(candidate, 'debian')):
        return candidate
    return None


def scan_repo(repo):
    """Return (pass_count, fail_lines). Every check contributes a PASS or a FAIL."""
    passes = 0
    fails: list[str] = []

    control = os.path.join(repo, 'debian', 'control')
    depends = read_depends(control)
    depends_py3 = {name for name in depends if name.startswith('python3-')}

    map_errors = check_map_completeness(depends_py3)
    if map_errors:
        fails.extend(map_errors)
    else:
        passes += 1
        print('PASS: PKG_IMPORTS covers exactly the python3-* Depends set')

    forbidden = forbidden_from(depends_py3)
    reverse = import_to_pkg()

    files, walk_errors = discover_test_files(repo)
    for err in walk_errors:
        fails.append('tree walk error (cannot certify the tree clean): ' + err)

    findings: list[tuple[str, int, str, str]] = []
    for abs_path, rel_path in files:
        try:
            ## Read BYTES: ast.parse honours a PEP 263 coding cookie, so a non-UTF-8
            ## source is parsed (or raises SyntaxError, recorded below) -- never an
            ## uncaught UnicodeDecodeError that would crash the scan and read clean.
            with open(abs_path, 'rb') as handle:
                source = handle.read()
        except OSError as exc:
            fails.append('unreadable test file (cannot certify clean): %s: %s'
                         % (rel_path, exc))
            continue
        try:
            for line, module, kind in scan_source(source, rel_path, forbidden):
                findings.append((rel_path, line, module, kind))
        except SyntaxError as exc:
            fails.append('unparseable test file (cannot certify clean): %s: %s'
                         % (rel_path, exc))

    if findings:
        for rel_path, line, module, kind in findings:
            pkg = reverse.get(top_module(module), '?')
            fails.append(
                "%s:%d: %s('%s') skips on a hard Depends (%s) -- import it "
                "unconditionally so a missing REQUIRED dep fails loud, never skips"
                % (rel_path, line, kind, module, pkg))
    else:
        passes += 1
        print('PASS: no test skips on a Depends-guaranteed module (%d file(s) scanned)'
              % len(files))

    return passes, fails


def run_selftest():
    """In-memory canary: both detection rules in both directions, plus the drift
    check. Needs no tree and no grep-dctrl. Returns True on success."""
    forbidden = {'PyQt5', 'PIL'}
    ok = True

    def expect(label, got, want):
        nonlocal ok
        status = 'PASS' if got == want else 'FAIL'
        if got != want:
            ok = False
        print('%s: selftest: %s (got %r, want %r)' % (status, label, got, want))

    def count(source):
        return len(scan_source(source, '<selftest>', forbidden))

    expect('importorskip(Depends) flagged',
           count("import pytest\npytest.importorskip('PyQt5')\n"), 1)
    expect('importorskip(optional) not flagged',
           count("import pytest\npytest.importorskip('imagehash')\n"), 0)
    expect('importorskip submodule normalized',
           count("import pytest\nImage = pytest.importorskip('PIL.Image')\n"), 1)
    expect('importorskip bare name (from pytest import) flagged',
           count("from pytest import importorskip\nimportorskip('PyQt5')\n"), 1)
    expect('importorskip modname= keyword flagged',
           count("import pytest\npytest.importorskip(modname='PyQt5')\n"), 1)
    expect('find_spec+skip(Depends) flagged',
           count("import importlib.util, pytest\n"
                 "if importlib.util.find_spec('PyQt5') is None:\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 1)
    expect('find_spec name= keyword + skip flagged',
           count("import importlib.util, pytest\n"
                 "if importlib.util.find_spec(name='PyQt5') is None:\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 1)
    expect('not find_spec(Depends) + skip flagged',
           count("import importlib.util, pytest\n"
                 "if not importlib.util.find_spec('PyQt5'):\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 1)
    expect('skipif(find_spec is None) decorator flagged',
           count("import importlib.util, pytest\n"
                 "@pytest.mark.skipif(importlib.util.find_spec('PyQt5') is None, reason='x')\n"
                 "def test_x():\n    pass\n"), 1)
    expect('find_spec+raise(Depends) not flagged',
           count("import importlib.util\n"
                 "if importlib.util.find_spec('PyQt5') is None:\n"
                 "    raise ImportError('x')\n"), 0)
    expect('fail-closed raise beside unrelated elif-skip not flagged',
           count("import importlib.util, pytest\n"
                 "if importlib.util.find_spec('PyQt5') is None:\n"
                 "    raise ImportError('x')\n"
                 "elif not has_display():\n"
                 "    pytest.skip('no display')\n"), 0)
    expect('find_spec+skip(optional) not flagged',
           count("import importlib.util, pytest\n"
                 "if importlib.util.find_spec('imagehash') is None:\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 0)
    ## No FALSE POSITIVE: a reused var rebound from a required fail-closed check
    ## to an optional find_spec must NOT misattribute the optional skip (the
    ## flow-insensitive binding map did; direct-only detection does not).
    expect('var rebind: required raise then optional skip not misflagged',
           count("import importlib.util, pytest\n"
                 "spec = importlib.util.find_spec('PyQt5')\n"
                 "if spec is None:\n"
                 "    raise ImportError('x')\n"
                 "spec = importlib.util.find_spec('imagehash')\n"
                 "if spec is None:\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 0)
    ## No FALSE POSITIVE: var-bound absence test is a documented miss, not a flag.
    expect('var-bound find_spec + skip not flagged (documented bound)',
           count("import importlib.util, pytest\n"
                 "spec = importlib.util.find_spec('PyQt5')\n"
                 "if spec is None:\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 0)
    ## No FALSE POSITIVE: skip-on-PRESENT (inverted) tests run a fallback path
    ## when the Depends package is absent -- correct, must not be flagged.
    expect('inverted if (is not None) + skip not flagged',
           count("import importlib.util, pytest\n"
                 "if importlib.util.find_spec('PyQt5') is not None:\n"
                 "    pytest.skip('qt-present fallback')\n"), 0)
    expect('inverted skipif (is not None) not flagged',
           count("import importlib.util, pytest\n"
                 "@pytest.mark.skipif(importlib.util.find_spec('PyQt5') is not None, reason='fallback')\n"
                 "def test_x():\n    pass\n"), 0)
    ## No FALSE POSITIVE: `not find_spec(X) is None` parses as `not (find_spec(X)
    ## is None)` == a PRESENCE test; the enclosing `not` must flip polarity, not
    ## be ignored while the inner `is None` is read in isolation.
    expect('not find_spec is None (presence) + skip not flagged',
           count("import importlib.util, pytest\n"
                 "if not importlib.util.find_spec('PyQt5') is None:\n"
                 "    pytest.skip('qt-present fallback')\n"), 0)
    expect('skipif(not find_spec is None) (presence) not flagged',
           count("import importlib.util, pytest\n"
                 "@pytest.mark.skipif(not importlib.util.find_spec('PyQt5') is None, reason='fallback')\n"
                 "def test_x():\n    pass\n"), 0)
    ## Even nesting cancels: `not (not find_spec(X) is None)` == absence -> flag.
    expect('double-negated absence test still flagged',
           count("import importlib.util, pytest\n"
                 "if not (not importlib.util.find_spec('PyQt5') is None):\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 1)
    ## != None is a presence test, like `is not None`.
    expect('find_spec != None (presence) + skip not flagged',
           count("import importlib.util, pytest\n"
                 "if importlib.util.find_spec('PyQt5') != None:\n"
                 "    pytest.skip('present')\n"), 0)
    ## Positive BoolOp of absence tests: skip if either Depends module absent.
    expect('find_spec(X) is None or find_spec(Y) is None + skip flagged (both)',
           count("import importlib.util, pytest\n"
                 "if importlib.util.find_spec('PyQt5') is None"
                 " or importlib.util.find_spec('PIL') is None:\n"
                 "    pytest.skip('x', allow_module_level=True)\n"), 2)
    ## No FALSE POSITIVE: a boolean combination under `not` is left unanalyzed, so
    ## a dead/constant-folded branch (`... or True`) is never over-approximated.
    expect('negated BoolOp with constant (dead branch) not flagged',
           count("import importlib.util, pytest\n"
                 "if not (importlib.util.find_spec('PyQt5') is not None or True):\n"
                 "    pytest.skip('never')\n"), 0)
    expect('negated BoolOp of absence tests (presence) not flagged',
           count("import importlib.util, pytest\n"
                 "if not (importlib.util.find_spec('PyQt5') is None"
                 " or importlib.util.find_spec('PIL') is None):\n"
                 "    pytest.skip('both present')\n"), 0)

    expect('map drift: unmapped Depends caught',
           bool(check_map_completeness(set(PKG_IMPORTS) | {'python3-zzz'})), True)
    expect('map drift: stale mapping caught',
           bool(check_map_completeness(set(PKG_IMPORTS) - {'python3-z3'})), True)
    expect('map complete vs its own keys',
           check_map_completeness(set(PKG_IMPORTS)), [])

    return ok


def main(argv):
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument('repo', nargs='?', default=None)
    parser.add_argument('--selftest', action='store_true')
    args = parser.parse_args(argv[1:])

    if not run_selftest():
        print('FAIL: importorskip-depends-guard: self-test failed; the guard '
              'itself is broken', file=sys.stderr)
        return 1
    if args.selftest:
        print('importorskip-depends-guard: self-test passed')
        return 0

    repo = resolve_repo(args.repo)
    if repo is None or not os.path.isfile(os.path.join(repo, 'debian', 'control')):
        print('FATAL: importorskip-depends-guard: no dist-ai source tree '
              '(set DIST_AI_REPO).', file=sys.stderr)
        return 1

    try:
        passes, fails = scan_repo(repo)
    except FileNotFoundError as exc:
        print('FAIL: importorskip-depends-guard: required tool missing: %s' % exc,
              file=sys.stderr)
        return 1

    for line in fails:
        print('FAIL: ' + line)
    print('importorskip-depends-guard: %d pass, %d fail' % (passes, len(fails)))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
