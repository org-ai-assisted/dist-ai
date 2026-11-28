#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test for the shared chromium-launch hardening (dist_ai.webcheck._browser).

The webcheck browser gates drive headless chromium inside a RAM-constrained sandbox
qube. A chromium launched WITHOUT --disable-dev-shm-usage maps renderer shared buffers
into the tiny RAM-backed /dev/shm; under two concurrent per-site deploy lanes it
exhausts and the renderer dies "Page crashed", failing the gate on a CLEAN a11y result
(a confident wrong answer -- the worst kind of tooling defect).

Canary coverage:
 - chromium_launch_args() ALWAYS carries --disable-dev-shm-usage and --disable-gpu;
 - caller extras are appended and never duplicated, and the shared constant is not mutated;
 - NO webcheck module launches a bare chromium.launch() -- every chromium launch routes
   through the helper (this FAILS on the pre-fix tree and blocks a new gate from
   reintroducing the bug);
 - the lighthouse CLI path (its own --chrome-flags string, not the helper) also carries
   --disable-dev-shm-usage.

Pure standard library, no network, no browser. Run directly: ./check_browser_test.py
"""

import ast
import glob
import os
import sys


def _webcheck_dir():
    # The browser gates live in the importable core; prepend this tree's dist-packages
    # (checkout case; no-op when installed) so the helper imports from its real home.
    _dp = os.path.normpath(os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        '..', '..', 'lib', 'python3', 'dist-packages'))
    if os.path.isdir(_dp) and _dp not in sys.path:
        sys.path.insert(0, _dp)
    return os.path.join(_dp, 'dist_ai', 'webcheck')


_HELPER = 'chromium_launch_args'


def _calls_helper(node):
    # True if the expression subtree calls chromium_launch_args(...) -- inline or inside
    # a conditional (mobile.py's `... if name == 'chromium' else []`).
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            func = sub.func
            if ((isinstance(func, ast.Name) and func.id == _HELPER)
                    or (isinstance(func, ast.Attribute) and func.attr == _HELPER)):
                return True
    return False


def _launch_offenders(text):
    # Line numbers of chromium/launcher .launch() calls whose args= does NOT itself route
    # through chromium_launch_args(). Parsed PER CALL via AST, not a text window: a nearby
    # compliant launch cannot mask a bare one, and a comment mentioning .launch( is never a
    # call. The helper call must appear INSIDE the args= expression (inline, or in a
    # conditional like mobile.py's `... if name == 'chromium' else []`). A bare name bound to
    # the helper elsewhere is NOT honoured: tracking names would be scope- and reassignment-
    # blind (`a = chromium_launch_args(); a = []; launch(args=a)` would smuggle an unsafe
    # launch past the canary), and the suite routes every launch through the helper inline.
    # Matches any receiver NAMED chromium or launcher -- an attribute (p.chromium.launch,
    # pw.chromium.launch) or a bare alias (`chromium = pw.chromium; chromium.launch()`,
    # mobile.py's `launcher = getattr(pw, name); launcher.launch()`) -- i.e. full parity with
    # the former `(?:chromium|launcher)\.launch\(` text match, so an aliased bare launch cannot
    # slip the AST filter.
    tree = ast.parse(text)
    offenders: list[int] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == 'launch'):
            continue
        recv = node.func.value
        if isinstance(recv, ast.Attribute):
            recv_name = recv.attr
        elif isinstance(recv, ast.Name):
            recv_name = recv.id
        else:
            recv_name = None
        if recv_name not in ('chromium', 'launcher'):
            continue
        args_kw = next((k for k in node.keywords if k.arg == 'args'), None)
        if args_kw is None or not _calls_helper(args_kw.value):
            offenders.append(node.lineno)
    return offenders


def run():
    webcheck_dir = _webcheck_dir()
    from dist_ai.webcheck._browser import CHROMIUM_SAFE_ARGS, chromium_launch_args

    results = []

    def check(name, cond, detail=''):
        results.append((name, bool(cond), detail))

    # 1. the memory-safe defaults are always present.
    args = chromium_launch_args()
    check('default carries --disable-dev-shm-usage',
          '--disable-dev-shm-usage' in args, repr(args))
    check('default carries --disable-gpu', '--disable-gpu' in args, repr(args))

    # 2. caller extras append without duplicating a default.
    merged = chromium_launch_args(['--disable-gpu', '--mute-audio'])
    check('extra switch appended', '--mute-audio' in merged, repr(merged))
    check('no duplicate default',
          merged.count('--disable-gpu') == 1, repr(merged))

    # 3. the shared constant is not mutated by a call (fresh list each time).
    chromium_launch_args(['--x']).append('--y')
    check('constant immutable to callers',
          '--x' not in CHROMIUM_SAFE_ARGS and '--y' not in CHROMIUM_SAFE_ARGS,
          repr(CHROMIUM_SAFE_ARGS))

    # 4. CANARY: every chromium/launcher .launch() routes its args through chromium_launch_args().
    #    A bare launch, launch(chromium_sandbox=True) only, or a hardcoded args list is the defect.
    offenders: list[str] = []
    for path in sorted(glob.glob(os.path.join(webcheck_dir, '*.py'))):
        with open(path, encoding='utf-8') as handle:
            text = handle.read()
        offenders.extend('%s:%d' % (os.path.basename(path), ln)
                         for ln in _launch_offenders(text))
    check('every launch routes through chromium_launch_args', not offenders, repr(offenders))

    # 5. the lighthouse CLI path (own --chrome-flags string, not the helper) carries the shm
    #    flag -- check the actual --chrome-flags argument, not a mere mention in the file.
    with open(os.path.join(webcheck_dir, 'lighthouse.py'), encoding='utf-8') as handle:
        lh_flag_lines = [ln for ln in handle if '--chrome-flags=' in ln]
    check('lighthouse --chrome-flags carries --disable-dev-shm-usage',
          bool(lh_flag_lines) and all('--disable-dev-shm-usage' in ln for ln in lh_flag_lines),
          repr(lh_flag_lines))

    passed = sum(1 for _n, ok, _d in results if ok)
    failed = len(results) - passed
    for name, ok, detail in results:
        line = 'check_browser_test: %s %s' % ('pass' if ok else 'FAIL', name)
        if not ok and detail:
            line += ' -- got %s' % detail
        (sys.stdout if ok else sys.stderr).write(line + '\n')
    sys.stdout.write('check_browser_test: %d pass, %d fail, 0 skip\n' % (passed, failed))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(run())
