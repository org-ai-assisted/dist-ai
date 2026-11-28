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

import glob
import os
import re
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


# Every real browser launch in the suite: p.chromium.launch(...) / pw.chromium.launch(...)
# and mobile.py's multi-engine launcher.launch(...). Each MUST route its args through the
# helper; a launch that does not (bare, or chromium_sandbox=True only) is the defect.
_LAUNCH = re.compile(r'(?:chromium|launcher)\.launch\(')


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

    # 4. CANARY: every real browser launch routes its args through chromium_launch_args().
    #    A bare launch, or one passing only chromium_sandbox=True, is the exact defect.
    offenders = []
    for path in sorted(glob.glob(os.path.join(webcheck_dir, '*.py'))):
        with open(path, encoding='utf-8') as handle:
            text = handle.read()
        for match in _LAUNCH.finditer(text):
            # The call may span lines (mobile.py); scan a window to the likely call end.
            if 'chromium_launch_args' not in text[match.start():match.start() + 200]:
                offenders.append('%s:%d' % (
                    os.path.basename(path), text.count('\n', 0, match.start()) + 1))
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
