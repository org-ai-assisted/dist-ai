#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Deterministic driver for the GUI fuzzer (fuzz_widget.py): run every fuzz phase
against the LIVE SecureTerminal widget with fixed seeds, so the harness is exercised
end to end under coverage and the widget's render / paste / key / mode-switch paths
are fuzzed as part of the gated suite (the heavy randomized runs go through
secure-terminal-tests-fuzz-gui). SKIPs (exit 77) when PyQt6/pyte are absent."""

import sys
import random
import traceback

from st_qt_platform import require_wayland
require_wayland('secure-terminal-tests(fuzz-widget)')

try:
    from PyQt6.QtWidgets import QApplication
    import pyte                                    # noqa: F401 - probe TUI availability
    from secure_terminal.terminal import SecureTerminal   # noqa: F401 - probe import
except Exception as exc:                           # pylint: disable=broad-except
    sys.stderr.write('secure-terminal-tests(fuzz-widget): SKIP (PyQt6/pyte '
                     'unavailable: {0})\n'.format(exc))
    sys.exit(77)

_APP = QApplication.instance() or QApplication(sys.argv)

# fuzz_widget.py sits beside this file; its dir is sys.path[0] when run directly.
import fuzz_widget as F                            # noqa: E402

SEED = 20260724
FAIL = 0


def _fail(message):
    global FAIL
    FAIL += 1
    ## When _fail runs inside an `except`, emit the full traceback (file:line) too --
    ## a fuzz phase that crashes points straight at the bug instead of a bare str(exc)
    ## that forces a manual re-run with a hand-added traceback.print_exc().
    if sys.exc_info()[0] is not None:
        sys.stderr.write(traceback.format_exc())
    sys.stderr.write('FAIL: {0}\n'.format(message))


# Every phase, enough iterations to reach each generator/branch of the harness
# (a fast, deterministic smoke -- the heavy randomized run is the fuzz-gui entrypoint).
# 20 reaches 100% self-coverage of fuzz_widget.py (measured: 10 and 20 both 100/100);
# kept LOW on purpose -- under coverage the per-mode-switch re-render (toward
# _RERENDER_TAIL) is costly, and 40 blew past the 600s combine budget in CI. This is a
# coverage-only driver (not in the package-coverage suites), so the count governs only
# fuzz_widget.py self-coverage, which the gate still asserts at 100% (fail-loud if a future
# change needs more).
_rnd = random.Random(SEED)
for _name, _func in F.PHASES:
    try:
        _func(_rnd, 20, SEED)
    except Exception as exc:                       # pylint: disable=broad-except
        _fail('fuzz-widget phase {0}: {1}'.format(_name, exc))

# run() with a single-phase filter and unfiltered (its `only` branch + accumulator).
try:
    _one = F.run(_rnd, 5, SEED, only='feed')
    _all = F.run(_rnd, 3, SEED)
    if _one != ['feed'] or 'keys' not in _all:
        _fail('run() phase filtering returned {0} / {1}'.format(_one, _all))
except Exception as exc:                           # pylint: disable=broad-except
    _fail('fuzz-widget run(): {0}'.format(exc))

# helper edge branches: the cell check on a CLI terminal (no pyte screen -> early
# return) and the assertion helper's failure path.
try:
    F._check_cells_bounded(SecureTerminal(command='/bin/cat'), SEED, 'no-screen')
except Exception as exc:                           # pylint: disable=broad-except
    _fail('_check_cells_bounded on a CLI (screenless) terminal raised: {0}'.format(exc))

try:
    F._assert(False, 'intentional', 0)
except AssertionError:
    pass
else:
    _fail('_assert did not raise on a false condition')

# The row_cache phase must catch a cache that ignores content: one that keeps the first
# runs it ever computed for a row object.
_orig_cached = SecureTerminal._cached_row_runs


def _stale_cached(self, row, columns):
    entry = self._row_sig_cache.get(id(row))
    return entry.runs if entry is not None else _orig_cached(self, row, columns)


SecureTerminal._cached_row_runs = _stale_cached
try:
    F.phase_row_cache(random.Random(SEED), 20, SEED)
except AssertionError as exc:
    if 'stale' not in str(exc):
        _fail('row_cache phase failed for another reason: {0}'.format(exc))
else:
    _fail('row_cache phase did not catch a stale row cache')
finally:
    SecureTerminal._cached_row_runs = _orig_cached

# _bounded's budget-exhaustion early return: in a live run it fires only when a phase
# overruns _PHASE_BUDGET_S, so its coverage is timing-dependent (and absent entirely
# when the budget is disabled). Drive it deterministically with a fake monotonic clock
# so this branch is always exercised, not left to CI runner speed.
try:
    _ticks = iter([0.0, 5.0, 100.0])                 # start, below-budget, over-budget
    _orig_monotonic = F.time.monotonic
    F.time.monotonic = lambda: next(_ticks)
    try:
        _capped = list(F._bounded(10, 10.0))
    finally:
        F.time.monotonic = _orig_monotonic
    if _capped != [0]:
        _fail('_bounded budget cap yielded {0}, expected [0]'.format(_capped))
except Exception as exc:                           # pylint: disable=broad-except
    _fail('_bounded budget-cap path: {0}'.format(exc))

sys.stdout.write('secure-terminal-tests(fuzz-widget): {0} phases driven, {1} failed\n'
                 .format(len(F.PHASES), FAIL))
sys.exit(0 if FAIL == 0 else 1)
