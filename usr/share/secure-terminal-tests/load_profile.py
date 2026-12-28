#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Measure secure-terminal's CPU use with many tabs that print a little.

Opens the real MainWindow with --tabs TUI tabs, each running fake_claude_load.py on a
real pty, lets them settle, then reports the CPU time of THIS process (children
excluded) over --seconds as a percentage of one core.

--profile adds a cProfile table. The profiler inflates the CPU figure, so take the
percentage from a run without it.

A measurement tool, not a pass/fail suite: it asserts only that the load was real
(grid size, output received).

    wl-headless-run --no-autoconfirm -- ./load_profile.py [--profile]
"""

import argparse
import cProfile
import faulthandler
import io
import json
import os
import pstats
import signal
import sys
import tempfile
import time

from st_qt_platform import require_wayland
require_wayland('load_profile')
os.environ.setdefault('QT_FONT_DPI', '72')

# pylint: disable=wrong-import-position
from PyQt6.QtCore import QEventLoop, QTimer
from PyQt6.QtWidgets import QApplication

import secure_terminal
import secure_terminal.main as M
from secure_terminal.terminal import SecureTerminal

_HERE = os.path.dirname(os.path.abspath(__file__))
_SCRATCH = tempfile.TemporaryDirectory(prefix='load_profile.', ignore_cleanup_errors=True)


def _leave(status):
    """Exit without unwinding: that would crash in Qt teardown while windows are live."""
    _SCRATCH.cleanup()                # os._exit skips the automatic cleanup
    os._exit(status)


def _fatal(message):
    sys.stderr.write('load_profile: FATAL: ' + message + '\n')
    sys.stderr.flush()
    _leave(1)


def _run_loop(seconds):
    # Not app.quit(): that closes the windows first, which prompts about running tabs.
    loop = QEventLoop()
    QTimer.singleShot(int(seconds * 1000), loop.quit)
    loop.exec()


def _fit_grid(win, rows, cols):
    """Resize the window until the current tab's grid is rows x cols."""
    for _ in range(12):
        _run_loop(0.1)
        have_cols, have_rows = win.current()._tui_grid_size()
        # Glyph advances are fractional, so an exact column count may be unreachable.
        if have_rows == rows and abs(have_cols - cols) <= 1:
            return
        metrics = win.current().fontMetrics()
        win.resize(win.width() + (cols - have_cols) * metrics.horizontalAdvance('M'),
                   win.height() + (rows - have_rows) * metrics.height())
    _fatal('could not reach a %dx%d grid, got %dx%d'
           % (rows, cols, have_rows, have_cols))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n', maxsplit=1)[0])
    parser.add_argument('--tabs', type=int, default=11)
    parser.add_argument('--rows', type=int, default=36)
    parser.add_argument('--cols', type=int, default=156)
    parser.add_argument('--seconds', type=float, default=20)
    parser.add_argument('--settle', type=float, default=6)
    parser.add_argument('--titles', action='store_true', help='honour program titles')
    parser.add_argument('--profile', action='store_true')
    parser.add_argument('--top', type=int, default=30)
    args = parser.parse_args()

    # A hang must name its cause instead of running into the caller's timeout.
    faulthandler.enable()
    faulthandler.dump_traceback_later(args.settle + args.seconds + 25, exit=True)
    app = QApplication([])
    # After QApplication: Qt finds the compositor through the original runtime dir.
    for var in ('XDG_CONFIG_HOME', 'XDG_STATE_HOME', 'XDG_RUNTIME_DIR'):
        os.environ[var] = tempfile.mkdtemp(dir=_SCRATCH.name)
    # MainWindow opens a shell tab of its own; it must stay silent, or its output is measured.
    os.environ['SHELL'] = '/bin/sh'
    signal.signal(signal.SIGCHLD, M._reap_pty_children)

    app.setQuitOnLastWindowClosed(False)
    win = M.MainWindow()
    own_tabs = [win.tabs.widget(i) for i in range(win.tabs.count())]
    win._default_mode = 'show'        # an expanding mode freezes the TUI view: no rendering
    if args.titles:
        win._osc_defaults['osc_title'] = True
    win.show()
    for i in range(args.tabs):
        win.new_tab(command=[sys.executable, '-Bsu', os.path.join(_HERE, 'fake_claude_load.py'),
                             '--seed', str(i + 1), '--cols', str(args.cols)], tui=True)
        _run_loop(0.05)                   # let the shown tab spawn its child
        if i == 0:
            _fit_grid(win, args.rows, args.cols)
    _run_loop(args.settle)

    terms = [win.tabs.widget(i) for i in range(win.tabs.count())]
    # The window's own initial tab is an idle shell, not part of the load.
    terms = [t for t in terms if isinstance(t, SecureTerminal) and t.tui_active()
             and t not in own_tabs]
    received = [0]
    real_read = os.read

    def counting_read(fd, size):
        data = real_read(fd, size)
        received[0] += len(data)
        return data

    os.read = counting_read
    profiler = cProfile.Profile() if args.profile else None
    wall, cpu = time.monotonic(), time.process_time()
    if profiler:
        profiler.enable()
    _run_loop(args.seconds)
    if profiler:
        profiler.disable()
    cpu, wall = time.process_time() - cpu, time.monotonic() - wall
    os.read = real_read

    dead = [(i, t._tui, t._fd, t._spawn_pending, t._frozen)
            for i, t in enumerate(terms) if t._screen is None or t._frozen]
    if dead:
        _fatal('tabs not rendering a grid (index, tui, fd, spawn pending, frozen): %r' % dead)
    if len(terms) < args.tabs or received[0] < 1000:
        _fatal('no real load (%d tabs, %d bytes)'
               % (len(terms), received[0]))
    print(json.dumps({
        'tabs': len(terms),
        'grid': [terms[-1]._screen.lines, terms[-1]._screen.columns],
        'history': len(terms[0]._screen.history.top),
        'bytes_per_s': round(received[0] / wall),
        'cpu_percent': round(100 * cpu / wall, 1), 'profiled': bool(profiler),
        'module': secure_terminal.__file__}))
    if profiler:
        for order in ('cumulative', 'tottime'):
            out = io.StringIO()
            pstats.Stats(profiler, stream=out).strip_dirs().sort_stats(order) \
                .print_stats(args.top)
            print(out.getvalue())
    sys.stdout.flush()
    for term in terms:
        term.shutdown()
    _leave(0)


if __name__ == '__main__':
    main()
