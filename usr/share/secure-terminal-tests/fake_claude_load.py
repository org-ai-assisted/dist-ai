#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""A child that prints like a WORKING Claude Code session, at a low byte rate.

Load source for load_profile.py. No AI, no network. fake_claude_tui.py is a static
frame that never scrolls; this one keeps printing:
  - PRIMARY buffer, a bottom footer (spinner, divider, input box, status) redrawn
    with relative cursor moves;
  - every tick rewrites only the spinner line and the window title;
  - every --stream-every ticks erases the footer, prints one new line of output and
    redraws the footer, so the screen scrolls by one row.
Output is a pure function of --seed and the tick count.
"""

import argparse
import os
import random
import sys
import time

_WORDS = ('render', 'the', 'cache', 'row', 'and', 'signature', 'for', 'each', 'grid',
          'update', 'test', 'file', 'returns', 'with', 'value', 'path', 'check')
_SPIN = '\u00b7\u2722\u2733\u2736\u273b\u273d'
FOOTER_ROWS = 4


def _line(rnd, cols):
    """One styled output line, narrower than the grid."""
    words = []
    width = 0
    limit = rnd.randint(20, max(21, cols - 12))
    while width < limit:
        word = rnd.choice(_WORDS)
        width += len(word) + 1
        if rnd.random() < 0.15:
            word = '\x1b[38;5;%dm%s\x1b[39m' % (rnd.randint(17, 230), word)
        elif rnd.random() < 0.05:
            word = '\x1b[1m%s\x1b[22m' % word
        words.append(word)
    return '  ' + ' '.join(words)


def _spinner(tick):
    return ('\x1b[38;5;174m%s Working... (%ds, %d tokens)\x1b[39m'
            % (_SPIN[tick % len(_SPIN)], tick // 8, tick * 7))


def _footer(tick, cols):
    """The footer, leaving the cursor at the end of its last row."""
    return '\r\n'.join((
        _spinner(tick),
        '\x1b[2m' + '\u2500' * (cols - 1) + '\x1b[22m',
        '\u276f ',
        '  \x1b[2mmodel | ctx 42% | 3 agents\x1b[22m'))


def frames(seed, cols, history, stream_every):
    """Yield the byte string of each tick, the first one carrying the backlog."""
    rnd = random.Random(seed)
    backlog = ''.join(_line(rnd, cols) + '\r\n' for _ in range(history))
    yield (backlog + _footer(0, cols)).encode('utf-8')
    up = FOOTER_ROWS - 1
    tick = 0
    while True:
        tick += 1
        out = '\x1b]0;%s task %d\x07' % (_SPIN[tick % len(_SPIN)], seed)
        if stream_every > 0 and tick % stream_every == 0:
            out += '\r\x1b[%dA\x1b[J' % up + _line(rnd, cols) + '\r\n' + _footer(tick, cols)
        else:
            out += '\r\x1b[%dA\x1b[2K' % up + _spinner(tick) + '\r\x1b[%dB' % up
        yield out.encode('utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n', maxsplit=1)[0])
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--cols', type=int, default=156)
    parser.add_argument('--history', type=int, default=600)
    parser.add_argument('--interval', type=float, default=0.125)
    parser.add_argument('--stream-every', type=int, default=8)
    args = parser.parse_args()
    # Stagger the tabs so their ticks do not land in one burst.
    time.sleep((args.seed % 11) * args.interval / 11)
    try:
        for data in frames(args.seed, args.cols, args.history, args.stream_every):
            while data:
                data = data[os.write(1, data):]
            time.sleep(args.interval)
    except OSError:
        return 0                                  # the terminal closed the pty
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
