#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression tests for tcp_basic_mode.TorLogStream.run().

Every line of a burst must be delivered without waiting for more output, and the
loop must end when the log process closes its output. Drives the REAL run() with a
shell command in place of tail.
"""

import subprocess
import threading
from unittest import TestCase, main, mock

import tcp_testlib
from PyQt6.QtCore import Qt
from tor_control_panel import tcp_basic_mode

tcp_testlib.require_app()


class TestTorLogStream(TestCase):
    def _start(self, script: str, stop_after: int):
        """Run the stream on SCRIPT's output; returns (stream, thread, lines, seen).

        SEEN is set once STOP_AFTER lines arrived."""
        real_popen = subprocess.Popen
        lines: list = []
        seen = threading.Event()

        def fake_popen(_cmd, **kwargs):
            return real_popen(['/bin/bash', '-c', script], **kwargs)

        with mock.patch.object(tcp_basic_mode.subprocess, 'Popen', fake_popen):
            stream = tcp_basic_mode.TorLogStream()

        def record(line: str) -> None:
            ## Bounded: a stream that spins at end of file must not eat memory.
            if len(lines) < 1000:
                lines.append(line)
            if len(lines) >= stop_after:
                seen.set()

        stream.logLineRead.connect(record, Qt.ConnectionType.DirectConnection)
        thread = threading.Thread(target=stream.run, daemon=True)
        thread.start()

        def stop() -> None:
            stream.term_write_obj.write(b'.')
            thread.join(timeout=10)
            stopped = not thread.is_alive()
            stream.tor_log_process.kill()
            stream.tor_log_process.wait()
            self.assertTrue(stopped, 'run() ignored the stop request')

        self.addCleanup(stop)
        return stream, thread, lines, seen

    def test_burst_is_delivered_completely(self):
        _, thread, lines, seen = self._start(
            "printf '%s\\n' one '' three; exec sleep 60", 3)
        self.assertTrue(seen.wait(timeout=5), f'only got {lines}')
        self.assertEqual(lines, ['one', '', 'three'])
        self.assertTrue(thread.is_alive())

    def test_line_split_across_reads(self):
        _, _, lines, seen = self._start(
            "printf 'first ha'; sleep 0.5; printf 'lf\\n'; exec sleep 60", 1)
        self.assertTrue(seen.wait(timeout=5))
        self.assertEqual(lines, ['first half'])

    def test_ends_at_end_of_file(self):
        stream, thread, lines, _ = self._start("printf 'only\\n'", 1)
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(lines, ['only'])
        self.assertIsNotNone(stream.tor_log_process.returncode)

    def test_unterminated_last_line_is_delivered(self):
        _, thread, lines, _ = self._start("printf 'one\\ntwo'", 2)
        thread.join(timeout=5)
        self.assertEqual(lines, ['one', 'two'])


if __name__ == '__main__':
    main()
