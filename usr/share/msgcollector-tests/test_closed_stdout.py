#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""When msgcollector dies of SIGPIPE, the script that sourced
msgdispatcher_run_check must get the signal too: its reader is gone. Otherwise the
caller sees a failing command and reports a "script bug".

Runs the real msgcollector through the real msgdispatcher_run_check."""

import os
import signal
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import msgcollector_testlib as T

_SCRIPT = '''
set -o errtrace
source "${RUN_CHECK}"
IDENTIFIER=test GUI=false CLI=true
on_sigpipe() { printf "SIGPIPE trap\\n" >&2; exit 141; }
on_error() { printf "ERR trap\\n" >&2; exit 1; }
trap on_sigpipe SIGPIPE
trap on_error ERR
msgdispatcher_init
'''
_ARGS = ' --messagecli --typecli info --message "<p>hello</p>"'

## Every way a CLI message reaches stdout: echoed, with the CLI dispatcher
## considered running, and the general output function.
_COMMANDS = {
    'echo': 'msgdispatcher_running_cli=false\n${output_cli}' + _ARGS + '\n',
    'cli dispatcher': 'msgdispatcher_running_cli=true\n${output_cli}' + _ARGS + '\n',
    'general': '${output_general}' + _ARGS + '\n',
}
_REACHED = 'printf "REACHED\\n" >&2\n'


class ClosedStdout(unittest.TestCase):
    def _run(self, body: str, reader_open: bool):
        run_check = T.run_check_script()
        ## run_check finds msgcollector through this prefix, by default the installed one.
        prefix = run_check.removesuffix(
            '/usr/libexec/msgcollector/msgdispatcher_run_check')
        with tempfile.TemporaryDirectory() as work:
            env = dict(os.environ, RUN_CHECK=run_check, MSGCOLLECTOR_PATH=prefix,
                       XDG_RUNTIME_DIR=work, HOME=work)
            read_fd, write_fd = os.pipe()
            if not reader_open:
                os.close(read_fd)
            try:
                res = subprocess.run(
                    ['bash', '-c', _SCRIPT + body], stdin=subprocess.DEVNULL,
                    stdout=write_fd, stderr=subprocess.PIPE, text=True, env=env,
                    timeout=60, check=False,
                    preexec_fn=lambda: signal.signal(signal.SIGPIPE, signal.SIG_DFL))
            finally:
                os.close(write_fd)
                if reader_open:
                    os.close(read_fd)
            return res.returncode, res.stderr

    def test_control_reader_present(self) -> None:
        for name, command in _COMMANDS.items():
            with self.subTest(name):
                rc, stderr = self._run(command + _REACHED, reader_open=True)
                self.assertEqual((rc, stderr), (0, 'REACHED\n'))

    def test_closed_reader(self) -> None:
        for name, command in _COMMANDS.items():
            with self.subTest(name):
                rc, stderr = self._run(command + _REACHED, reader_open=False)
                self.assertEqual((rc, stderr), (141, 'SIGPIPE trap\n'))

    def test_subshell_losing_its_reader_spares_the_script(self) -> None:
        rc, stderr = self._run(
            '(sleep 1; ${output_cli}' + _ARGS + ') | true\n' + _REACHED,
            reader_open=True)
        self.assertEqual((rc, stderr), (0, 'REACHED\n'))


if __name__ == '__main__':
    unittest.main()
