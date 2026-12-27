#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""A reader that goes away ('systemcheck | head') must end systemcheck quietly
with 141, not raise a "script bug" report.

Runs the real msgcollector through the real msgdispatcher_run_check, error_handler
and cleanup.bsh, with stdout a pipe whose read end is closed."""

import os
import signal
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import systemcheck_testlib as lib

_SCRIPT = r'''
set -o errtrace
source "${MSGCOLLECTOR_PATH}/usr/libexec/msgcollector/error_handler"
source "${MSGCOLLECTOR_PATH}/usr/libexec/msgcollector/msgdispatcher_run_check"
source "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/has.sh"
source "${CLEANUP_BSH}"
SCRIPTNAME=systemcheck IDENTIFIER=systemcheck TITLE=t TITLE_X=t TITLE_CLI=t
GUI=false CLI=true EXIT_CODE= SIGNAL_TYPE=NONE progressbaridx= output_opts=()
DEL_TMP=true
trap "error_handler" ERR
msgdispatcher_init
'''


class ClosedStdout(unittest.TestCase):
    def _run(self, body: str, reader_open: bool, stderr_shares_pipe: bool = False):
        """Run _SCRIPT + body; return (rc, stderr, whether TEMP_DIR survived)."""
        pkg_root = os.path.dirname(os.path.dirname(os.path.dirname(
            lib._msgcollector_libexec())))
        with tempfile.TemporaryDirectory() as work:
            temp_dir = os.path.join(work, 'systemcheck-temp')
            os.mkdir(temp_dir)
            env = dict(os.environ, MSGCOLLECTOR_PATH=pkg_root.rstrip('/'),
                       MSGCOLLECTOR_REPO=pkg_root.rstrip('/'),
                       CLEANUP_BSH=os.path.join(lib.systemcheck_dir(), 'cleanup.bsh'),
                       TEMP_DIR=temp_dir, XDG_RUNTIME_DIR=work, HOME=work)
            read_fd, write_fd = os.pipe()
            if not reader_open:
                os.close(read_fd)
            try:
                res = subprocess.run(
                    ['bash', '-c', _SCRIPT + body], stdin=subprocess.DEVNULL,
                    stdout=write_fd,
                    stderr=write_fd if stderr_shares_pipe else subprocess.PIPE,
                    text=True, env=env,
                    timeout=60, check=False,
                    preexec_fn=lambda: signal.signal(signal.SIGPIPE, signal.SIG_DFL))
            finally:
                os.close(write_fd)
                if reader_open:
                    os.close(read_fd)
            return res.returncode, res.stderr, os.path.isdir(temp_dir)

    ## Every way a CLI message reaches stdout: echoed, with the CLI dispatcher
    ## considered running, and the general output function.
    _MESSAGES = {
        'echo': 'msgdispatcher_running_cli=false\n$output_cli',
        'cli dispatcher': 'msgdispatcher_running_cli=true\n$output_cli',
        'general': '$output_general',
    }
    _ARGS = (' --messagecli --typecli info --message "<p>hello</p>"\n'
             'printf "REACHED\\n" >&2\n')

    def test_control_reader_present(self) -> None:
        for name, command in self._MESSAGES.items():
            with self.subTest(name):
                rc, stderr, _ = self._run(command + self._ARGS, reader_open=True)
                self.assertEqual(rc, 0, stderr)
                self.assertIn('REACHED', stderr)

    def test_message_to_closed_reader(self) -> None:
        for name, command in self._MESSAGES.items():
            with self.subTest(name):
                rc, stderr, temp_dir_left = self._run(
                    command + self._ARGS, reader_open=False)
                self.assertEqual(rc, 141, stderr)
                self.assertNotIn('Error detected', stderr)
                self.assertNotIn('REACHED', stderr)
                self.assertFalse(temp_dir_left, 'cleanup did not run')

    def test_plain_printf_to_closed_reader(self) -> None:
        rc, stderr, temp_dir_left = self._run(
            'printf "direct\\n"\nprintf "REACHED\\n" >&2\n', reader_open=False)
        self.assertEqual(rc, 141, stderr)
        self.assertNotIn('Error detected', stderr)
        self.assertFalse(temp_dir_left, 'cleanup did not run')

    def test_xtrace_into_the_closed_pipe(self) -> None:
        ## 'systemcheck --debug 2>&1 | head'
        rc, _, temp_dir_left = self._run(
            'set -x\nprintf "direct\\n"\n', reader_open=False,
            stderr_shares_pipe=True)
        self.assertEqual(rc, 141)
        self.assertFalse(temp_dir_left, 'cleanup did not run')

    def test_subshell_losing_its_reader_spares_the_script(self) -> None:
        rc, stderr, _ = self._run(
            'trap - ERR\n'
            '(sleep 1; $output_cli --messagecli --typecli info --message "x") | true\n'
            'printf "REACHED\\n" >&2\n', reader_open=True)
        self.assertEqual(rc, 0, stderr)
        self.assertIn('REACHED', stderr)

    def test_sigpipe_inside_a_check_is_still_reported(self) -> None:
        ## Only the loss of our own reader is quiet. A check's failing pipeline is
        ## a real defect and must reach error_handler.
        rc, stderr, _ = self._run(
            'bash -c "kill -s PIPE \\$\\$"\n', reader_open=True)
        self.assertNotEqual(rc, 0, stderr)
        self.assertIn('Error detected', stderr)

    def test_dropin_restores_sigpipe(self) -> None:
        with open(lib.applicable_dropin_confs(
                os.path.join(os.path.dirname(os.path.dirname(lib.systemcheck_dir())),
                             'lib/systemd/user'),
                'systemcheck-run-1.service')[0], encoding='utf-8') as conf:
            self.assertIn('IgnoreSIGPIPE=no', conf.read().splitlines())


if __name__ == '__main__':
    unittest.main()
