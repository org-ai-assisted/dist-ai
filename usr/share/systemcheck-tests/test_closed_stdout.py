#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""A reader that goes away ('systemcheck | head') must end systemcheck quietly
with 141 and cleaned up, not raise a "script bug" report.

Sources the real cleanup.bsh, stdout being a pipe whose read end is closed. That
msgcollector passes its own SIGPIPE on is msgcollector-tests' test_closed_stdout."""

import os
import signal
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import systemcheck_testlib as lib

_SCRIPT = '''
set -o errtrace
source "${HELPER_SCRIPTS_PATH:-}/usr/libexec/helper-scripts/has.sh"
source "${CLEANUP_BSH}"
SCRIPTNAME=systemcheck EXIT_CODE= SIGNAL_TYPE=NONE DEL_TMP=true
on_error() { printf "ERR trap\\n" >&2; exit 1; }
trap on_error ERR
'''


class ClosedStdout(unittest.TestCase):
    def _run(self, body: str, stderr_shares_pipe: bool = False):
        """Run _SCRIPT + body; return (rc, stderr, whether TEMP_DIR survived)."""
        with tempfile.TemporaryDirectory() as work:
            temp_dir = os.path.join(work, 'systemcheck-temp')
            os.mkdir(temp_dir)
            env = dict(os.environ, TEMP_DIR=temp_dir,
                       CLEANUP_BSH=os.path.join(lib.systemcheck_dir(), 'cleanup.bsh'))
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            try:
                res = subprocess.run(
                    ['bash', '-c', _SCRIPT + body], stdin=subprocess.DEVNULL,
                    stdout=write_fd,
                    stderr=write_fd if stderr_shares_pipe else subprocess.PIPE,
                    text=True, env=env, timeout=60, check=False,
                    preexec_fn=lambda: signal.signal(signal.SIGPIPE, signal.SIG_DFL))
            finally:
                os.close(write_fd)
            return res.returncode, res.stderr, os.path.isdir(temp_dir)

    def test_signal_from_msgcollector(self) -> None:
        rc, stderr, temp_dir_left = self._run('kill -s PIPE "$$"\n')
        self.assertEqual(rc, 141, stderr)
        self.assertNotIn('ERR trap', stderr)
        self.assertFalse(temp_dir_left, 'cleanup did not run')

    def test_plain_printf(self) -> None:
        rc, stderr, temp_dir_left = self._run('printf "direct\\n"\n')
        self.assertEqual(rc, 141, stderr)
        self.assertNotIn('ERR trap', stderr)
        self.assertFalse(temp_dir_left, 'cleanup did not run')

    def test_xtrace_into_the_closed_pipe(self) -> None:
        ## 'systemcheck --debug 2>&1 | head'
        rc, _, temp_dir_left = self._run(
            'set -x\nprintf "direct\\n"\n', stderr_shares_pipe=True)
        self.assertEqual(rc, 141)
        self.assertFalse(temp_dir_left, 'cleanup did not run')

    def test_sigpipe_inside_a_check_is_still_reported(self) -> None:
        ## Only the loss of our own reader is quiet. A check's failing pipeline is
        ## a real defect and must reach the ERR trap.
        rc, stderr, _ = self._run('bash -c "kill -s PIPE \\$\\$"\n')
        self.assertEqual(rc, 1, stderr)
        self.assertIn('ERR trap', stderr)

    def test_dropin_restores_sigpipe(self) -> None:
        user_dir = os.path.join(os.path.dirname(os.path.dirname(lib.systemcheck_dir())),
                                'lib/systemd/user')
        confs = lib.applicable_dropin_confs(user_dir, 'systemcheck-run-1.service')
        text = ''.join(lib.read(conf) for conf in confs)
        self.assertIn('IgnoreSIGPIPE=no', text.splitlines())


if __name__ == '__main__':
    unittest.main()
