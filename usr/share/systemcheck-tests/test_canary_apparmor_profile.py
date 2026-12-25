#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test for the systemcheck warrant-canary AppArmor profile.

THE BUG: 'canary-download' EXECUTES /usr/libexec/helper-scripts/settings_echo
(to read GATEWAY_IP on the Whonix Gateway). The profile once carried an explicit
'/usr/libexec/helper-scripts/settings_echo rix,' rule, but a refactor collapsed
the per-file helper-scripts rules into a single read-only glob
'/usr/libexec/helper-scripts/** r,'. That glob matches settings_echo but grants
only 'r', so the exec was denied:

  apparmor="DENIED" operation="exec" ... name=".../settings_echo"
  comm="canary-download" requested_mask="x"

and the hourly canary download failed. (The same rule had regressed the same way
once before.)

This asserts the profile carries a PLAIN allow rule that grants exec on
settings_echo AND that no matching 'deny ... x' rule overrides it -- AppArmor
evaluates a matching deny BEFORE any allow, so a covering deny would silently
break the exec while a naive allow-only check still passed.

The deny scan is a best-effort HEURISTIC for the realistic regressions -- a
glob-collapse dropping the exec bit, or a broad 'deny .../** r,' / 'deny ... x'
hardening rule -- written ONE simple rule per line as our us-maintained profile
is. It is deliberately NOT a full AppArmor policy evaluator; the following stay
out of scope (apparmor_parser 4.1.0 is the ground truth they would require,
tracked as a follow-up), because catching them by regex would reinvent the
AppArmor grammar the parser already implements:
- an adversarially CRAFTED path (a character class 'settings_[e]cho', a quoted
  embedded-space path);
- multiple comma-separated rules on ONE line (brace-/class-aware comma splitting
  would reinvent the tokenizer);
- full priority resolution: our allow is priority 0, so a non-negative-priority
  deny is flagged and a negative one is not, but a priority on an INNER rule of a
  deny block (which the parser can renormalize) is not modelled;
- a QUALIFIED deny block ('deny owner|other { ... }'), an INNER block rule
  carrying its own modifier ('audit'/'quiet'/'owner'/a priority) or sharing a line
  with the brace ('deny { /p r, }', '... r, }') -- only a plain one-rule-per-line
  inner rule of a bare 'deny { ... }' block is followed;
- a SYNTACTICALLY INVALID deny (an exec-qualifier mode like 'deny ... ix,' /
  'deny Px ...', which apparmor_parser REJECTS at load) -- validating profile
  syntax is the parser's job, not this exec-regression guard's.
"""

import os
import re
import unittest

import systemcheck_testlib

SETTINGS_ECHO = '/usr/libexec/helper-scripts/settings_echo'

## get-kernel-param is granted via the brace glob '/{,usr/}bin/get-kernel-param';
## both concrete paths must be exec-allowed AND not deny-covered.
GET_KERNEL_PARAM_PATHS = ('/bin/get-kernel-param', '/usr/bin/get-kernel-param')

## A bare allow rule granting exec on settings_echo: optional leading whitespace,
## the exact path, whitespace, a permission mode containing 'x', a trailing comma.
## A leading qualifier ('owner'/'deny'/'audit') or a glob '**' would not begin
## with the path, so this deliberately does NOT match those.
_ALLOW_EXEC_RE = re.compile(
    r'^\s*' + re.escape(SETTINGS_ECHO) + r'\s+[a-zA-Z]*x[a-zA-Z]*,\s*$')

## The plain AppArmor file-access permission letters. A deny whose mode is a subset of
## these AND contains r/x denies read/exec and thus breaks the exec (verified against
## apparmor_parser 4.1.0). A mode outside this set is NOT a plain file deny and does not
## break exec: a transition mode ('Px'/'ix'/'cx' -- 'deny Px /p,' compiles to no deny
## entry at all) or a non-file rule keyword ('remount'/'link'/'mount' -- a mount/link
## rule, no file-exec effect). Checking membership (not a bare 'r'/'x' substring) is what
## stops those from being false-FAILED. Uppercase R/X are accepted (apparmor folds them
## to r/x); the mode is lowercased before the check.
_FILE_MODE_LETTERS = frozenset('rwxmkla')

## A single-line deny file rule, both access orderings apparmor_parser accepts:
## '[priority[=]N] [audit|quiet] deny [owner|other] [file] <path> <mode> [-> target],'
## (path-first) and '... deny ... <mode> <path> [-> target],' (access-first; 'deny x /p,'
## compiles to a real exec deny). Anchored at line start, so a commented '## deny ...'
## never matches. Each captures: the priority integer (apparmor allows whitespace around
## '='; a NEGATIVE priority is overridden by the profile's priority-0 allow, so it does
## NOT break exec), the ownership qualifier (only 'owner' changes applicability), the path
## (optionally quoted, no embedded space; '#' is preserved), and the mode. An optional
## '-> target' exec-transition tail is consumed so 'deny x /p -> q,' still matches. The
## path-first group order is (priority, qualifier, path, mode); access-first is (priority,
## qualifier, mode, path). _deny_exec_covers then applies _FILE_MODE_LETTERS + the r/x and
## priority checks. A crafted char-class / embedded-space path, or full priority-vs-
## nonzero-allow resolution, stays OUT OF SCOPE per this module's docstring (us-maintained
## priority-0-allow profile); apparmor_parser is the ground-truth follow-up.
## apparmor_parser needs no whitespace between the priority integer and the next token
## ('priority=1deny', 'priority=0audit deny'), so '\s*' not '\s+' after the integer.
_DENY_RE = re.compile(
    r'^\s*(?:priority\s*=\s*([+-]?\d+)\s*)?(?:(?:audit|quiet)\s+)?deny\s+'
    r'(owner\s+|other\s+)?(?:file\s+)?"?([^"\s]+)"?\s+([a-zA-Z]+)(?:\s*->\s*\S+)?\s*,')
_DENY_MODE_FIRST_RE = re.compile(
    r'^\s*(?:priority\s*=\s*([+-]?\d+)\s*)?(?:(?:audit|quiet)\s+)?deny\s+'
    r'(owner\s+|other\s+)?(?:file\s+)?([a-zA-Z]+)\s+"?([^"\s]+)"?(?:\s*->\s*\S+)?\s*,')

## The opener of a multi-line 'deny { ... }' block: deny applies to each inner rule
## line until the closing '}'. Recognised so those inner rules are checked too.
## apparmor_parser accepts ONLY a ZERO priority on a block ('priority=0 deny {', also
## '+0'/'-0'/'00'/'0deny'); a non-zero priority is REJECTED ("priority is not allowed
## on rule blocks") -- an invalid profile. So match a zero-value priority prefix only.
## End-anchored after '{' (only trailing space/comment): a SINGLE-LINE closed block
## ('deny { /x r, }') must NOT open multi-line state, or the real rules on following
## lines would be consumed as inner denies -- a false FAIL on a valid profile. Such a
## single-line block is the documented out-of-scope 'rule sharing the brace line' form.
_DENY_BLOCK_OPEN_RE = re.compile(
    r'^\s*(?:priority\s*=\s*[+-]?0+\s*)?(?:(?:audit|quiet)\s+)?deny\s*\{\s*(?:#.*)?$')


def _expand_braces(pattern: str) -> list[str]:
    """Expand AppArmor '{a,b}' alternations (e.g. '/{,usr/}bin/...')."""
    match = re.search(r'\{([^{}]*)\}', pattern)
    if not match:
        return [pattern]
    pre, post = pattern[:match.start()], pattern[match.end():]
    out = []
    for alt in match.group(1).split(','):
        out.extend(_expand_braces(pre + alt + post))
    return out


def _glob_to_regex(glob: str) -> str:
    """AppArmor path glob -> anchored regex. '**' crosses '/', '*' and '?' do
    not. A character class is treated literally (adversarial crafting is out of
    scope), so this never OVER-matches a real path."""
    out = ['^']
    i = 0
    while i < len(glob):
        char = glob[i]
        if char == '*':
            if glob[i + 1:i + 2] == '*':
                out.append('.*')
                i += 2
                continue
            out.append('[^/]*')
            i += 1
            continue
        if char == '?':
            out.append('[^/]')
            i += 1
            continue
        out.append(re.escape(char))
        i += 1
    out.append(r'\Z')
    return ''.join(out)


def _path_covers(path_glob: str, target: str) -> bool:
    return any(re.match(_glob_to_regex(expanded), target)
               for expanded in _expand_braces(path_glob))


def _deny_exec_covers(lines, target) -> bool:
    """True if any covering 'deny' rule would break exec of target. These
    scripts are run via inline exec ('ix'/'rix'), which must READ+map the file,
    so a covering deny of EITHER 'x' or 'r' denies execution -- a broad
    'deny .../** r,' hardening rule is a realistic regression. AppArmor applies
    a matching deny before the allow."""
    in_deny_block = False
    for line in lines:
        if in_deny_block:
            if '}' in line:
                in_deny_block = False
                continue
            inner = line.strip()
            ## A blank or comment line inside the block is not a rule.
            if not inner or inner.startswith('#'):
                continue
            ## Inside 'deny { ... }', deny is implied on each inner rule line; prepend
            ## it so the single-line matcher below applies unchanged.
            candidate = 'deny ' + inner
        elif _DENY_BLOCK_OPEN_RE.match(line):
            in_deny_block = True
            continue
        else:
            candidate = line
        match = _DENY_RE.match(candidate)
        if match:
            priority, qualifier, path_glob, mode = match.groups()
        else:
            match = _DENY_MODE_FIRST_RE.match(candidate)
            if not match:
                ## Not a modelled file-deny rule (a comment, an allow rule, a
                ## multi-path 'link' rule, or a crafted path). Documented out of
                ## scope -- do NOT token-sweep, which would over-flag a covering-
                ## but-harmless rule (a false FAIL rejecting a valid profile).
                continue
            priority, qualifier, mode, path_glob = match.groups()
        ## 'owner' applies only when the process euid owns the file. canary.service
        ## runs as User=canary and these targets are root-owned system scripts, so an
        ## owner-deny never matches them; treating it as covering would be a false
        ## FAIL. 'other' (non-owner) and unqualified DO apply.
        if qualifier and qualifier.strip() == 'owner':
            continue
        ## A negative-priority deny loses to the profile's priority-0 allow, so it does
        ## NOT break exec (apparmor_parser-confirmed); flagging it is a false FAIL.
        if priority is not None and int(priority) < 0:
            continue
        ## Only a plain file-access mode containing r/x denies the exec. A transition
        ## mode ('Px'/'ix') or a non-file keyword ('remount'/'link') captured here is
        ## NOT a plain file deny and does not break exec -- flagging it is a false FAIL.
        mode = mode.lower()
        if not set(mode) <= _FILE_MODE_LETTERS:
            continue
        if ('x' in mode or 'r' in mode) and _path_covers(path_glob, target):
            return True
    return False


class CanaryApparmorProfileTest(systemcheck_testlib.SystemcheckTestBase):
    """The canary profile must let canary-download exec settings_echo."""

    def _profile_path(self) -> str:
        ## setUpClass already resolved cls.dir (and SKIPs the suite if the
        ## systemcheck sources are absent), so the sources exist here.
        repo = os.environ.get('SYSTEMCHECK_REPO', '').strip()
        if repo:
            return os.path.join(
                repo, 'etc', 'apparmor.d', 'usr.libexec.systemcheck.canary')
        return '/etc/apparmor.d/usr.libexec.systemcheck.canary'

    def test_settings_echo_is_executable(self) -> None:
        profile = self._profile_path()
        self.assertTrue(
            os.path.isfile(profile),
            f"canary AppArmor profile missing: {profile!r}")

        with open(profile, encoding='utf-8') as handle:
            lines = handle.read().splitlines()

        self.assertTrue(
            any(_ALLOW_EXEC_RE.match(line) for line in lines),
            f"{profile}: no plain rule grants exec (x) on {SETTINGS_ECHO} -- "
            "canary-download's exec of settings_echo will be denied "
            "(a read-only '/usr/libexec/helper-scripts/** r,' glob is NOT "
            "enough; restore the explicit 'settings_echo rix,' rule)")

        self.assertFalse(
            _deny_exec_covers(lines, SETTINGS_ECHO),
            f"{profile}: a 'deny ... x' rule matches {SETTINGS_ECHO} -- "
            "AppArmor applies a matching deny BEFORE the allow, so the exec "
            "grant is overridden and canary-download's exec is denied")

    def test_get_kernel_param_is_executable(self) -> None:
        """canary sources live-mode.sh, which runs get-kernel-param on a live
        ISO. A denied exec is logged, and check_journal reports it."""
        profile = self._profile_path()
        with open(profile, encoding='utf-8') as handle:
            lines = handle.read().splitlines()
        self.assertTrue(
            any(re.match(r'^\s*/\{,usr/\}bin/get-kernel-param\s+r?ix,\s*$', ln)
                for ln in lines),
            f"{profile}: no rule grants exec (x) on get-kernel-param")
        for target in GET_KERNEL_PARAM_PATHS:
            self.assertFalse(
                _deny_exec_covers(lines, target),
                f"{profile}: a 'deny ... x' rule matches {target} -- "
                "AppArmor applies a matching deny BEFORE the allow, so the "
                "exec grant is overridden and canary's exec of "
                "get-kernel-param is denied")

    def test_network_is_the_socket_not_apache2_common(self) -> None:
        """canary-download reaches the network only through the local Tor SOCKS
        proxy, needing a TCP socket. That must be granted directly, NOT by
        pulling in abstractions/apache2-common (which also grants ptrace and
        signal (receive) peer=unconfined -- unrelated to a Tor fetcher)."""
        profile = self._profile_path()
        with open(profile, encoding='utf-8') as handle:
            lines = handle.read().splitlines()

        self.assertFalse(
            any(re.match(r'^\s*include\s+<abstractions/apache2-common>', ln)
                for ln in lines),
            f"{profile}: includes abstractions/apache2-common, which grants "
            "broad ptrace/signal(receive) peer=unconfined to a Tor-only "
            "fetcher; grant 'network inet stream,' directly instead")
        self.assertTrue(
            any(re.match(r'^\s*network\s+inet\s+stream\s*,\s*$', ln)
                for ln in lines),
            f"{profile}: no 'network inet stream,' rule -- canary-download "
            "cannot open the TCP socket to the Tor SOCKS proxy")


if __name__ == '__main__':
    unittest.main()
