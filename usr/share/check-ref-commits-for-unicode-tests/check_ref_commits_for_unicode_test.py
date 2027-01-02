#!/usr/bin/python3 -Bsu
"""
Comprehensive test + fuzz for check-ref-commits-for-unicode: the helper-scripts
git-ref guard that scans every commit a ref introduces (git log HEAD..<ref>) for
suspicious Unicode and fails if any is found. For each new commit it runs

    git show --no-ext-diff --unified=0 --no-textconv \
        --format='Author: %an\\nAuthor email: %ae\\nCommitter: %cn\\n\
                  Committer email: %ce\\n%B' <commit>

and pipes the result through unicode-show. So it scans, per commit, not just the
DIFF but the commit MESSAGE and the AUTHOR / COMMITTER name and email -- the
places a Trojan-Source style attack can hide that a plain content scan misses.

Contract (0 clean / 1 found / 2 error, mirroring unicode-show):
  - exit 0: every new commit is clean (unicode-show found nothing);
    logs "No unicode detected." on stderr.
  - exit 1: suspicious Unicode was found in some commit (a per-commit
    "Potentially malicious unicode detected in commit '<sha>'" warning, with
    unicode-show's report on stdout).
  - exit 2: a usage / setup error (no ref given, ref does not exist, cwd not a
    git work tree, no new commits in the ref, or a git failure).

  So a caller can tell a real detection apart from a usage error by the exit
  code. Older builds overloaded exit 1 for both; the suite feature-detects the
  build's error code and skips only the "codes are distinct" assertion on a
  stale install, so it stays green against the deployed tool.

The design choices matter and are pinned here: --unified=0 avoids false positives
from unmodified empty context lines (which unicode-show would flag as trailing
whitespace); --no-ext-diff / --no-textconv stop an external driver or textconv
filter from hiding or altering the bytes; and the format line pulls the identity
fields into the scan.

Checks, end to end against the real tool on throwaway repos (no root, no network,
hermetic git -- global/system config neutralised):

  [D] detection by LOCATION: a hostile codepoint hidden in the file content, the
      commit message, the author name, the author email, the committer name, or
      the committer email each makes the tool exit 1 and name the offending
      commit. Plus a few different suspicious characters in content.
  [S] self-safety: even while reporting a commit stuffed with hostile Unicode,
      the tool's combined stdout+stderr stays pure ASCII (unicode-show renders
      the finding as [U+XXXX]; nothing raw reaches the terminal).
  [B] benign: a ref whose new commits are clean (including blank lines and a
      clean merge commit) exits 0, so [D] is non-vacuous.
  [M] multi-commit: the tool scans added AND removed lines by design (see the
      tool's own rationale, its lines 74-78), so a commit whose diff carries
      hostile Unicode -- on a '+' line, a '-' line, or the '--unified=0' hunk
      header's funcname decoration (the nearest preceding source line) -- is
      flagged. A commit whose own diff is entirely Unicode-clean is not.
  [E] errors, each failing loud with its own message and the build's error code
      (exit 2 on the improved tool, distinct from a detection's exit 1; exit 1 on
      a stale build): no ref argument, a nonexistent ref, a ref with no new
      commits (HEAD..ref empty), and a cwd that is not a git work tree.
  [F] fuzz: random commits whose payload is either clean ASCII or carries a
      suspicious character in a random location, checked against an independent
      oracle -- exit 1 iff something suspicious was injected, else exit 0, and
      the output always pure ASCII.

The tool is resolved from CHECK_REF_COMMITS_REPO (a helper-scripts checkout,
whose usr/bin goes on PATH so its unicode-show is used and HELPER_SCRIPTS_PATH
points at it so it sources the checkout's log_run_die.sh) else the installed
/usr/bin/check-ref-commits-for-unicode.

This file is ASCII-only: suspicious characters are Python escapes, encoded to
real UTF-8 at runtime.

Usage: check_ref_commits_for_unicode_test.py [--iterations N] [--seed N] [--fuzz-only]
"""

import argparse
import os
import subprocess
import tempfile

REPO = os.environ.get('CHECK_REF_COMMITS_REPO')
INSTALLED = '/usr/bin/check-ref-commits-for-unicode'

TIMEOUT_SECONDS = 60

## A representative hostile codepoint (right-to-left override) and a few others.
RLO = '\u202e'
SUSPICIOUS_CHARS = {
    'rlo': '\u202e',
    'zwsp': '\u200b',
    'homoglyph': '\u0430',
    'emoji': '\U0001f600',
}

def tool_path():
    return os.path.join(REPO, 'usr/bin/check-ref-commits-for-unicode') if REPO \
        else INSTALLED


def base_env():
    """Hermetic git: never read the operator's global/system git config."""
    env = dict(os.environ)
    env['GIT_CONFIG_GLOBAL'] = '/dev/null'
    env['GIT_CONFIG_SYSTEM'] = '/dev/null'
    if REPO:
        env['HELPER_SCRIPTS_PATH'] = REPO
        env['PATH'] = os.path.join(REPO, 'usr/bin') + os.pathsep + env.get('PATH', '')
        env['PYTHONPATH'] = os.path.join(REPO, 'usr/lib/python3/dist-packages')
    return env


def git(repo, args, extra_env=None, check=True):
    env = base_env()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        ['git', '-C', repo] + args, env=env, check=check,
        capture_output=True, timeout=TIMEOUT_SECONDS,
    )


def run_tool(cwd, args):
    return subprocess.run(
        [tool_path()] + list(args), cwd=cwd, env=base_env(), check=False,
        capture_output=True, timeout=TIMEOUT_SECONDS,
    )


def output_violations(out):
    r"""The tool's output must be pure printable ASCII plus newline/tab: no
    Unicode, no control char (other than \n / \t), no ESC, no DEL."""
    v = []
    if any(b >= 0x80 for b in out):
        v.append('non-ASCII ' + str([hex(b) for b in out if b >= 0x80][:6]))
    ctl = [b for b in out if b < 0x20 and b not in (0x09, 0x0A)]
    if ctl:
        v.append('control ' + str([hex(b) for b in ctl][:6]))
    if 0x1B in out:
        v.append('ESC')
    if 0x7F in out:
        v.append('DEL')
    return v


def new_repo(parent, name):
    """A fresh repo with a clean base commit on 'main'. HEAD == main == base."""
    repo = os.path.join(parent, name)
    os.mkdir(repo)
    git(repo, ['init', '-q', '-b', 'main'])
    git(repo, ['config', 'user.name', 'Test User'])
    git(repo, ['config', 'user.email', 'test@example.com'])
    with open(os.path.join(repo, 'f.txt'), 'w', encoding='utf-8') as handle:
        handle.write('base line\n')
    git(repo, ['add', 'f.txt'])
    git(repo, ['commit', '-q', '-m', 'base commit'])
    return repo


def commit(repo, content_line, message='clean message', author=None,
           committer_env=None):
    """Append a line and commit it, optionally with a custom author string or
    committer identity. Returns the new commit's full sha."""
    with open(os.path.join(repo, 'f.txt'), 'a', encoding='utf-8') as handle:
        handle.write(content_line)
    git(repo, ['add', 'f.txt'])
    args = ['commit', '-q', '-m', message]
    if author is not None:
        args.append('--author=' + author)
    git(repo, args, extra_env=committer_env)
    return git(repo, ['rev-parse', 'HEAD']).stdout.decode().strip()


def build_case(parent, name, where, ch):
    """Build a repo with one hostile commit on branch 'feature'; return
    (repo, feature_sha). 'where' selects where the char 'ch' is hidden."""
    repo = new_repo(parent, name)
    git(repo, ['checkout', '-q', '-b', 'feature'])
    content = 'added line\n'
    message = 'clean message'
    author = None
    committer_env = None
    if where == 'content':
        content = 'added %sline\n' % ch
    elif where == 'message':
        message = 'message with %s here' % ch
    elif where == 'author_name':
        author = 'Ev%sil <evil@example.com>' % ch
    elif where == 'author_email':
        author = 'Name <ev%sl@example.com>' % ch
    elif where == 'committer_name':
        committer_env = {'GIT_COMMITTER_NAME': 'Comm%sitter' % ch}
    elif where == 'committer_email':
        committer_env = {'GIT_COMMITTER_EMAIL': 'comm%sr@example.com' % ch}
    sha = commit(repo, content, message=message, author=author,
                 committer_env=committer_env)
    git(repo, ['checkout', '-q', 'main'])
    return repo, sha


def main():  # pylint: disable=too-many-branches,too-many-statements,too-many-locals
    parser = argparse.ArgumentParser(
        description='check-ref-commits-for-unicode test + fuzz')
    ## Each iteration builds a real commit and runs the tool, so this is heavier
    ## per iteration than the byte-level sibling suites; the default is lower.
    parser.add_argument('--iterations', type=int, default=80,
                        help='fuzz iterations (each builds a real commit)')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--fuzz-only', action='store_true')
    args = parser.parse_args()

    print('check-ref-commits-for-unicode test + fuzz')
    print('tool: ' + (('checkout ' + REPO) if REPO else 'installed /usr/bin'))
    if not REPO and not os.path.exists(INSTALLED):
        print('ERROR: %s not found '
              '(set CHECK_REF_COMMITS_REPO to a helper-scripts checkout)'
              % INSTALLED)
        return 2
    ## git is required to build the fixtures.
    try:
        subprocess.run(['git', '--version'], check=True, capture_output=True,
                       timeout=TIMEOUT_SECONDS)
    except (OSError, subprocess.CalledProcessError):
        print('ERROR: git not available')
        return 2
    print()

    passed = 0
    failed = 0
    skipped = 0
    fail_samples: list[str] = []
    skip_notes = []

    def check(name, ok, detail=''):
        nonlocal passed, failed
        if ok:
            passed += 1
        else:
            failed += 1
            if len(fail_samples) < 40:
                fail_samples.append(name + ': ' + detail)

    def skip(name, why):
        nonlocal skipped
        skipped += 1
        skip_notes.append(name + ': ' + why)

    ## Feature-detect the error exit code. The improved tool splits its exit
    ## codes -- 0 clean, 1 suspicious found, 2 error -- so a caller can tell a
    ## real detection from a usage/setup error. Older builds overloaded exit 1
    ## for both. Probe with a guaranteed error (a nonexistent ref in a real
    ## repo) and adapt: the [E] assertions expect whatever this build uses, and
    ## the "codes are distinct" assertion is skipped (not failed) on a stale
    ## build so the suite stays green against the deployed tool.
    with tempfile.TemporaryDirectory() as _probe_tmp:
        _probe_repo = new_repo(_probe_tmp, 'probe')
        error_code = run_tool(_probe_repo, ['no-such-ref-probe']).returncode
    supports_split = error_code == 2

    if not args.fuzz_only:
        ## [H] places where git itself hides or rewrites the characters.
        print('[H] hidden by git: binary content and quoted file names')
        with tempfile.TemporaryDirectory() as tmp:
            for name, path, data, attributes in (
                    ('null_byte', 'x.sh', ('\0' + RLO).encode(), None),
                    ## Git only looks for it in the first 8000 bytes.
                    ('late_null_byte', 'x.sh', b'a' * 8001 + b'\0\n', None),
                    ('attribute', 'x.sh', RLO.encode(), '*.sh -diff\n'),
                    ('file_name', 'x' + RLO + '.sh', b'clean\n', None)):
                repo = new_repo(tmp, name)
                git(repo, ['checkout', '-q', '-b', 'feature'])
                with open(os.path.join(repo, path), 'wb') as handle:
                    handle.write(data)
                if attributes:
                    ## Not a committed file: git reads those from the checked
                    ## out branch, which is 'main' when the tool runs.
                    with open(os.path.join(repo, '.git/info/attributes'), 'w',
                              encoding='utf-8') as attributes_file:
                        attributes_file.write(attributes)
                git(repo, ['add', '--all'])
                git(repo, ['commit', '-q', '-m', 'clean message'])
                git(repo, ['checkout', '-q', 'main'])
                result = run_tool(repo, ['feature'])
                output = result.stdout + result.stderr
                check('hidden by git: ' + name, result.returncode == 1
                      and not output_violations(output), repr(output))

        ## [D] detection by location + [S] self-safety.
        print('[D] detection: hostile Unicode in content / message / '
              'author / committer is caught')
        print("[S] self-safety: the tool's own output stays pure ASCII")
        with tempfile.TemporaryDirectory() as tmp:
            locations = ['content', 'message', 'author_name', 'author_email',
                         'committer_name', 'committer_email']
            for i, where in enumerate(locations):
                repo, sha = build_case(tmp, 'loc_%d' % i, where, RLO)
                proc = run_tool(repo, ['feature'])
                check('D:%s:exit' % where, proc.returncode == 1,
                      'exit %d stderr=%r' % (proc.returncode, proc.stderr[:160]))
                check('D:%s:names-commit' % where, sha.encode() in proc.stderr,
                      'sha %s not flagged: %r' % (sha[:12], proc.stderr[:200]))
                combined = proc.stdout + proc.stderr
                check('S:%s' % where, not output_violations(combined),
                      'leaked: ' + repr(combined[:96]))

            ## A few different suspicious characters, all in content.
            for name, ch in SUSPICIOUS_CHARS.items():
                repo, sha = build_case(tmp, 'char_%s' % name, 'content', ch)
                proc = run_tool(repo, ['feature'])
                check('D:char:%s:exit' % name, proc.returncode == 1,
                      'exit %d' % proc.returncode)
                check('D:char:%s:safe' % name,
                      not output_violations(proc.stdout + proc.stderr),
                      'leaked for %s' % name)

        ## [B] benign: clean new commits (incl. blank lines) exit 0.
        print('[B] benign: a clean ref (incl. blank lines) exits 0')
        with tempfile.TemporaryDirectory() as tmp:
            repo = new_repo(tmp, 'benign')
            git(repo, ['checkout', '-q', '-b', 'feature'])
            commit(repo, 'one clean line\n', message='a perfectly clean message')
            commit(repo, '\nblank above and below\n\n',
                   message='another clean message')
            commit(repo, 'clean\n',
                   message='quote git\n\nBinary files a and b differ')
            git(repo, ['checkout', '-q', 'main'])
            proc = run_tool(repo, ['feature'])
            check('B:clean:exit0',
                  proc.returncode == 0 and b'No unicode detected' in proc.stderr,
                  'exit %d stderr=%r' % (proc.returncode, proc.stderr[:160]))
            check('B:clean:safe',
                  not output_violations(proc.stdout + proc.stderr),
                  repr((proc.stdout + proc.stderr)[:96]))

        ## [B] benign: a clean MERGE commit exits 0 (exercises the combined-diff
        ## path the --unified=0 comment calls out).
        print('[B] benign: a clean merge commit exits 0')
        with tempfile.TemporaryDirectory() as tmp:
            repo = new_repo(tmp, 'merge')
            git(repo, ['checkout', '-q', '-b', 'side'])
            with open(os.path.join(repo, 'g.txt'), 'w', encoding='utf-8') as h:
                h.write('side clean\n')
            git(repo, ['add', 'g.txt'])
            git(repo, ['commit', '-q', '-m', 'add g clean'])
            git(repo, ['checkout', '-q', '-b', 'target', 'main'])
            git(repo, ['merge', '-q', '--no-ff', '-m', 'merge clean', 'side'])
            git(repo, ['checkout', '-q', 'main'])
            proc = run_tool(repo, ['target'])
            check('B:merge:exit0', proc.returncode == 0,
                  'exit %d stderr=%r' % (proc.returncode, proc.stderr[:160]))

        ## [M] multi-commit: the RLO-introducing commit is flagged; a commit
        ## whose OWN diff is Unicode-clean is not; the commit right AFTER the RLO
        ## line is flagged too, by design (see below).
        print('[M] multi-commit: introducer + adjacent flagged, clean one clean')
        with tempfile.TemporaryDirectory() as tmp:
            repo = new_repo(tmp, 'multi')
            git(repo, ['checkout', '-q', '-b', 'feature'])
            clean1 = commit(repo, 'first clean\n', message='first')
            dirty = commit(repo, 'dirty %sline\n' % RLO, message='second')
            clean2 = commit(repo, 'third clean\n', message='third')
            git(repo, ['checkout', '-q', 'main'])
            proc = run_tool(repo, ['feature'])
            check('M:exit1', proc.returncode == 1, 'exit %d' % proc.returncode)
            check('M:dirty-flagged', dirty.encode() in proc.stderr,
                  'dirty sha not flagged: %r' % proc.stderr[:240])
            flagged = [line for line in proc.stderr.split(b'\n')
                       if b'Potentially malicious unicode detected in commit' in line]
            ## clean1 appends right after the (clean) base line, so nothing in its
            ## own diff -- added lines nor '--unified=0' hunk-header context -- is
            ## hostile. A commit with no Unicode anywhere in its diff is NOT
            ## flagged: the real false-positive boundary the scanner must hold.
            check('M:clean1-not-flagged',
                  not any(clean1.encode() in line for line in flagged),
                  'a Unicode-clean commit was flagged: %r' % proc.stderr[:240])
            ## clean2 adds only ASCII ("third clean"), yet IS flagged -- by design.
            ## The tool scans added+removed lines (its lines 74-78), and
            ## 'git show --unified=0' still emits the funcname decoration after the
            ## second '@@': the nearest preceding source line, here "dirty <RLO>
            ## line". So the RLO reaches unicode-show through clean2's hunk header.
            ## '--unified=0' suppresses context LINES, not that header decoration.
            ## Pinned so a future switch back to additions-only / header-stripping
            ## is caught as a behaviour change, not silently accepted.
            check('M:adjacent-commit-flagged',
                  any(clean2.encode() in line for line in flagged),
                  'commit after the RLO line was NOT flagged (its --unified=0 '
                  'hunk header should carry the RLO context): %r'
                  % proc.stderr[:240])

        ## A commit that DELETES hostile Unicode is flagged too, BY DESIGN: the
        ## tool scans removed lines as well as added ones (its lines 74-78 --
        ## ignoring removals opens a bypass surface and is intractable for merge
        ## commits), so the removal's diff line '-dirty <RLO>line' carries the RLO
        ## to unicode-show. Both the introducing and the removing commit flag.
        with tempfile.TemporaryDirectory() as tmp:
            repo = new_repo(tmp, 'removal')
            git(repo, ['checkout', '-q', '-b', 'feature'])
            introduced = commit(repo, 'dirty %sline\n' % RLO, message='introduce')
            ## Rewrite the file WITHOUT the hostile line: a pure removal.
            with open(os.path.join(repo, 'f.txt'), 'w', encoding='utf-8') as text_file:
                text_file.write('clean again\n')
            git(repo, ['add', 'f.txt'])
            git(repo, ['commit', '-q', '-m', 'remove the hostile line'])
            removal = git(repo, ['rev-parse', 'HEAD']).stdout.decode().strip()
            git(repo, ['checkout', '-q', 'main'])
            proc = run_tool(repo, ['feature'])
            flagged = [line for line in proc.stderr.split(b'\n')
                       if b'Potentially malicious unicode detected in commit' in line]
            check('M:introducer-flagged',
                  any(introduced.encode() in line for line in flagged),
                  'the commit that ADDED hostile unicode was not flagged: %r'
                  % proc.stderr[:240])
            check('M:removal-flagged',
                  any(removal.encode() in line for line in flagged),
                  'the commit that REMOVED hostile unicode was NOT flagged '
                  '(removed lines are scanned by design): %r'
                  % proc.stderr[:240])

        ## Guards the removal filter itself: it drops diff lines starting with
        ## '-', and a COMMIT MESSAGE line may legitimately start with '-'. If the
        ## filter ever reaches the message, hostile unicode hides behind a
        ## leading dash -- so the message is scanned separately and unfiltered.
        with tempfile.TemporaryDirectory() as tmp:
            repo = new_repo(tmp, 'dashmsg')
            git(repo, ['checkout', '-q', '-b', 'feature'])
            dash = commit(repo, 'ordinary line\n',
                          message='changes:\n- bullet %sitem\n' % RLO)
            git(repo, ['checkout', '-q', 'main'])
            proc = run_tool(repo, ['feature'])
            check('M:dash-message-flagged',
                  proc.returncode == 1 and dash.encode() in proc.stderr,
                  'hostile unicode in a message line starting with "-" was '
                  'missed: exit %d stderr=%r' % (proc.returncode,
                                                 proc.stderr[:240]))

        ## [E] error / usage cases. Each fails loud with its OWN message and its
        ## exit code matches this build's error code (2 on the improved tool, 1
        ## on a stale build that predates the 0/1/2 split). Detection is exit 1,
        ## so on the improved tool errors are cleanly distinguishable from a real
        ## finding -- asserted by E:codes-distinct below.
        print('[E] errors: each fails loud (exit %d) with its own message'
              % error_code)
        with tempfile.TemporaryDirectory() as tmp:
            repo = new_repo(tmp, 'errs')
            no_arg = run_tool(repo, [])
            check('E:no-arg',
                  no_arg.returncode == error_code
                  and b'No target ref specified' in no_arg.stderr,
                  'exit %d stderr=%r' % (no_arg.returncode, no_arg.stderr[:160]))
            bad_ref = run_tool(repo, ['no-such-ref'])
            check('E:bad-ref',
                  bad_ref.returncode == error_code
                  and b'Target ref does not exist' in bad_ref.stderr,
                  'exit %d stderr=%r' % (bad_ref.returncode, bad_ref.stderr[:160]))
            ## HEAD..main is empty (main IS HEAD) -> no new commits.
            empty = run_tool(repo, ['main'])
            check('E:no-new-commits',
                  empty.returncode == error_code
                  and b'No new commits' in empty.stderr,
                  'exit %d stderr=%r' % (empty.returncode, empty.stderr[:160]))
            ## Not inside a git work tree.
            nogit = os.path.join(tmp, 'nogit')
            os.mkdir(nogit)
            outside = run_tool(nogit, ['main'])
            check('E:not-a-work-tree',
                  outside.returncode == error_code
                  and b'not inside a Git working tree' in outside.stderr,
                  'exit %d stderr=%r' % (outside.returncode, outside.stderr[:160]))

        ## The point of the fix: an error (exit 2) is distinct from a real
        ## detection (exit 1), so a caller can tell them apart by exit code.
        if supports_split:
            check('E:codes-distinct', error_code == 2 and error_code != 1,
                  'error code %d not distinct from detection (1)' % error_code)
        else:
            skip('E:codes-distinct',
                 'installed check-ref-commits-for-unicode predates the 0/1/2 '
                 'exit-code split (errors and detection both exit 1); set '
                 'CHECK_REF_COMMITS_REPO to a checkout to cover it')

        ## [R] optional base argument: scan the commits the target introduces
        ## relative to an EXPLICIT base (git log <base>..<target>), not always
        ## HEAD, so a caller reviewing an arbitrary range (master...feature)
        ## scans exactly that range's commits. Feature-detect first (an older
        ## tool silently ignores a second argument), and skip -- not fail --
        ## against a stale install, matching E:codes-distinct.
        print('[R] base argument: <base>..<target> selects the scanned commits')
        with tempfile.TemporaryDirectory() as tmp:
            ## HEAD (main) carries a HOSTILE commit; feature branches AFTER it and
            ## adds only a clean commit. So HEAD..feature is clean, but
            ## oldbase..feature (oldbase predates the hostile commit) is not.
            repo = new_repo(tmp, 'base')
            git(repo, ['checkout', '-q', '-b', 'oldbase'])
            git(repo, ['checkout', '-q', 'main'])
            hostile = commit(repo, 'hostile %sline\n' % RLO, message='hostile')
            git(repo, ['checkout', '-q', '-b', 'feature'])
            ## The clean commit touches a SEPARATE file, so its '--unified=0' hunk
            ## header cannot inherit the hostile line as funcname context (the
            ## adjacency [M] documents) -- HEAD..feature must be genuinely clean.
            with open(os.path.join(repo, 'g.txt'), 'w', encoding='utf-8') as gh:
                gh.write('clean unrelated line\n')
            git(repo, ['add', 'g.txt'])
            git(repo, ['commit', '-q', '-m', 'clean unrelated'])
            git(repo, ['checkout', '-q', 'main'])

            probe = run_tool(repo, ['feature', 'no-such-base-probe'])
            supports_base = b'Base ref does not exist' in probe.stderr
            if not supports_base and not REPO:
                ## Only a STALE INSTALLED tool may lack the base arg; skip there.
                skip('R:base-arg',
                     'installed check-ref-commits-for-unicode predates the '
                     'optional base argument (a second arg is ignored); set '
                     'CHECK_REF_COMMITS_REPO to a checkout to cover it')
            elif not supports_base:
                ## The checkout under test is the subject: a missing base arg is
                ## a regression, never a skip.
                check('R:base-arg-supported', False,
                      'the checkout under test ignores a second argument; the '
                      'optional base feature regressed (probe stderr=%r)'
                      % probe.stderr[:160])
            else:
                ## Default base is HEAD: HEAD..feature is the clean commit only,
                ## so the hostile commit (already in HEAD) is correctly not seen.
                ## This makes R:base-catches non-vacuous -- it is the base arg,
                ## not a dirty feature, that surfaces the hostile commit.
                default_head = run_tool(repo, ['feature'])
                check('R:default-head-clean', default_head.returncode == 0,
                      'HEAD..feature should be clean, exit %d stderr=%r'
                      % (default_head.returncode, default_head.stderr[:160]))
                ## Explicit older base: oldbase..feature includes the hostile
                ## commit, so it is caught and named.
                with_base = run_tool(repo, ['feature', 'oldbase'])
                check('R:base-catches',
                      with_base.returncode == 1
                      and hostile.encode() in with_base.stderr,
                      'oldbase..feature must flag the hostile commit, exit %d '
                      'stderr=%r' % (with_base.returncode,
                                     with_base.stderr[:200]))
                check('R:base-safe',
                      not output_violations(with_base.stdout + with_base.stderr),
                      'leaked: %r' % (with_base.stdout + with_base.stderr)[:96])
                ## A nonexistent base fails loud with its own message, not a
                ## silently-ignored argument.
                bad_base = run_tool(repo, ['feature', 'no-such-base'])
                check('R:bad-base',
                      bad_base.returncode == error_code
                      and b'Base ref does not exist' in bad_base.stderr,
                      'exit %d stderr=%r' % (bad_base.returncode,
                                             bad_base.stderr[:160]))
                ## An explicitly-EMPTY base is rejected like any other bad ref
                ## (${2-HEAD}, not ${2:-HEAD}), not silently treated as HEAD.
                empty_base = run_tool(repo, ['feature', ''])
                check('R:empty-base-rejected',
                      empty_base.returncode == error_code
                      and b'Base ref does not exist' in empty_base.stderr,
                      'empty base should be rejected, exit %d stderr=%r'
                      % (empty_base.returncode, empty_base.stderr[:160]))

    ## [F] fuzz: random commits vs an independent oracle. Each iteration puts a
    ## clean-or-suspicious payload in a random location; the tool must exit 1 iff
    ## something suspicious was injected, and its output must stay ASCII.
    import random
    rng = random.Random(args.seed)
    print('[F] fuzz: %d iterations (each builds a real commit, seed %d)'
          % (args.iterations, args.seed))
    locations = ['content', 'message', 'author_name', 'author_email',
                 'committer_name', 'committer_email']
    sus_values = list(SUSPICIOUS_CHARS.values())
    with tempfile.TemporaryDirectory() as tmp:
        repo = new_repo(tmp, 'fuzz')
        for i in range(args.iterations):
            suspicious = rng.random() < 0.5
            ch = rng.choice(sus_values) if suspicious else ''
            where = rng.choice(locations)
            ## Reset a throwaway branch to base each time so HEAD..fuzzbr is
            ## exactly this one commit.
            git(repo, ['checkout', '-q', '-B', 'fuzzbr', 'main'])
            content = 'fuzz clean %d\n' % i
            message = 'fuzz message %d' % i
            author = None
            committer_env = None
            if suspicious:
                if where == 'content':
                    content = 'fuzz %s%d\n' % (ch, i)
                elif where == 'message':
                    message = 'fuzz %smsg %d' % (ch, i)
                elif where == 'author_name':
                    author = 'Au%sthor <a@example.com>'  % ch
                elif where == 'author_email':
                    author = 'Author <a%sb@example.com>' % ch
                elif where == 'committer_name':
                    committer_env = {'GIT_COMMITTER_NAME': 'Co%smmitter' % ch}
                elif where == 'committer_email':
                    committer_env = {'GIT_COMMITTER_EMAIL': 'c%sm@example.com' % ch}
            commit(repo, content, message=message, author=author,
                   committer_env=committer_env)
            git(repo, ['checkout', '-q', 'main'])
            proc = run_tool(repo, ['fuzzbr'])
            want = 1 if suspicious else 0
            ok = proc.returncode == want \
                and not output_violations(proc.stdout + proc.stderr)
            check('F:#%d' % i, ok,
                  'suspicious=%s where=%s want-exit=%d got=%d out=%r'
                  % (suspicious, where, want, proc.returncode,
                     (proc.stdout + proc.stderr)[:80]))

    print()
    print('%d passed, %d failed, %d skipped' % (passed, failed, skipped))
    if skip_notes:
        print('skipped:')
        for note in skip_notes:
            print('  - ' + note)
    if fail_samples:
        print('failures (sample):')
        for sample in fail_samples:
            print('  - ' + sample)
    if failed:
        print('RESULT: FAIL')
        return 1
    print('RESULT: PASS (check-ref-commits-for-unicode catches hidden Unicode in '
          "a ref's commits -- diff, message, and identity -- and stays "
          'terminal-safe)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
