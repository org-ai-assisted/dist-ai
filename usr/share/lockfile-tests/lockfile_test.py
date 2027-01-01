#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Comprehensive test + fuzz for lockfile.sh (helper-scripts) -- the atomic
## 'flock' FLOCKER re-exec mutex, in both of its modes:
##
##   * SOURCE mode -- a script sources it to self-lock: a second instance of the
##     same script SKIPS while the first holds the lock and runs once released;
##     the optional LOCK_NAME override locks PER KEY (same key skips, distinct
##     keys run concurrently), and an unset LOCK_NAME self-locks by the script's
##     own path; a path-like key is handled.
##
##   * WRAP mode -- 'lockfile.sh <lock-key> -- <command>' runs the command under
##     a per-key lock: per-key skip/concurrency, exit-code propagation, the
##     command inherits neither LOCK_NAME nor FLOCKER, a command that itself
##     sources lockfile does NOT self-deadlock, and the usage guards.
##
##   * INLINE-SAFETY -- some builds (the dist-installer-cli standalone generator)
##     paste lockfile.sh's BODY verbatim into a host script. Inlined, its top
##     level runs with BASH_SOURCE[0]==$0, which must NOT mis-fire wrap mode and
##     eat the host's own first argument; the host must still self-lock.
##
##   * NO-FALLBACK (by design) -- the lock dir lives ONLY under the per-user
##     runtime dir (XDG_RUNTIME_DIR, else /run/user/$EUID), owned by $EUID and not
##     a symlink. There is NO /tmp, 1777-dir or ${HOME}/.cache fallback: such a
##     fallback would reopen the TOCTOU + pre-login/post-login double-run hole the
##     comment in lockfile.sh spells out. When the runtime dir is absent, symlinked
##     or not owned, the helper HARD-EXITS 'no per-user runtime dir' and creates NO
##     lock anywhere -- never silently relocating the lock. These legs are the
##     canary: reintroducing a cache/tmp fallback, or following a symlinked runtime
##     dir, flips them RED.
##
## A fuzz phase hammers random keys through wrap mode and asserts per-key
## isolation against a key-equality oracle.
##
## No root, no network. The subject is the installed
## /usr/libexec/helper-scripts/lockfile.sh; set LOCKFILE_SH to an explicit file
## or LOCKFILE_SH_REPO (default: HELPER_SCRIPTS_PATH) to a helper-scripts
## checkout to test that instead. A missing or feature-incomplete lockfile.sh
## FAILS.
##
## Usage: lockfile_test.py [--iterations N] [--seed N] [--fuzz-only]

import argparse
import os
import pwd
import random
import re
import select
import shlex
import stat
import subprocess
import sys
import tempfile
import time

LOCKFILE_SH_REPO = (os.environ.get('LOCKFILE_SH_REPO')
                    or os.environ.get('HELPER_SCRIPTS_PATH'))


def lockfile_sh_path():
    direct = os.environ.get('LOCKFILE_SH')
    if direct:
        return direct
    if LOCKFILE_SH_REPO:
        return os.path.join(LOCKFILE_SH_REPO,
                            'usr/libexec/helper-scripts/lockfile.sh')
    return '/usr/libexec/helper-scripts/lockfile.sh'


def write_exec(path, content):
    with open(path, 'w', encoding='ascii') as handle:
        handle.write(content)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC | stat.S_IXGRP
             | stat.S_IXOTH)


def run(argv, timeout=30):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def bg(argv):
    return subprocess.Popen(argv, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)


def wait_for_locked(proc, timeout=10):
    """Read PROC's stdout until a 'LOCKED' token (the holder acquired the lock) or
    EOF (it exited first). Returns True iff LOCKED was seen -- a deterministic sync
    point for 'now contend' tests, unlike a fixed sleep that races a loaded host.

    Hard-bounded by TIMEOUT even if the holder stalls WITHOUT writing a newline (a
    hung 'source lockfile.sh' -- the very regression this suite guards): select()
    caps every wait and os.read() on the raw fd never blocks past the deadline, so
    a blocking readline() can no longer hang the whole suite. On timeout the stalled
    holder is killed so it cannot leak."""
    deadline = time.monotonic() + timeout
    fd = proc.stdout.fileno()
    buf = b''
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            proc.kill()
            return False
        if not select.select([fd], [], [], remaining)[0]:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            return False
        buf += chunk
        if b'LOCKED' in buf:
            return True


def wait_for_waiter(path, timeout=10):
    """True as soon as the kernel lists a process that waits for the lock on PATH."""
    waiter = re.compile(r'-> FLOCK .*:%d 0 EOF$' % os.stat(path).st_ino, re.MULTILINE)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with open('/proc/locks', encoding='ascii') as handle:
            if waiter.search(handle.read()):
                return True
        time.sleep(0.05)
    return False


def make_source_script(tmp, lockfile_sh):
    """A script that sources lockfile.sh (optional LOCK_NAME from $1), then
    prints LOCKED and sleeps $2 -- run concurrently to observe the lock."""
    path = os.path.join(tmp, 'src_lock.sh')
    write_exec(path,
               '#!/bin/bash\n'
               'set -o errexit\n'
               'set -o nounset\n'
               "if [ -n \"${1:-}\" ]; then LOCK_NAME=\"$1\"; fi\n"
               'source %s\n'
               'echo LOCKED\n'
               "sleep \"${2:-0}\"\n" % shlex.quote(lockfile_sh))
    return path


def source_mode_tests(lockfile_sh, check):
    tmp = tempfile.mkdtemp(prefix='lockfile-src-')
    src = make_source_script(tmp, lockfile_sh)

    ## self-lock (no key): 2nd instance skips (non-zero) while the 1st holds it.
    ## Assert lockfile.sh's OWN contention message ('another instance is already
    ## running'), not merely 'no LOCKED + non-zero' -- an unrelated abort (e.g. a broken
    ## lock dir, which exits with a DIFFERENT message) would otherwise false-pass as a
    ## skip. lockfile.sh deliberately suppresses flock's stderr and runs it WITHOUT
    ## --verbose (no 'failed to get lock' / acquire noise), so key on its own message,
    ## not flock's removed + locale-dependent string. Sync on the holder's LOCKED line
    ## (wait_for_locked), not a fixed sleep that races a loaded host.
    holder = bg([src, '', '2'])
    locked = wait_for_locked(holder)
    second = run([src, '', '0'])
    combined = second.stdout + second.stderr
    check('source: self-lock 2nd instance skips',
          locked and 'LOCKED' not in second.stdout
          and 'another instance is already running' in combined,
          'locked=%s %r' % (locked, combined.strip()))
    check('source: skip exits non-zero', second.returncode != 0,
          'rc=%d' % second.returncode)
    holder.wait(timeout=15)
    third = run([src, '', '0'])
    check('source: re-acquirable after release', 'LOCKED' in third.stdout,
          third.stdout.strip())

    ## LOCK_NAME per-key: same key skips, different key runs concurrently.
    ## Sync on the holder's LOCKED line (wait_for_locked), NOT a fixed sleep: a
    ## loaded host can leave the holder un-acquired past any fixed wait, so the
    ## contender wins keyA and prints LOCKED -> a false FAIL. `locked and ...`
    ## also pins non-vacuity (the holder must truly hold before we contend).
    holder = bg([src, 'keyA', '2'])
    locked = wait_for_locked(holder)
    same = run([src, 'keyA', '0'])
    other = run([src, 'keyB', '0'])
    check('source: LOCK_NAME same key skips',
          locked and 'LOCKED' not in same.stdout,
          'locked=%s %r' % (locked, same.stdout.strip()))
    check('source: LOCK_NAME different key concurrent', 'LOCKED' in other.stdout,
          other.stdout.strip())
    holder.wait(timeout=15)

    ## an exported LOCK_WAIT is for this lock only, not for those of child processes.
    parent = os.path.join(tmp, 'wait_parent.sh')
    write_exec(parent, '#!/bin/bash\nsource %s\nbash -c \'echo "W=${LOCK_WAIT:-unset}"\'\n'
               % shlex.quote(lockfile_sh))
    leak = run(['env', 'LOCK_WAIT=true', parent])
    check('source: no LOCK_WAIT leak to child processes',
          leak.stdout.strip() == 'W=unset', (leak.stdout + leak.stderr).strip())

    ## a path-like key (contains '/' and '.') is handled.
    keyed = run([src, 'svc/onionv3.rend', '0'])
    check('source: path-like key handled',
          'LOCKED' in keyed.stdout and keyed.returncode == 0,
          keyed.stdout.strip())


def wrap_mode_tests(lockfile_sh, check):
    tmp = tempfile.mkdtemp(prefix='lockfile-wrap-')

    ## per-key: same key skips (rc!=0, command not run), different concurrent.
    ## Sync on the held command's LOCKED line (wait_for_locked), not a fixed sleep that
    ## races a loaded host: the wrapped command prints LOCKED once it runs under the lock.
    holder = bg([lockfile_sh, 'wA', '--', 'bash', '-c', 'echo LOCKED; sleep 2'])
    locked = wait_for_locked(holder)
    same = run([lockfile_sh, 'wA', '--', 'echo', 'RAN'])
    other = run([lockfile_sh, 'wB', '--', 'echo', 'RAN'])
    ## Require lockfile.sh's OWN contention message ('another instance is already
    ## running'), not just 'no RAN + non-zero' which an unrelated abort also yields.
    ## The subject runs flock WITHOUT --verbose (no 'failed to get lock'), so assert its
    ## own message; the conflict exit is 75 (flock --conflict-exit-code 75).
    check('wrap: same key skips', locked and 'RAN' not in same.stdout
          and same.returncode != 0
          and 'another instance is already running' in (same.stdout + same.stderr),
          'locked=%s %r rc=%d' % (locked, (same.stdout + same.stderr).strip(),
                                  same.returncode))
    check('wrap: different key concurrent', 'RAN' in other.stdout,
          other.stdout.strip())
    holder.wait(timeout=15)

    ## LOCK_WAIT=true: run after the holder instead of skipping.
    holder = subprocess.Popen(
        [lockfile_sh, 'wW', '--', 'bash', '-c', 'echo LOCKED; read -r -t 60'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    locked = wait_for_locked(holder)
    contender = bg(['env', 'LOCK_WAIT=true', lockfile_sh, 'wW', '--', 'bash', '-c',
                    'echo "RAN W=${LOCK_WAIT:-unset}"'])
    waiting = wait_for_waiter(os.path.join(
        os.environ.get('XDG_RUNTIME_DIR') or '/run/user/%d' % os.getuid(),
        'flocker-temp-folder', 'wW'))
    holder.communicate('\n', timeout=15)
    out = contender.communicate(timeout=15)[0].strip()
    check('wrap: LOCK_WAIT runs after the holder',
          locked and waiting and out == 'RAN W=unset' and contender.returncode == 0,
          'locked=%s waiting=%s %r rc=%d' % (locked, waiting, out,
                                             contender.returncode))

    ## exit-code propagation.
    rc7 = run([lockfile_sh, 'wC', '--', 'bash', '-c', 'exit 7'])
    check('wrap: propagates exit code', rc7.returncode == 7,
          'rc=%d' % rc7.returncode)

    ## the wrapped command inherits neither LOCK_NAME nor FLOCKER.
    probe = os.path.join(tmp, 'probe.sh')
    write_exec(probe,
               '#!/bin/bash\n'
               "echo \"L=${LOCK_NAME:-unset} F=${FLOCKER:-unset}\"\n")
    leak = run([lockfile_sh, 'wD', '--', probe])
    check('wrap: no LOCK_NAME/FLOCKER leak to command',
          'L=unset F=unset' in leak.stdout, leak.stdout.strip())

    ## a wrapped command that itself sources lockfile does NOT self-deadlock.
    child = os.path.join(tmp, 'child.sh')
    write_exec(child,
               '#!/bin/bash\n'
               'set -o errexit\n'
               'source %s\n'
               'echo CHILD_OK\n' % shlex.quote(lockfile_sh))
    nested = run([lockfile_sh, 'wE', '--', child])
    check('wrap: no self-deadlock when command sources lockfile',
          'CHILD_OK' in nested.stdout, nested.stdout.strip())

    ## usage guards: a key with no command exits non-zero and runs nothing.
    no_cmd = run([lockfile_sh, 'onlykey'])
    check('wrap: key but no command -> non-zero', no_cmd.returncode != 0,
          'rc=%d' % no_cmd.returncode)

    ## collision-resistance: two keys that a naive '/'->'_slash_' substitution
    ## would alias ('a/b' vs the literal 'a_slash_b') must NOT share a lock, so
    ## a holder of one lets the other run concurrently.
    ## Hold under 'cr/b' and sync on the held command's LOCKED line (wait_for_locked),
    ## NOT a fixed sleep: a holder that has not yet acquired would let the twin run
    ## with no contention at all, passing this VACUOUSLY. `locked and ...` pins that
    ## the alias key really is held while the twin runs concurrently.
    holder = bg([lockfile_sh, 'cr/b', '--', 'bash', '-c', 'echo LOCKED; sleep 2'])
    locked = wait_for_locked(holder)
    twin = run([lockfile_sh, 'cr_slash_b', '--', 'echo', 'RAN'])
    check('wrap: aliasing keys do not collide', locked and 'RAN' in twin.stdout,
          'locked=%s %r rc=%d' % (locked, twin.stdout.strip(), twin.returncode))
    holder.wait(timeout=15)


def make_inlined_host(tmp, lockfile_sh):
    """Mimic build-dist-installer-cli: paste lockfile.sh's BODY (minus its
    shebang) verbatim into a host script, under a fixed LOCK_NAME, then the host's
    own 'main'. Reads the CURRENT lockfile.sh text, so no drift. The host takes
    its own args ($1 a stand-in installer flag, $2 a hold time) -- $1 must NOT be
    mis-read as a wrap-mode lock key once inlined. The host echoes ARG1=$1 AFTER
    the inlined body so the test can prove $1 survived it unchanged (neither
    consumed nor shifted by a body that mis-fired wrap mode)."""
    with open(lockfile_sh, encoding='ascii') as fh:
        body = fh.read().splitlines()
    if body and body[0].startswith('#!'):
        body = body[1:]
    path = os.path.join(tmp, 'inlined_host.sh')
    write_exec(path,
               '#!/bin/bash\n'
               'set -o errexit\n'
               'set -o nounset\n'
               'export LOCK_NAME="inlined-host-key"\n'
               + '\n'.join(body) + '\n'
               'echo "ARG1=${1:-unset}"\n'
               'echo LOCKED\n'
               "sleep \"${2:-0}\"\n")
    return path


def inline_safety_tests(lockfile_sh, check):
    """build-dist-installer-cli inlines lockfile.sh's body into the
    dist-installer-cli standalone. Inlined, BASH_SOURCE[0]==$0 at the host's top
    level: wrap mode must stay off (not eat the host's $1) and the host must still
    self-lock. Pre-fix, an inlined host aborted on ANY argument."""
    tmp = tempfile.mkdtemp(prefix='lockfile-inline-')
    runtime = os.path.join(tmp, 'xdg')
    os.mkdir(runtime, 0o700)
    env = dict(os.environ, XDG_RUNTIME_DIR=runtime)
    host = make_inlined_host(tmp, lockfile_sh)

    def hrun(args):
        return subprocess.run([host] + args, capture_output=True, text=True,
                              timeout=30, env=env)

    ## 1) a host invoked WITH an argument self-locks instead of mis-firing wrap
    ##    mode: it reaches LOCKED and exits 0 (pre-fix: aborts, no LOCKED). Also
    ##    assert ARG1=installer-flag: the inlined body must leave $1 intact, not
    ##    consume or shift it. A body that silently ate $1 (without aborting hard)
    ##    would still print LOCKED and exit 0, so the ARG1 check is what makes this
    ##    a real canary rather than a bare liveness probe.
    first = hrun(['installer-flag', '0'])
    check('inline: host argument does not mis-fire wrap mode',
          'LOCKED' in first.stdout and first.returncode == 0
          and 'ARG1=installer-flag' in first.stdout,
          '%r rc=%d' % ((first.stdout + first.stderr).strip()[:120],
                        first.returncode))

    ## 2) the inlined self-lock still mutually excludes: a 2nd instance skips
    ##    while the 1st holds the lock. Assert lockfile.sh's OWN contention message,
    ##    not just a non-zero exit -- a wrap-mode mis-fire also exits non-zero with no
    ##    LOCKED, so a bare rc check would pass for the wrong reason. The subject runs
    ##    flock WITHOUT --verbose (no 'failed to get lock'), so key on its own message.
    holder = subprocess.Popen([host, 'installer-flag', '10'],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, env=env)
    locked = wait_for_locked(holder)
    second = hrun(['installer-flag', '0'])
    check('inline: 2nd inlined instance skips while 1st holds',
          locked and 'LOCKED' not in second.stdout and second.returncode != 0
          and 'another instance is already running' in (second.stdout + second.stderr),
          'locked=%s %r rc=%d' % (locked,
                                  (second.stdout + second.stderr).strip(),
                                  second.returncode))
    holder.terminate()
    ## Generous reap margin + no unhandled raise under a saturated CI guest (see fuzz()).
    try:
        holder.wait(timeout=30)
    except subprocess.TimeoutExpired:
        holder.kill()
        holder.wait()


def xtrace_tests(lockfile_sh, check):
    """Under 'set -x' the self-lock re-exec must PRESERVE xtrace in the child:
    lockfile.sh passes SHELLOPTS (with 'xtrace' present exactly once, via
    xtrace.bsh's shellopts_with_xtrace) to the flock re-exec, so the re-exec'd
    instance keeps tracing. This is the canary for the sourced-helper path that
    replaced lockfile.sh's hand-rolled SHELLOPTS case-block: a broken 'source
    xtrace.bsh' leaves shellopts_with_xtrace undefined, SHELLOPTS is dropped, and
    the re-exec'd child runs WITHOUT xtrace -> XTRACE_OFF.

    Run under 'bash -x' with a caller that does NOT 'set -x' itself. The self-lock
    re-exec re-runs the caller from the top, so a self-set -x would turn xtrace back
    on in the child regardless of whether lockfile.sh propagated SHELLOPTS -- a false
    canary that passes for a broken subject too. Under 'bash -x' the re-exec runs $0
    via its shebang (no -x), so the child's xtrace comes ONLY from the SHELLOPTS the
    re-exec propagated: a subject that drops SHELLOPTS yields XTRACE_OFF (and one that
    aborts yields neither token), which is the regression this guards. Needs the
    checkout's xtrace.bsh resolvable via HELPER_SCRIPTS_PATH (the wire exports it)."""
    tmp = tempfile.mkdtemp(prefix='lockfile-xtrace-')
    caller = os.path.join(tmp, 'xtrace_caller.sh')
    write_exec(caller,
               '#!/bin/bash\n'
               'set -o errexit\n'
               'set -o nounset\n'
               'source %s\n'
               'case $- in *x*) echo XTRACE_ON;; *) echo XTRACE_OFF;; esac\n'
               % shlex.quote(lockfile_sh))
    ## 'bash -x' trace lines go to stderr; the XTRACE_ token goes to stdout.
    res = run(['bash', '-x', caller])
    check('xtrace: self-lock re-exec preserves xtrace in the child',
          'XTRACE_ON' in res.stdout and 'XTRACE_OFF' not in res.stdout,
          '%r rc=%d' % ((res.stdout + res.stderr).strip()[-200:], res.returncode))

    ## errexit must survive the re-exec too: the SAME SHELLOPTS propagation carries it, and the
    ## fail-open regression this guards -- rebuilding shellopts_with_xtrace via a $(...) capture
    ## that keeps 'xtrace' but drops 'errexit' -- would still print XTRACE_ON and pass the check
    ## above UNDETECTED. The errexit canary mirrors the xtrace one: the caller must NOT 'set -o
    ## errexit' itself (a self-set would re-enable it in the re-exec'd child regardless of
    ## propagation -- a false canary that passes for a broken subject too), so run under 'bash -ex'
    ## and let BOTH options enter the child ONLY via the SHELLOPTS the re-exec propagates. A subject
    ## that drops errexit yields ERREXIT_OFF; one that aborts yields neither token.
    ecaller = os.path.join(tmp, 'errexit_caller.sh')
    write_exec(ecaller,
               '#!/bin/bash\n'
               'source %s\n'
               'case $- in *x*) echo XTRACE_ON;; *) echo XTRACE_OFF;; esac\n'
               'case $- in *e*) echo ERREXIT_ON;; *) echo ERREXIT_OFF;; esac\n'
               % shlex.quote(lockfile_sh))
    eres = run(['bash', '-ex', ecaller])
    check('xtrace: self-lock re-exec preserves errexit in the child',
          'ERREXIT_ON' in eres.stdout and 'ERREXIT_OFF' not in eres.stdout
          and 'XTRACE_ON' in eres.stdout,
          '%r rc=%d' % ((eres.stdout + eres.stderr).strip()[-200:], eres.returncode))


def security_tests(lockfile_sh, check):
    """The lock directory must live under the caller's per-user runtime dir
    (XDG_RUNTIME_DIR), never /tmp, and a symlinked lock dir must be refused --
    the /tmp-symlink attack class the per-user /run design closes."""
    ## 1) honors XDG_RUNTIME_DIR: the lock dir is <runtime>/flocker-temp-folder,
    ##    not /tmp.
    tmp = tempfile.mkdtemp(prefix='lockfile-sec-')
    src = make_source_script(tmp, lockfile_sh)
    runtime = os.path.join(tmp, 'xdg')
    os.mkdir(runtime, 0o700)
    env = dict(os.environ, XDG_RUNTIME_DIR=runtime)
    res = subprocess.run([src, '', '0'], capture_output=True, text=True,
                         timeout=30, env=env)
    lockdir = os.path.join(runtime, 'flocker-temp-folder')
    check('security: lock dir under XDG_RUNTIME_DIR, not /tmp',
          'LOCKED' in res.stdout and os.path.isdir(lockdir),
          '%r isdir=%s' % (res.stdout.strip(), os.path.isdir(lockdir)))

    ## 2) a symlinked lock dir is refused (mkdir -p would otherwise follow it).
    tmp2 = tempfile.mkdtemp(prefix='lockfile-sec2-')
    src2 = make_source_script(tmp2, lockfile_sh)
    runtime2 = os.path.join(tmp2, 'xdg')
    os.mkdir(runtime2, 0o700)
    evil = os.path.join(tmp2, 'evil')
    os.mkdir(evil)
    os.symlink(evil, os.path.join(runtime2, 'flocker-temp-folder'))
    env2 = dict(os.environ, XDG_RUNTIME_DIR=runtime2)
    res2 = subprocess.run([src2, '', '0'], capture_output=True, text=True,
                          timeout=30, env=env2)
    combined = (res2.stdout + res2.stderr).lower()
    ## The symlink TARGET must stay EMPTY: a helper that FOLLOWED the link would
    ## create its flock dir inside 'evil' before erroring, so a non-empty target
    ## means the symlink was traversed even when the message happens to say
    ## "symlink". Asserting emptiness is what makes this a real refusal canary.
    target_empty = (os.listdir(evil) == [])
    check('security: symlinked lock dir refused',
          'LOCKED' not in res2.stdout and res2.returncode != 0
          and 'symlink' in combined and target_empty,
          '%r rc=%d target_empty=%s'
          % ((res2.stdout + res2.stderr).strip()[:120],
             res2.returncode, target_empty))


def no_fallback_tests(lockfile_sh, check):
    """By design lockfile.sh has NO fallback outside the per-user runtime dir -- no
    /tmp, no 1777 dir, no ${HOME}/.cache (lockfile.sh's own comment spells out the
    TOCTOU + pre-login/post-login double-run concurrency reasons). When the runtime
    dir is unusable the helper HARD-EXITS 'no per-user runtime dir' and creates NO
    lock anywhere. These legs are the canary for that guarantee: a build that
    reintroduces an XDG_CACHE_HOME (or /tmp) fallback, or follows a symlinked runtime
    dir, flips them RED."""
    ## 1) runtime dir absent -> hard exit, NO lock created under the cache dir.
    ##    XDG_CACHE_HOME + HOME are redirected into the temp tree so a (wrongly
    ##    reintroduced) cache fallback would materialise a lock dir HERE and be
    ##    caught, while the real ~/.cache is never touched.
    tmp = tempfile.mkdtemp(prefix='lockfile-nofb-')
    src = make_source_script(tmp, lockfile_sh)
    cache = os.path.join(tmp, 'cache')
    os.mkdir(cache, 0o700)
    env = dict(os.environ, XDG_RUNTIME_DIR=os.path.join(tmp, 'absent'),
               XDG_CACHE_HOME=cache, HOME=tmp)
    res = subprocess.run([src, '', '0'], capture_output=True, text=True,
                         timeout=30, env=env)
    combined = (res.stdout + res.stderr).lower()
    cache_lock = os.path.exists(os.path.join(cache, 'flocker-temp-folder'))
    check('no-fallback: absent runtime dir hard-exits, no cache lock',
          'LOCKED' not in res.stdout and res.returncode != 0
          and 'no per-user runtime dir' in combined and not cache_lock
          and os.path.join(tmp, 'absent').lower() in combined,
          '%r rc=%d cache_lock=%s' % ((res.stdout + res.stderr).strip()[:120],
                                      res.returncode, cache_lock))

    ## 2) a symlinked runtime dir is refused by the '! -L' gate AND not followed:
    ##    the symlink target dir stays empty (no lock dir created inside it). A stub
    ##    that followed the symlink would create flocker-temp-folder in the target.
    tmp2 = tempfile.mkdtemp(prefix='lockfile-nofb2-')
    src2 = make_source_script(tmp2, lockfile_sh)
    target = os.path.join(tmp2, 'target')
    os.mkdir(target)
    runtime2 = os.path.join(tmp2, 'runtime-link')
    os.symlink(target, runtime2)
    env2 = dict(os.environ, XDG_RUNTIME_DIR=runtime2,
                XDG_CACHE_HOME=os.path.join(tmp2, 'cache'), HOME=tmp2)
    res2 = subprocess.run([src2, '', '0'], capture_output=True, text=True,
                          timeout=30, env=env2)
    combined2 = (res2.stdout + res2.stderr).lower()
    target_entries = os.listdir(target)
    check('no-fallback: symlinked runtime dir refused, not followed',
          'LOCKED' not in res2.stdout and res2.returncode != 0
          and 'no per-user runtime dir' in combined2 and target_entries == [],
          '%r rc=%d target=%r' % ((res2.stdout + res2.stderr).strip()[:120],
                                  res2.returncode, target_entries))

    ## 3) a runtime dir that exists but is NOT owned by the caller (an inherited
    ##    XDG_RUNTIME_DIR under 'sudo -u') is refused by the '-O' gate -- it must
    ##    hard-exit, NOT relocate the lock to the cache dir. This closes the TOCTOU
    ##    hole of trusting a dir another uid controls. The precondition is a dir the
    ##    EUID does NOT own, and -- crucially -- one that is WRITABLE, so OWNERSHIP is
    ##    the only thing triggering rejection: a read-only not-owned dir (e.g. '/usr')
    ##    would, against a helper MISSING the '-O' gate, fail with a misleading
    ##    'read-only file system' mkdir error instead of exposing that the lock was
    ##    placed in a dir another uid controls. As root: create a dir and chown it to
    ##    'nobody'. Unprivileged: a sticky, root-owned, world-writable dir (/tmp,
    ##    ...), verified not-owned + writable at runtime; against the real helper the
    ##    '-O' gate refuses it BEFORE any mkdir, while a helper lacking the gate would
    ##    create a lock there and print LOCKED (the vulnerability signal this asserts
    ##    against). Fall back to a read-only not-owned dir only if none qualifies
    ##    (e.g. a user-owned /tmp in a rootless environment).
    tmp3 = tempfile.mkdtemp(prefix='lockfile-nofb3-')
    src3 = make_source_script(tmp3, lockfile_sh)
    cache3 = os.path.join(tmp3, 'cache')
    os.mkdir(cache3, 0o700)
    if os.geteuid() == 0:
        nobody = pwd.getpwnam('nobody')
        runtime3 = os.path.join(tmp3, 'notowned')
        os.mkdir(runtime3, 0o755)
        os.chown(runtime3, nobody.pw_uid, nobody.pw_gid)
    else:
        ## Default to a read-only not-owned dir; prefer a writable one when present.
        ## The /tmp-class dirs are probed read-only for the not-owned + writable
        ## property -- nothing is created in them (the real helper refuses before any
        ## mkdir), so this is not an insecure tempfile use.
        runtime3 = '/usr'
        for cand in ('/tmp', '/var/tmp', '/dev/shm'):  # nosec B108
            if (os.path.isdir(cand) and not os.path.islink(cand)
                    and os.stat(cand).st_uid != os.geteuid()
                    and os.access(cand, os.W_OK)):
                runtime3 = cand
                break
    env3 = dict(os.environ, XDG_RUNTIME_DIR=runtime3,
                XDG_CACHE_HOME=cache3, HOME=tmp3)
    res3 = subprocess.run([src3, '', '0'], capture_output=True, text=True,
                          timeout=30, env=env3)
    combined3 = (res3.stdout + res3.stderr).lower()
    cache3_lock = os.path.exists(os.path.join(cache3, 'flocker-temp-folder'))
    check('no-fallback: non-owned runtime dir hard-exits, no cache lock',
          'LOCKED' not in res3.stdout and res3.returncode != 0
          and 'no per-user runtime dir' in combined3 and not cache3_lock,
          '%r rc=%d cache_lock=%s' % ((res3.stdout + res3.stderr).strip()[:120],
                                      res3.returncode, cache3_lock))

    ## 4) unset HOME under the caller's 'set -o nounset' must still reach the clean
    ##    'no per-user runtime dir' exit, NOT abort with 'HOME: unbound variable':
    ##    the helper has no cache fallback, so it must never dereference HOME.
    tmp4 = tempfile.mkdtemp(prefix='lockfile-nofb4-')
    src4 = make_source_script(tmp4, lockfile_sh)
    env4 = dict(os.environ, XDG_RUNTIME_DIR=os.path.join(tmp4, 'absent'))
    env4.pop('XDG_CACHE_HOME', None)
    env4.pop('HOME', None)
    res4 = subprocess.run([src4, '', '0'], capture_output=True, text=True,
                          timeout=30, env=env4)
    combined4 = (res4.stdout + res4.stderr).lower()
    check('no-fallback: unset HOME under nounset errors cleanly',
          'LOCKED' not in res4.stdout and res4.returncode != 0
          and 'unbound variable' not in combined4
          and 'no per-user runtime dir' in combined4,
          '%r rc=%d' % ((res4.stdout + res4.stderr).strip()[:120],
                        res4.returncode))


def fuzz(lockfile_sh, iterations, seed, check):
    """Hammer random keys through wrap mode: a same-key contender must skip
    while a holder runs; a distinct-key contender must run."""
    rng = random.Random(seed)
    ok = True
    for _ in range(iterations):
        key = 'fuzz-%d' % rng.randrange(1000)
        ## Sync on the held command's LOCKED line, not a fixed sleep that races the
        ## holder's acquisition on a loaded host (a 0.15s sleep flaked on a cold run).
        holder = bg([lockfile_sh, key, '--', 'bash', '-c', 'echo LOCKED; sleep 1'])
        locked = wait_for_locked(holder)
        same = run([lockfile_sh, key, '--', 'echo', 'RAN'])
        distinct = run([lockfile_sh, key + '-x', '--', 'echo', 'RAN'])
        ## Reap on a generous margin: the holder's only work after LOCKED is `sleep 1`
        ## + teardown, but a saturated CI guest can starve wall-clock scheduling well past
        ## 10s. Degrade a genuine stall to a clean FAIL (kill + reap, no leaked flock),
        ## never an unhandled TimeoutExpired that aborts the whole fuzz run.
        try:
            holder.wait(timeout=30)
        except subprocess.TimeoutExpired:
            holder.kill()
            holder.wait()
            ok = False
            break
        if not locked or 'RAN' in same.stdout or same.returncode == 0:
            ok = False
            break
        if 'RAN' not in distinct.stdout:
            ok = False
            break
    check('fuzz: per-key isolation over %d iterations' % iterations, ok)


def main():
    parser = argparse.ArgumentParser(description='lockfile.sh tests')
    parser.add_argument('--iterations', type=int, default=40,
                        help='fuzz iterations (default: %(default)s)')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--fuzz-only', action='store_true')
    args = parser.parse_args()

    ## Hermetic locale: the contention checks assert flock's 'failed to get lock'
    ## message, which `flock --verbose` localizes via gettext. Force C so a non-English
    ## ambient LC_ALL cannot translate it and spuriously fail -- every subprocess env
    ## here derives from os.environ, so this covers them all.
    os.environ['LC_ALL'] = 'C'

    ## Hermetic per-user runtime dir for every subprocess that does not set its own.
    ## lockfile.sh resolves XDG_RUNTIME_DIR (else /run/user/$EUID) and the no-fallback
    ## legs assert a hard exit when it is absent, so a direct non-root run with no
    ## logind session would otherwise fail every other leg. The security / no-fallback
    ## legs still override this with their own per-case dirs.
    runtime = tempfile.mkdtemp(prefix='lockfile-xdg-')
    os.chmod(runtime, 0o700)
    os.environ['XDG_RUNTIME_DIR'] = runtime

    lockfile_sh = lockfile_sh_path()
    print('lockfile.sh: %s' % lockfile_sh)
    if not os.path.exists(lockfile_sh):
        # lockfile.sh is a REQUIRED subject: its absence is an environment bug,
        # not an optional target. A required dep that vanished must fail LOUD
        # (exit 1), never skip -- a silent 77 would stop gating unnoticed.
        print('FATAL: lockfile.sh not found -- install helper-scripts or set '
              'LOCKFILE_SH / LOCKFILE_SH_REPO', file=sys.stderr)
        return 1
    if not os.access(lockfile_sh, os.X_OK):
        print('ERROR: lockfile.sh is not executable -- wrap mode '
              "('lockfile.sh <key> -- <cmd>') re-execs it and needs +x")
        return 1

    passed = 0
    failed = 0

    def check(name, ok, detail=''):
        nonlocal passed, failed
        print('[%s] %s%s' % ('PASS' if ok else 'FAIL', name,
                             ('  -- ' + detail) if detail and not ok else ''))
        if ok:
            passed += 1
        else:
            failed += 1

    if not args.fuzz_only:
        source_mode_tests(lockfile_sh, check)
        wrap_mode_tests(lockfile_sh, check)
        inline_safety_tests(lockfile_sh, check)
        xtrace_tests(lockfile_sh, check)
        security_tests(lockfile_sh, check)
        no_fallback_tests(lockfile_sh, check)
    fuzz(lockfile_sh, args.iterations, args.seed, check)

    print('%d passed, %d failed' % (passed, failed))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
