#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Regression tests for the Speculation Rules + View Transitions gate's pure (browser-free)
logic: the canonical-bytes/hash invariant, the JSON + CSS shape validators, the CDP-event
classifiers, and -- end to end against a built fixture tree -- site.check_speculation_rules /
site.check_view_transition. Every check is CANARY-RED: a page with the feature stripped (no
block, wrong rule, unhashed CSP, VT outside the motion guard) must FAIL. The functional
chromium/CDP proof itself runs in the check_webplatform.py browser lane (sandbox-delegated).
Run by the website-tests launcher (a required unit) or directly: ./check_webplatform_test.py"""
import asyncio
import base64
import hashlib
import os
import subprocess
import sys
import tempfile
from unittest import mock


def _load():
    _dp = os.path.normpath(os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        '..', '..', 'lib', 'python3', 'dist-packages'))
    if os.path.isdir(_dp) and _dp not in sys.path:
        sys.path.insert(0, _dp)
    from dist_ai.webcheck import config, webplatform, site
    return config, webplatform, site


config, wp, site = _load()


# A minimal built page carrying BOTH features correctly: the CSP meta pins the frozen hash, the
# inline block is byte-identical, the stylesheet opts into VT inside the motion-welcome guard.
_GOOD_CSP = ("default-src 'none'; script-src 'self' '%s'; style-src 'self'; img-src 'self' "
             "data:; base-uri 'none'; form-action 'none'" % wp.SPEC_RULES_HASH)


def _page(csp=_GOOD_CSP, block=wp.SPECULATION_RULES_SCRIPT, css_href='/style.css'):
    link = '<link rel="stylesheet" href="%s">' % css_href if css_href else ''
    return ('<!DOCTYPE html>\n<html lang="en">\n<meta charset="utf-8">\n'
            '<meta http-equiv="Content-Security-Policy" content="%s">\n%s\n'
            '<title>t</title>\n%s\n<header>h</header>\n<footer>f</footer>\n'
            % (csp, link, block))


def _write_site(tmp, html, css=wp.VIEW_TRANSITION_CSS):
    root = os.path.join(tmp, 'site')
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, 'index.html'), 'w', encoding='utf-8') as fh:
        fh.write(html)
    if css is not None:
        with open(os.path.join(root, 'style.css'), 'w', encoding='utf-8') as fh:
            fh.write('body{color:#000}\n' + css + '\n')
    return root, [os.path.join(root, 'index.html')]


def run() -> int:
    stats = {"pass": 0, "fail": 0}

    def ck(cond, label):
        stats["pass" if cond else "fail"] += 1
        status = "pass" if cond else "FAIL"
        (sys.stdout if cond else sys.stderr).write(
            "check_webplatform_test: %s %s\n" % (status, label))

    # --- canonical bytes + hash invariant -------------------------------------------------- #
    want_hash = 'sha256-' + base64.b64encode(
        hashlib.sha256(wp.SPECULATION_RULES_JSON.encode()).digest()).decode()
    ck(wp.SPEC_RULES_HASH == want_hash, "SPEC_RULES_HASH is sha256 of the canonical JSON")
    ck(wp.SPECULATION_RULES_SCRIPT ==
       '<script type="speculationrules">%s</script>' % wp.SPECULATION_RULES_JSON,
       "canonical inline element wraps the canonical JSON")

    # --- speculation_block_bodies ---------------------------------------------------------- #
    ck(wp.speculation_block_bodies(wp.SPECULATION_RULES_SCRIPT) == [wp.SPECULATION_RULES_JSON],
       "finds the inline block body")
    ck(wp.speculation_block_bodies('<p>no block here</p>') == [],
       "no block -> empty (canary)")
    ck(wp.speculation_block_bodies(
        '<script type="speculationrules" src="/rules.json"></script>') == [],
       "external (src=) ruleset is not an inline body")
    ck(wp.speculation_block_bodies(
        '<script type="speculationrules" data-src="x">%s</script>' % wp.SPECULATION_RULES_JSON)
       == [wp.SPECULATION_RULES_JSON],
       "data-src does NOT mark an inline block external (canary)")
    ck(len(wp.speculation_block_bodies(
        wp.SPECULATION_RULES_SCRIPT + wp.SPECULATION_RULES_SCRIPT)) == 2,
       "two blocks both found")
    ck(wp.speculation_block_bodies('<!-- ' + wp.SPECULATION_RULES_SCRIPT + ' -->') == [],
       "commented-out block is not an active ruleset -> not returned (canary)")

    # --- speculation_json_ok --------------------------------------------------------------- #
    ck(wp.speculation_json_ok(wp.SPECULATION_RULES_JSON)[0] is True, "canonical JSON accepted")
    ck(wp.speculation_json_ok('  %s  ' % wp.SPECULATION_RULES_JSON)[0] is True,
       "surrounding whitespace tolerated for shape")
    ck(wp.speculation_json_ok('')[0] is False, "empty body rejected (canary)")
    ck(wp.speculation_json_ok('{not json')[0] is False, "invalid JSON rejected (canary)")
    ck(wp.speculation_json_ok(
        '{"prefetch":[{"where":{"and":[{"href_matches":"/*"},'
        '{"not":{"selector_matches":"[data-no-instant]"}}]},"eagerness":"eager"}]}')[0] is False,
       "wrong eagerness rejected (canary)")
    ck(wp.speculation_json_ok(
        '{"prefetch":[{"where":{"and":[{"href_matches":"/*"}]},'
        '"eagerness":"moderate"}]}')[0] is False,
       "missing [data-no-instant] clause rejected (canary)")
    ck(wp.speculation_json_ok(
        '{"prefetch":[{"where":{"and":[{"href_matches":"https://evil/*"},'
        '{"not":{"selector_matches":"[data-no-instant]"}}]},"eagerness":"moderate"}]}')[0] is False,
       "non-same-origin href_matches rejected (canary)")
    ck(wp.speculation_json_ok(
        '{"prefetch": [{"eagerness": "moderate", "where": {"and": [{"href_matches": "/*"}, '
        '{"not": {"selector_matches": "[data-no-instant]"}}]}}]}')[0] is False,
       "shape-equal but non-byte-identical rejected (hash would not match)")

    # --- view_transition_css_ok ------------------------------------------------------------ #
    ck(wp.view_transition_css_ok(wp.VIEW_TRANSITION_CSS) is True, "canonical VT CSS accepted")
    ck(wp.view_transition_css_ok('body{color:#000}\n' + wp.VIEW_TRANSITION_CSS) is True,
       "VT rule found amid other CSS")
    ck(wp.view_transition_css_ok('@view-transition { navigation: auto; }') is False,
       "top-level VT outside the motion guard rejected (canary)")
    ck(wp.view_transition_css_ok(
        '@media (prefers-reduced-motion: reduce) { @view-transition { navigation: auto; } }')
       is False, "VT inside a reduce block rejected (canary)")
    ck(wp.view_transition_css_ok(
        '/* @media (prefers-reduced-motion: no-preference) { @view-transition '
        '{ navigation: auto; } } */') is False, "commented-out VT rejected (canary)")
    ck(wp.view_transition_css_ok(
        '@media print and (prefers-reduced-motion: no-preference) '
        '{ @view-transition { navigation: auto; } }') is False,
       "VT scoped to a non-screen (print) media block rejected (canary)")
    ck(wp.view_transition_css_ok(
        '@media (prefers-reduced-motion: no-preference) or (prefers-reduced-motion: reduce) '
        '{ @view-transition { navigation: auto; } }') is False,
       "VT in a no-preference OR reduce disjunction rejected (also applies to reduce) (canary)")
    ck(wp.view_transition_css_ok('html{scroll-behavior:smooth}') is False,
       "no VT rule rejected (canary)")
    ck(wp.view_transition_css_ok(
        '@media (prefers-reduced-motion: no-preference) { html{scroll-behavior:smooth} }\n'
        + wp.VIEW_TRANSITION_CSS) is True,
       "VT rule in a LATER no-preference block still accepted (first-only false-fail canary)")
    _nbsp = chr(0xa0)  # NBSP via chr() -- keep this source file ASCII-only
    ck(wp.speculation_json_ok(_nbsp + wp.SPECULATION_RULES_JSON + _nbsp)[0] is False,
       "U+00A0-padded body rejected (not JSON whitespace)")
    ck(wp.view_transition_css_ok(
        '@media (prefers-reduced-motion: no-preference) { html{scroll-behavior:smooth} }\n'
        + wp.VIEW_TRANSITION_CSS) is True,
       "VT rule in a LATER no-preference block still accepted (first-only false-fail canary)")
    _nbsp = chr(0xa0)  # NBSP via chr() -- keep this source file ASCII-only
    ck(wp.speculation_json_ok(_nbsp + wp.SPECULATION_RULES_JSON + _nbsp)[0] is False,
       "U+00A0-padded body rejected (not JSON whitespace)")

    # --- CDP event classifiers ------------------------------------------------------------- #
    accepted_ev = [{"ruleSet": {"sourceText": wp.SPECULATION_RULES_JSON}}]
    ck(wp.ruleset_accepted(accepted_ev)[0] is True, "ruleSetUpdated no-error -> accepted")
    ck(wp.ruleset_accepted([{"ruleSet": {"sourceText": wp.SPECULATION_RULES_JSON,
                                         "errorType": "InvalidRulesSkipped"}}])[0] is False,
       "ruleSetUpdated with errorType rejected (CSP-block canary)")
    ck(wp.ruleset_accepted([])[0] is False, "no ruleSetUpdated rejected (CSP-block canary)")
    ck(wp.ruleset_accepted([{"ruleSet": {"sourceText": '{"other":1}'}}])[0] is False,
       "a non-canonical ruleset is not our acceptance")
    ck(wp.prefetch_fired([{"status": "Running"}])[0] is True, "prefetch Running -> fired")
    ck(wp.prefetch_fired([{"status": "Success"}])[0] is True, "prefetch Success -> fired")
    ck(wp.prefetch_fired([])[0] is False, "no prefetch events rejected (canary)")
    ck(wp.prefetch_fired([{"status": "NotEligible"}])[0] is False,
       "prefetch non-live status rejected (canary)")

    # --- end-to-end against a built fixture tree (the REAL site.py gate) -------------------- #
    with tempfile.TemporaryDirectory() as tmp:
        root, pages = _write_site(tmp, _page())
        f: list[str] = []
        site.check_speculation_rules(root, f, pages)
        site.check_view_transition(root, f, pages)
        ck(f == [], "good fixture: speculation + view-transition both clean (got %r)" % f)

        # Canary: strip the inline block.
        root, pages = _write_site(tmp + '/a', _page(block=''))
        f = []
        site.check_speculation_rules(root, f, pages)
        ck(any('no inline' in x for x in f), "missing speculationrules block -> FAIL (canary)")

        # Canary: block present but its hash NOT in the CSP (Chromium would block it).
        bad_csp = ("default-src 'none'; script-src 'self'; style-src 'self'; "
                   "base-uri 'none'; form-action 'none'")
        root, pages = _write_site(tmp + '/b', _page(csp=bad_csp))
        f = []
        site.check_speculation_rules(root, f, pages)
        ck(any('not pinned in CSP' in x for x in f),
           "speculationrules hash absent from CSP -> FAIL (canary)")

        # Canary: an EARLIER enforced head CSP (script-src 'none') blocks the ruleset even though
        # a LATER meta pins the hash -- the browser applies the intersection of ALL enforced metas,
        # so checking only the last meta is a false-GREEN.
        _two_meta = ('<!DOCTYPE html>\n<html lang="en">\n<meta charset="utf-8">\n'
                     '<meta http-equiv="Content-Security-Policy" '
                     'content="default-src \'none\'; script-src \'none\'">\n'
                     '<meta http-equiv="Content-Security-Policy" content="%s">\n'
                     '<title>t</title>\n%s\n<header>h</header>\n<footer>f</footer>\n'
                     % (_GOOD_CSP, wp.SPECULATION_RULES_SCRIPT))
        root, pages = _write_site(tmp + '/d', _two_meta)
        f = []
        site.check_speculation_rules(root, f, pages)
        ck(any('not pinned in CSP' in x for x in f),
           "earlier script-src 'none' meta blocks ruleset though last meta pins it (canary)")

        # Guard against a false-RED: two metas that BOTH pin the hash stay clean.
        _both_pin = ('<!DOCTYPE html>\n<html lang="en">\n<meta charset="utf-8">\n'
                     '<meta http-equiv="Content-Security-Policy" content="%s">\n'
                     '<meta http-equiv="Content-Security-Policy" content="%s">\n'
                     '<title>t</title>\n%s\n<header>h</header>\n<footer>f</footer>\n'
                     % (_GOOD_CSP, _GOOD_CSP, wp.SPECULATION_RULES_SCRIPT))
        root, pages = _write_site(tmp + '/e', _both_pin)
        f = []
        site.check_speculation_rules(root, f, pages)
        ck(f == [], "two metas both pinning the hash stay clean (got %r)" % f)

        # Canary: VT CSS stripped.
        root, pages = _write_site(tmp + '/c', _page(), css='body{color:#000}')
        f = []
        site.check_view_transition(root, f, pages)
        ck(any('View Transitions missing' in x for x in f),
           "missing @view-transition CSS -> FAIL (canary)")

        # Canary: results-plane page is exempt from the speculation-block requirement.
        res_dir = os.path.join(tmp, 'd', 'site', site.RESULTS_SUBDIR)
        os.makedirs(res_dir, exist_ok=True)
        with open(os.path.join(tmp, 'd', 'site', 'index.html'), 'w', encoding='utf-8') as fh:
            fh.write(_page())
        with open(os.path.join(res_dir, 'index.html'), 'w', encoding='utf-8') as fh:
            fh.write('<!DOCTYPE html>\n<html><meta charset="utf-8"><title>r</title>\n')
        rroot = os.path.join(tmp, 'd', 'site')
        f = []
        site.check_speculation_rules(
            rroot, f, [os.path.join(res_dir, 'index.html')])
        ck(f == [], "results-plane page exempt from the speculation-block requirement")

        # Canary: a percent-encoded + mixed-case stylesheet href must still resolve to the file
        # (the on-disk path is case-sensitive and %20-decoded, not lowercased).
        eroot = os.path.join(tmp, 'e', 'site')
        os.makedirs(eroot, exist_ok=True)
        with open(os.path.join(eroot, 'index.html'), 'w', encoding='utf-8') as fh:
            fh.write(_page(css_href='/My%20Style.css'))
        with open(os.path.join(eroot, 'My Style.css'), 'w', encoding='utf-8') as fh:
            fh.write(wp.VIEW_TRANSITION_CSS)
        f = []
        site.check_view_transition(eroot, f, [os.path.join(eroot, 'index.html')])
        ck(f == [], "percent-encoded + mixed-case stylesheet href resolves (got %r)" % f)

        # Canary: a browser trims leading/trailing whitespace (and inner tab/newline) from a URL
        # before resolving, so ` /style.css ` must still resolve to /style.css -- the raw href
        # would mis-resolve and false-fail the VT check.
        root, pages = _write_site(tmp + '/f', _page(css_href=' /style.css '))
        f = []
        site.check_view_transition(root, f, pages)
        ck(f == [], "whitespace-padded stylesheet href resolves (got %r)" % f)

        # The navigation probe follows a link the local server can answer: a sibling repo's path
        # only when the tree holds it, any other link always (a broken one must still fail).
        nroot = os.path.join(tmp, 'n', 'site')
        os.makedirs(nroot)
        base = 'http://127.0.0.1:1'
        absent = config.absent_project_paths(nroot)
        sibling = config.KNOWN_PROJECT_PATHS[0]
        ck(not wp.nav_testable(base + sibling + 'run/', absent), "absent sibling path not navigated")
        ck(not wp.nav_testable(base + sibling.rstrip('/'), absent),
           "absent sibling path without its slash not navigated")
        ck(wp.nav_testable(base + sibling.rstrip('/') + '-x/', absent),
           "a longer name is not the sibling path")
        ck(wp.nav_testable(base + '/missing/', absent), "an unknown link is still navigated")
        os.makedirs(os.path.join(nroot, sibling.strip('/')))
        ck(wp.nav_testable(base + sibling, config.absent_project_paths(nroot)),
           "a sibling path the tree holds is navigated")

        # The first link is not to be followed, and hovering it already starts a prefetch: the
        # broken second one must still be found.
        links = [base + sibling, base + '/broken/']
        handlers: dict = {}
        page = mock.AsyncMock()
        page.goto.side_effect = lambda url, **_: mock.Mock(status=404 if url == links[1] else 200)
        page.evaluate.return_value = len(links)
        page.eval_on_selector.side_effect = lambda sel, _js: links[int(sel.split('"')[1])]
        page.eval_on_selector_all.return_value = links
        page.hover.side_effect = lambda *_, **__: handlers['Preload.prefetchStatusUpdated'](
            {'status': 'Running'})
        cdp = mock.AsyncMock()
        cdp.on = handlers.__setitem__
        browser = mock.AsyncMock()
        browser.new_context.return_value.new_page.return_value = page
        browser.new_context.return_value.new_cdp_session.return_value = cdp
        with mock.patch.dict(sys.modules, {'playwright': mock.Mock(), 'playwright.async_api': mock.Mock()}):
            probed = asyncio.run(wp._probe_page(browser, base, '/', (sibling,)))
        ck(not probed.get('nav_ok', True), "a broken link after a skipped sibling link is found")

        # The browser venv ships neither defusedxml nor yaml: the lane must load without them.
        probe = """
import sys
sys.path.insert(0, sys.argv[1])
sys.modules['defusedxml'] = sys.modules['yaml'] = None
import dist_ai.webcheck.webplatform
sys.exit('dist_ai.webcheck.site' in sys.modules)
"""
        lane = subprocess.run(
            [sys.executable, '-Bsc',
             probe,
             os.path.dirname(os.path.dirname(os.path.dirname(wp.__file__)))],
            check=False, capture_output=True, text=True)
        ck(lane.returncode == 0, "the browser lane loads without site.py's dependencies (%s)"
           % lane.stderr[-200:])

    sys.stdout.write("check_webplatform_test: %d pass, %d fail, 0 skip\n"
                     % (stats["pass"], stats["fail"]))
    return 1 if stats["fail"] else 0


if __name__ == "__main__":
    sys.exit(run())
