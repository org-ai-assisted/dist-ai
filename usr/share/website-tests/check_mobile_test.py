#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test for check_mobile.py's page discovery and gate wiring -- the
parts that do NOT need a browser (Playwright is imported inside main()).

Canary cases:
 - an image-render template (.html with a same-basename image sibling) is NOT
   treated as a page, for a .webp sibling as well as .png (the bug: logo-wide.html
   with a .webp sibling was page-checked and falsely reported horizontal overflow);
 - a real .html with no image sibling IS a page;
 - index.html collapses to its directory URL;
 - the rendered-layout gates (header budget, overflow, contrast walk) are wired
   into main() -- a check defined but never evaluated enforces nothing.

Pure standard library, no network, no browser. Run directly: ./check_mobile_test.py
"""

import contextlib
import inspect
import io
import os
import sys
import tempfile
import types
from unittest import mock


def _load():
    # the browser lane lives in the importable core; import it (its real home).
    # Prepend this tree's dist-packages (checkout case); no-op when installed.
    # (safe: the playwright import is inside the core module's main(), not at import)
    _dp = os.path.normpath(os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        '..', '..', 'lib', 'python3', 'dist-packages'))
    if os.path.isdir(_dp) and _dp not in sys.path:
        sys.path.insert(0, _dp)
    from dist_ai.webcheck import mobile
    return mobile


def _write(root, rel, data='x'):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path) or root, exist_ok=True)
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(data)


def _contrast_report(cm, item):
    """stderr of the real main() on a one-page site whose contrast probe returns ITEM. Only the
    browser is a stub; every other probe reports a clean page."""
    clean = {
        cm._OPEN_HAS_JS: False,
        cm._ELEMENT_OVERFLOW_JS: [],
        cm._BROKEN_IMG_JS: [],
        cm._HEADER_JS: None,
        cm._CONTRAST_JS: [item],
        cm._ANCHOR_OCCLUSION_JS: [],
        cm._STYLESHEETS_READY_JS: True,
        cm._NOJS_JS: {'h1': True, 'textlen': cm._NOJS_MIN_TEXT, 'overflow': 0},
        cm._HEADER_OVERLAP_JS: [],
        'document.documentElement.scrollWidth': 0,
        'window.innerWidth': 0,
    }
    page = mock.Mock()
    page.goto.return_value.status = 200
    page.evaluate.side_effect = lambda script, *_args: clean[script]
    browser = mock.Mock()
    browser.new_page.return_value = page
    playwright = mock.Mock()
    playwright.chromium.launch.return_value = browser
    sync_api = types.ModuleType('playwright.sync_api')
    setattr(sync_api, 'sync_playwright', lambda: contextlib.nullcontext(playwright))
    err = io.StringIO()
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html')
        with mock.patch.dict(sys.modules, {'playwright': types.ModuleType('playwright'),
                                           'playwright.sync_api': sync_api}), \
                mock.patch.dict(os.environ, {'WEBCHECK_BROWSERS': 'chromium'}), \
                mock.patch.object(sys, 'argv', ['mobile', root]), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            cm.main()
    return err.getvalue()


def run():
    cm = _load()
    results = []

    def check(name, cond, detail=''):
        results.append((name, bool(cond), detail))

    # 1. image-render templates skipped for BOTH .png and .webp siblings; a real
    #    page is kept. logo-wide.html + logo-wide.webp must NOT appear.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html')
        _write(root, 'og.html'); _write(root, 'og.png')                 # png template
        _write(root, 'logo-wide.html'); _write(root, 'logo-wide.webp')  # webp template
        _write(root, 'paste/index.html')                                # real page
        urls = cm._page_urls(root)
        check('png render template skipped', '/og.html' not in urls, repr(urls))
        check('webp render template skipped', '/logo-wide.html' not in urls, repr(urls))
        check('real subpage kept', '/paste/' in urls, repr(urls))
        check('index collapses to dir', '/' in urls, repr(urls))

    # 1b. The bulk auto-generated test-results archive is sampled: the archive index + exactly
    #     _ARCHIVE_SAMPLE run pages are kept; non-archive pages (and the index) are always kept.
    _bulk = (['/', '/about/', '/automated-test-results/']
             + ['/automated-test-results/run-%02d/' % i for i in range(10)])
    _s = cm._sample_bulk_archive(_bulk)
    _runs = [u for u in _s if u.startswith('/automated-test-results/run-')]
    check('bulk archive capped to _ARCHIVE_SAMPLE run pages',
          len(_runs) == cm._ARCHIVE_SAMPLE, repr(_s))
    check('archive index + every non-archive page kept',
          {'/', '/about/', '/automated-test-results/'} <= set(_s), repr(_s))
    check('a deeper archive page is NOT a run page (kept, not sampled)',
          cm._sample_bulk_archive(['/automated-test-results/run-1/sub/'])
          == ['/automated-test-results/run-1/sub/'], 'deep kept')

    # 2. Constants sane: the phone width is in the overflow set; header budget is
    #    a compact bar; the contrast + header JS are non-empty and self-consistent.
    check('VIEWPORT in OVERFLOW_WIDTHS', cm.VIEWPORT in cm.OVERFLOW_WIDTHS,
          repr(cm.OVERFLOW_WIDTHS))
    check('header budget is a compact bar', 40 <= cm.HEADER_MAX_PX <= 140,
          repr(cm.HEADER_MAX_PX))
    check('contrast JS exempts code mockups',
          "closest('pre, .term, .copybox')" in cm._CONTRAST_JS)
    check('contrast JS uses WCAG thresholds',
          '4.5' in cm._CONTRAST_JS and '3.0' in cm._CONTRAST_JS)
    # New-audit JS content sanity (a defused JS string enforces nothing).
    # Element-overflow (ported, validated): must keep the FP-avoidance invariants
    # -- only overflow-x:visible spills, by-design scroll surfaces are exempt, and
    # an out-of-flow descendant does not count.
    check('element-overflow JS flags only overflow-x:visible',
          "cs.overflowX !== 'visible'" in cm._ELEMENT_OVERFLOW_JS)
    check('element-overflow JS exempts by-design scroll surfaces',
          'EXEMPT_ANCESTOR' in cm._ELEMENT_OVERFLOW_JS
          and 'pre' in cm._ELEMENT_OVERFLOW_EXEMPT and 'table' in cm._ELEMENT_OVERFLOW_EXEMPT)
    # Widened (0-FP preserving): flag an in-flow descendant past the edge OR a
    # text-only overflow with no descendant past; skip ONLY out-of-flow-only.
    check('element-overflow JS skips out-of-flow-only, catches text-only',
          "ccs.position !== 'absolute'" in cm._ELEMENT_OVERFLOW_JS
          and 'inFlowPast' in cm._ELEMENT_OVERFLOW_JS
          and 'anyDescendantPast' in cm._ELEMENT_OVERFLOW_JS
          and '!inFlowPast && anyDescendantPast' in cm._ELEMENT_OVERFLOW_JS)
    # Canonical shared shape: STRUCTURED objects (the mw-static tool imports these
    # and formats its own line); string formatting lives in the consumer's reporter.
    check('element-overflow JS returns structured {sel,over,sw,cw,text}',
          'sel:' in cm._ELEMENT_OVERFLOW_JS and 'sw:' in cm._ELEMENT_OVERFLOW_JS
          and 'cw:' in cm._ELEMENT_OVERFLOW_JS and 'text:' in cm._ELEMENT_OVERFLOW_JS)
    check('element-overflow scope targets family content boxes',
          '.issue' in cm._ELEMENT_OVERFLOW_SCOPE)
    check('broken-image JS uses complete && naturalWidth===0',
          'img.complete' in cm._BROKEN_IMG_JS and 'naturalWidth === 0' in cm._BROKEN_IMG_JS)
    check('broken-image JS returns structured {src,alt}',
          'src:' in cm._BROKEN_IMG_JS and 'alt:' in cm._BROKEN_IMG_JS)
    # The lazy-position skip was a false-pass (complete is already false for an
    # unloaded lazy image; the skip only hid broken lazy images past ~1.5vh). It
    # must NOT come back -- these sites' galleries are lazy. (dev1238 / 61d6c25)
    check('broken-image JS has no lazy-position false-pass skip',
          "loading === 'lazy'" not in cm._BROKEN_IMG_JS
          and 'innerHeight * 2' not in cm._BROKEN_IMG_JS)
    # The broken condition is GATED on a non-empty currentSrc. WebKit reports
    # complete===true for a loading=lazy image still below the fold (never
    # fetched), so complete && naturalWidth===0 alone false-flags every below-fold
    # lazy image on WebKit (Blink/Gecko report !complete, so they do not). An
    # unfetched image has currentSrc=='' on every engine; a real 404/decode break
    # sets currentSrc. The guard must NOT be dropped. Behavioral cross-engine proof:
    # check_broken_img_js_test.py (webkit lane).
    check('broken-image JS gates on a non-empty currentSrc',
          'img.currentSrc' in cm._BROKEN_IMG_JS
          and "cs !== ''" in cm._BROKEN_IMG_JS)
    # The high-FP generic body-overlap heuristic must NOT come back (inline wrap FP).
    check('no generic body-overlap heuristic', not hasattr(cm, '_OVERLAP_JS'))
    # The mount server must swallow a client-aborted connection (a no-JS page that
    # stops at domcontentloaded aborts in-flight image loads -> BrokenPipeError),
    # so a harmless disconnect never dumps a traceback that reads as a failure.
    srv = object.__new__(cm._MountingTCPServer)
    try:
        raise BrokenPipeError('client went away')
    except BrokenPipeError:
        _raised = False
        try:
            cm._MountingTCPServer.handle_error(srv, None, ('127.0.0.1', 0))
        except Exception:                      # noqa: BLE001 -- must NOT re-raise
            _raised = True
        check('mount server swallows a client-aborted connection', not _raised)
    # broken-image must EXEMPT svg (naturalWidth===0 is unreliable for a
    # dimensionless SVG on Gecko/WebKit -> cross-engine false positive).
    check('broken-image JS exempts svg', '.svg' in cm._BROKEN_IMG_JS)
    # contrast fallback canvas is scheme-aware (white in light, dark in dark) --
    # assuming white under color-scheme:dark mis-scored transparent-bg text.
    check('contrast JS takes a scheme default canvas', '(dflt)' in cm._CONTRAST_JS
          and 'return dflt' in cm._CONTRAST_JS)
    check('dark canvas default is dark', cm._CANVAS_DARK['r'] < 64
          and cm._CANVAS_LIGHT['r'] == 255, repr(cm._CANVAS_DARK))
    check('both color schemes named', set(cm.COLOR_SCHEMES) == {'light', 'dark'},
          repr(cm.COLOR_SCHEMES))

    # 3. The rendered-layout gates must be WIRED into main() (defined-but-unused
    #    silently enforces nothing).
    main_body = inspect.getsource(cm.main)
    check('overflow widths iterated in main', 'for width in OVERFLOW_WIDTHS' in main_body)
    check('header gate wired', '_HEADER_JS' in main_body and 'HEADER_MAX_PX' in main_body)
    check('contrast gate wired', '_CONTRAST_JS' in main_body)
    check('header-overlap sweep wired',
          'for width in HEADER_SWEEP_WIDTHS' in main_body
          and '_HEADER_OVERLAP_JS' in main_body)
    # Added audits must be wired too.
    check('element-overflow gate wired', '_ELEMENT_OVERFLOW_JS' in main_body)
    check('broken-image gate wired', '_BROKEN_IMG_JS' in main_body)
    check('dark-scheme contrast wired',
          "color_scheme='dark'" in main_body and '(dark)' in main_body
          and '_CANVAS_DARK' in main_body)
    check('no-JS lane wired',
          'java_script_enabled=False' in main_body and '_NOJS_JS' in main_body)
    check('anchor-occlusion gate wired', '_ANCHOR_OCCLUSION_JS' in main_body)
    # Empirical, not a static CSS model: navigate the fragment, then measure where
    # the target lands vs the header bottom (the browser handles scroll-padding/
    # margin/clamping). Must skip invisible sticky/fixed elements as the header.
    check('anchor-occlusion JS measures real fragment navigation',
          'location.hash' in cm._ANCHOR_OCCLUSION_JS
          and 'getBoundingClientRect' in cm._ANCHOR_OCCLUSION_JS
          and "'sticky'" in cm._ANCHOR_OCCLUSION_JS and "'fixed'" in cm._ANCHOR_OCCLUSION_JS
          and 'visibility' in cm._ANCHOR_OCCLUSION_JS)
    check('no-JS probes content + layout (ancestor-visibility aware)',
          'h1' in cm._NOJS_JS and 'textlen' in cm._NOJS_JS
          and 'overflow' in cm._NOJS_JS and 'checkVisibility' in cm._NOJS_JS)
    # Open-state overflow: a reveal panel is display:none when closed, so the
    # closed-state scrollWidth cannot see it; a panel that overflows only while
    # OPEN (the A/B3 narrow-screen cascade bug) slips past. Opt-in per trigger via
    # data-webcheck-open. ALL of this is ABSENT on the pre-fix code -- canary.
    check('open-state discovery keys on data-webcheck-open',
          'data-webcheck-open' in cm._OPEN_SPECS_JS
          and 'data-webcheck-open' in cm._OPEN_HAS_JS)
    check('open-state spec carries the open mode', 'mode:' in cm._OPEN_SPECS_JS)
    # _open_one opens via REAL user actions -- a CSS :hover reveal is NOT settable
    # from in-page JS, so hover/focus/click/popover must drive real Playwright calls.
    _open_src = inspect.getsource(cm._open_one)
    check('_open_one opens hover/focus/click/popover via real actions',
          'showPopover' in _open_src and '.hover()' in _open_src
          and '.focus()' in _open_src and '.click()' in _open_src)
    _osf_src = inspect.getsource(cm._open_state_failures)
    check('open-state re-navigates per trigger (no leak between reveals)',
          _osf_src.count('goto(') >= 2 and 'scrollWidth' in _osf_src)
    check('open-state reports a mis-annotated trigger loudly (no silent swallow)',
          'open failed' in _osf_src)
    check('open-state gate wired into main', '_OPEN_HAS_JS' in main_body
          and '_open_state_failures' in main_body and 'open-state overflow' in main_body)
    check('open-state runs at EVERY width (before the VIEWPORT-only continue)',
          main_body.index('_open_state_failures') < main_body.index('if width != VIEWPORT:'))
    # Flake/false-green fix: a fixed wait after the trigger races a panel revealed by a
    # transition-delayed handler -- it widens AFTER the wait, so a closed (non-overflowing)
    # measurement passes. The lane must POLL until scrollWidth moves off the closed width and
    # settles. Canary: fails on the pre-fix code, which had only a fixed wait_for_timeout(80).
    check('open-state polls for the reveal to land before measuring (no fixed wait)',
          '_wait_open_settled' in _osf_src and 'wait_for_timeout(80)' not in _osf_src)
    # The baseline is captured BEFORE _open_one so a synchronous reveal's width change is a
    # detectable delta (not already baked into the reading) -- caught fast, not after the full
    # bound. Canary: fails on the read-after-trigger cut.
    check('open-state captures the closed width BEFORE opening the panel',
          '_SCROLLWIDTH_JS' in _osf_src
          and _osf_src.index('base_sw = ') < _osf_src.index('_open_one('))
    _wos_src = inspect.getsource(cm._wait_open_settled)
    # Landed keys ONLY on the scrollWidth delta from the pre-trigger baseline -- NOT on any
    # reveal-STARTED signal (:target / :popover-open / a scrollHeight reflow), each of which
    # becomes true before a transition-delayed panel has widened and would settle the loop early
    # on the closed width (false green). Canary: fails on the count-based, scrollHeight-gated,
    # and :target/popover-gated cuts.
    check('open-settle keys on the scrollWidth delta from a pre-trigger baseline, bounded',
          'OPEN_SETTLE_POLLS' in _wos_src and 'base_sw' in _wos_src
          and 'sw != base_sw' in _wos_src and 'prev_sw' in _wos_src)
    # The loop body evaluates ONLY the scrollWidth probe, and the old multi-signal probe that
    # carried :target / popover-open / scrollHeight is gone -- so no reveal-started signal can
    # re-enter the landed decision. (Checks the attribute, not the docstring prose, which names
    # the excluded signals to explain the choice.)
    check('open-settle reads only scrollWidth; the multi-signal probe is removed',
          _wos_src.count('op.evaluate(') == 1
          and 'evaluate(_SCROLLWIDTH_JS)' in _wos_src
          and not hasattr(cm, '_OPEN_PROBE_JS'))
    # The fragile nav assertion was dropped (navless standalone views + links in a
    # sibling list outside header/nav both false-fail); it must not come back.
    check('no-JS has no fragile nav assertion',
          'navlinks' not in cm._NOJS_JS and 'hasnav' not in cm._NOJS_JS)
    check('no-JS min-text threshold is a sane positive', cm._NOJS_MIN_TEXT >= 50,
          repr(cm._NOJS_MIN_TEXT))
    # no-JS goto waits domcontentloaded, not load -- an image-heavy gallery exceeds
    # the load timeout with JS off.
    check('no-JS goto waits domcontentloaded',
          "wait_until='domcontentloaded'" in main_body)
    # Flake fix: domcontentloaded fires before external CSS applies, so a fixed sleep
    # raced CSS application under host load and false-flagged "no-JS overflow" on random
    # pages (an unstyled layout is wider). The no-JS lane must poll link.sheet until the
    # stylesheet APPLIES before measuring overflow. Canary: fails on the pre-fix code,
    # which had only a fixed wait_for_timeout here.
    check('no-JS lane waits for stylesheets to apply before measuring overflow',
          '_STYLESHEETS_READY_JS' in main_body and 'CSS_APPLY_POLLS' in main_body)
    check('stylesheets-ready probe keys on link.sheet (the CSS-applied signal)',
          'l.sheet' in getattr(cm, '_STYLESHEETS_READY_JS', '')
          and 'stylesheet' in getattr(cm, '_STYLESHEETS_READY_JS', ''))
    # Silent-skip regression (0 pages + a launch failure): the failure return must
    # come BEFORE the checked==0 _skip, so a recorded failure surfaces as exit 1.
    check('failure return precedes the no-pages skip',
          main_body.index('if failures:') < main_body.index("_skip('no pages served"))
    check('multi-engine loop wired',
          '_browsers_from_env' in main_body and 'for engine_name, browser in engines' in main_body)
    # Silent-skip regression: `primary` must be the first LAUNCHED engine, not
    # browsers[0]. If chromium (browsers[0]) fails to launch but another engine
    # runs, keying `primary`/`checked` off browsers[0] leaves checked==0 -> _skip(77),
    # swallowing the launch failure as a SKIP. Must derive primary from `engines`.
    check('primary is the first LAUNCHED engine (not browsers[0])',
          'primary = engines[0][0]' in main_body and 'primary = browsers[0]' not in main_body)

    # 3b. Engine selection: default is chromium (primary), env overrides, dedup,
    #     and a launch-failure classification exists (loud when another engine ran).
    _save = os.environ.pop('WEBCHECK_BROWSERS', None)
    try:
        check('default engine is chromium-only', cm._browsers_from_env() == ['chromium'])
        os.environ['WEBCHECK_BROWSERS'] = 'chromium, chromium, firefox'
        check('engine list dedups preserving order',
              cm._browsers_from_env() == ['chromium', 'firefox'],
              repr(cm._browsers_from_env()))
    finally:
        if _save is None:
            os.environ.pop('WEBCHECK_BROWSERS', None)
        else:
            os.environ['WEBCHECK_BROWSERS'] = _save
    check('primary engine drives color audits only',
          'is_primary' in main_body
          and main_body.index("color_scheme='dark'") > main_body.index('is_primary'))
    check('requested-but-missing engine is a loud failure (not silent skip)',
          "unavailable" in main_body and 'failures += 1' in main_body
          and 'name == browsers[-1]' in main_body)

    # 4. Header-overlap detection is configured: a range of sweep widths (not a
    #    single one) and the icon<->label logic present in the JS.
    check('header sweep covers >=4 widths', len(cm.HEADER_SWEEP_WIDTHS) >= 4,
          repr(cm.HEADER_SWEEP_WIDTHS))
    check('overlap JS checks icon<->label gap',
          'overlaps its icon' in cm._HEADER_OVERLAP_JS
          and 'header items overlap' in cm._HEADER_OVERLAP_JS)

    # _MountHandler containment: an in-tree symlink whose target escapes the served root must be
    # REFUSED (not served to the network-capable browser) -- a real exfil surface (ai-review grok).
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
        _write(root, 'ok.html')
        secret = os.path.join(outside, 'secret.txt')
        with open(secret, 'w', encoding='utf-8') as fh:
            fh.write('TOP SECRET')
        os.symlink(secret, os.path.join(root, 'leak.txt'))

        class _Srv:
            mounts: dict = {}
        handler = object.__new__(cm._MountHandler)   # bypass __init__ (needs a live socket)
        handler.directory = root
        handler.server = _Srv()
        ok_path = handler.translate_path('/ok.html')
        leaked = handler.translate_path('/leak.txt')
        check('_MountHandler serves a normal in-root file',
              os.path.realpath(ok_path) == os.path.realpath(os.path.join(root, 'ok.html')),
              repr(ok_path))
        check('_MountHandler REFUSES an out-of-root symlink (no exfil to the browser)',
              '__forbidden__' in leaked and 'secret' not in os.path.basename(leaked), repr(leaked))
        # A symlinked directory-INDEX whose target escapes the root must ALSO be refused -- for a
        # trailing-slash request AND a bare-dir request. The dir-index returns realpath + re-check
        # the index.html, not just the directory (else an in-tree wiki/Evil/index.html -> /outside
        # exfils to the network-capable browser). Regression for the #798 dir-index security gap.
        os.makedirs(os.path.join(root, 'Evil'))
        os.symlink(secret, os.path.join(root, 'Evil', 'index.html'))
        ev_slash = handler.translate_path('/Evil/')
        ev_bare = handler.translate_path('/Evil')
        check('_MountHandler REFUSES an escaping symlinked index.html (trailing slash)',
              '__forbidden__' in ev_slash and 'secret' not in os.path.basename(ev_slash), repr(ev_slash))
        check('_MountHandler REFUSES an escaping symlinked index.html (bare dir)',
              '__forbidden__' in ev_bare and 'secret' not in os.path.basename(ev_bare), repr(ev_bare))
        # VARIANT: a symlinked index.html whose target is a DIRECTORY (not a file) -- isfile() is
        # False, so it must NOT be mistaken for "absent" and served raw (SimpleHTTP would
        # directory-LIST the escaping target). Refuse it for both request forms.
        os.makedirs(os.path.join(root, 'EvilDir'))
        os.symlink(outside, os.path.join(root, 'EvilDir', 'index.html'))   # -> the outside DIR
        ed_slash = handler.translate_path('/EvilDir/')
        ed_bare = handler.translate_path('/EvilDir')
        check('_MountHandler REFUSES a symlinked index.html -> escaping DIRECTORY (trailing slash)',
              '__forbidden__' in ed_slash, repr(ed_slash))
        check('_MountHandler REFUSES a symlinked index.html -> escaping DIRECTORY (bare dir)',
              '__forbidden__' in ed_bare, repr(ed_bare))

    # Extensionless -> .html fallback (production nginx `try_files $uri $uri.html`): a flat clean
    # URL /wiki/ISO serves wiki/ISO.html, so the curated wiki axe sample (extensionless paths)
    # resolves locally instead of 404ing. Maps ONLY to an existing .html; a missing page stays 404.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'wiki/ISO.html', '<h1>iso</h1>')

        class _Srv2:
            mounts: dict = {}
        h = object.__new__(cm._MountHandler)
        h.directory = root
        h.server = _Srv2()
        iso = h.translate_path('/wiki/ISO')
        check('_MountHandler extensionless /wiki/ISO -> wiki/ISO.html',
              os.path.realpath(iso) == os.path.realpath(os.path.join(root, 'wiki/ISO.html')),
              repr(iso))
        direct = h.translate_path('/wiki/ISO.html')
        check('_MountHandler still serves a direct .html request',
              os.path.realpath(direct) == os.path.realpath(os.path.join(root, 'wiki/ISO.html')),
              repr(direct))
        missing = h.translate_path('/wiki/Nope')
        check('_MountHandler extensionless miss stays a 404 (no .html for a missing page)',
              not os.path.exists(missing), repr(missing))
        # Regression: a page that ALSO has child subpages has BOTH wiki/<Page>.html AND a
        # wiki/<Page>/ directory (the children, no index.html). Production nginx
        # `try_files $uri $uri.html $uri/` serves the FLAT .html; the old dir-first handler
        # returned wiki/<Page>/index.html (absent) -> 404, breaking the curated axe gate on
        # KVM/Qubes/VirtualBox/Dev. The .html must win over the same-named subpage dir, while a
        # genuine directory-index (no .html sibling) still resolves.
        _write(root, 'wiki/KVM.html', '<h1>kvm</h1>')
        _write(root, 'wiki/KVM/Child.html', '<h1>child</h1>')
        _write(root, 'wiki/Dir/index.html', '<h1>dir</h1>')
        collide = h.translate_path('/wiki/KVM')
        check('_MountHandler flat .html wins over a same-named subpage dir (try_files order)',
              os.path.realpath(collide) == os.path.realpath(os.path.join(root, 'wiki/KVM.html')),
              repr(collide))
        child = h.translate_path('/wiki/KVM/Child')
        check('_MountHandler subpage under a collision dir still resolves',
              os.path.realpath(child) == os.path.realpath(os.path.join(root, 'wiki/KVM/Child.html')),
              repr(child))
        diridx = h.translate_path('/wiki/Dir')
        check('_MountHandler directory-index served when there is no .html sibling',
              os.path.realpath(diridx) == os.path.realpath(os.path.join(root, 'wiki/Dir/index.html')),
              repr(diridx))
        # An EXPLICIT trailing slash honors the directory index when BOTH forms coexist (a future
        # dir-index layout); the slash-less form still serves the flat .html. Matches nginx, which
        # serves the dir index for a trailing-slash request.
        _write(root, 'wiki/Both.html', '<h1>flat</h1>')
        _write(root, 'wiki/Both/index.html', '<h1>idx</h1>')
        slashless = h.translate_path('/wiki/Both')
        trailing = h.translate_path('/wiki/Both/')
        check('_MountHandler slash-less serves the flat .html when both forms exist',
              os.path.realpath(slashless) == os.path.realpath(os.path.join(root, 'wiki/Both.html')),
              repr(slashless))
        check('_MountHandler trailing slash serves the directory index when both forms exist',
              os.path.realpath(trailing) == os.path.realpath(os.path.join(root, 'wiki/Both/index.html')),
              repr(trailing))

    # The contrast numbers are evaluated in the page, so both schemes' lines escape them.
    report = _contrast_report(cm, {'cr': '1\x1b]52;c;x\x07', 'need': '4\u202e', 'tag': 'P',
                                   'cls': 'c', 'text': 't'})
    for scheme in cm.COLOR_SCHEMES:
        check('%s contrast line shows page values escaped' % scheme,
              r"contrast 1\x1b]52;c;x\x07:1 (need 4\u202e:1) <p class='c'> 't' (%s)" % scheme
              in report, repr(report))
    check('no contrast line carries a raw control or bidi character',
          not any(ch in report for ch in '\x1b\x07\u202e'), repr(report))

    passed = sum(1 for _n, ok, _d in results if ok)
    failed = len(results) - passed
    for name, ok, detail in results:
        line = 'check_mobile_test: %s %s' % ('pass' if ok else 'FAIL', name)
        if not ok and detail:
            line += ' -- got %s' % detail
        (sys.stdout if ok else sys.stderr).write(line + '\n')
    sys.stdout.write('check_mobile_test: %d pass, %d fail, 0 skip\n' % (passed, failed))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(run())
