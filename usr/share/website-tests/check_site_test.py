#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression test for check_site.py's image checks: the orphaned-image guard
(check_assets), the content-image format gate (check_image_format), and the
render-source recognition (html_files) they lean on.

Fails on the pre-guard check_site.py: check_assets does not exist there, so the
import below raises AttributeError -- the guard cannot silently regress away.

Canary cases (would pass a naive HTML-only implementation only by accident):
 - a logo referenced ONLY from README.md must NOT be flagged (the real
   false-positive found in output-lies.github.io);
 - a background referenced ONLY from a CSS url() must NOT be flagged;
 - an image named by nothing MUST be flagged;
 - a logo.png masked by a substring of osi-logo.png MUST still be flagged
   (whole-token match, not raw substring);
 - a content .png reference MUST be flagged, the same as .webp must NOT.

Pure standard library, no network. Run directly: ./check_site_test.py
"""

import inspect
import os
import sys
import tempfile

_SUBJECT_ANNOUNCED = False


def _load_check_site():
    # the static checks live in the importable core; import it (its real home) so a
    # test that monkeypatches a module global patches the dict the functions read.
    # Prepend this tree's dist-packages (checkout case); no-op when installed.
    _dp = os.path.normpath(os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        '..', '..', 'lib', 'python3', 'dist-packages'))
    if os.path.isdir(_dp) and _dp not in sys.path:
        sys.path.insert(0, _dp)
    from dist_ai.webcheck import site
    # Announce the SUBJECT once: the import silently falls back to the INSTALLED
    # dist_ai when this tree's dist-packages is absent (e.g. a partial checkout or a
    # subdir-only sandbox sync), so a test run can otherwise exercise stale installed
    # code while reading as a result for the checkout -- a fabricated signal. Print
    # which site.py is under test so that confusion cannot pass silently.
    global _SUBJECT_ANNOUNCED
    if not _SUBJECT_ANNOUNCED:
        print('INFO: check_site under test: %s' % os.path.realpath(site.__file__),
              file=sys.stderr)
        _SUBJECT_ANNOUNCED = True
    return site


def _write(root, rel, data):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(data)


def _png(root, rel):
    # A minimal real PNG (1x1) so the file is a genuine image, not a text stub.
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as handle:
        handle.write(
            b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00'
            b'\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc'
            b'\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82')


def _assets_failures(check_site, root):
    failures: list[str] = []
    check_site.check_assets(root, failures)
    return failures


def run():
    check_site = _load_check_site()
    results = []   # (name, ok, detail)

    def check(name, condition, detail=''):
        results.append((name, bool(condition), detail))

    # 1. An image named by an HTML page is clean; an image named by nothing is flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<img src="shots/used.png">')
        _png(root, 'shots/used.png')
        _png(root, 'shots/dead.png')
        fails = _assets_failures(check_site, root)
        flagged = ' '.join(fails)
        check('orphan flagged', 'shots/dead.png' in flagged, flagged)
        check('referenced not flagged', 'shots/used.png' not in flagged, flagged)
        check('exactly one failure', len(fails) == 1, repr(fails))

    # 2. Canary: a logo referenced ONLY from README.md must NOT be flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>no image here</p>')
        _write(root, 'README.md', '`logo.png` is the organization logo.\n')
        _png(root, 'logo.png')
        fails = _assets_failures(check_site, root)
        check('README-only logo cleared', fails == [], repr(fails))

    # 3. Canary: a background referenced ONLY from a CSS url() must NOT be flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css', 'body{background:url(bg.png)}')
        _png(root, 'bg.png')
        fails = _assets_failures(check_site, root)
        check('CSS-url background cleared', fails == [], repr(fails))

    # 4. Canary: an icon named only in a web manifest must NOT be flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<link rel="manifest" href="site.webmanifest">')
        _write(root, 'site.webmanifest', '{"icons":[{"src":"icon-192.png"}]}')
        _png(root, 'icon-192.png')
        fails = _assets_failures(check_site, root)
        check('manifest icon cleared', fails == [], repr(fails))

    # 5. Canary: a logo referenced only from .github/README.md must NOT be flagged.
    # A '/.git' substring skip drops '.github' too, so the reference goes unread
    # and the logo is falsely orphaned; only exact-name pruning reads it.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>no image here</p>')
        _write(root, '.github/README.md', '`org-logo.png` is the org logo.\n')
        _png(root, 'org-logo.png')
        fails = _assets_failures(check_site, root)
        check('.github reference cleared', fails == [], repr(fails))

    # 6. The git metadata dir must NOT be scanned for images (would add noise and
    # be catastrophic on a real .git). An image path under .git is ignored.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>no image here</p>')
        _png(root, '.git/objects/stray.png')
        fails = _assets_failures(check_site, root)
        check('.git contents ignored', fails == [], repr(fails))

    # 7. check_assets matches basenames as WHOLE tokens, not raw substrings: a
    # real logo.png orphan is masked by osi-logo.png under a substring match.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<img src="/osi-logo.png">')
        _png(root, 'osi-logo.png')
        _png(root, 'logo.png')
        fails = _assets_failures(check_site, root)
        check('logo.png masked by osi-logo.png is flagged',
              any('logo.png' in f and 'osi-logo.png' not in f for f in fails),
              repr(fails))
        check('referenced osi-logo.png not flagged',
              not any('osi-logo.png' in f for f in fails), repr(fails))

    # 7b. check_asset_integrity decodes raster BYTES: a valid image passes; a truncated
    # one (serves HTTP 200 but is corrupt) is flagged -- a ref/extension check cannot see it.
    with tempfile.TemporaryDirectory() as root:
        _png(root, 'good.png')
        with open(os.path.join(root, 'bad.png'), 'wb') as handle:
            # a PNG header + an IDAT cut off mid-stream, so a full decode (load()) raises.
            handle.write(b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01'
                         b'\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89'
                         b'\x00\x00\x00\nIDATx\x9cc')
        fails = []
        check_site.check_asset_integrity(root, fails)
        check('valid image passes integrity', not any('good.png' in f for f in fails),
              repr(fails))
        check('truncated image flagged', any('bad.png' in f for f in fails), repr(fails))

    # 7d. A non-UTF-8 (lone-surrogate) name aborts the whole check by RAISING ValueError -- for a
    # SUBDIR too, not only a file (a files-only scan let a surrogate directory through, later
    # crashing the stderr write) -- and the diagnostic itself must NOT crash on a MIXED valid+invalid
    # name: the old `backslashreplace` + `.decode('ascii')` raised UnicodeDecodeError on 'cafe\udcff'
    # (valid 'e'-acute bytes are non-ASCII), swallowing the real abort. ascii() escapes every surrogate.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>no image here</p>')
        made = False
        try:
            os.mkdir(os.path.join(root, 'caf' + chr(0x00e9) + '\udcff'))   # valid U+00E9 (chr, ASCII source) + lone surrogate
            made = True
        except (OSError, UnicodeEncodeError):
            made = False
        check('precondition: filesystem accepts a lone-surrogate dir name', made,
              'fs rejected the crafted name -- cannot exercise the guard')
        if made:
            raised_message = ''
            try:
                _assets_failures(check_site, root)
            except UnicodeDecodeError as exc:
                # UnicodeDecodeError is a ValueError SUBCLASS, so it must be caught FIRST or the
                # broader `except ValueError` below subsumes it (unreachable). A RAW decode error
                # leaking here is the bug under test: the guard must re-raise a clean ValueError.
                raised_message = 'WRONG-EXCEPTION:UnicodeDecodeError: %s' % exc
            except ValueError as exc:
                raised_message = str(exc)
            check('non-UTF-8 subdir name raises ValueError (checked, not files-only-skipped)',
                  raised_message.startswith('invalid non-UTF-8 name'), repr(raised_message))
            check('the abort diagnostic does not itself crash on a mixed valid+invalid name',
                  not raised_message.startswith('WRONG-EXCEPTION'), repr(raised_message))

    # 7c. In a curated (wiki) audit the raster set is scoped to the pages' refs, but a
    # corrupt raster referenced ONLY from a site-wide stylesheet url() still ships on
    # every page that links the sheet -- so it must be decoded + flagged, not skipped.
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, 'media'))
        _write(root, 'wiki/Page.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="stylesheet" href="../style.css"></head>'
               '<body>x</body></html>')
        _write(root, 'style.css', 'body{background:url(media/bg.png)}')
        with open(os.path.join(root, 'media', 'bg.png'), 'wb') as handle:
            handle.write(b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01'
                         b'\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89'
                         b'\x00\x00\x00\nIDATx\x9cc')
        fails = []
        check_site.check_asset_integrity(
            root, fails, pages=[os.path.join(root, 'wiki', 'Page.html')])
        check('curated audit decodes a stylesheet-only raster (url() in external CSS)',
              any('bg.png' in f for f in fails), repr(fails))

    # 7d. A non-UTF-8 .css file must not ABORT the audit. The read is errors='replace'
    # (as the HTML reads are); the pre-fix 'encoding=utf-8' raised UnicodeDecodeError,
    # which `except OSError` does not catch, so the whole asset-integrity lane threw
    # instead of producing a result. url() stays ASCII, so the raster is still checked.
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, 'media'))
        _write(root, 'wiki/Page.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="stylesheet" href="../style.css"></head>'
               '<body>x</body></html>')
        with open(os.path.join(root, 'style.css'), 'wb') as handle:
            # a lone Latin-1 0xe9 -> invalid UTF-8; the url() and the rest stay ASCII.
            handle.write(b'body{background:url(media/bg.png)} /* \xe9 */')
        with open(os.path.join(root, 'media', 'bg.png'), 'wb') as handle:
            handle.write(b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01'
                         b'\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89'
                         b'\x00\x00\x00\nIDATx\x9cc')
        fails = []
        try:
            check_site.check_asset_integrity(
                root, fails, pages=[os.path.join(root, 'wiki', 'Page.html')])
            raised = False
        except Exception:  # noqa: BLE001 -- the pre-fix bug was an uncaught decode error
            raised = True
        check('non-UTF-8 CSS does not abort the audit; its raster is still checked',
              not raised and any('bg.png' in f for f in fails), repr(fails))

    # 7e. A UTF-16-BOM stylesheet's url() raster must still be decoded + its corruption
    # flagged in a curated (page-scoped) audit: the BOM-aware read tokenizes the sheet;
    # a plain utf-8/errors='replace' read would garble the url() and leave the corrupt
    # raster unchecked.
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, 'media'))
        _write(root, 'wiki/Page.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="stylesheet" href="../style.css"></head>'
               '<body>x</body></html>')
        with open(os.path.join(root, 'style.css'), 'wb') as handle:
            handle.write('body{background:url(media/bg.png)}'.encode('utf-16'))
        with open(os.path.join(root, 'media', 'bg.png'), 'wb') as handle:
            handle.write(b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01'
                         b'\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89'
                         b'\x00\x00\x00\nIDATx\x9cc')
        fails = []
        check_site.check_asset_integrity(
            root, fails, pages=[os.path.join(root, 'wiki', 'Page.html')])
        check('UTF-16-BOM CSS url() raster is still integrity-checked (page-scoped)',
              any('bg.png' in f for f in fails), repr(fails))

    # check_image_format: a CONTENT raster reference must be avif or webp; og:image /
    # favicon may stay PNG; the static allowlist exempts a basename.
    _page = ('<!doctype html><html><head><title>t</title></head>'
             '<body>%s</body></html>')

    def _fmt_failures(root):
        failures: list[str] = []
        check_site.check_image_format(root, failures)
        return failures

    # 8. content .png flagged (must convert); .webp + .avif both pass -- keep-smaller
    # emits whichever output is smaller per image, so either is a valid converted form.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<img src="/demo.png">')
        check('content .png flagged',
              any('demo.png' in f for f in _fmt_failures(root)))
        _write(root, 'index.html', _page % '<img src="/demo.webp">')
        check('content .webp passes', _fmt_failures(root) == [])
        _write(root, 'index.html', _page % '<img src="/demo.avif">')
        check('content .avif passes', _fmt_failures(root) == [])

    # 9. <a href> to a raster and inline CSS url() are content references too.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<a href="/full.jpg">x</a>')
        check('<a href> raster flagged',
              any('full.jpg' in f for f in _fmt_failures(root)))
        _write(root, 'index.html',
               _page % '<div style="background:url(/bg.png)">x</div>')
        check('inline css url() raster flagged',
              any('bg.png' in f for f in _fmt_failures(root)))
        # But url(...) inside a code sample / script is NOT a style -> not flagged.
        _write(root, 'index.html',
               _page % '<pre>body { background: url(/sample.png) }</pre>'
                       '<script>var s = "url(/scripted.png)";</script>')
        fails = _fmt_failures(root)
        check('url() in a code sample / script is not flagged',
              not any('sample.png' in f or 'scripted.png' in f for f in fails),
              repr(fails))

    # 9b. An EXTERNAL raster reference is not a site-served asset: it cannot be
    # webp-converted (supply-chain gates it instead), so it must NOT be flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % ('<a href="https://example.com/x.png">x</a>'
                        '<img src="https://example.com/y.png">'))
        check('external raster reference not flagged must-be-webp',
              _fmt_failures(root) == [], repr(_fmt_failures(root)))

    # 9c. FP: a MediaWiki File:/Image: namespace <a href> ends in .png but resolves
    # to an HTML description page, not a raster -- it must NOT be flagged, while a
    # real <img src="x.png"> on the SAME tree still is (the both-way canary; the
    # pre-fix code flagged the File: link as a must-be-webp content image).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % ('<a href="./File:Etcher1.png">desc</a>'
                        '<a href="./wiki/Image:Logo.jpg">desc</a>'
                        '<img src="photo.png">'))
        fails = _fmt_failures(root)
        check('File: namespace <a href> not flagged must-be-webp',
              not any('Etcher1.png' in f for f in fails), repr(fails))
        check('Image: namespace <a href> not flagged must-be-webp',
              not any('Logo.jpg' in f for f in fails), repr(fails))
        check('real <img src> raster still flagged beside File: links',
              any('photo.png' in f for f in fails), repr(fails))

    # 9d. Dedup: the SAME raster referenced twice on one page yields ONE failure
    # line, not one per reference (the ia-archive-logo.png footer-logo double-count).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % ('<img src="/logo.png"><img src="/logo.png">'
                        '<a href="/logo.png">again</a>'))
        fails = _fmt_failures(root)
        check('duplicate raster reference collapses to one failure',
              len(fails) == 1, repr(fails))

    # 9e. F4: a root-absolute /logo.png and a relative logo.png AT THE SITE ROOT
    # address the SAME deployed file, so they must collapse to ONE must-be-webp
    # failure -- not two. (Pre-fix the root-absolute ref keyed against a bogus '/'
    # base and never matched the relative ref's key, double-counting the file.)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<img src="logo.png"><img src="/logo.png">')
        fails = _fmt_failures(root)
        check('root-absolute and relative ref to the same raster collapse to one failure',
              len(fails) == 1, repr(fails))

    # 10. og:image / twitter:image / favicon are metadata, not content loads --
    # they may stay PNG/JPEG for social-scraper compatibility.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % (
            '<meta property="og:image" content="https://x.github.io/og.png">'
            '<meta name="twitter:image" content="https://x.github.io/og.png">'
            '<link rel="icon" href="/favicon.png">'))
        check('og:image + favicon may stay PNG', _fmt_failures(root) == [],
              repr(_fmt_failures(root)))

    # 11. STATIC_IMAGE_ALLOWLIST exempts a basename.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<img src="/gnu-logo.png">')
        # `check_site` here is the CORE module dist_ai.webcheck.site (see
        # _load_check_site), so this rebinds the global the checks read live --
        # NOT the inert CLI-shim mirror in usr/share/website-tests/check_site.py.
        saved = check_site.STATIC_IMAGE_ALLOWLIST
        try:
            check_site.STATIC_IMAGE_ALLOWLIST = frozenset({'gnu-logo.png'})
            check('allowlisted raster exempt', _fmt_failures(root) == [])
        finally:
            check_site.STATIC_IMAGE_ALLOWLIST = saved

    # 12. html_files() treats a .html with a same-name .webp sibling as a render
    # source (skips it) -- the fix that keeps a converted logo-wide.html from
    # being page-checked.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'logo-wide.html', '<html><body>render source</body></html>')
        _png(root, 'logo-wide.webp')   # presence of the sibling is what matters
        pages = set(check_site.html_files(root))
        check('.html with .webp sibling skipped',
              os.path.join(root, 'logo-wide.html') not in pages)
        os.remove(os.path.join(root, 'logo-wide.webp'))
        pages = set(check_site.html_files(root))
        check('.html with no image sibling is a page',
              os.path.join(root, 'logo-wide.html') in pages)

    # 13. The format gate must be WIRED into main(): a check that is defined but
    # never called silently enforces nothing (it shipped that way once). Read the
    # real main() source wherever it lives (the core module), not a fixed file path,
    # so the CLI-shim split does not blind this guard.
    main_body = inspect.getsource(check_site.main)
    check('check_image_format is invoked from main()',
          'check_image_format(root' in main_body)
    check('check_asset_integrity is invoked from main()',
          'check_asset_integrity(root' in main_body)

    # check_heading_breaks: a hard <br> inside a heading is the mobile-orphan bug.
    def _hb_failures(root):
        failures: list[str] = []
        check_site.check_heading_breaks(root, failures)
        return failures

    # 14. A <br> inside an h1 is flagged; the same h1 without it passes. Both the
    # <br> and <br/> spellings count (the pre-fix sites used the bare form).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<h1>The text on your screen<br>can lie.</h1>')
        check('heading <br> flagged', any('heading' in f for f in _hb_failures(root)),
              repr(_hb_failures(root)))
        _write(root, 'index.html', _page % '<h1>The text on your screen<br/>can lie.</h1>')
        check('heading <br/> self-closing flagged', _hb_failures(root) != [])
        _write(root, 'index.html', _page % '<h1>The text on your screen can lie.</h1>')
        check('heading with no <br> passes', _hb_failures(root) == [])

    # 15. Canary: a <br> OUTSIDE a heading (body prose, a table cell) must NOT be
    # flagged -- the rule is heading-scoped, not a blanket "no <br>".
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<p>line one<br>line two</p>'
                       '<table><tr><td>a<br>b</td></tr></table>'
                       '<h2>clean heading</h2>')
        check('body / cell <br> not flagged', _hb_failures(root) == [],
              repr(_hb_failures(root)))

    # check_contrast: a token used as small text on --bg must clear WCAG AA.
    def _ct_failures(root):
        failures: list[str] = []
        check_site.check_contrast(root, failures)
        return failures

    # 16. A low-contrast accent used as text is flagged; a high-contrast one is
    # not (the both-way canary that proves the math runs, not a constant).
    with tempfile.TemporaryDirectory() as root:
        # #d83933 on #f3f2ee == 4.12:1 (below AA); #c21a74 == 5.08:1 (above).
        _write(root, 'index.html',
               _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:#d83933}.kicker{color:var(--accent)}')
        check('low-contrast accent flagged',
              any('--accent' in f and '4.12' in f for f in _ct_failures(root)),
              repr(_ct_failures(root)))
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:#c21a74}.kicker{color:var(--accent)}')
        check('high-contrast accent passes', _ct_failures(root) == [],
              repr(_ct_failures(root)))

    # 17. Canary: a token defined but used only as a BACKGROUND (never as text)
    # is not judged against --bg -- and the dark terminal palette (not in the
    # paper-text vocabulary) is never flagged even at low paper contrast.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:#d83933;--tfg:#727a8a}'
               '.pill{background:var(--accent)}'          # accent as bg only
               '.term{color:var(--tfg)}')                 # dark-palette text token
        check('background-only + dark-palette token not flagged',
              _ct_failures(root) == [], repr(_ct_failures(root)))

    # 17b. regression (reviewdrain3): a :root nested in @media (prefers-color-scheme:
    # dark) must NOT be merged into the default palette. Its dark --bg would otherwise
    # be contrast-paired with the un-overridden light --accent (a pairing that never
    # renders together) and falsely fail. Both-way canary so it is not a constant-pass:
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<link rel="stylesheet" href="style.css">')
        # light --accent passes on the light --bg (5.08:1); a dark-scheme :root overrides
        # only --bg. Pre-fix the flat merge paired that dark --bg with the light --accent
        # (#c21a74 on #111418 == 3.25:1) and falsely flagged it.
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:#c21a74}'
               '@media (prefers-color-scheme:dark){:root{--bg:#111418}}'
               '.kicker{color:var(--accent)}')
        check('a dark-scheme :root override does not cause a false contrast failure',
              _ct_failures(root) == [], repr(_ct_failures(root)))
        # canary: a nested dark :root must not SUPPRESS a real TOP-LEVEL failure either.
        # The top-level --accent is low-contrast on the light --bg (#d83933 == 4.12:1);
        # only the top-level fix reports exactly 4.12 (the flat merge would judge it on
        # the dark --bg and report a different ratio), so this is non-tautological.
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:#d83933}'
               '@media (prefers-color-scheme:dark){:root{--bg:#111418}}'
               '.kicker{color:var(--accent)}')
        check('a real top-level low-contrast is still flagged despite a dark :root block',
              any('--accent' in f and '4.12' in f for f in _ct_failures(root)),
              repr(_ct_failures(root)))

    # 18. Both new checks must be WIRED into main() (defined-but-uncalled = a
    # silent no-op, the exact regression case 13 guards for check_image_format).
    check('check_heading_breaks is invoked from main()',
          'check_heading_breaks(root' in main_body)
    check('check_contrast is invoked from main()',
          'check_contrast(root' in main_body)

    # check_banner: the status pill may be a <span> OR an <a> (it links to the
    # review-model explanation). Either form must still be text-checked -- a
    # <span>-only regex silently stopped validating once the pill became a link.
    def _banner_failures(markup):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html', markup)
            failures: list[str] = []
            check_site.check_banner(root, failures)
            return failures

    check('<a> status pill saying review passes',
          _banner_failures(_page % '<a class="status" href="/x">unreviewed</a>') == [])
    check('<a> status pill NOT saying review is flagged',
          _banner_failures(_page % '<a class="status" href="/x">working</a>') != [])
    check('<span> status pill still text-checked',
          _banner_failures(_page % '<span class="status">shipping</span>') != [])

    # check_undefined_classes: a SOLE class defined nowhere renders unstyled (the
    # eyebrow bug); a co-class marker, an allowlisted hook, and a JS-referenced
    # class must NOT be flagged (keeps it low-noise).
    def _uc_failures(root):
        failures: list[str] = []
        check_site.check_undefined_classes(root, failures)
        return failures

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % (
            '<style>.kicker{color:green}.cat{}</style>'
            '<p class="eyebrow">bad</p>'                    # sole + undefined -> flag
            '<p class="kicker">ok</p>'                      # sole + defined -> ok
            '<section class="cat faq">co</section>'))       # co-class marker -> ok
        fails = _uc_failures(root)
        check('sole undefined class flagged', any('eyebrow' in x for x in fails), repr(fails))
        check('defined sole class not flagged', not any("'kicker'" in x for x in fails), repr(fails))
        check('co-class marker not flagged', not any("'faq'" in x for x in fails), repr(fails))

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % (
            '<div class="asplayer">p</div>'                 # allowlisted sole hook
            '<span class="jshook">j</span>'                 # referenced from JS
            # a whitespace-bearing end tag (</script >) must still be captured, or the JS
            # reference is missed and jshook is falsely flagged undefined (CodeQL py/bad-tag-filter).
            '<script>document.querySelector(".jshook")</script >'))
        fails = _uc_failures(root)
        check('allowlisted sole hook not flagged', not any('asplayer' in x for x in fails), repr(fails))
        check('JS-referenced sole class not flagged', not any('jshook' in x for x in fails), repr(fails))

    check('check_undefined_classes invoked from main()',
          'check_undefined_classes(root, failures)' in main_body)

    # check_generated_class_contract: the test-results plane's generator emits a fixed class
    # manifest (dm_test_results.site.GENERATED_CLASSES); style.css (hand-maintained in a DIFFERENT
    # repo) must define every one -- including the st-<status> CO-classes undefined-classes skips
    # by design. No-op where the generated tree is absent. Canary: the .stage drift that shipped
    # unstyled and silently blocked every Pages publish. Import the numpy-free leaf module (not
    # dm_test_results.site, which pulls compare -> numpy) so this REQUIRED unit stays runnable
    # where numpy is absent -- the same no-op-when-absent guarantee the production check keeps.
    from dm_test_results import site_classes as rsite

    def _gcc_failures(root):
        failures: list[str] = []
        check_site.check_generated_class_contract(root, failures)
        return failures

    _all_rules = '\n'.join('.%s{color:#000}' % name for name in sorted(rsite.GENERATED_CLASSES))

    with tempfile.TemporaryDirectory() as root:
        # Generated tree absent -> no-op, even with a style.css that defines nothing.
        _write(root, 'index.html', '<!doctype html><html></html>')
        _write(root, 'style.css', 'body{color:#000}')
        check('contract is a no-op without the generated tree',
              _gcc_failures(root) == [], repr(_gcc_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # automated-test-results/ exists but holds NO generated page -> no-op (no page references
        # any manifest class yet), even with a style.css missing one.
        _write(root, 'automated-test-results/data.json', '{}')
        _write(root, 'style.css', '\n'.join(
            '.%s{color:#000}' % name
            for name in sorted(rsite.GENERATED_CLASSES) if name != 'stage'))
        check('contract is a no-op when the tree has no generated page',
              _gcc_failures(root) == [], repr(_gcc_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # Generated tree present + style.css defines every manifest class -> clean.
        _write(root, 'automated-test-results/index.html', '<!doctype html><html></html>')
        _write(root, 'style.css', _all_rules)
        check('full manifest coverage passes', _gcc_failures(root) == [], repr(_gcc_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # Generated tree present + style.css missing ONE manifest class (stage) -> flagged by name.
        _write(root, 'automated-test-results/index.html', '<!doctype html><html></html>')
        _write(root, 'style.css', '\n'.join(
            '.%s{color:#000}' % name
            for name in sorted(rsite.GENERATED_CLASSES) if name != 'stage'))
        fails = _gcc_failures(root)
        check('missing manifest class flagged by name', any("'stage'" in x for x in fails), repr(fails))
        check('exactly the missing class flagged', len(fails) == 1, repr(fails))

    check('check_generated_class_contract invoked from main()',
          'check_generated_class_contract(root, failures)' in main_body)

    # check_csp: script-src must not permit inline execution. A page keeps
    # style-src 'unsafe-inline' (inline CSS is untouched) -- the check must read
    # the script-src directive alone, never the whole string.
    _csp = ("default-src 'none'; script-src %s; style-src 'self' 'unsafe-inline';"
            " img-src 'self' data:; base-uri 'none'; form-action 'none'")
    # Same, but %s is the WHOLE script-directive segment (for multi/duplicate
    # script directives), so the fixture stays a complete, valid CSP.
    _csp2 = ("default-src 'none'; %s; style-src 'self' 'unsafe-inline';"
             " img-src 'self' data:; base-uri 'none'; form-action 'none'")
    _cpage = ('<!doctype html><html><head><title>t</title>'
              '<meta http-equiv="Content-Security-Policy" content="%s">'
              '</head><body>%s</body></html>')

    def _csp_failures(root):
        failures: list[str] = []
        check_site.check_csp(root, failures)
        return failures

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (_csp % "'self' 'unsafe-inline'", ''))
        fails = _csp_failures(root)
        check('script-src unsafe-inline flagged',
              any('unsafe-inline' in f for f in fails), repr(fails))
    with tempfile.TemporaryDirectory() as root:
        # Strict script-src, but style-src STILL carries unsafe-inline: must pass
        # (the canary that the check does not scan the whole CSP string).
        _write(root, 'index.html', _cpage % (_csp % "'self'", ''))
        check('strict script-src (with inline style) passes',
              _csp_failures(root) == [], repr(_csp_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # script-src-elem overrides script-src for inline <script> in CSP3, so a
        # permissive script-src-elem must be caught too.
        _write(root, 'index.html', _cpage % (_csp2 % (
            "script-src 'self'; script-src-elem 'self' 'unsafe-inline'"), ''))
        check('script-src-elem unsafe-inline flagged',
              any('unsafe-inline' in f for f in _csp_failures(root)),
              repr(_csp_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A repeated directive: the browser enforces the FIRST, so a safe first
        # occurrence must pass even though a later one adds 'unsafe-inline'.
        _write(root, 'index.html', _cpage % (_csp2 % (
            "script-src 'self'; script-src 'self' 'unsafe-inline'"), ''))
        check('duplicate script-src keeps the first (safe) value',
              _csp_failures(root) == [], repr(_csp_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Any external source is flagged by an allowlist (a legit token is a
        # quoted keyword/nonce/hash or a host-free scheme). Bare host, host:port,
        # IPv6, single-label host, and a network scheme all count.
        for bad in ('cdn.example.com', 'cdn.example.com:443', '[::1]',
                    'localhost', 'wss:', '*'):
            _write(root, 'index.html', _cpage % (_csp % ("'self' " + bad), ''))
            check('CSP external source flagged: %s' % bad,
                  any('external source' in f for f in _csp_failures(root)),
                  repr(_csp_failures(root)))
        # A host-free scheme source (data:) is legitimate and must NOT be flagged.
        _write(root, 'index.html', _cpage % (_csp % "'self'", ''))
        check('clean strict CSP has no external-source failure',
              not any('external source' in f for f in _csp_failures(root)),
              repr(_csp_failures(root)))

    # check_no_inline_script: inline <script> body, on*= handler, javascript: URL.
    def _inline_failures(root):
        failures: list[str] = []
        check_site.check_no_inline_script(root, failures)
        return failures

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (_csp % "'self'",
               '<script>doThing();</script>'))
        check('inline <script> body flagged',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # </script > (whitespace end tag) must still close the block; an external
        # <script src> is the intended shape and must NOT be flagged.
        _write(root, 'a.js', 'doThing();\n')
        _write(root, 'index.html', _cpage % (_csp % "'self'",
               '<script src="/a.js"></script >'))
        check('external <script src> not flagged',
              _inline_failures(root) == [], repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (_csp % "'self'",
               '<button onClick="x()">go</button>'))
        check('inline on*= handler flagged',
              any('onclick' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (_csp % "'self'",
               '<a href="javascript:void(0)">x</a>'))
        check('javascript: URL flagged',
              any('javascript:' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A non-executable data block (JSON-LD, templates) is inert -- the browser
        # never runs it, so it needs no 'unsafe-inline' and must NOT be flagged.
        _write(root, 'index.html', _cpage % (_csp % "'self'",
               '<script type="application/ld+json">{"@type":"x"}</script>'))
        check('non-executable data <script> not flagged',
              _inline_failures(root) == [], repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A src attribute of ANY value makes the browser ignore the body.
        _write(root, 'index.html', _cpage % (_csp % "'self'",
               '<script src="">ignored()</script>'))
        check('<script src=""> body ignored (not flagged)',
              _inline_failures(root) == [], repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # javascript: as a data-* value is just text (these sites SHOW attacks),
        # not a navigable URL -- must NOT be flagged.
        _write(root, 'index.html', _cpage % (_csp % "'self'",
               '<span data-example="javascript:void(0)">x</span>'))
        check('javascript: in a data-* attr not flagged',
              _inline_failures(root) == [], repr(_inline_failures(root)))

    # CSP-hash exemption: the wiki-static pages ship a hash-pinned inline
    # bootstrap script (script-src 'self' 'sha256-<body hash>'), which the CSP
    # ALLOWS. An inline <script> is a violation ONLY when no CSP hash covers it;
    # with the matching hash it must NOT be flagged. Compute the hash here so the
    # fixture is self-consistent.
    import base64 as _b64
    import hashlib as _hashlib
    _js_body = 'doThing();'
    _js_elem = '<script>%s</script>' % _js_body
    _js_hash = "'sha256-%s'" % _b64.b64encode(
        _hashlib.sha256(_js_body.encode('utf-8')).digest()).decode('ascii')
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (
            _csp % ("'self' " + _js_hash), _js_elem))
        check('CSP-hash-pinned inline <script> not flagged',
              _inline_failures(root) == [], repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Family parity: a hash-LESS 'self' CSP keeps the inline script flagged.
        _write(root, 'index.html', _cpage % (_csp % "'self'", _js_elem))
        check('hash-less CSP still flags the inline <script> (family parity)',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A NON-matching hash does not cover this body -> still flagged.
        _wrong = "'sha256-%s'" % _b64.b64encode(
            _hashlib.sha256(b'otherScript();').digest()).decode('ascii')
        _write(root, 'index.html', _cpage % (
            _csp % ("'self' " + _wrong), _js_elem))
        check('CSP hash that does not match the body still flags it',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A script-body hash does NOT cover an on*= handler (needs 'unsafe-hashes')
        # -> the handler is STILL flagged even alongside a valid script hash.
        _write(root, 'index.html', _cpage % (
            _csp % ("'self' " + _js_hash),
            _js_elem + '<button onClick="x()">go</button>'))
        check('on*= handler still flagged even with a script hash present',
              any('onclick' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # FIX A: a base64url CSP hash ('-'/'_' for '+'/'/') must still match the
        # standard-base64 computed digest (browsers normalize '-'/'_' to '+'/'/').
        # Pick a body whose digest actually contains '+' or '/', so the standard and
        # base64url forms differ and the test is not trivially satisfied.
        _ub = _ustd = None
        for _i in range(10000):
            _cand = 'u%d();' % _i
            _std = _b64.b64encode(_hashlib.sha256(
                _cand.encode('utf-8')).digest()).decode('ascii')
            if '+' in _std or '/' in _std:
                _ub, _ustd = _cand, _std
                break
        assert _ustd is not None and _ub is not None  # a digest with '+'/'/' always exists
        _url = _ustd.translate(str.maketrans('+/', '-_'))
        _write(root, 'index.html', _cpage % (
            _csp % ("'self' 'sha256-%s'" % _url),
            '<script>%s</script>' % _ub))
        check('base64url CSP hash matches the inline script (not flagged)',
              _url != _ustd and _inline_failures(root) == [],
              repr((_url, _ustd, _inline_failures(root))))

    with tempfile.TemporaryDirectory() as root:
        # FIX D(#1): an inline <script> placed BEFORE the single CSP meta is
        # unprotected (a meta-CSP governs only content AFTER it in document order),
        # so even a CSP whose hash matches the body must NOT exempt it.
        _before = ('<!doctype html><html><head><title>t</title>%s'
                   '<meta http-equiv="Content-Security-Policy" content="%s">'
                   '</head><body></body></html>')
        _write(root, 'index.html', _before % (
            _js_elem, _csp % ("'self' " + _js_hash)))
        check('inline <script> BEFORE the CSP meta is flagged (unprotected)',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # FIX D(#2): more than one CSP meta forfeits the hash exemption -- a browser
        # enforces ALL policies (their intersection), but only one is modeled, so
        # honoring a single hash would be a false-green. Flag the inline script.
        _two = ('<!doctype html><html><head><title>t</title>'
                '<meta http-equiv="Content-Security-Policy" '
                'content="default-src \'none\'; script-src \'none\'">'
                '<meta http-equiv="Content-Security-Policy" content="%s">'
                '</head><body>%s</body></html>')
        _write(root, 'index.html', _two % (
            _csp % ("'self' " + _js_hash), _js_elem))
        check('two CSP metas forfeit the hash exemption (inline script flagged)',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # FIX D(#4): CSP is tokenized on ASCII whitespace only. A non-ASCII space
        # (U+00A0) joining the directive name to its value means script-src is NOT
        # parsed as a valid directive, so the hash is not seen -> script flagged.
        _nbsp = ("default-src 'none'; script-src" + chr(0xa0) + "'self' "
                 + _js_hash + "; style-src 'self' 'unsafe-inline'")
        _write(root, 'index.html', _cpage % (_nbsp, _js_elem))
        check('non-ASCII whitespace in CSP is not a valid separator (script flagged)',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    # FIX(grok-1): a CSP <meta> that is NOT a <head> child is NOT browser-enforced,
    # so it must neither exempt an inline script nor satisfy check_csp. html.parser
    # surfaces a <meta> in <body>, and inside <title>/<template>/<textarea>/<noscript>,
    # as a real element; crediting it green-lights a script that runs with NO CSP.
    with tempfile.TemporaryDirectory() as root:
        _body_meta = ('<!doctype html><html><head><title>t</title></head><body>'
                      '<meta http-equiv="Content-Security-Policy" content="%s">'
                      '%s</body></html>')
        _write(root, 'index.html', _body_meta % (_csp % ("'self' " + _js_hash), _js_elem))
        check('CSP meta in <body> does not exempt the inline script (not head-enforced)',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
        check('CSP meta in <body> is not credited by check_csp (reports no CSP)',
              any('no Content-Security-Policy' in f for f in _csp_failures(root)),
              repr(_csp_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _title_meta = ('<!doctype html><html><head><title>t'
                       '<meta http-equiv="Content-Security-Policy" content="%s">'
                       '</title></head><body>%s</body></html>')
        _write(root, 'index.html', _title_meta % (_csp % ("'self' " + _js_hash), _js_elem))
        check('CSP meta inside <title> (html.parser-surfaced) does not exempt the script',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _tmpl_meta = ('<!doctype html><html><head>'
                      '<template><meta http-equiv="Content-Security-Policy" '
                      'content="%s"></template></head><body>%s</body></html>')
        _write(root, 'index.html', _tmpl_meta % (_csp % ("'self' " + _js_hash), _js_elem))
        check('CSP meta inside <template> (inert) does not exempt the script',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # </head> is OPTIONAL -- a <body> implicitly closes head, so a meta after it is
        # NOT a head child. (A tag counter that only pops on an explicit </head> credits
        # it; the real parser does not.)
        _implicit = ('<!doctype html><html><head><title>t</title><body>'
                     '<meta http-equiv="Content-Security-Policy" content="%s">'
                     '%s</body></html>')
        _write(root, 'index.html', _implicit % (_csp % ("'self' " + _js_hash), _js_elem))
        check('CSP meta after an implicit </head> (<body>) does not exempt the script',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Inside <title> (RCDATA), a </textarea> is TEXT, not a real close; a meta after
        # it is still inside the title, not a head child. (A shared inert counter that
        # a mismatched end tag decrements wrongly credits it; the real parser does not.)
        _rc = ('<!doctype html><html><head><title>t</textarea>'
               '<meta http-equiv="Content-Security-Policy" content="%s"></title>'
               '</head><body>%s</body></html>')
        _write(root, 'index.html', _rc % (_csp % ("'self' " + _js_hash), _js_elem))
        check('CSP meta after a mismatched </textarea> inside <title> does not exempt',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # An <svg> in <head> implicitly CLOSES head (HTML "in head" insertion mode), so a
        # meta after it is a body element -- NOT browser-enforced. (libxml2/lxml keep it a
        # head child; the WHATWG-spec parser does not.)
        _svg = ('<!doctype html><html><head><svg></svg>'
                '<meta http-equiv="Content-Security-Policy" content="%s">'
                '</head><body>%s</body></html>')
        _write(root, 'index.html', _svg % (_csp % ("'self' " + _js_hash), _js_elem))
        check('CSP meta after <svg> in head (implicit close) does not exempt the script',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
        check('CSP meta after <svg> in head is not credited by check_csp',
              any('no Content-Security-Policy' in f for f in _csp_failures(root)),
              repr(_csp_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # http-equiv is an enumerated attribute: the browser matches the value EXACTLY
        # (ASCII case-insensitive, NOT whitespace-trimmed). A padded pragma is ignored,
        # so it is no CSP -- the script runs unprotected and must be flagged.
        _padded = ('<!doctype html><html><head>'
                   '<meta http-equiv=" content-security-policy " content="%s">'
                   '</head><body>%s</body></html>')
        _write(root, 'index.html', _padded % (_csp % ("'self' " + _js_hash), _js_elem))
        check('a whitespace-padded http-equiv is not a CSP pragma (script flagged)',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
        check('a whitespace-padded http-equiv is not credited by check_csp',
              any('no Content-Security-Policy' in f for f in _csp_failures(root)),
              repr(_csp_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # An inert <template> meta whose content EQUALS the real CSP must not mark the
        # policy "already seen": here the real head CSP comes AFTER the script, so the
        # script is unprotected and must be flagged. (Correlating parser events by content
        # string credits the inert meta; the spec-tree order check does not.)
        _dup = ('<!doctype html><html><head>'
                '<template><meta http-equiv="Content-Security-Policy" content="%s"></template>'
                '%s<meta http-equiv="Content-Security-Policy" content="%s">'
                '</head><body></body></html>')
        _pol = _csp % ("'self' " + _js_hash)
        _write(root, 'index.html', _dup % (_pol, _js_elem, _pol))
        check('a <template> meta with duplicate content does not pre-exempt a later script',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    import html as _html
    # FIX(grok-2): a srcdoc INHERITS the embedder's CSP (CSP3) and its own head CSP
    # also applies -- effective policy is the INTERSECTION. So a srcdoc inline script is
    # exempt only when BOTH the srcdoc's own policy AND the parent policy hash-pin it.

    def _srcdoc_page(parent_csp, inner):
        return ('<!doctype html><html><head><title>t</title>'
                '<meta http-equiv="Content-Security-Policy" content="%s">'
                '</head><body><iframe srcdoc="%s"></iframe></body></html>'
                % (parent_csp, _html.escape(inner, quote=True)))

    def _inner(child_csp):
        return ('<head><meta http-equiv="Content-Security-Policy" content="%s">'
                '</head><body>%s</body>' % (child_csp, _js_elem))

    with tempfile.TemporaryDirectory() as root:
        # srcdoc own policy BLOCKS the script (script-src 'none'); even though the PARENT
        # hash-pins it, the browser blocks it -> flagged (the parent hash cannot mask it).
        _write(root, 'index.html', _srcdoc_page(
            _csp % ("'self' " + _js_hash),
            _inner("default-src 'none'; script-src 'none'")))
        check('srcdoc blocked by its OWN CSP is flagged though the parent pins it',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # srcdoc OWN policy hash-pins it, but the PARENT (hash-less 'self') does NOT ->
        # the inherited parent policy blocks it -> flagged (own-pin alone never exempts).
        _write(root, 'index.html', _srcdoc_page(
            _csp % "'self'", _inner(_csp % ("'self' " + _js_hash))))
        check('srcdoc pinned only by its OWN CSP (parent does not) is still flagged',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # BOTH the parent AND the srcdoc own policy hash-pin it -> it runs -> exempt.
        _write(root, 'index.html', _srcdoc_page(
            _csp % ("'self' " + _js_hash), _inner(_csp % ("'self' " + _js_hash))))
        check('srcdoc pinned by BOTH parent and own CSP is exempt (intersection)',
              _inline_failures(root) == [], repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # srcdoc with no own CSP INHERITS the parent policy unchanged (CSP3): the parent
        # pins the script -> it runs -> exempt. (A model that blocks when a level has no
        # own policy false-fails here.)
        _write(root, 'index.html', _srcdoc_page(
            _csp % ("'self' " + _js_hash),
            '<head></head><body>%s</body>' % _js_elem))
        check('srcdoc with no own CSP inherits the parent pin and is exempt',
              _inline_failures(root) == [], repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # NESTED srcdoc: an intermediate with NO own policy must pass the outer policy
        # through to the grandchild (which also pins it) -> exempt. (Breaking the inherited
        # chain at a policy-less middle level false-fails the grandchild.)
        _inner_grandchild = ('<head></head><body><iframe srcdoc="%s"></iframe></body>'
                             % _html.escape(_inner(_csp % ("'self' " + _js_hash)),
                                            quote=True))
        _write(root, 'index.html', _srcdoc_page(
            _csp % ("'self' " + _js_hash), _inner_grandchild))
        check('nested srcdoc inherits through a policy-less middle level (exempt)',
              _inline_failures(root) == [], repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # The embedder's OWN forfeit (a script before its meta) must NOT poison a srcdoc's
        # inheritance: the browser enforces the embedder's policy on the srcdoc regardless
        # of the embedder's internal ordering. Parent forfeits (before() precedes its meta)
        # but its meta pins run(); srcdoc also pins run() -> run() runs (inherited AND own
        # pin it) -> only before() is flagged, NOT run(). (A model inheriting the parent's
        # forfeit STATE spuriously flags run() too.)
        _before = '<script>before();</script>'
        _parent = ('<!doctype html><html><head>%s'
                   '<meta http-equiv="Content-Security-Policy" content="%s">'
                   '</head><body><iframe srcdoc="%s"></iframe></body></html>'
                   % (_before, _csp % ("'self' " + _js_hash),
                      _html.escape(_inner(_csp % ("'self' " + _js_hash)), quote=True)))
        _write(root, 'index.html', _parent)
        fails = _inline_failures(root)
        check('embedder own-forfeit does not poison srcdoc inheritance (only before() flagged)',
              len(fails) == 1 and all('inline <script>' in f for f in fails), repr(fails))
    with tempfile.TemporaryDirectory() as root:
        # Non-regression: the ordinary head-child CSP hash exemption still holds.
        _write(root, 'index.html', _cpage % (_csp % ("'self' " + _js_hash), _js_elem))
        check('head-child CSP hash still exempts the inline script (no regression)',
              _inline_failures(root) == [], repr(_inline_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # Positive control: the generator's shape -- a SINGLE head-level CSP meta with
        # the hash and the script AFTER it -- still exempts the inline script.
        _write(root, 'index.html', _cpage % (
            _csp % ("'self' " + _js_hash), _js_elem))
        check('single well-formed CSP meta still exempts the script after it',
              _inline_failures(root) == [], repr(_inline_failures(root)))

    check('check_no_inline_script invoked from main()',
          'check_no_inline_script(root' in main_body)

    # check_fouc: a render-blocking stylesheet in <head> is clean; an onload-swap
    # stylesheet link and a stylesheet in <body> flash unstyled content.
    def _fouc_failures(root):
        failures: list[str] = []
        check_site.check_fouc(root, failures)
        return failures

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="stylesheet" href="/style.css"></head><body>x</body></html>')
        check('render-blocking <head> stylesheet passes',
              _fouc_failures(root) == [], repr(_fouc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # The media="print" onload="this.media='all'" async-apply trick.
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="stylesheet" href="/s.css" media="print" '
               'onload="this.media=\'all\'"></head><body>x</body></html>')
        check('onload-swap stylesheet flagged (FOUC)',
              any('onload' in f for f in _fouc_failures(root)),
              repr(_fouc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # The canonical preload swap: rel=preload as=style promoted to a sheet onload.
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="preload" href="/s.css" as="style" '
               'onload="this.onload=null;this.rel=\'stylesheet\'"></head><body>x</body></html>')
        check('preload-swap stylesheet flagged (FOUC)',
              any('onload' in f for f in _fouc_failures(root)),
              repr(_fouc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head>'
               '<body><link rel="stylesheet" href="/late.css">x</body></html>')
        check('stylesheet in <body> flagged (FOUC)',
              any('in <body>' in f for f in _fouc_failures(root)),
              repr(_fouc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A <style> element in <body> applies late -> flash.
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head>'
               '<body><p>x</p><style>p{color:red}</style></body></html>')
        check('<style> in <body> flagged (FOUC)',
              any('<style> element in <body>' in f for f in _fouc_failures(root)),
              repr(_fouc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # FP guard: a <title> containing the text "<body>" must NOT flip in_body and
        # false-flag the real head stylesheet (HTMLParser is not a RCDATA parser).
        _write(root, 'index.html',
               '<!doctype html><html><head><title>The <body> element</title>'
               '<link rel="stylesheet" href="/style.css"></head><body>ok</body></html>')
        check('title containing "<body>" does not false-flag head stylesheet',
              _fouc_failures(root) == [], repr(_fouc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # FP guard: a stylesheet <link> inside <template> is inert (not applied until
        # cloned) -- must NOT be flagged as body CSS.
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="stylesheet" href="/style.css"></head>'
               '<body><template><link rel="stylesheet" href="/cloned.css"></template>'
               '<p>ok</p></body></html>')
        check('stylesheet in <template> not flagged',
              _fouc_failures(root) == [], repr(_fouc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A non-stylesheet link with onload (e.g. rel=icon) is not this gate's
        # concern -- must NOT be flagged as a stylesheet FOUC.
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title>'
               '<link rel="icon" href="/favicon.svg"></head><body>x</body></html>')
        check('non-stylesheet link not flagged',
              _fouc_failures(root) == [], repr(_fouc_failures(root)))
    check('check_fouc invoked from main()',
          'check_fouc(root' in main_body)

    # check_css_animations: a CSS @keyframes animating a non-compositable property (Lighthouse
    # "avoid non-composited animations"). transform/opacity (and the individual transform
    # longhands) are composited; visibility/width/background/... are not.
    def _anim_failures(root):
        failures: list[str] = []
        check_site.check_css_animations(root, failures)
        return failures

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'style.css', '@keyframes reveal{from{transform:scale(0)}to{transform:scale(1)}}')
        check('composited (transform) keyframe passes', _anim_failures(root) == [],
              repr(_anim_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'style.css', '@keyframes reveal{from{visibility:hidden}to{visibility:visible}}')
        check('visibility keyframe flagged (non-composited)',
              any('visibility' in f and 'reveal' in f for f in _anim_failures(root)),
              repr(_anim_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # opacity + individual transform longhands are compositor-driven -> clean.
        _write(root, 'a.css', '@keyframes fade{from{opacity:0}to{opacity:1}}'
                              '@keyframes spin{to{rotate:360deg}}@keyframes grow{to{scale:2}}')
        check('opacity/rotate/scale keyframes pass', _anim_failures(root) == [],
              repr(_anim_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Waiver in the READABLE sheet clears the same-named keyframe in its comment-stripped
        # minified twin (the deploy ships both).
        _write(root, 'style.css', '/* composited-ok: pulse */\n'
                                  '@keyframes pulse{from{background:red}to{background:blue}}')
        _write(root, 'style.min.css', '@keyframes pulse{from{background:red}to{background:blue}}')
        check('composited-ok waiver clears the keyframe (incl. minified twin)',
              _anim_failures(root) == [], repr(_anim_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'style.css', '@keyframes pulse{from{background:red}to{background:blue}}')
        check('non-composited keyframe without a waiver is flagged',
              any('pulse' in f for f in _anim_failures(root)), repr(_anim_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # animation-timing-function (and other animation-* descriptors) inside a keyframe is
        # per-segment easing, NOT an animated property -- a transform-only keyframe stays clean.
        _write(root, 'style.css', '@keyframes bounce{0%{animation-timing-function:ease-in;'
                                  'transform:translateY(0)}100%{transform:translateY(-10px)}}')
        check('animation-timing-function in a transform keyframe not flagged',
              _anim_failures(root) == [], repr(_anim_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A quoted keyframe NAME is valid (the only spelling for a reserved word); the visibility
        # bug must still be caught, not silently skipped.
        _write(root, 'style.css', '@keyframes "reveal"{from{visibility:hidden}to{visibility:visible}}')
        check('quoted-name keyframe is still scanned (not evaded)',
              any('visibility' in f for f in _anim_failures(root)), repr(_anim_failures(root)))
    check('check_css_animations invoked from main()',
          'check_css_animations(root' in main_body)

    # check_forced_reflow: a discarded (`void`) layout read forces a synchronous relayout
    # (Lighthouse "Forced reflow"); a read that keeps its value is a legitimate measurement.
    def _reflow_failures(root):
        failures: list[str] = []
        check_site.check_forced_reflow(root, failures)
        return failures

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'app.js', 'function f(el){el.classList.add("x");void el.offsetHeight;el.classList.add("y");}')
        check('void offsetHeight forced-reflow idiom flagged',
              any('offsetHeight' in f for f in _reflow_failures(root)), repr(_reflow_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'app.min.js', 'void a.getBoundingClientRect();')
        check('void getBoundingClientRect forced-reflow flagged',
              any('getBoundingClientRect' in f for f in _reflow_failures(root)),
              repr(_reflow_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A measurement that KEEPS its value is legitimate -- not a forced-reflow idiom.
        _write(root, 'app.js', 'var h=el.offsetHeight;use(h);void 0;')
        check('kept layout read (and void 0) not flagged', _reflow_failures(root) == [],
              repr(_reflow_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # F3: the parenthesized `void(...)` form minifiers emit must be flagged, not missed.
        _write(root, 'app.min.js', 'void(el.offsetHeight);')
        check('void(el.offsetHeight) parenthesized forced-reflow flagged',
              any('offsetHeight' in f for f in _reflow_failures(root)),
              repr(_reflow_failures(root)))
    # F2: `void` (as the undefined idiom `void 0` / `void(0)`) must never link to a LATER,
    # unrelated layout read -- across a statement boundary, operator, closed paren, ternary,
    # newline/line-terminator, a subscript, or a member chain where `void` is a PROPERTY name,
    # nor a read passed as a call ARG. Each would falsely flag a kept measurement.
    for label, js in (
            ('ASI newline', 'void 0\nconst h = el.offsetHeight;'),
            ('ternary', 'x ? void 0 : el.offsetHeight;'),
            ('ternary no space', 'void 0?el.offsetHeight:0'),
            ('comma-decl', 'void 0, h = el.offsetHeight;'),
            ('commented void 0', '// void 0\nel.offsetHeight;'),
            ('void at end of line', '// void\nconst h = el.offsetHeight;'),
            ('read as voided-call arg', 'void foo(el.offsetHeight);'),
            ('|| operator', 'if (x === void 0 || el.offsetHeight > 0) {}'),
            ('inline block comment', '/* void 0 */ const h = el.offsetHeight;'),
            ('void(0) || read', 'const h = void(0) || el.offsetHeight;'),
            ('void(0) && read', 'void(0) && document.body.offsetHeight;'),
            ('property named void', 'const h = holder.void.el.offsetHeight;'),
            ('read used as a subscript', 'void buckets[el.offsetHeight];'),
            ('U+2028 line terminator', 'void 0' + chr(0x2028) + 'const h = el.offsetHeight;'),
            ('U+2029 line terminator', 'void 0' + chr(0x2029) + 'const h = el.offsetHeight;')):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'app.js', js)
            check('unrelated read not flagged (%s)' % label,
                  _reflow_failures(root) == [], repr(_reflow_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # F1: a non-UTF-8 .js (lone 0xff, as minified/vendored bundles carry) must not crash
        # check_forced_reflow -- errors='replace' yields U+FFFD (never an abort), so the decodable
        # part is still scanned and a real idiom in the same file is still flagged.
        with open(os.path.join(root, 'bad.js'), 'wb') as handle:
            handle.write(b'\xffvoid el.offsetHeight;')
        fails = _reflow_failures(root)   # must not raise UnicodeDecodeError
        check('non-UTF-8 .js scanned without crashing, idiom still flagged',
              any('offsetHeight' in f for f in fails), repr(fails))
    with tempfile.TemporaryDirectory() as root:
        # F1: a UTF-16-BOM .js is decoded as UTF-8 (JS, unlike CSS, is not BOM-sniffed; a module
        # script is always UTF-8), so it becomes NUL-interleaved non-JS the browser would not run
        # -- it must not crash and must not be scanned as if it were UTF-16 source.
        with open(os.path.join(root, 'bom.js'), 'wb') as handle:
            handle.write('void el.offsetHeight;'.encode('utf-16'))   # encodes a BOM
        check('UTF-16-BOM .js decoded as UTF-8, not mis-scanned',
              _reflow_failures(root) == [], repr(_reflow_failures(root)))
    check('check_forced_reflow invoked from main()',
          'check_forced_reflow(root' in main_body)

    # check_image_dims: a local raster-photo <img> without BOTH a positive width+height reflows
    # the page (CLS). svg (vector), external, and a sized raster are exempt; data-* / 0 / empty
    # are not dims. Full-tree, every policy. Canonical home for the mw-static-generator gate.
    def _dims_failures(root):
        failures: list[str] = []
        check_site.check_image_dims(root, failures)
        return failures
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head><body>'
               '<img src="a.png">'                                 # raster, no dims -> FLAG
               '<img src="b.png" width="10" height="20">'          # sized -> ok
               '<img src="c.svg">'                                 # vector -> exempt
               '<img src="https://x/d.png" >'                      # external -> exempt
               '<img src="e.png" data-width="5" data-height="5">'  # data-* not dims -> FLAG
               '<img src="f.png" width="0" height="0">'            # zero reserves no box -> FLAG
               '<img src="g.png" width="10%" height="20px">'       # unit/percent != px int -> FLAG
               '<!-- <img src="h.png"> -->'                        # HTML comment -> NOT an image
               '<script>var s = "<img src=\'i.png\'>";</script>'   # script text -> NOT an image
               '<img src="j.png" width="10%" height="20px" width="100" height="100">'  # dup: 1st wins -> FLAG
               # fullwidth digits U+FF11 U+FF10 / U+FF12 U+FF10 (chr() keeps the source ASCII):
               # these ARE isdigit()-True, so only the production isascii() guard flags them -> FLAG
               '<img src="k.png" width="' + chr(0xff11) + chr(0xff10)
               + '" height="' + chr(0xff12) + chr(0xff10) + '">'
               '<img src="HTTP://cdn/l.png">'                       # external (upper scheme) -> exempt
               '<textarea><img src="m.png"></textarea>'            # raw-text element -> NOT an image
               '</body></html>')
        fails = _dims_failures(root)
        check('check_image_dims: unsized raster flagged', any('a.png' in f for f in fails), repr(fails))
        check('check_image_dims: sized raster not flagged', not any('b.png' in f for f in fails), repr(fails))
        check('check_image_dims: svg exempt', not any('c.svg' in f for f in fails), repr(fails))
        check('check_image_dims: external exempt', not any('d.png' in f for f in fails), repr(fails))
        check('check_image_dims: data-* attrs are not dims (flagged)', any('e.png' in f for f in fails), repr(fails))
        check('check_image_dims: zero dims flagged', any('f.png' in f for f in fails), repr(fails))
        check('check_image_dims: percent/unit dims are not px integers (flagged)',
              any('g.png' in f for f in fails), repr(fails))
        check('check_image_dims: <img> inside an HTML comment is not flagged',
              not any('h.png' in f for f in fails), repr(fails))
        check('check_image_dims: <img> in <script> text is not flagged',
              not any('i.png' in f for f in fails), repr(fails))
        check('check_image_dims: duplicate dim attrs use the FIRST (invalid) value (flagged)',
              any('j.png' in f for f in fails), repr(fails))
        check('check_image_dims: fullwidth/non-ASCII digits are not px integers (flagged)',
              any('k.png' in f for f in fails), repr(fails))
        check('check_image_dims: uppercase external scheme is exempt',
              not any('l.png' in f for f in fails), repr(fails))
        check('check_image_dims: <img> in a <textarea> is not flagged',
              not any('m.png' in f for f in fails), repr(fails))
    # regression: a raw-text element must not strand the parser and silence every LATER image. A
    # browser resumes normal parsing after the body closes (html5lib does; a hand-rolled
    # html.parser pass did not), so an unsized raster after it is a real image and must be flagged.
    # Each input stranded one of the earlier html.parser attempts:
    #  - nested raw-text start tag in the body (a depth counter stays stuck positive)
    #  - a tolerant end tag </title/> or </textarea foo> (CDATA_CONTENT_ELEMENTS never exits)
    #  - a <script>/<style> inside a <textarea>/<title> body (html.parser's built-in CDATA strands)
    #  - a comment inside RCDATA swallowing the real close tag (normal-mode name tracking strands)
    for _case in ('<title><textarea></title><img src="after.png">',
                  '<title>x</title/><img src="after.png">',
                  '<textarea>x</textarea foo><img src="after.png">',
                  '<textarea><script></textarea><img src="after.png">',
                  '<title><!-- </title> --><img src="after.png">'):
        check('check_image_dims: unsized raster after a raw-text body is flagged (%r)' % _case[:28],
              any('after.png' in f for f in check_site.find_imgs_missing_dims(_case)),
              repr(check_site.find_imgs_missing_dims(_case)))
    # a browser does NOT self-close a raw-text element: <title/> opens RCDATA until </title>/EOF,
    # so the following <img> is inside the title (renders nothing) and must NOT be flagged.
    _selfclose = '<title/><img src="intitle.png">'
    check('check_image_dims: <img> after a self-closed <title/> is inside RCDATA (not flagged)',
          not any('intitle.png' in f for f in check_site.find_imgs_missing_dims(_selfclose)),
          repr(check_site.find_imgs_missing_dims(_selfclose)))
    # html5lib DECODES character refs, so a crafted src must not inject a control char (e.g. a
    # newline forging a CI ::warning:: line, or an ANSI escape) into the finding string. The json
    # serialization keeps it one line with no raw control byte (the newline becomes an escape).
    _inject = check_site.find_imgs_missing_dims(
        '<img src="x&#10;::warning::y.png" ' + chr(0x1b) + 'bad="z">')
    check('check_image_dims: decoded control chars in src/name are escaped, not injected',
          _inject and not any(any(ord(c) < 0x20 or ord(c) == 0x7f for c in f) for f in _inject),
          repr(_inject))
    # two <img>s with the SAME src but different other attrs are DISTINCT findings, so an
    # exact-match baseline entry for one cannot silently suppress a second (new) occurrence.
    _dup = check_site.find_imgs_missing_dims(
        '<img src="hero.png" alt="accepted"><img src="hero.png" alt="new regression">')
    check('check_image_dims: same-src imgs with different attrs are distinct findings',
          len(set(_dup)) == 2, repr(_dup))
    check('check_image_dims invoked from main()', 'check_image_dims(root' in main_body)

    # check_links: a '..'-traversal target that escapes the site root is a BROKEN
    # link (it would 404 on the deployed site), never validated against some
    # unrelated real file that happens to exist on the test host.
    def _links_failures(root, **kw):
        failures: list[str] = []
        check_site.check_links(root, failures, **kw)
        return failures
    # '#top' (ASCII case-insensitive) and the empty fragment are HTML special fragments:
    # with no matching id they resolve to the top of the document, so they are NEVER a
    # broken anchor. A genuinely missing fragment is still flagged. (Regression: the gate
    # emitted a false "broken in-page anchor #top" on ~every wiki page.)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head><body>'
               '<a href="#top">top</a><a href="#TOP">TOP</a>'
               '<a href="#missing">x</a></body></html>')
        fails = _links_failures(root)
        check('check_links: #top special fragment is not a broken anchor',
              not any('top' in f.lower() for f in fails), repr(fails))
        check('check_links: a real missing in-page anchor is still flagged',
              any('#missing' in f for f in fails), repr(fails))
    # F1: the '#top' exemption applies to a CROSS-PAGE / other-page target too, not
    # only the same-page (#self) branch. A link other.html#top (or #TOP) to a page
    # with no id=top is NOT a broken anchor; a genuinely missing cross-page anchor
    # IS still flagged. (Regression: the 'targets missing #frag' cross-page branch
    # lacked the exemption the #self branch already had.)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head><body>'
               '<a href="other.html#top">t</a><a href="other.html#TOP">T</a>'
               '<a href="other.html#realmissing">m</a></body></html>')
        _write(root, 'other.html',
               '<!doctype html><html><head><title>o</title></head><body>'
               '<p>no matching ids here</p></body></html>')
        fails = _links_failures(root)
        check('check_links: cross-page #top/#TOP is not a missing anchor',
              not any('#top' in f.lower() for f in fails), repr(fails))
        check('check_links: a real missing cross-page anchor is still flagged',
              any('#realmissing' in f for f in fails), repr(fails))
    # Special:Search `#q=<query>` is a SEARCH QUERY the page's own JS consumes (reads
    # location.hash `#q=`), NOT a DOM id -- so it is never a dangling anchor. The
    # exemption is keyed on the CLASS (the search page + a q= query fragment), so a
    # non-q fragment on the search page, and a `#q=` on any OTHER page, are still
    # flagged. (Regression: the anchor check flagged `Special:Search#q=...` as a
    # "targets missing #q=..." dangling anchor.)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'wiki/Special:Search.html',
               '<!doctype html><html><head><title>s</title></head><body>'
               '<input id="search-input"></body></html>')
        _write(root, 'wiki/Root.html',
               '<!doctype html><html><head><title>r</title></head><body>'
               '<a href="./Special:Search#q=compartmentalization">search</a>'
               '<a href="./Special:Search#notaquery">bad</a>'
               # Encoded `%26q=`: app.js matches /(?:^|&)q=/ against the RAW location.hash
               # (decoding only the captured value), so `%26q=` has NO leading `&` to the
               # browser regex -- search never activates and it IS a dead anchor. The
               # exemption must run on the encoded frag, not the decoded `&q=`, or it
               # false-passes this. (Regression: the check decoded the frag first, so this
               # dead anchor was wrongly exempted -- a gate false negative.)
               '<a href="./Special:Search#%26q=tor">encq</a>'
               '<a href="./Root#q=compartmentalization">selfquery</a></body></html>')
        fails = _links_failures(root)
        check('check_links: Special:Search #q= query fragment is not a dangling anchor',
              not any('Special:Search#q=' in f for f in fails), repr(fails))
        check('check_links: a non-query fragment on the search page is still flagged',
              any('#notaquery' in f for f in fails), repr(fails))
        check('check_links: an ENCODED %26q= on the search page is still flagged '
              '(browser keeps location.hash encoded; app.js does not activate search)',
              any('%26q=tor' in f for f in fails), repr(fails))
        check('check_links: a #q= fragment on a non-search page is still flagged',
              any('./Root#q=' in f for f in fails), repr(fails))
    # A browser normalizes a URL before resolving (WHATWG): trim leading/trailing space, drop inner
    # tab/newline/CR, fold '\' to '/' -- case-preserving (the on-disk filename is case-sensitive).
    check('_url_path_norm trims ends + inner tab/newline, folds backslash, keeps case',
          check_site._url_path_norm(' /My\tStyle\n.css ') == '/MyStyle.css'
          and check_site._url_path_norm('a\\b\\c.css') == 'a/b/c.css', 'url path norm')
    # The link checker must apply that same normalization, so a link to an existing file carrying
    # such noise is NOT broken -- and it must agree with _page_css_texts. (Regression: the raw-path
    # resolver reported ' /app.css ' and 'a\b.css' as broken internal links.)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'app.css', 'body{}')
        _write(root, 'sub/app.css', 'body{}')
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head><body>'
               '<a href=" /app.css ">s</a><a href="sub\\app.css">b</a></body></html>')
        fails = _links_failures(root)
        check('check_links: whitespace/backslash href resolves, not broken',
              not any('broken internal link' in f for f in fails), repr(fails))
    cands = check_site._abs_candidates('../../etc/hostname', ['/nonexistent-root'])
    check('_abs_candidates clamps a root-escaping path into the root',
          bool(cands) and all(c.startswith('/nonexistent-root/') for c in cands)
          and cands[0] == '/nonexistent-root/etc/hostname', repr(cands))
    with tempfile.TemporaryDirectory() as root, \
            tempfile.TemporaryDirectory() as outside:
        # A decoy file OUTSIDE the root; a relative '..'-link that lands on it
        # must still be reported broken (throwaway decoy, not a system file).
        with open(os.path.join(outside, 'decoy.html'), 'w',
                  encoding='utf-8') as decoy_fh:
            decoy_fh.write('x')
        rel = os.path.relpath(os.path.join(outside, 'decoy.html'),
                              os.path.join(root, 'sub'))
        _write(root, 'sub/index.html', '<a href="%s">x</a>' % rel)
        check('root-escaping relative link reported broken',
              any('broken internal link' in f for f in _links_failures(root)),
              repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<a href="/sub/">x</a>')
        _write(root, 'sub/index.html', '<p>ok</p>')
        check('same-root link still resolves', _links_failures(root) == [],
              repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A percent-encoded internal link must resolve to the generator's DECODED
        # on-disk filename ('my%20page.html' -> 'my page.html'); without the decode
        # the lookup hits the literal encoded name, absent on disk -> false broken.
        _write(root, 'index.html', '<a href="my%20page.html">x</a>')
        _write(root, 'my page.html', '<p>ok</p>')
        check('percent-encoded internal link resolves to the decoded file',
              _links_failures(root) == [], repr(_links_failures(root)))
    # A percent-encoded FRAGMENT must be decoded before being matched against an
    # element id (a browser does): '#%74op' is the #top special fragment, and
    # '#se%63tion' names the real id 'section' (same-page AND cross-page). All three
    # resolve -> NO failure. Without the decode the raw encoded form matches nothing,
    # so the gate false-fails -- the signal is the failure COUNT, not a substring (the
    # raw '%74op'/'se%63tion' do not even contain 'top'/'section').
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head><body>'
               '<h2 id="section">S</h2>'
               '<a href="#%74op">top</a><a href="#se%63tion">s</a>'
               '<a href="other.html#se%63tion">x</a></body></html>')
        _write(root, 'other.html',
               '<!doctype html><html><head><title>o</title></head><body>'
               '<h2 id="section">S</h2></body></html>')
        check('check_links: percent-encoded fragments decode before the id match',
              _links_failures(root) == [], repr(_links_failures(root)))
    # Guard the exemption did not over-reach: a genuinely absent (decoded) fragment
    # is still flagged, same-page and cross-page.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><head><title>t</title></head><body>'
               '<a href="#re%61lgone">a</a>'
               '<a href="other.html#re%61lgone">b</a></body></html>')
        _write(root, 'other.html',
               '<!doctype html><html><head><title>o</title></head><body>'
               '<p>no ids</p></body></html>')
        fails = _links_failures(root)
        check('check_links: a decoded-but-absent fragment is still flagged twice',
              len(fails) == 2 and all('realgone' in f for f in fails), repr(fails))

    # Payment / non-http URI schemes are external, not internal relative links:
    # bitcoin:/monero:/ethereum: have no file on disk, so the pre-fix list (only
    # mailto/tel/data/javascript) treated them as internal -> false broken link.
    # resolve_internal must return None (not a ('file', ...) candidate tuple).
    with tempfile.TemporaryDirectory() as root:
        page = os.path.join(root, 'index.html')
        check('resolve_internal: bitcoin: payment URI -> None',
              check_site.resolve_internal(
                  root, page,
                  'bitcoin:3DaJWfHyLv4RVnvMD7K2Mz2AX2r3fwiQwV') is None)
        check('resolve_internal: monero: payment URI -> None',
              check_site.resolve_internal(
                  root, page,
                  'monero:84ozcSohQfoV6nRgGfaQ8uBvWphXAH8zDTTuotVnJWF1J'
                  'MNQfvgNFdbEo4ZnJ9hxPMeYfJuUoWGH3MRaXCfbYk8sFFgm4XL') is None)
    # /automated-test-results/ is a project-Pages repo: external to the homepage repo alone, but
    # verified in a tree that holds it (site-deploy composes one).
    with tempfile.TemporaryDirectory() as root:
        page = os.path.join(root, 'index.html')
        link = '/automated-test-results/run1/'
        check('resolve_internal: project-Pages path absent from the tree -> None',
              check_site.resolve_internal(root, page, link, navigational=True) is None)
        check('resolve_internal: a similarly named path is still verified',
              check_site.resolve_internal(root, page, '/automated-test-results-x/',
                                          navigational=True) is not None)
        check('resolve_internal: ".." out of a project-Pages path is still verified',
              check_site.resolve_internal(root, page, '/automated-test-results/../missing',
                                          navigational=True) is not None)
        _write(root, 'automated-test-results/index.html', '<main>r</main>')
        check('resolve_internal: project-Pages path present in the tree -> verified',
              check_site.resolve_internal(root, page, link, navigational=True) is not None)
    with tempfile.TemporaryDirectory() as root:
        # bitcoin: link in a page must NOT be reported broken (end-to-end).
        _write(root, 'index.html',
               '<a href="bitcoin:3DaJWfHyLv4RVnvMD7K2Mz2AX2r3fwiQwV">donate</a>')
        check('check_links: payment URI link is not a broken internal link',
              _links_failures(root) == [], repr(_links_failures(root)))

    # MediaWiki clean-URL serving: /X is served as X.html EVEN when the title X
    # has a dot (a false extension). The pre-fix code added the .html fallback
    # only for an extensionless base, so 'File:Foo.svg' (ext '.svg') and
    # 'Apparmor.d' (ext '.d') false-failed though the generator serves them.
    with tempfile.TemporaryDirectory() as root:
        # A MediaWiki File: namespace link, emitted by the generator as './File:'
        # (leading './'), served from File:Computer-laptop.svg.html on disk.
        _write(root, 'wiki/ISO.html',
               '<a href="./File:Computer-laptop.svg">img</a>')
        _write(root, 'wiki/File:Computer-laptop.svg.html', '<p>description</p>')
        check('check_links: dotted File: title resolves via .html fallback',
              _links_failures(root) == [], repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A dotted page title linked absolutely: /wiki/Apparmor.d -> Apparmor.d.html
        _write(root, 'index.html', '<a href="/wiki/Apparmor.d">apparmor</a>')
        _write(root, 'wiki/Apparmor.d.html', '<p>page</p>')
        check('check_links: dotted page title resolves via .html fallback',
              _links_failures(root) == [], repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # The .html clean-URL fallback must NOT mask a genuinely missing page:
        # /nope with no nope.html on disk is STILL a broken link.
        _write(root, 'index.html', '<a href="/nope">x</a>')
        check('check_links: genuinely missing page still reported broken',
              any('broken internal link' in f for f in _links_failures(root)),
              repr(_links_failures(root)))

    # R2-1: the clean-URL X.html fallback is NAVIGATIONAL-ONLY (<a>/<area> href).
    # A subresource LOAD is fetched as-named, so a MISSING subresource must NOT be
    # masked by a same-name .html sibling -- the browser would 404 the image/script.
    with tempfile.TemporaryDirectory() as root:
        # (a) <img src="photo.webp"> with photo.webp ABSENT but photo.webp.html
        # present: STILL broken. (FAILS on pre-fix, where the unconditional .html
        # fallback resolved the image to its .html sibling and hid the 404.)
        _write(root, 'index.html', '<img src="photo.webp">')
        _write(root, 'photo.webp.html', '<p>not an image</p>')
        check('check_links: missing subresource not masked by a .html sibling (img src)',
              any('broken internal link' in f for f in _links_failures(root)),
              repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Same, for the other resource loads: a <script src>, <link href>, and
        # <source src> each absent with only a .html sibling -> all broken.
        _write(root, 'index.html',
               '<script src="app.js"></script>'
               '<link rel="stylesheet" href="style.css">'
               '<video><source src="clip.mp4"></video>')
        for sib in ('app.js.html', 'style.css.html', 'clip.mp4.html'):
            _write(root, sib, '<p>x</p>')
        fails = _links_failures(root)
        check('check_links: missing <script>/<link>/<source> not masked by .html siblings',
              sum('broken internal link' in f for f in fails) == 3, repr(fails))
    with tempfile.TemporaryDirectory() as root:
        # (b) a NAVIGATIONAL relative link to a dotted wiki title STILL resolves via
        # the .html fallback (the wiki-clean-URL fix is preserved for <a href>).
        _write(root, 'index.html', '<a href="wiki/Apparmor.d">apparmor</a>')
        _write(root, 'wiki/Apparmor.d.html', '<p>page</p>')
        check('check_links: navigational wiki clean-URL link still resolves (relative)',
              _links_failures(root) == [], repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # (c) a MediaWiki File: namespace link (navigational) still resolves via .html.
        _write(root, 'index.html', '<a href="./File:X.png">img</a>')
        _write(root, 'File:X.png.html', '<p>description</p>')
        check('check_links: navigational File: clean-URL link still resolves',
              _links_failures(root) == [], repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # (d) a genuinely-missing navigational link (no .html on disk) is still broken.
        _write(root, 'index.html', '<a href="wiki/Nope">x</a>')
        check('check_links: missing navigational link still reported broken',
              any('broken internal link' in f for f in _links_failures(root)),
              repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # FIX B: an <iframe src> (and <frame src>) loads a browsing-context
        # DOCUMENT, so the clean-URL .html fallback applies like a navigation --
        # embed.html satisfies src="embed". (FAILS pre-fix, where iframe src was a
        # LOAD and the missing clean URL read as broken.)
        _write(root, 'index.html',
               '<iframe src="embed"></iframe><frame src="embed2">')
        _write(root, 'embed.html', '<p>page</p>')
        _write(root, 'embed2.html', '<p>page</p>')
        check('check_links: iframe/frame src resolves via the .html fallback',
              _links_failures(root) == [], repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Counter-canary (FIX B scope): an <img src> is a resource LOAD, never
        # navigational -- an absent x.webp with only x.webp.html present is STILL
        # broken (unchanged by FIX B).
        _write(root, 'index.html', '<img src="x.webp">')
        _write(root, 'x.webp.html', '<p>not an image</p>')
        check('check_links: img src still broken (not navigational)',
              any('broken internal link' in f for f in _links_failures(root)),
              repr(_links_failures(root)))

    # R2-1 rel-aware <link>: a <link rel="canonical"> (and other non-fetching rels)
    # names a PAGE URL served as a clean URL, so the .html fallback applies and a
    # root-relative canonical to a real page resolves -- NOT a broken link. (This is
    # the real false positive the naive (a/area)-only rule produced on the whonix
    # wiki: <link rel="canonical" href="/wiki/Whonix-Host"> with Whonix-Host.html on
    # disk.) A FETCHING <link> (stylesheet/icon/preload/...) stays a LOAD: no
    # fallback, so a missing one is still broken.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'wiki/ISO.html',
               '<link rel="canonical" href="/wiki/Whonix-Host">')
        _write(root, 'wiki/Whonix-Host.html', '<p>page</p>')
        check('check_links: canonical <link> to a clean page URL resolves (not broken)',
              _links_failures(root) == [], repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A stylesheet <link> is a LOAD: an absent s.css with only s.css.html present
        # is STILL broken (no clean-URL masking of a missing subresource).
        _write(root, 'index.html', '<link rel="stylesheet" href="/s.css">')
        _write(root, 's.css.html', '<p>x</p>')
        check('check_links: stylesheet <link> load not masked by a .html sibling',
              any('broken internal link' in f for f in _links_failures(root)),
              repr(_links_failures(root)))

    # R2-1 at the resolver level: _abs_candidates adds the X.html fallback ONLY when
    # navigational, never for a subresource load; the index.html dir-candidate is
    # unaffected by the flag.
    nav = check_site._abs_candidates('wiki/Apparmor.d', ['/r'], navigational=True)
    load = check_site._abs_candidates('wiki/Apparmor.d', ['/r'], navigational=False)
    check('_abs_candidates: navigational adds the .html fallback',
          any(c.endswith('wiki/Apparmor.d.html') for c in nav), repr(nav))
    check('_abs_candidates: a load gets NO .html fallback',
          not any(c.endswith('wiki/Apparmor.d.html') for c in load), repr(load))
    check('_abs_candidates: navigational defaults to False (safe: no masking)',
          check_site._abs_candidates('wiki/Apparmor.d', ['/r']) == load, repr(load))
    nav_dir = check_site._abs_candidates('d/', ['/r'], navigational=False)
    check('_abs_candidates: index.html dir-candidate is independent of navigational',
          any(c.endswith('d/index.html') for c in nav_dir), repr(nav_dir))

    # FIX B at the predicate level: iframe/frame src navigate a browsing-context
    # document (clean-URL .html fallback applies); img src is a resource LOAD.
    check('_is_navigational: iframe src is navigational',
          check_site._is_navigational('iframe', 'src', {'src': 'embed'}))
    check('_is_navigational: frame src is navigational',
          check_site._is_navigational('frame', 'src', {'src': 'embed'}))
    check('_is_navigational: img src is NOT navigational',
          not check_site._is_navigational('img', 'src', {'src': 'x.webp'}))

    # check_supply_chain: srcset candidates and fetching <link> rels are external
    # subresource LOADS too (Extractor records only href/src for the tag loop).
    def _supply_failures(root):
        failures: list[str] = []
        check_site.check_supply_chain(root, failures)
        return failures
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<img srcset="https://example.com/a.webp 2x">')
        check('external srcset flagged by supply-chain',
              any('srcset' in f and 'a.webp' in f
                  for f in _supply_failures(root)), repr(_supply_failures(root)))
        _write(root, 'index.html', _page % '<img srcset="/a.webp 2x">')
        check('same-origin srcset passes supply-chain',
              _supply_failures(root) == [], repr(_supply_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<link rel="stylesheet" href="https://example.com/s.css">')
        check('external stylesheet link flagged',
              any('s.css' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))
        _write(root, 'index.html',
               _page % '<link rel="canonical" href="https://example.com/">')
        check('external canonical link NOT flagged (metadata)',
              _supply_failures(root) == [], repr(_supply_failures(root)))
    # A UTF-16-BOM stylesheet must still be TOKENIZED (a browser decodes CSS by BOM):
    # its @import of an external sheet is flagged, exactly as the UTF-8 form is. Reading
    # it as UTF-8/errors='replace' turns every char to U+FFFD and silently MISSES the
    # external load the browser still performs -- a fabricated clean pass.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="s.css">')
        with open(os.path.join(root, 's.css'), 'wb') as handle:
            handle.write('@import "https://evil.example/x.css";'.encode('utf-16'))
        check('UTF-16-BOM CSS external @import is still flagged (not silently missed)',
              any('evil.example' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))

    # _is_external matches browser URL parsing: case, whitespace, backslash.
    check('_is_external: HTTPS scheme (case-insensitive)',
          check_site._is_external('HTTPS://example.com/x'))
    check('_is_external: leading whitespace trimmed',
          check_site._is_external('  //example.com/x'))
    check('_is_external: backslash treated as slash',
          check_site._is_external('\\\\example.com/x')
          and check_site._is_external('/\\example.com/x'))
    check('_is_external: a same-origin path is not external',
          not check_site._is_external('/local/x'))

    # Browser-style '..' clamping: an in-root '..' link RESOLVES (not broken),
    # and a protocol-relative external link is external (not a broken internal).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>home</p>')
        _write(root, 'sub/page.html', '<a href="../index.html">home</a>')
        check('in-root .. link resolves (clamped like a browser)',
              _links_failures(root) == [], repr(_links_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<a href="//other.example.com/p">x</a>')
        check('protocol-relative link is external, not a broken internal link',
              _links_failures(root) == [], repr(_links_failures(root)))

    # supply-chain: external CSS url() (inline, and a .css file) is a load.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page %
               '<div style="background:url(https://example.com/p.webp)">x</div>')
        check('external inline CSS url() flagged by supply-chain',
              any('CSS url()' in f and 'p.webp' in f
                  for f in _supply_failures(root)), repr(_supply_failures(root)))
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="/s.css">')
        _write(root, 's.css', 'body{background:url(https://example.com/bg.webp)}')
        check('external .css url() flagged by supply-chain',
              any('bg.webp' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))

    # supply-chain: an external <object data=...> is a load (previously a dead
    # RESOURCE_ATTR entry, now live via the Extractor).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<object data="https://example.com/x.swf"></object>')
        check('external <object data> flagged by supply-chain',
              any('x.swf' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))

    # srcset via the HTML parser: an unquoted attribute is caught; a srcset
    # substring in a CODE SAMPLE (text, not an attribute) is NOT a false load.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<img srcset=https://example.com/a.webp>')
        check('unquoted external srcset flagged',
              any('a.webp' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))
        _write(root, 'index.html',
               _page % '<code>srcset="https://example.com/z.webp"</code>')
        check('srcset in a code sample is not a false load',
              _supply_failures(root) == [], repr(_supply_failures(root)))

    # check_footer: a family link appearing AFTER </footer> must not mask a
    # missing one inside the footer.
    def _footer_failures(root):
        failures: list[str] = []
        check_site.check_footer(root, failures)
        return failures
    with tempfile.TemporaryDirectory() as root:
        fam = list(check_site.FAMILY.values())
        _write(root, 'index.html',
               '<footer>%s</footer>\n<!-- %s -->' % (fam[0], ' '.join(fam[1:])))
        check('family links after </footer> do not mask missing ones',
              len(_footer_failures(root)) == len(fam) - 1,
              repr(_footer_failures(root)))

    # check_banner: the status-pill compliance check must not depend on
    # class="status" being the pill's first attribute.
    def _banner_failures_attr_order(root):
        failures: list[str] = []
        check_site.check_banner(root, failures)
        return failures
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<span id="x" class="status">working</span>')
        check('banner pill checked regardless of attribute order',
              any('status banner' in f for f in _banner_failures_attr_order(root)),
              repr(_banner_failures_attr_order(root)))
        _write(root, 'index.html',
               '<span id="x" class="status">review needed</span>')
        check('compliant banner passes regardless of attribute order',
              _banner_failures_attr_order(root) == [], repr(_banner_failures_attr_order(root)))

    # A dotted directory name ('blog.v2/') is a page dir, not a file extension.
    dotted = check_site._abs_candidates('blog.v2/', ['/nonexistent-root'])
    check('_abs_candidates adds index.html for a dotted dir name',
          any(c.endswith('blog.v2/index.html') for c in dotted), repr(dotted))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<a href="/blog.v2/">x</a>')
        _write(root, 'blog.v2/index.html', '<p>ok</p>')
        check('link to a dotted-name directory resolves',
              _links_failures(root) == [], repr(_links_failures(root)))

    # subsite mount matches on a PATH boundary, not a bare string prefix.
    mounted = check_site.resolve_internal(
        '/root', '/root/p.html', '/sub-extra/x',
        mount='/sub', parent_roots=('/parent',))
    check('mount prefix requires a path boundary (sibling not swallowed)',
          mounted == ('file',
                      check_site._abs_candidates('sub-extra/x', ['/parent']), '', '')
          and all('/root/-extra' not in c for c in mounted[1]), repr(mounted))

    # _is_external sees the control-char and scheme-relative forms a browser
    # accepts (WHATWG strips tab/newline before scheme matching).
    check('_is_external: newline embedded WITHIN the scheme',
          check_site._is_external('ht\ntps://example.com/x'))
    check('_is_external: scheme-relative http: form',
          check_site._is_external('http:example.com/x'))

    # supply-chain: an external CSS @import (bare-string form) is a load.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<style>@import "https://example.com/s.css";</style>')
        check('external CSS @import flagged by supply-chain',
              any('s.css' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))

    # footer: an <article>/<section> footer BEFORE the site footer must not hide
    # the site footer's family links.
    with tempfile.TemporaryDirectory() as root:
        fam = list(check_site.FAMILY.values())
        _write(root, 'index.html',
               '<article><footer>article footer</footer></article>'
               '<footer>%s</footer>' % ' '.join(fam))
        check('article footer before site footer does not mask family links',
              _footer_failures(root) == [], repr(_footer_failures(root)))

    # check_no_inline_script: a javascript: URL with an embedded tab is caught.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<a href="jav\tascript:x()">y</a>')
        check('obfuscated javascript: URL (embedded tab) flagged',
              any('javascript:' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    # check_toc_complete: a .cat section missing from the on-this-page TOC is flagged;
    # a complete TOC is clean; a non-section TOC anchor does not force a false positive.
    def _toc_failures(root):
        failures: list[str] = []
        check_site.check_toc_complete(root, failures)
        return failures
    _toc_nav = ('<nav class="toc"><ul>%s</ul></nav>')
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _toc_nav % '<li><a href="#one">One</a></li>'
               + '<section class="cat" id="one">a</section>'
               + '<section class="cat" id="two">b</section>')   # #two absent from TOC
        _tf = _toc_failures(root)
        check('toc-complete flags a section missing from the TOC',
              any('#two' in f for f in _tf), repr(_tf))
        check('toc-complete does not flag the listed section',
              not any('#one' in f for f in _tf), repr(_tf))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _toc_nav % ('<li><a href="#one">One</a></li>'
                           '<li><a href="#row-x">Row</a></li>')   # a non-section anchor
               + '<section class="cat" id="one">a</section>')
        check('toc-complete clean when every .cat section is listed',
              _toc_failures(root) == [], repr(_toc_failures(root)))
    with tempfile.TemporaryDirectory() as root:                  # no TOC -> exempt
        _write(root, 'index.html', '<section class="cat" id="lonely">x</section>')
        check('toc-complete exempts a page with no on-this-page TOC',
              _toc_failures(root) == [], repr(_toc_failures(root)))

    # check_repro_raw: a Reproduce box must show the raw attack in a traditional
    # tool, never pipe the payload into a safety/neutralizer tool (that is the
    # Mitigation box). Canaries reproduce the exact pre-change bug.
    def _repro_failures(root):
        failures: list[str] = []
        check_site.check_repro_raw(root, failures)
        return failures

    _repro = ('<div class="repro"><div class="reprohd">'
              '<a class="repro-try" href="#try">Reproduce</a></div>'
              '<div class="copybox"><code class="cmd">%s</code>'
              '<button class="copybtn" type="button" hidden>Copy</button></div></div>')
    _mitig = ('<div class="mitig"><div class="mitighd">'
              '<a class="mitig-try" href="#how">Mitigation</a></div>'
              '<div class="copybox"><code class="cmd">%s</code>'
              '<button class="copybtn" type="button" hidden>Copy</button></div></div>')

    # A: the pre-change bug -- a Reproduce box piping the payload into stcat.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _repro % 'base64 -d poc/x/payload.b64 | stcat')
        fails = _repro_failures(root)
        check('repro-raw flags stcat in a Reproduce box',
              any('stcat' in f for f in fails), repr(fails))

    # B: the fixed form -- decode to a file, then bare cat -- must pass.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _repro % 'base64 -d poc/x/payload.b64 &gt; payload'
               + _repro % 'cat payload')
        check('repro-raw passes base64-decode + cat',
              _repro_failures(root) == [], repr(_repro_failures(root)))

    # C: the safety tool in a Mitigation box (not .repro) must NOT be flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _repro % 'cat payload' + _mitig % 'stcat payload')
        check('repro-raw ignores a safety tool in a .mitig box',
              _repro_failures(root) == [], repr(_repro_failures(root)))

    # D: unicode-show / text-safety-scan / git-diff-review are caught too, and
    # stcatn (superstring of stcat) does not slip a bare stcat past the match.
    for bad in ('base64 -d poc/x/payload.b64 | unicode-show /dev/stdin',
                'text-safety-scan changelog',
                'git -c diff.external=git-diff-review diff master..x',
                'base64 -d poc/x/payload.b64 | stcatn'):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html', _repro % bad)
            check('repro-raw flags %r' % bad.split()[-1],
                  _repro_failures(root) != [], bad)

    # E: plain git diff and a normal paste (no neutralizer) pass.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _repro % 'git diff master..type/submodule-bump'
               + _repro % 'wl-copy &lt; paste.payload')
        check('repro-raw passes git diff + wl-copy',
              _repro_failures(root) == [], repr(_repro_failures(root)))

    # F: the check must be WIRED into main() -- a defined-but-uncalled check
    # enforces nothing (the image gate shipped that way once).
    check('check_repro_raw is invoked from main()',
          'check_repro_raw(root, failures)' in main_body)

    # ---- Hardening batch (15 reviewer findings) -----------------------------
    # Each block asserts the fixed behavior and, by construction, FAILS on the
    # pre-fix check_site.py (test-per-bug). F15 is by-design (see the note below).

    # F1: a CSS comment between url()/@import and the value must not hide an
    # external load -- a browser strips /* */ before tokenizing. Pre-fix the
    # comment defeated the scan and the load shipped undetected.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<style>a{background:url(/*x*/"https://example.com/x.png")}</style>')
        check('supply-chain flags url() past a CSS comment',
              any('x.png' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))
        _write(root, 'index.html',
               _page % '<style>@import /*c*/"https://example.com/s.css";</style>')
        check('supply-chain flags @import past a CSS comment',
              any('s.css' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))

    # F2: a leading C0 control byte must not defeat javascript: detection (a
    # browser strips it, so it still executes). F9: NBSP is NOT stripped (a real
    # parser keeps it), so a bare NBSP+http is not a false external. chr() keeps
    # the control byte out of the source literally.
    check('_url_norm strips a leading C0 control (\\x01javascript:)',
          check_site._url_norm(chr(1) + 'javascript:x').startswith('javascript:'))
    check('_url_norm does not strip NBSP (no false external)',
          not check_site._is_external(chr(0xa0) + 'http://example.com/x'))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<a href="%sjavascript:x()">y</a>' % chr(1))
        check('C0-obfuscated javascript: URL flagged',
              any('javascript:' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    # F3-F6: external subresource loads via attrs the base RESOURCE_ATTR map
    # missed -- legacy background=, <video poster>, SVG <image>/<use>
    # href/xlink:href, and <input type=image src> -- must all be gated.
    for _markup, _needle in (
            ('<body background="https://example.com/bg.png">x</body>', 'bg.png'),
            ('<video poster="https://example.com/p.png" src="/v.webm"></video>', 'p.png'),
            ('<svg><image href="https://example.com/i.png"/></svg>', 'i.png'),
            ('<svg><use xlink:href="https://example.com/s.svg#i"/></svg>', 's.svg'),
            ('<input type="image" src="https://example.com/btn.png">', 'btn.png')):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html', _page % _markup)
            check('supply-chain gates external load %r' % _needle,
                  any(_needle in f for f in _supply_failures(root)),
                  repr(_supply_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Canary: a non-image <input src> is not a load, so it is not falsely gated.
        _write(root, 'index.html', _page % '<input type="text" src="https://example.com/x">')
        check('non-image <input src> not gated as a load',
              _supply_failures(root) == [], repr(_supply_failures(root)))

    # F7: an <iframe srcdoc="..."> is a nested document; inline script and
    # external loads inside it must be audited (they were invisible before).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<iframe srcdoc="&lt;script&gt;evil()&lt;/script&gt;"></iframe>')
        check('inline <script> inside iframe srcdoc flagged',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<iframe srcdoc="&lt;img src=https://example.com/x.png&gt;"></iframe>')
        check('external load inside iframe srcdoc flagged',
              any('x.png' in f for f in _supply_failures(root)),
              repr(_supply_failures(root)))

    # F8: a valid but non-canonically-spaced default-src (two spaces) must pass --
    # the check reads the parsed directive, not an exact substring.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (_csp % "'self'", ''))
        _base = _csp_failures(root)
        _write(root, 'index.html', _cpage % (
            (_csp % "'self'").replace("default-src 'none'", "default-src  'none'"), ''))
        check("double-spaced default-src 'none' still passes",
              _base == [] and _csp_failures(root) == [], repr(_csp_failures(root)))

    # F10: the status pill must be found regardless of quote style or extra
    # classes (a raw class="status" substring missed both).
    check('single-quoted status pill still checked',
          _banner_failures(_page % "<span class='status'>working</span>") != [])
    check('multi-class status pill still checked',
          _banner_failures(_page % '<span class="status pill">working</span>') != [])
    check('multi-class compliant status pill passes',
          _banner_failures(_page % '<span class="status pill">review needed</span>') == [])

    # F11: a <footer> that exists only inside an HTML comment must read as "no
    # <footer>" (parsed, comments excluded), not emit misdirected missing-family-
    # link errors off the commented markup.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!-- <footer>%s</footer> -->' % ' '.join(check_site.FAMILY.values()))
        _ff = _footer_failures(root)
        check('comment-only footer reports no <footer>',
              _ff == ['index.html: no <footer>'], repr(_ff))

    # F12: a <nav> carrying an attribute (aria-label) must still yield the header
    # nav, so the page is not silently dropped from the nav-consistency
    # comparison; a single-quoted href is captured too.
    check('header nav with an attribute is still parsed',
          check_site._header_nav(
              '<header><nav aria-label="Main"><a href="/">H</a></nav></header>')
          == (('H', '/'),))
    check('single-quoted nav href is captured',
          check_site._header_nav("<header><nav><a href='/x'>H</a></nav></header>")
          == (('H', '/x'),))

    def _nav_failures(root):
        failures: list[str] = []
        check_site.check_nav(root, failures)
        return failures
    with tempfile.TemporaryDirectory() as root:
        # End-to-end: a page whose header nav differs is now compared (pre-fix its
        # nav attribute made _header_nav return None and the drop hid the diff).
        _nav = '<header><nav%s><a href="/">Home</a>%s</nav></header>'
        _write(root, 'a.html', _nav % ('', '<a href="/faq/">FAQ</a>'))
        _write(root, 'b.html', _nav % ('', '<a href="/faq/">FAQ</a>'))
        _write(root, 'c.html', _nav % (' aria-label="Main"', ''))
        _nf = _nav_failures(root)
        check('nav inconsistency on a page with a nav attribute is caught',
              any('c.html' in f and 'FAQ' in f for f in _nf), repr(_nf))

    # F13: a low-contrast text color expressed as rgb(%), hsl(), or a var() chain
    # must still be caught (pre-fix _parse_color returned None and skipped it).
    for _val, _label in (('rgb(85%,22%,20%)', 'rgb-percent'),
                         ('hsl(3,68%,52%)', 'hsl'),
                         ('var(--brand);--brand:#d83933', 'var-chain')):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
            _write(root, 'style.css',
                   ':root{--bg:#f3f2ee;--accent:%s}.kicker{color:var(--accent)}' % _val)
            check('low-contrast %s accent flagged' % _label,
                  any('--accent' in f for f in _ct_failures(root)), repr(_ct_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # Both-way canary: a high-contrast hsl (black) must pass -- proves the math
        # runs on the parsed color, not a constant flag.
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:hsl(0,0%,0%)}.kicker{color:var(--accent)}')
        check('high-contrast hsl (black) accent passes',
              _ct_failures(root) == [], repr(_ct_failures(root)))

    # F14: a version token (v2023-01) is not a dated claim and must not false-fail;
    # a genuinely aged dated claim still does.
    def _fresh_failures(root):
        failures: list[str] = []
        check_site.check_freshness(root, failures)
        return failures
    _saved_today = os.environ.get('CHECK_SITE_TODAY')
    os.environ['CHECK_SITE_TODAY'] = '2026-09-14'
    try:
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html', _page % '<p>updated in v2023-01 release notes</p>')
            check('version string v2023-01 is not flagged as a dated claim',
                  _fresh_failures(root) == [], repr(_fresh_failures(root)))
            _write(root, 'index.html', _page % '<p>as of 2020-01-01 the data held</p>')
            check('a genuinely aged dated claim is still flagged',
                  any('dated claim' in f for f in _fresh_failures(root)),
                  repr(_fresh_failures(root)))
    finally:
        if _saved_today is None:
            os.environ.pop('CHECK_SITE_TODAY', None)
        else:
            os.environ['CHECK_SITE_TODAY'] = _saved_today

    # F15 (by-design, NOT changed): html_files() skips a .html with a same-basename
    # image sibling because that is the render-source convention (logo-wide.html ->
    # logo-wide.webp), asserted by case 12 above. The theoretical over-broadening (a
    # content page coincidentally named like a screenshot) has no reliable structural
    # signal to tighten on without breaking case 12, and the sites' naming avoids it.

    # ---- Reconcile batch (ai-review round on the hardening) -----------------
    # Edges in the first batch's own new code (a naive CSS-comment strip, color
    # parsing, srcdoc recursion) plus a pre-existing CSP gap. Each FAILS on the
    # first-batch check_site.py and passes now.

    # CSS-comment stripping must be string-aware: a /* inside a "..." string is not
    # a comment, so a url()/@import between a `content:"/*"` and `content:"*/"` pair
    # must still be seen (a naive strip hid it -- a regression).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<link rel="stylesheet" href="s.css">')
        _write(root, 's.css',
               '.a{content:"/*"}.b{background:url(https://example.com/x.png)}.c{content:"*/"}')
        check('CSS url() between string /* */ tokens is still gated',
              any('x.png' in f for f in _supply_failures(root)), repr(_supply_failures(root)))
        # A comment is a token SEPARATOR (space): @import/* */"..." stays a real
        # load, and url/* */( correctly does NOT become a url-token (a browser
        # does not fetch it), so only the @import case must be flagged.
        _write(root, 's.css', '@import/*c*/"https://example.com/imp.css";')
        check('CSS @import past a comment separator is still a load',
              any('imp.css' in f for f in _supply_failures(root)), repr(_supply_failures(root)))
        _write(root, 's.css', 'a{background:url/*c*/(https://example.com/y.png)}')
        check('CSS url/* */( is not a url-token (a browser does not fetch it)',
              not any('y.png' in f for f in _supply_failures(root)), repr(_supply_failures(root)))

    # A commented-out :root palette must not be read as a live definition -- neither
    # a false contrast pairing nor a masked undefined class.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:#c21a74}.kicker{color:var(--accent)}'
               '/* :root{--accent:#d83933} */')      # dead low-contrast override
        check('a commented-out :root override does not cause a false contrast failure',
              _ct_failures(root) == [], repr(_ct_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % (
            '<style>/* .eyebrow{color:red} */</style><p class="eyebrow">x</p>'))
        check('a class defined only inside a CSS comment is still flagged undefined',
              any('eyebrow' in f for f in _uc_failures(root)), repr(_uc_failures(root)))

    # Color parsing: a fractional rgb() component, an hsl() with a non-deg unit, and
    # a var() fallback (incl. one with nested parens) must all parse, not skip.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:rgb(216.0,57,51)}.kicker{color:var(--accent)}')
        check('fractional rgb() component is parsed and contrast-checked',
              any('--accent' in f for f in _ct_failures(root)), repr(_ct_failures(root)))
    check('hsl() with a turn unit parses (not skipped)',
          check_site._parse_color('hsl(0.5turn, 50%, 50%)') is not None)
    check('var() fallback with nested parens resolves',
          check_site._resolve_color('var(--undefined, rgb(0,0,0))', {}) == (0, 0, 0))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:var(--undefined,#d83933)}.kicker{color:var(--accent)}')
        check('a var() fallback color is contrast-checked when the token is missing',
              any('--accent' in f for f in _ct_failures(root)), repr(_ct_failures(root)))

    # A self-closing <iframe srcdoc=.../> is not void in text/html; its inline JS
    # must still be audited (recursion was only on the start-tag form).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<iframe srcdoc="&lt;script&gt;evil()&lt;/script&gt;"/>')
        check('inline <script> in a self-closing iframe srcdoc flagged',
              any('inline <script>' in f for f in _inline_failures(root)),
              repr(_inline_failures(root)))

    # A host-free scheme (data:) is safe in most directives but NOT in a script
    # directive, where <script src="data:..."> executes -- equivalent to unsafe-inline.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (
            "default-src 'none'; script-src 'self' data:; img-src 'self';"
            " base-uri 'none'; form-action 'none'", ''))
        check('data: in script-src is flagged',
              any('data:' in f for f in _csp_failures(root)), repr(_csp_failures(root)))
        _write(root, 'index.html', _cpage % (
            "default-src 'none'; script-src 'self'; img-src 'self' data:;"
            " base-uri 'none'; form-action 'none'", ''))
        check('data: in img-src stays allowed',
              _csp_failures(root) == [], repr(_csp_failures(root)))

    # A raster inside an <iframe srcdoc> is a content image too (image_format now
    # recurses srcdoc like the sibling checks).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<iframe srcdoc="&lt;img src=/x.png&gt;"></iframe>')
        check('a raster inside iframe srcdoc must be webp',
              any('x.png' in f for f in _fmt_failures(root)), repr(_fmt_failures(root)))

    # ---- Reconcile batch 2 (second ai-review round) ------------------------
    # A crash on an overflowing color, the self-closing-tag class (a browser
    # keeps a non-void <tag/> OPEN), and two pre-existing gaps.

    with tempfile.TemporaryDirectory() as root:
        # An overflowing rgb() literal (1e309 -> inf) must be unparseable, not a crash.
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:rgb(1e309,0,0)}.kicker{color:var(--accent)}')
        check('an overflowing rgb() literal does not crash the contrast check',
              _ct_failures(root) == [], repr(_ct_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # A self-closing <footer/> stays open in a browser -> its family links count.
        # (This is the one self-closing case a NARROW _FooterAudit fix handles; the
        # general self-closing-tag modeling is left to the stdlib parser -- a browser
        # keeps a self-closed non-void tag open, but that is a crafted construct these
        # hand-authored sites do not use, so the audits do not model it.)
        _write(root, 'index.html', '<footer/>%s' % ' '.join(check_site.FAMILY.values()))
        check('a self-closing <footer/> keeps its family links (no false miss)',
              _footer_failures(root) == [], repr(_footer_failures(root)))

    # Color parsing robustness: 4/8-digit hex-with-alpha, out-of-range hsl (a
    # browser clamps S/L), and an overflowing hsl literal (must not crash).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        # #ff8080ff (opaque) == #ff8080 == 2.43:1 on #ffffff, below AA.
        _write(root, 'style.css',
               ':root{--bg:#ffffff;--accent:#ff8080ff}.kicker{color:var(--accent)}')
        check('an 8-digit hex-with-alpha color is contrast-checked',
              any('--accent' in f for f in _ct_failures(root)), repr(_ct_failures(root)))
    # An out-of-range hsl() saturation must clamp to [0,1] (a browser does), so no
    # channel goes negative -- pre-fix hsl(0,300%,10%) returned (102,-51,-51).
    check('out-of-range hsl() saturation clamps (no negative rgb channel)',
          all(0 <= c <= 255 for c in check_site._parse_color('hsl(0,300%,10%)')))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#f3f2ee;--accent:hsl(0,0%,1e309%)}.kicker{color:var(--accent)}')
        check('an overflowing hsl() literal does not crash the contrast check',
              _ct_failures(root) == [], repr(_ct_failures(root)))

    # base-uri must be restricted (it does not fall back to default-src): without
    # it a <base href> rehomes every relative URL.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _cpage % (
            "default-src 'none'; script-src 'self'; img-src 'self'; form-action 'none'", ''))
        check('a CSP with no base-uri is flagged',
              any('base-uri' in f for f in _csp_failures(root)), repr(_csp_failures(root)))
        _write(root, 'index.html', _cpage % (
            "default-src 'none'; script-src 'self'; img-src 'self';"
            " base-uri 'none'; form-action 'none'", ''))
        check('a CSP with base-uri none passes', _csp_failures(root) == [],
              repr(_csp_failures(root)))

    # ---- Reconcile batch 3 (fourth ai-review round) ------------------------
    # Alpha compositing, a duplicate @import, and the last raw-regex check.

    # A semi-transparent color must be SKIPPED (its rendered contrast depends on
    # compositing over the bg), never parsed as opaque -- pre-fix #33333380 read as
    # opaque (51,51,51) and a genuinely low-contrast muted color passed clean.
    check('a semi-transparent hex8 color is not parsed as opaque',
          check_site._parse_color('#33333380') is None)
    check('a semi-transparent rgba() color is not parsed as opaque',
          check_site._parse_color('rgba(51,51,51,0.5)') is None)
    check('an opaque hex8 color is still parsed',
          check_site._parse_color('#ff8080ff') == (255, 128, 128))

    # @import url(...) is a single load, not two (pre-fix it matched both _css_urls
    # and the @import scan and was double-reported).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<link rel="stylesheet" href="s.css">')
        _write(root, 's.css', '@import url(https://example.com/x.css);')
        check('@import url() is reported once, not twice',
              len([f for f in _supply_failures(root) if 'x.css' in f]) == 1,
              repr(_supply_failures(root)))

    # check_toc_complete parses (quote- and comment-robust) like every other audit.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               "<nav class='toc'><a href='#one'>One</a></nav>"
               "<section class='cat' id='one'>a</section>"
               "<section class='cat' id='two'>b</section>")
        check('toc-complete flags a missing section with single-quoted attrs',
              any('#two' in f for f in _toc_failures(root)), repr(_toc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<nav class="toc"><a href=\'#one\'>One</a></nav>'
               '<section class="cat" id="one">a</section>')
        check('toc-complete does not false-flag a single-quoted TOC href',
              _toc_failures(root) == [], repr(_toc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<nav class="toc"><a href="#one">One</a></nav>'
               '<section class="cat" id="one">a</section>'
               '<!--<section class="cat" id="draft">d</section>-->')
        check('toc-complete ignores a .cat section inside an HTML comment',
              _toc_failures(root) == [], repr(_toc_failures(root)))
    with tempfile.TemporaryDirectory() as root:
        # A self-closed <nav/> must not leave the parser stuck in TOC scope (which
        # would count a later body anchor as a TOC link and mask a missing section).
        _write(root, 'index.html',
               "<nav class='toc'/><section class='cat' id='two'>b</section>"
               "<a href='#two'>jump</a>")
        check('a self-closed <nav/> does not mask a missing TOC section',
              any('#two' in f for f in _toc_failures(root)), repr(_toc_failures(root)))

    # An unclosed @import url("..." at end-of-stylesheet (a parse error a browser
    # still fetches) must still be gated -- _css_urls cannot match it (no ')').
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<link rel="stylesheet" href="s.css">')
        _write(root, 's.css', '@import url("https://example.com/x.css"')
        check('an unclosed @import url( at EOF is still gated',
              any('x.css' in f for f in _supply_failures(root)), repr(_supply_failures(root)))

    # A token used only as background-color (not text color:) must not be judged
    # for text contrast -- the regex must not match the tail of `background-color:`.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<link rel="stylesheet" href="style.css">')
        _write(root, 'style.css',
               ':root{--bg:#ffffff;--danger:#d0d0d0}.warn{background-color:var(--danger)}')
        check('a background-color-only token is not judged for text contrast',
              _ct_failures(root) == [], repr(_ct_failures(root)))

    # check_footer_structure: footer rows must be DIRECT <footer> children. A row
    # wrapped in an extra container double-applies the gutter and misaligns -- the
    # broken-footer bug the browser guard could not see once a wrapper collapsed the
    # footer to one child. Runs on every page, so a subpage is covered.
    def _fs_failures(root):
        failures: list[str] = []
        check_site.check_footer_structure(root, failures)
        return failures

    with tempfile.TemporaryDirectory() as root:
        good = ('<footer><div class="ftop"><nav class="fcols"><div class="fcol">'
                '<a href="/">x</a></div></nav></div>'
                '<div class="fbot"><span class="fcopy">y</span></div></footer>')
        _write(root, 'index.html', good)
        check('footer rows as direct <footer> children pass', _fs_failures(root) == [],
              repr(_fs_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # The exact pre-fix results-page footer: the .fbot row wrapped in one .wrap.
        bad = ('<footer><div class="wrap"><div class="fcols"><div class="fcol">'
               '<a href="/">x</a></div></div><p class="fbot">y</p></div></footer>')
        _write(root, 'index.html', bad)
        check('a .fbot nested below an extra wrapper is flagged',
              any('.fbot' in f for f in _fs_failures(root)), repr(_fs_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<footer><div class="fbot"><span class="fcopy">y</span></div></footer>')
        _write(root, 'sub/page.html',
               '<footer><div class="wrap"><p class="fbot">y</p></div></footer>')
        check('footer-structure check reaches a subpage, not just index.html',
              any('sub/page.html' in f and '.fbot' in f for f in _fs_failures(root)),
              repr(_fs_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # A void element (<img>) inside a footer row must not mis-parent the next row.
        ok_void = ('<footer><div class="ftop"><img src="/l.webp"><nav class="fcols">'
                   '<div class="fcol"><a href="/">x</a></div></nav></div>'
                   '<div class="fbot"><span class="fcopy">y</span></div></footer>')
        _write(root, 'index.html', ok_void)
        check('a void element in a footer row does not false-flag the next row',
              _fs_failures(root) == [], repr(_fs_failures(root)))

    # check_footer (family links) now runs on every page that has a footer, so a
    # subpage dropping a family link is caught -- not just the top-level index.
    # (_footer_failures is defined earlier in run() and reused here.)
    with tempfile.TemporaryDirectory() as root:
        full = ('<footer><div class="fbot">'
                + ''.join('<a href="%s">x</a>' % u for u in check_site.FAMILY.values())
                + '</div></footer>')
        _write(root, 'index.html', full)
        # Subpage footer missing one family link.
        partial = ('<footer><div class="fbot">'
                   + '<a href="%s">x</a>' % list(check_site.FAMILY.values())[0]
                   + '</div></footer>')
        _write(root, 'sub/page.html', partial)
        fails = _footer_failures(root)
        check('a subpage footer missing a family link is flagged',
              any('sub/page.html' in f and 'family link' in f for f in fails), repr(fails))
        check('the complete index footer is not flagged',
              not any(f.startswith('index.html') for f in fails), repr(fails))

    # check_results_footer_matches_home: the generated results plane must carry the SITE
    # footer (lifted from index.html), not a stripped-down one. check_footer only requires
    # the family LINKS, so a minimal footer (brand / columns / share bar / tagline dropped)
    # passed it -- this gate catches that divergence. Scoped to the results plane vs the home
    # page of the SAME site.
    def _rfm_failures(root):
        failures: list[str] = []
        check_site.check_results_footer_matches_home(root, failures)
        return failures

    home_footer = (
        '<footer><div class="ftop"><div class="fbrand">brand</div>'
        '<nav class="fcols"><div class="fcol"><a href="/#trust">Trust</a>'
        + ''.join('<a href="%s">x</a>' % u for u in check_site.FAMILY.values())
        + '</div></nav></div><div class="fbot"><span class="fcopy">c</span></div></footer>')

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<main>home</main>' + home_footer)
        # The OLD stripped footer: family links only, no brand / tagline. It passes
        # check_footer, but it is NOT the site footer.
        stripped = (
            '<footer><div class="ftop"><nav class="fcols"><div class="fcol">'
            + ''.join('<a href="%s">x</a>' % u for u in check_site.FAMILY.values())
            + '</div></nav></div><div class="fbot"><span class="fcopy">AI</span></div></footer>')
        _write(root, 'automated-test-results/index.html', '<main>r</main>' + stripped)
        fails = _rfm_failures(root)
        check('a stripped results-plane footer is flagged against the site footer',
              any('automated-test-results/index.html' in f and 'differs' in f for f in fails),
              repr(fails))

    with tempfile.TemporaryDirectory() as root:
        # The lifted (byte-identical) site footer on every results page -> passes.
        _write(root, 'index.html', '<main>home</main>' + home_footer)
        _write(root, 'automated-test-results/index.html', '<main>r</main>' + home_footer)
        _write(root, 'automated-test-results/run1/index.html', '<main>r1</main>' + home_footer)
        check('results pages carrying the lifted site footer pass',
              _rfm_failures(root) == [], repr(_rfm_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # No results plane -> the gate is a no-op (only org-ai-assisted has one).
        _write(root, 'index.html', '<main>home</main>' + home_footer)
        check('no results plane -> gate is a no-op',
              _rfm_failures(root) == [], repr(_rfm_failures(root)))

    with tempfile.TemporaryDirectory() as root:
        # A results page with NO footer at all is flagged.
        _write(root, 'index.html', '<main>home</main>' + home_footer)
        _write(root, 'automated-test-results/index.html', '<main>r</main>')
        fails = _rfm_failures(root)
        check('a results page with no footer is flagged',
              any('automated-test-results/index.html' in f and 'no <footer>' in f for f in fails),
              repr(fails))

    # check_assets must NOT flag a published run screenshot: it is referenced by its run
    # page's <img>, so it is never an orphan. A genuinely orphaned image is still flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<img src="a.webp">')
        _png(root, 'a.webp')
        _write(root, 'automated-test-results/r1/index.html',
               '<img src="shot.webp">')
        _png(root, 'automated-test-results/r1/shot.webp')
        check('a page-referenced run screenshot is not flagged orphaned',
              _assets_failures(check_site, root) == [], repr(_assets_failures(check_site, root)))

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>nothing</p>')
        _png(root, 'automated-test-results/stray.webp')
        check('an orphaned image under the results tree is still flagged',
              any('stray.webp' in f for f in _assets_failures(check_site, root)),
              repr(_assets_failures(check_site, root)))

    # A ':'/'@'/'+'-bearing lane (nightly:amd64) flows via _flatten into a colon-bearing asset
    # filename. The generator percent-encodes it and ./-prefixes the colon-first-segment, emitting
    # './nightly%3Aamd64__...webp'. Both gates must accept it: check_links resolves the './'-prefixed
    # encoded ref (the './' survives resolve_internal's unquote, so urljoin sees no 'nightly:' scheme),
    # and check_assets matches the raw on-disk basename via its percent-encoded form.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>home</p>')
        _write(root, 'automated-test-results/r1/index.html',
               '<a href="./nightly%3Aamd64__calamares-install.webp">'
               '<img src="./nightly%3Aamd64__calamares-install.webp"></a>')
        _png(root, 'automated-test-results/r1/nightly:amd64__calamares-install.webp')
        check('check_links resolves a ./-prefixed percent-encoded colon asset ref',
              _links_failures(root) == [], repr(_links_failures(root)))
        check('check_assets matches a percent-encoded ref to its raw colon-bearing asset',
              _assets_failures(check_site, root) == [], repr(_assets_failures(check_site, root)))

    # check_assets must NOT unquote the whole corpus to match encoded refs: decoding turns '%3A' into
    # ':' inside other tokens, so an orphan whose name is the post-colon suffix of a referenced
    # colon-bearing file (amd64__x.webp inside a decoded nightly:amd64__x.webp) would be silently
    # masked. Matching raw-OR-percent-encoded basenames keeps the orphan visible; the referenced file
    # stays clean. Canary: re-introducing a whole-corpus unquote() masks the orphan -> this FAILS.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>home</p>')
        _write(root, 'automated-test-results/r1/index.html',
               '<img src="./nightly%3Aamd64__x.webp">')
        _png(root, 'automated-test-results/r1/nightly:amd64__x.webp')   # referenced (encoded form)
        _png(root, 'automated-test-results/r1/amd64__x.webp')           # orphan (colon suffix)
        fails = _assets_failures(check_site, root)
        check('an orphan that is a colon-suffix of a referenced file is still flagged',
              any(f.endswith('amd64__x.webp') or '/amd64__x.webp:' in f
                  for f in fails) and not any('nightly:amd64__x.webp' in f for f in fails),
              repr(fails))

    # Our filenames stay simple + compliant by policy and editing discipline; the only realistic source
    # of a non-UTF-8 (invalid) name is a MALICIOUS or corrupt source. Policy: ABORT the site check fast +
    # loud -- check_assets RAISES, so an invalid name can never be skipped, baselined away, or silently
    # treated as an orphan. Canary: the prior flag-as-orphan behaviour did NOT raise, so this FAILS on it.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>home</p>')
        _png(root, '\udcff.png')   # byte 0xff in the basename: invalid, non-compliant
        try:
            _assets_failures(check_site, root)
            raised = False
        except ValueError:
            raised = True
        check('a non-UTF-8 (invalid) filename aborts the site check (not skipped or flagged)', raised)

    # The ephemeral per-run results plane (automated-test-results/) is excluded
    # from the sitemap page set so it does not churn sitemap.xml. Exclusion is
    # PATH-based (the results plane), NOT noindex-based: a noindex page OUTSIDE
    # that plane (a temporarily-no-index content page) must stay in the set.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<p>home</p>')
        _write(root, 'automated-test-results/r1/index.html',
               '<meta name="robots" content="noindex"><p>run</p>')
        _write(root, 'paper/index.html',
               '<meta name="robots" content="noindex"><p>content</p>')
        urls = check_site.seo_page_urls(root, 'example.github.io')
        check('results-plane run page excluded from the sitemap page set',
              not any('/automated-test-results/r1/' in u for u in urls), repr(urls))
        check('home page still in the sitemap page set',
              any(u.endswith('example.github.io/') for u in urls), repr(urls))
        check('a noindex content page outside the results plane stays listed',
              any(u.endswith('example.github.io/paper/') for u in urls), repr(urls))

    # check_page_metadata (CSR perfect-SEO bar): a complete page passes; a
    # page missing any required tag (here the manifest link) is flagged.
    with tempfile.TemporaryDirectory() as root:
        full_head = (
            '<link rel="canonical" href="https://e/">'
            '<meta name="description" content="d">'
            '<meta property="og:title" content="t">'
            '<meta property="og:type" content="website">'
            '<meta property="og:url" content="u">'
            '<meta property="og:image" content="i">'
            '<meta property="og:locale" content="en_US">'
            '<meta name="twitter:card" content="summary_large_image">'
            '<meta name="twitter:image" content="i">'
            '<script type="application/ld+json">{}</script>'
            '<link rel="icon" href="f.svg">'
            '<link rel="apple-touch-icon" href="f.png">'
            '<link rel="mask-icon" href="f.svg">'
            '<meta name="theme-color" content="#fff">'
            '<link rel="manifest" href="m.webmanifest">')
        tmpl = '<!doctype html><html><head>%s</head><body>x</body></html>'
        _write(root, 'index.html', tmpl % full_head)
        fails = []
        check_site.check_page_metadata(root, fails)
        check('a complete csr page passes page-metadata', fails == [], repr(fails))
        _write(root, 'index.html', tmpl % full_head.replace(
            '<link rel="manifest" href="m.webmanifest">', ''))
        fails2: list = []
        check_site.check_page_metadata(root, fails2)
        check('a csr page missing the manifest link is flagged',
              any('PWA manifest' in f for f in fails2), repr(fails2))
        # Head-only scan: a required substring appearing in BODY/code text must
        # NOT satisfy the check (the tag has to be a real head element).
        _write(root, 'index.html',
               '<!doctype html><html><head>%s</head><body>'
               'sample: property="og:title" shown as text</body></html>'
               % full_head.replace('<meta property="og:title" content="t">', ''))
        fails3: list = []
        check_site.check_page_metadata(root, fails3)
        check('og:title present only in body text is still flagged',
              any('og:title' in f for f in fails3), repr(fails3))

    # applicability guard: the FAMILY-policy checker must SKIP a MediaWiki/wiki site (the
    # kicksecure/whonix stage sites), not emit a wall of false family-rule failures on it.
    # Positive wiki detection: a BROKEN family site (lost its footer) is NOT a wiki, so it
    # still runs the family checks and fails loudly rather than being silently skipped.
    import contextlib
    import io

    def _run_main(argv):
        saved = sys.argv
        sys.argv = ['check_site'] + argv
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = check_site.main()
        finally:
            sys.argv = saved
        return rc, out.getvalue(), err.getvalue()

    _mwpage = ('<!doctype html><html><head><title>t</title></head><body>'
               '<span class="mw-editsection"><span class="mw-editsection-bracket">[</span>'
               'edit</span><div class="mw-parser-output">x</div></body></html>')

    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _mwpage)
        check('_looks_like_wiki detects a MediaWiki page', check_site._looks_like_wiki(root))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<p class="kicker">hand-authored family page</p>')
        check('_looks_like_wiki is False on a family page',
              not check_site._looks_like_wiki(root))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<div class="mw-foo">one mw- token only</div>')
        check('_looks_like_wiki needs a quorum (one mw- token is not enough)',
              not check_site._looks_like_wiki(root))
    with tempfile.TemporaryDirectory() as root:
        check('_looks_like_wiki is False when index.html is absent',
              not check_site._looks_like_wiki(root))

    # false-positive canaries (ai-review grok+claude): >=2 mw- tokens that are NOT real
    # element class attributes must NOT read as wiki -- else a non-wiki page merely SHOWING
    # MediaWiki markup (these sites demo attacks) is skipped and its real CSP/inline-script
    # issues pass CI silently. The parser ignores comments, text/pre/code, script/style
    # bodies, and non-class attributes; a raw regex scan did not.
    _mw2 = 'mw-editsection mw-parser-output'
    for _label, _body in (
            ('an html comment', '<!-- <span class="%s">x</span> -->' % _mw2),
            ('a pre/code sample', '<pre>&lt;span class="%s"&gt;x&lt;/span&gt;</pre>' % _mw2),
            ('a style body', '<style>/* class="%s" */</style>' % _mw2),
            ('a script body', '<script>// <span class="%s"></span></script>' % _mw2),
            ('a data-class attribute', '<div data-class="%s">x</div>' % _mw2),
            ('visible text', '<p>classes like %s are MediaWiki</p>' % _mw2)):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html', _page % _body)
            check('_looks_like_wiki ignores mw- tokens in %s' % _label,
                  not check_site._looks_like_wiki(root), _label)
    # positive control: the SAME two tokens on REAL elements DO read as wiki.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _page % '<span class="mw-editsection">e</span>'
                       '<div class="mw-parser-output">p</div>')
        check('_looks_like_wiki detects the same tokens on real elements',
              check_site._looks_like_wiki(root))

    # A wiki root RUNS the wiki battery (the old rc-77 SKIP is deliberately gone):
    # the generic HTML-quality + security checks run over the CURATED representative
    # sample (axe-wiki-curated-paths.txt). Point the curated lookup at a tiny test
    # file so the fixture need only ship those pages; restore it after block 2.
    import shutil
    _wiki_csp = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                 "img-src 'self' data:; base-uri 'none'; form-action 'none'")

    def _wiki_page(title, canon_path, csp=_wiki_csp, mw=True):
        # A minimal VALID wiki page: hardened CSP meta, canonical, mw-parser-output
        # content, a <footer> -- and NO family chrome (no FAMILY footer links, no
        # .issue cards, no header nav). mw=False drops the mw-* tokens so the HEURISTIC
        # would read it as family (used to prove a declared policy overrides markup).
        csp_meta = ('<meta http-equiv="Content-Security-Policy" content="%s">' % csp) if csp else ''
        edit = '<span class="mw-editsection">e</span>' if mw else ''
        content_cls = 'mw-parser-output' if mw else 'content'
        # A minimal VALID wiki page carries the mw-static-generator head + a11y conformance
        # (viewport, light+dark theme-color, twitter:card, skip link to <main id=main-content>),
        # so the wiki battery -- which now includes check_wiki_conformance -- passes.
        return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<title>%s</title>%s'
                '<link rel="canonical" href="https://wiki.example/%s">'
                '<meta name="description" content="d">'
                '<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">'
                '<meta name="theme-color" content="#16181b" media="(prefers-color-scheme: dark)">'
                '<meta name="twitter:card" content="summary">'
                # social-preview card so the wiki battery's check_og_image passes (the card file
                # is written by _build_wiki); a generated card must carry its width+height.
                '<meta property="og:image" content="/media/cards/og.jpg">'
                '<meta property="og:image:width" content="1200">'
                '<meta property="og:image:height" content="630">'
                '</head><body>'
                '<a class="skip-link" href="#main-content">Skip to main content</a>%s'
                '<main id="main-content"><div class="%s"><h1>%s</h1>'
                '<p>About Open Source and Free Software.</p></div></main>'
                '<footer class="site-footer">wiki footer</footer>'
                '</body></html>') % (title, csp_meta, canon_path, edit, content_cls, title)

    def _build_wiki(root, csp=_wiki_csp, mw=True):
        # The two curated pages the test curated file lists, plus the SEO artifacts a
        # wiki generator emits -- so check_seo_current (part of the wiki battery) passes.
        _write(root, 'index.html', _wiki_page('Home', '', csp, mw))
        _write(root, 'wiki/ISO.html', _wiki_page('ISO', 'wiki/ISO', csp, mw))
        # the generated social-preview card every _wiki_page's og:image points at
        _write(root, 'media/cards/og.jpg', 'JPEGBYTES')
        # the two shared minified assets check_wiki_assets pins: a print stylesheet, a dark-mode
        # block and :focus-visible rings in the CSS, and NO console.* in the JS.
        _write(root, 'style.min.css',
               'body{color:#000}:focus-visible{outline:2px solid}'
               '@media print{body{color:#000}}'
               '@media(prefers-color-scheme:dark){body{background:#16181b}}')
        _write(root, 'app.min.js', '(function(){"use strict";})();')
        host = 'wiki.example'
        _write(root, 'sitemap.xml', check_site.render_sitemap(root, host))
        _write(root, 'robots.txt',
               check_site.render_robots(host, check_site._site_no_index(root)))
        _write(root, 'favicon.svg', '<svg xmlns="http://www.w3.org/2000/svg"/>')

    _saved_curated = check_site.WIKI_CURATED_PATHS_FILE
    _curated_tmp = tempfile.mkdtemp()
    _curated_file = os.path.join(_curated_tmp, 'curated.txt')
    with open(_curated_file, 'w', encoding='utf-8') as _cfh:
        _cfh.write('/\n/wiki/ISO\n')
    check_site.WIKI_CURATED_PATHS_FILE = _curated_file

    # (block 1) A heuristic-detected wiki root RUNS the wiki battery and a VALID wiki
    # fixture PASSES (rc 0) -- NOT the old rc-77 skip.
    with tempfile.TemporaryDirectory() as root:
        _build_wiki(root)
        rc, out, err = _run_main([root])
        check('main() runs the wiki battery on a heuristic wiki root (not rc 77)',
              rc == 0, repr((rc, err)))
        check('valid minimal wiki fixture passes the wiki battery',
              'FAIL ' not in err, repr(err))
        check('wiki run reports the wiki policy', 'wiki-policy checks clean' in out, repr(out))
    # The wiki battery emits NO family-chrome FAIL lines: no family footer links, no
    # card-layout, no undefined-class / nav complaints -- those checks are gated out.
    with tempfile.TemporaryDirectory() as root:
        _build_wiki(root)
        _rc, _out, err = _run_main([root])
        for _needle in ('footer missing family link', 'stacks', 'has no CSS rule',
                        'header nav inconsistent', 'is not a direct <footer> child'):
            check('wiki battery emits no family-chrome FAIL (%s)' % _needle,
                  _needle not in err, repr(err))
    # check_links runs GENERICALLY for the wiki now (un-special-cased, full-tree): a broken
    # in-page anchor IS flagged. A per-site accepted-findings baseline suppresses pre-existing
    # breaks (broken on prod too), so a real content site still passes -- dist-ai owns
    # link-checking for every policy (the generator's separate verify gate is redundant).
    with tempfile.TemporaryDirectory() as root:
        _build_wiki(root)
        _write(root, 'wiki/ISO.html',
               _wiki_page('ISO', 'wiki/ISO').replace(
                   '</div>', '<a href="#does-not-exist">x</a></div>', 1))
        rc, _out, err = _run_main([root])
        check('check_links runs for the wiki (broken anchor flagged)',
              'broken in-page anchor #does-not-exist' in err, repr(err))
        check('an unbaselined broken anchor fails the wiki run', rc == 1, repr((rc, err)))
        _bdir = tempfile.mkdtemp()
        with open(os.path.join(_bdir, os.path.basename(root) + '.txt'), 'w',
                  encoding='utf-8') as _bh:
            _bh.write('# accepted pre-existing break\n'
                      'wiki/ISO.html: broken in-page anchor #does-not-exist\n')
        _saved_bdir = check_site.WEBCHECK_BASELINE_DIR
        check_site.WEBCHECK_BASELINE_DIR = _bdir
        try:
            rc2, _o2, err2 = _run_main([root])
        finally:
            check_site.WEBCHECK_BASELINE_DIR = _saved_bdir
        check('a baselined finding is suppressed (wiki run passes)',
              rc2 == 0 and 'does-not-exist' not in err2, repr((rc2, err2)))
    # A wiki page MISSING its CSP meta FAILS (check_csp runs under the wiki policy).
    with tempfile.TemporaryDirectory() as root:
        _build_wiki(root, csp=None)
        rc, _out, err = _run_main([root])
        check('wiki page missing a CSP meta fails', rc == 1, repr((rc, err)))
        check('wiki CSP failure is reported',
              'no Content-Security-Policy meta' in err, repr(err))
        check('CSP-only wiki failure emits no family-chrome FAIL',
              'footer missing family link' not in err, repr(err))
    with tempfile.TemporaryDirectory() as root:
        # a non-wiki minimal site is NOT skipped: the family checks run and it fails loudly
        # (no footer etc.), proving the guard does not over-skip a broken family site.
        _write(root, 'index.html', _page % '<p>minimal non-wiki page, no family footer</p>')
        rc, _out, err = _run_main([root])
        check('main() does NOT wiki-skip a non-wiki root (broken family still fails loudly)',
              'MediaWiki site' not in err and rc != 77, repr((rc, err)))

    # Phase-4 declarative selector: `.github/web-tests.yml` `policies:` is authoritative,
    # the markup heuristic is only the fallback when no config is present.
    from dist_ai.webcheck import config as webcheck_config
    _cfg = webcheck_config.CONFIG_REL
    with tempfile.TemporaryDirectory() as root:
        check('config.policies is None when no web-tests.yml present',
              webcheck_config.policies(root) is None)
    with tempfile.TemporaryDirectory() as root:
        _write(root, _cfg, 'policies: [family]\n')
        check('config.policies reads a declared family policy',
              webcheck_config.policies(root) == ['family'])
    with tempfile.TemporaryDirectory() as root:
        _write(root, _cfg, 'policies: wiki\n')  # scalar coerces to a one-item list
        check('config.policies coerces a scalar policy to a list',
              webcheck_config.policies(root) == ['wiki'])
    for _bad_label, _bad in (
            ('missing policies key', 'canonical_host: x\n'),
            ('empty policies list', 'policies: []\n'),
            ('unknown policy', 'policies: [bogus]\n'),
            ('non-mapping top level', '- just\n- a\n- list\n'),
            # duplicate `policies:` -- safe_load would silently keep the last and mis-select;
            # the strict loader must reject it, not quietly pick one.
            ('duplicate policies key', 'policies: [family]\npolicies: [wiki]\n'),
            # a complex (unhashable list) key must FAIL LOUD as ConfigError, not crash with an
            # uncaught TypeError from the dup-key `in seen` check (ai-review fix-forward).
            ('complex unhashable key', '? [a, b]\n: v\npolicies: [family]\n')):
        with tempfile.TemporaryDirectory() as root:
            _write(root, _cfg, _bad)
            raised = False
            try:
                webcheck_config.policies(root)
            except webcheck_config.ConfigError:
                raised = True
            check('config.policies fails loud on %s' % _bad_label, raised, _bad_label)

    # config.load: ABSENT (None) vs present-but-unreadable (ConfigError) must diverge, and a
    # non-UTF-8 file is a loud ConfigError, never an uncaught UnicodeDecodeError crash.
    with tempfile.TemporaryDirectory() as root:
        check('config.load: genuinely absent -> None', webcheck_config.load(root) is None)
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, _cfg))   # a dir where the file should be = unreadable
        _raised = False
        try:
            webcheck_config.load(root)
        except webcheck_config.ConfigError:
            _raised = True
        check('config.load: present-but-unreadable -> ConfigError (not silently None)', _raised)
    with tempfile.TemporaryDirectory() as root:
        _p = os.path.join(root, _cfg)
        os.makedirs(os.path.dirname(_p))
        with open(_p, 'wb') as _fh:
            _fh.write(b'policies: [family]\n#\xff\xfe\n')
        _raised = False
        try:
            webcheck_config.load(root)
        except webcheck_config.ConfigError:
            _raised = True
        check('config.load: non-UTF-8 -> ConfigError (not an uncaught crash)', _raised)
    with tempfile.TemporaryDirectory() as root:
        # end to end: a non-UTF-8 config makes main() fail LOUD (rc 1 + FAIL), not traceback.
        _write(root, 'index.html', _page % '<p>x</p>')
        _p = os.path.join(root, _cfg)
        os.makedirs(os.path.dirname(_p), exist_ok=True)
        with open(_p, 'wb') as _fh:
            _fh.write(b'\xff\xfe\n')
        rc, _out, err = _run_main([root])
        check('main() fails loud (rc 1) on a non-UTF-8 config',
              rc == 1 and 'FAIL ' in err, repr((rc, err)))

    # DECLARATIVE OVERRIDES THE HEURISTIC, both directions:
    with tempfile.TemporaryDirectory() as root:
        # wiki MARKUP but policies: [family] -> family policy RUNS (not heuristic-skipped),
        # so a broken wiki-markup family page fails loudly instead of slipping through.
        _write(root, 'index.html', _mwpage)
        _write(root, _cfg, 'policies: [family]\n')
        policy, _reason = check_site._policy_for(root)
        check('policies: [family] forces family policy on wiki-looking markup',
              policy == 'family')
    with tempfile.TemporaryDirectory() as root:
        # family-LOOKING markup (no mw-* tokens) but policies: [wiki] -> the DECLARED
        # policy wins: the WIKI battery runs (not rc 77, not the family battery). Proof
        # it is the wiki battery: the footer carries NO family links, which the family
        # policy would FAIL on, yet the wiki policy (require_family_links=False) passes.
        _build_wiki(root, mw=False)
        _write(root, _cfg, 'policies: [wiki]\n')
        rc, out, err = _run_main([root])
        check('policies: [wiki] runs the wiki battery on family-looking markup (not rc 77)',
              rc == 0, repr((rc, err)))
        check('declared wiki policy does not demand family footer links',
              'footer missing family link' not in err, repr(err))
        check('declared wiki run reports the wiki policy',
              'wiki-policy checks clean' in out, repr(out))

    # F7: a curated file resolving to ZERO pages (empty or comment-only) is a vacuous
    # pass over an unaudited tree -> CuratedPathsError (fail loud), and main() then
    # FAILs rather than exiting 0 "all clean".
    with tempfile.TemporaryDirectory() as root:
        _build_wiki(root)
        _empty_curated = os.path.join(_curated_tmp, 'empty.txt')
        with open(_empty_curated, 'w', encoding='utf-8') as _efh:
            _efh.write('# only a comment, no paths\n\n')
        _raised = False
        try:
            check_site.audited_pages(root, 'wiki', curated_file=_empty_curated)
        except check_site.CuratedPathsError:
            _raised = True
        check('audited_pages: comment-only curated file raises CuratedPathsError', _raised)
        _save_empty = check_site.WIKI_CURATED_PATHS_FILE
        check_site.WIKI_CURATED_PATHS_FILE = _empty_curated
        try:
            rc, _out, err = _run_main([root])
        finally:
            check_site.WIKI_CURATED_PATHS_FILE = _save_empty
        check('main() FAILs (rc 1) on a comment-only wiki curated file (no vacuous pass)',
              rc == 1 and 'FAIL ' in err, repr((rc, err)))
        # The pre-existing stale-entry behavior is preserved and NOT masked by the
        # new zero-pages guard: a curated path that resolves to no file still raises.
        _stale_curated = os.path.join(_curated_tmp, 'stale.txt')
        with open(_stale_curated, 'w', encoding='utf-8') as _sfh:
            _sfh.write('/\n/wiki/DoesNotExist\n')
        _raised = False
        try:
            check_site.audited_pages(root, 'wiki', curated_file=_stale_curated)
        except check_site.CuratedPathsError as _exc:
            _raised = 'resolve to no file' in str(_exc)
        check('audited_pages: a stale curated entry still raises CuratedPathsError', _raised)

    check_site.WIKI_CURATED_PATHS_FILE = _saved_curated
    shutil.rmtree(_curated_tmp, ignore_errors=True)

    with tempfile.TemporaryDirectory() as root:
        # malformed config is a LOUD FAILURE (rc 1 + FAIL line), never a silent 77 skip.
        _write(root, 'index.html', _page % '<p>x</p>')
        _write(root, _cfg, 'policies: [nonsense]\n')
        rc, _out, err = _run_main([root])
        check('main() fails loud (rc 1) on a malformed web-tests.yml', rc == 1, repr((rc, err)))
        check('main() emits a FAIL line for a malformed config',
              'FAIL ' in err and rc != 77, repr(err))

    check('_policy_for is invoked from main()', '_policy_for(root)' in main_body)
    _pf_body = inspect.getsource(check_site._policy_for)
    check('_policy_for consults the declarative config',
          'config.policies(root)' in _pf_body)
    check('_policy_for falls back to the markup heuristic',
          '_looks_like_wiki(root)' in _pf_body)

    # CSR policy (vendor-neutral academic site): same battery as family MINUS the
    # family-footer-links assertion, PLUS footer-nav-consistency + a stricter CSP.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _page % '<p>x</p>')
        _write(root, _cfg, 'policies: [csr]\n')
        policy, _reason = check_site._policy_for(root)
        check('policies: [csr] selects the csr policy', policy == 'csr')

    # check_footer under the csr policy: does NOT demand the FAMILY links (vendor-neutral),
    # but STILL requires the index to have a footer at all.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html lang="en"><head><meta charset="utf-8">'
               '<title>J</title></head><body><main>x</main>'
               '<footer><nav class="footer-nav"><a href="./">Home</a></nav></footer>'
               '</body></html>')
        failures: list = []
        check_site.check_footer(root, failures, require_family_links=False)
        check('csr check_footer does not demand family links',
              not any('family link' in f for f in failures), repr(failures))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html lang="en"><head><meta charset="utf-8">'
               '<title>J</title></head><body><main>x</main></body></html>')
        failures = []
        check_site.check_footer(root, failures, require_family_links=False)
        check('csr check_footer still requires the index to have a footer',
              any('no <footer>' in f for f in failures), repr(failures))

    # check_footer_nav: present + identical across pages passes; a dropped/reordered item or a
    # missing nav fails.
    _jfoot = ('<footer><nav class="footer-nav"><a href="%(p)s">Home</a>'
              '<a href="%(p)sabout/">About</a><a href="%(p)sfeed.xml">RSS</a></nav></footer>')

    def _jpage(body, foot):
        return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                '<title>J</title></head><body><main>%s</main>%s</body></html>' % (body, foot))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _jpage('home', _jfoot % {'p': './'}))
        _write(root, 'about/index.html', _jpage('about', _jfoot % {'p': '../'}))
        failures = []
        check_site.check_footer_nav(root, failures)
        check('check_footer_nav passes a consistent footer nav (depth-relative hrefs ok)',
              failures == [], repr(failures))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _jpage('home', _jfoot % {'p': './'}))
        # a page that drops the RSS item -> inconsistent
        _write(root, 'about/index.html', _jpage('about',
               '<footer><nav class="footer-nav"><a href="../">Home</a>'
               '<a href="../about/">About</a></nav></footer>'))
        failures = []
        check_site.check_footer_nav(root, failures)
        check('check_footer_nav flags an inconsistent (dropped-item) footer nav',
              any('footer nav inconsistent' in f for f in failures), repr(failures))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _jpage('home', _jfoot % {'p': './'}))
        _write(root, 'bare/index.html', _jpage('bare', ''))   # no footer nav
        failures = []
        check_site.check_footer_nav(root, failures)
        check('check_footer_nav flags a page missing the footer nav',
              any('no footer nav' in f for f in failures), repr(failures))
    # A footer-nav OUTSIDE a <footer> is NOT accepted (a nav moved out of the footer must not
    # satisfy the check, since check_footer does not demand a footer on subpages).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _jpage('home', _jfoot % {'p': './'}))
        _write(root, 'loose/index.html', _jpage(
            'loose', '<nav class="footer-nav"><a href="../">Home</a></nav>'))  # not in <footer>
        failures = []
        check_site.check_footer_nav(root, failures)
        check('check_footer_nav rejects a footer-nav outside a <footer>',
              any('no footer nav' in f and 'loose/index.html' in f for f in failures),
              repr(failures))
    # A link RETARGETED to a different valid page (labels unchanged) fails: resolved targets differ
    # even though check_links would pass (the new target exists).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _jpage('home', _jfoot % {'p': './'}))
        _write(root, 'about/index.html', _jpage('about',
               '<footer><nav class="footer-nav"><a href="../">Home</a>'
               '<a href="../other/">About</a>'            # same label, DIFFERENT target
               '<a href="../feed.xml">RSS</a></nav></footer>'))
        failures = []
        check_site.check_footer_nav(root, failures)
        check('check_footer_nav flags a retargeted footer link (resolved target differs)',
              any('footer nav inconsistent' in f for f in failures), repr(failures))

    # check_csr_csp: the final csr policy passes; a weaker script-src, an unsafe-inline,
    # or a missing Trusted-Types directive fails. script-src is 'self' PLUS the single frozen
    # speculationrules hash (the inline block needs it or Chromium blocks the ruleset).
    _jcsp_ok = ("default-src 'none'; script-src 'self' %s; style-src 'self'; img-src 'self'; "
                "base-uri 'none'; form-action 'none'; object-src 'none'; "
                "require-trusted-types-for 'script'; trusted-types 'none'"
                % check_site.webplatform.SPEC_RULES_CSP_SOURCE)

    def _csp_page(csp):
        return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>J</title>'
                '<meta http-equiv="Content-Security-Policy" content="%s"></head>'
                '<body><main>x</main></body></html>' % csp)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _csp_page(_jcsp_ok))
        failures = []
        check_site.check_csr_csp(root, failures)
        check('check_csr_csp passes the final hardened CSR CSP', failures == [],
              repr(failures))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _csp_page(_jcsp_ok.replace("script-src 'self'",
                                                              "script-src 'self' 'unsafe-inline'")))
        failures = []
        check_site.check_csr_csp(root, failures)
        check('check_csr_csp flags unsafe-inline in script-src',
              any('unsafe-inline' in f for f in failures), repr(failures))
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', _csp_page(
            _jcsp_ok.replace("; require-trusted-types-for 'script'", '')))
        failures = []
        check_site.check_csr_csp(root, failures)
        check('check_csr_csp flags a missing require-trusted-types-for',
              any('require-trusted-types-for' in f for f in failures), repr(failures))
    with tempfile.TemporaryDirectory() as root:
        # Canary: a script-src of bare 'self' (the pre-speculationrules shape) now FAILS -- the
        # inline block would be CSP-blocked without its hash.
        _write(root, 'index.html', _csp_page(
            _jcsp_ok.replace(" %s" % check_site.webplatform.SPEC_RULES_CSP_SOURCE, '')))
        failures = []
        check_site.check_csr_csp(root, failures)
        check('check_csr_csp flags script-src missing the speculationrules hash',
              any('speculationrules hash' in f for f in failures), repr(failures))
    with tempfile.TemporaryDirectory() as root:
        # Canary: CSP keywords are case-insensitive -- a mixed-case 'Self' must still pass (the
        # hash base64 stays case-sensitive and is matched by shape).
        _write(root, 'index.html', _csp_page(
            _jcsp_ok.replace("script-src 'self'", "script-src 'Self'")))
        failures = []
        check_site.check_csr_csp(root, failures)
        check('check_csr_csp accepts a case-insensitive self keyword', failures == [],
              repr(failures))

    # Pure-predicate unit tests: these functions were reachable only through fixtures, so a
    # regression in the math/parsing silently mis-gated. Drive them directly on known values.

    # _csp_directives: a repeated directive keeps the FIRST (what the browser enforces);
    # empty ';;' segments and multi-space are tolerated.
    cd = check_site._csp_directives("default-src 'none'; default-src *")
    check('_csp_directives keeps the first of a repeated directive',
          cd.get('default-src') == ["'none'"], cd)
    cd = check_site._csp_directives("default-src   'self';; img-src data:")
    check('_csp_directives tolerates multi-space and empty segments',
          cd.get('default-src') == ["'self'"] and cd.get('img-src') == ['data:'], cd)
    # FIX D(#4): tokenize on ASCII whitespace only -- a U+00A0 is NOT a separator,
    # so a directive glued by it is one opaque token, never a valid 'script-src'.
    _nbsp_csp = "default-src 'none'; script-src" + chr(0xa0) + "'self'"
    cd = check_site._csp_directives(_nbsp_csp)
    check('_csp_directives does not split on non-ASCII whitespace (U+00A0)',
          cd.get('script-src') is None
          and ("script-src" + chr(0xa0) + "'self'") in cd, cd)

    # WCAG contrast math.
    check('_contrast black-on-white is 21:1',
          abs(check_site._contrast((0, 0, 0), (255, 255, 255)) - 21.0) < 1e-9)
    check('_contrast of equal colors is 1:1',
          check_site._contrast((88, 88, 88), (88, 88, 88)) == 1.0)
    check('_contrast is symmetric',
          check_site._contrast((10, 20, 30), (200, 210, 220))
          == check_site._contrast((200, 210, 220), (10, 20, 30)))

    # HSL + hue-unit conversion.
    check('_hsl_to_rgb hsl(0,1,.5) is pure red',
          check_site._hsl_to_rgb(0, 1, 0.5) == (255, 0, 0))
    check('_hsl_to_rgb hue wraps modulo 360',
          check_site._hsl_to_rgb(0, 1, 0.5) == check_site._hsl_to_rgb(360, 1, 0.5))
    check('_hsl_to_rgb sat=0 is gray regardless of hue',
          check_site._hsl_to_rgb(123, 0, 0.4) == (102, 102, 102))
    check('_hue_deg turn -> deg', check_site._hue_deg('0.5turn') == 180.0)
    check('_hue_deg grad -> deg', check_site._hue_deg('200grad') == 180.0)
    check('_hue_deg rad -> deg',
          abs(check_site._hue_deg('3.141592653589793rad') - 180.0) < 1e-6)
    _raised = False
    try:
        check_site._hue_deg('not-an-angle')
    except ValueError:
        _raised = True
    check('_hue_deg raises ValueError on a bad unit', _raised)

    # rgb() channel + alpha.
    check('_channel percent scales to 255', check_site._channel('100%') == 255)
    check('_channel clamps above 255', check_site._channel('300') == 255)
    check('_channel clamps below 0', check_site._channel('-5') == 0)
    check('_opaque_alpha: 1 is opaque', check_site._opaque_alpha('1'))
    check('_opaque_alpha: 100% is opaque', check_site._opaque_alpha('100%'))
    check('_opaque_alpha: 0.99 is NOT opaque', not check_site._opaque_alpha('0.99'))

    # var() splitting: first top-level comma, nested parens preserved.
    check('_split_var preserves a nested-paren fallback',
          check_site._split_var('var(--x, rgb(0,0,0))') == ('--x', 'rgb(0,0,0)'))
    check('_split_var with no fallback -> (name, None)',
          check_site._split_var('var(--x)') == ('--x', None))
    check('_split_var on a non-var value -> None',
          check_site._split_var('#ffffff') is None)

    # _resolve_color: cycle guard + multi-hop chain.
    check('_resolve_color breaks a var() cycle -> None',
          check_site._resolve_color('var(--a)', {'a': 'var(--b)', 'b': 'var(--a)'}) is None)
    check('_resolve_color follows a chain to a concrete color',
          check_site._resolve_color('var(--a)', {'a': 'var(--b)', 'b': '#ffffff'})
          == (255, 255, 255))

    # resolve_internal branches (no disk needed for these).
    with tempfile.TemporaryDirectory() as root:
        page = os.path.join(root, 'index.html')
        check('resolve_internal: external URL -> None',
              check_site.resolve_internal(root, page, 'https://x.test/') is None)
        check('resolve_internal: mailto -> None',
              check_site.resolve_internal(root, page, 'mailto:a@b.c') is None)
        check('resolve_internal: pure fragment -> #self',
              check_site.resolve_internal(root, page, '#sec')
              == ('#self', None, 'sec', 'sec'))
        q = check_site.resolve_internal(root, page, 'style.css?v=2#frag')
        check('resolve_internal: ?query stripped, #frag kept (decoded + raw)',
              q[2] == 'frag' and q[3] == 'frag' and all('?' not in c for c in q[1]), q)

    # check_wording drives the real predicate: case-sensitive, flags only lowercase prose.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body><p>we love open source</p></body></html>')
        _fails: list[str] = []
        check_site.check_wording(root, _fails)
        check('check_wording flags lowercase "open source"',
              any('Open Source' in f for f in _fails), _fails)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body><p>we love Open Source</p></body></html>')
        _fails = []
        check_site.check_wording(root, _fails)
        check('check_wording passes correctly-capitalized prose', not _fails, _fails)
    # The hyphen's word boundary must NOT make "non-free software" / "non-open source" (the
    # OPPOSITE term) match -- capitalizing it would be nonsense. The negation guard is
    # case-insensitive, so a sentence-initial "Non-free software" / "NON-open source" is excluded
    # too; the phrase match stays case-sensitive, so a genuine lowercase "free software" still flags.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body>'
               '<p>add-ons often contain non-free software and non-open source blobs</p>'
               '<p>Non-free software is discouraged; NON-open source too.</p></body></html>')
        _fails = []
        check_site.check_wording(root, _fails)
        check('check_wording does NOT flag non-/Non-/NON- "free software"/"open source"', not _fails, _fails)
    # License-notice boilerplate quotes "free software" in the FSF's OWN lowercase (GPL short
    # notice / madaidan license). It is accepted, NOT flagged -- capitalizing would misquote it.
    for _notice in ('This is free software, and you are welcome to redistribute it '
                    'under certain conditions; see the wiki source code for details.',
                    'This program is free software; you can redistribute it and/or modify it.'):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html',
                   '<!doctype html><html><body><blockquote>%s</blockquote></body></html>' % _notice)
            _fails = []
            check_site.check_wording(root, _fails)
            check('check_wording accepts the license-notice "free software" (not flagged)',
                  not _fails, _fails)
    # But a lowercase use OUTSIDE the accepted notice is still flagged, even when a notice is
    # also present -- the accept is scoped to the notice sentence, not a blanket page pass.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body>'
               '<blockquote>This is free software, and you are welcome to redistribute it.</blockquote>'
               '<p>our editorial take on free software in general</p></body></html>')
        _fails = []
        check_site.check_wording(root, _fails)
        check('check_wording still flags editorial "free software" alongside a license notice',
              any('Free Software' in f for f in _fails), _fails)

    # CSP form-action invariant (form-action does NOT fall back to default-src).
    _csp_head = ('<!doctype html><html><head><meta http-equiv="Content-Security-Policy" '
                 'content="%s"></head><body>x</body></html>')
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _csp_head % "default-src 'none'; base-uri 'none'; script-src 'self'")
        _fails = []
        check_site.check_csp(root, _fails)
        check('check_csp flags a CSP missing form-action',
              any('form-action' in f for f in _fails), _fails)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               _csp_head % "default-src 'none'; base-uri 'none'; form-action 'none'; "
                           "script-src 'self'")
        _fails = []
        check_site.check_csp(root, _fails)
        check('check_csp accepts form-action \'none\'',
              not any('form-action' in f for f in _fails), _fails)

    # id-uniqueness invariant.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body><p id="x">a</p><span id="x">b</span></body></html>')
        _fails = []
        check_site.check_duplicate_ids(root, _fails)
        check('check_duplicate_ids flags a repeated id',
              any('duplicate element id' in f and 'x' in f for f in _fails), _fails)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body><p id="a">1</p><p id="b">2</p></body></html>')
        _fails = []
        check_site.check_duplicate_ids(root, _fails)
        check('check_duplicate_ids passes unique ids', not _fails, _fails)

    # check_video_captions: a <video> must carry a <track kind="captions"> (WCAG 1.2.2).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body><video src="/media/x.mp4" controls>'
               '</video></body></html>')
        _fails = []
        check_site.check_video_captions(root, _fails)
        check('check_video_captions flags a captionless <video>',
              any('track kind="captions"' in f for f in _fails), _fails)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body><video src="/media/x.mp4" controls>'
               '<track kind="captions" srclang="en" src="/media/x.en.vtt" default>'
               '</video></body></html>')
        _fails = []
        check_site.check_video_captions(root, _fails)
        check('check_video_captions passes a <video> with a captions track', not _fails, _fails)
    # F1: a <video> inside an HTML comment or a <script> string is NOT browser-rendered -> not
    # flagged (html.parser makes it invisible, like every other audit; a raw-text regex flagged it).
    for _buried in ('<!-- <video src="x.mp4"></video> -->',
                    '<script>var h = "<video src=x></video>";</script>'):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html',
                   '<!doctype html><html><body>%s</body></html>' % _buried)
            _fails = []
            check_site.check_video_captions(root, _fails)
            check('check_video_captions ignores a <video> in comment/script', not _fails, _fails)
    # F2: HTML5 allows single-quoted and unquoted attribute values -> a captioned <video> passes.
    for _tr in ('<track kind=\'captions\' src="a.vtt">', '<track kind=captions src="a.vtt">'):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html',
                   '<!doctype html><html><body><video src="x.mp4" controls>%s'
                   '</video></body></html>' % _tr)
            _fails = []
            check_site.check_video_captions(root, _fails)
            check('check_video_captions accepts %s (any quoting)' % _tr, not _fails, _fails)
    # F3: data-kind="captions" must NOT satisfy the check (keyed on the attribute NAME kind).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html',
               '<!doctype html><html><body><video src="x.mp4" controls>'
               '<track data-kind="captions" src="a.vtt"></video></body></html>')
        _fails = []
        check_site.check_video_captions(root, _fails)
        check('check_video_captions does not accept data-kind="captions"',
              any('track kind="captions"' in f for f in _fails), _fails)
    # canaries: an id inside <textarea>/<title> (RCDATA = literal text in a browser) or a
    # <template> (separate DocumentFragment tree) is NOT a document duplicate.
    for _scope in ('textarea', 'title', 'template'):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'index.html',
                   '<!doctype html><html><body><%s><span id="x">t</span></%s>'
                   '<span id="x">real</span></body></html>' % (_scope, _scope))
            _fails = []
            check_site.check_duplicate_ids(root, _fails)
            check('check_duplicate_ids ignores an id inside <%s>' % _scope, not _fails, _fails)
    with tempfile.TemporaryDirectory() as root:
        # but the scope element's OWN id is still counted (not over-skipped).
        _write(root, 'index.html',
               '<!doctype html><html><body><textarea id="x"></textarea>'
               '<textarea id="x"></textarea></body></html>')
        _fails = []
        check_site.check_duplicate_ids(root, _fails)
        check('check_duplicate_ids still flags a duplicate id ON the scope elements',
              any('x' in f for f in _fails), _fails)
    with tempfile.TemporaryDirectory() as root:
        # ai-review 1a: a stray </textarea> + markup inside <title> (RCDATA) must stay opaque,
        # not desync a counter into reporting a PHANTOM duplicate. html.parser does not treat
        # title as RCDATA by default -- the CDATA_CONTENT_ELEMENTS override does.
        _write(root, 'index.html',
               '<!doctype html><html><head><title>paste </textarea> <b id="x">z</b></title>'
               '</head><body><div id="x">real</div></body></html>')
        _fails = []
        check_site.check_duplicate_ids(root, _fails)
        check('check_duplicate_ids: RCDATA markup in <title> is opaque (no phantom dup)',
              not _fails, _fails)
    with tempfile.TemporaryDirectory() as root:
        # ai-review 1b: a <template>-looking token inside <textarea> must NOT leave the scope
        # stuck open and silently hide a REAL later duplicate.
        _write(root, 'index.html',
               '<!doctype html><html><body><textarea><template> x</textarea>'
               '<div id="dup">a</div><div id="dup">b</div></body></html>')
        _fails = []
        check_site.check_duplicate_ids(root, _fails)
        check('check_duplicate_ids: a real dup after an RCDATA <textarea> is still caught',
              any('dup' in f for f in _fails), _fails)
    check('check_duplicate_ids is invoked from main()',
          'check_duplicate_ids(root' in main_body)

    # --- served-markup active-content safety (stored-XSS gap on the header-less Pages
    # origin). check_served_markup_safety does not exist on the pre-fix core, so these
    # lines fail to RUN there (AttributeError) -- the guard cannot silently regress away.
    def _markup_fails(root):
        fails: list[str] = []
        check_site.check_served_markup_safety(root, fails)
        return fails

    # CANARY 1: a figures/*.xhtml with <script> slipped BOTH gates before (not .svg, not
    # .html) -> stored XSS. It must now be flagged.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/x.xhtml',
               '<?xml version="1.0"?>'
               '<html xmlns="http://www.w3.org/1999/xhtml"><body>'
               '<script>alert(1)</script></body></html>')
        fails = _markup_fails(root)
        check('xhtml figure <script> flagged (stored-XSS canary)',
              any('inline <script> body' in f and 'figures/x.xhtml' in f for f in fails),
              fails)

    # CANARY 2: an image-shadowed .html (html_files skips it as a render source) carrying
    # <script> was audited by nothing. It must now be flagged -- AND html_files must still
    # skip it (the chrome checks must not fire on a render-source template).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'logo.html', '<html><body><script>steal()</script></body></html>')
        _png(root, 'logo.png')
        fails = _markup_fails(root)
        check('image-shadowed .html <script> flagged (shadow-skip hole)',
              any('inline <script> body' in f and 'logo.html' in f for f in fails), fails)
        check('html_files still skips the shadowed render source (partition intact)',
              os.path.join(root, 'logo.html') not in list(check_site.html_files(root)),
              list(check_site.html_files(root)))

    # CANARY 3 / 4: an on*= handler in a .htm and a javascript: URL in a .shtml.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/f.htm',
               '<html><body onload="x()"><p>hi</p></body></html>')
        fails = _markup_fails(root)
        check('htm figure on*= handler flagged',
              any('event handler onload=' in f and 'figures/f.htm' in f for f in fails),
              fails)
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/f.shtml',
               '<html><body><a href="javascript:evil()">x</a></body></html>')
        fails = _markup_fails(root)
        check('shtml figure javascript: URL flagged',
              any('javascript: URL' in f and 'figures/f.shtml' in f for f in fails), fails)

    # CONTROL: benign served markup (an xhtml figure + a script-free shadowed .html) stays
    # clean -- the gate rejects active content, never ordinary fragments.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/clean.xhtml',
               '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml">'
               '<body><p>just a figure</p></body></html>')
        _write(root, 'bar.html', '<html><body><p>render source, no script</p></body></html>')
        _png(root, 'bar.png')
        check('benign served markup stays clean (control)', _markup_fails(root) == [],
              _markup_fails(root))

    # EXEMPTION PARITY: a served fragment that pins its inline <script> by its OWN head
    # CSP hash is allowed to run, exactly like a real page -- no false positive.
    with tempfile.TemporaryDirectory() as root:
        body = 'console.log(1)'
        sha = next(h for h in check_site._inline_script_hashes(body)
                   if h.startswith('sha256-'))
        _write(root, 'figures/pinned.htm',
               '<!doctype html><html><head>'
               '<meta http-equiv="content-security-policy" '
               'content="default-src \'none\'; script-src \'%s\'">'
               '</head><body><script>%s</script></body></html>' % (sha, body))
        check('a served fragment pinning its inline script by its own head CSP hash is exempt',
              _markup_fails(root) == [], _markup_fails(root))

    # CANARY 5: an EXTERNAL <script src> (cross-origin load) in served markup. _InlineJSAudit
    # alone misses it (no inline body); on a header-less origin it runs unconstrained, and the
    # navigable-page gates (check_csp / check_supply_chain) never see a non-page fragment.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/ext.htm',
               '<html><body><script src="https://evil.example/xss.js"></script></body></html>')
        fails = _markup_fails(root)
        check('external <script src> in served markup flagged',
              any('external script' in f and 'figures/ext.htm' in f for f in fails), fails)
    # ...an SVG <script xlink:href> load is the same class (SVG refs code via xlink:href).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/svg.xhtml',
               '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><body>'
               '<svg xmlns="http://www.w3.org/2000/svg" '
               'xmlns:xlink="http://www.w3.org/1999/xlink">'
               '<script xlink:href="https://evil.example/e.js"></script></svg></body></html>')
        fails = _markup_fails(root)
        check('SVG <script xlink:href> external load in served markup flagged',
              any('external script' in f and 'figures/svg.xhtml' in f for f in fails), fails)
    # ...and a data: script URL executes code too.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/data.htm',
               '<html><body><script src="data:text/javascript,alert(1)"></script></body></html>')
        check('data: <script src> in served markup flagged',
              any('external script' in f for f in _markup_fails(root)), _markup_fails(root))
    # CONTROL: a SAME-ORIGIN relative <script src> is first-party (the site's own reviewed
    # bundle) -- allowed, exactly as the navigable-page CSP permits script-src 'self'.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/local.htm',
               '<html><body><script src="assets/site.js"></script></body></html>')
        check('same-origin relative <script src> in served markup allowed (control)',
              _markup_fails(root) == [], _markup_fails(root))

    # CANARY 6: a legacy JavaScript MIME essence (text/javascript1.5) still EXECUTES, so an
    # inline body typed with it must be flagged (it read as inert before the type-set fix).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/legacy.htm',
               '<html><body><script type="text/javascript1.5">alert(1)</script></body></html>')
        fails = _markup_fails(root)
        check('legacy-MIME inline <script type=text/javascript1.5> flagged',
              any('inline <script> body' in f and 'figures/legacy.htm' in f for f in fails),
              fails)
    # CONTROL: a genuine inert data block (application/ld+json) is never executed.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/ld.htm',
               '<html><body><script type="application/ld+json">{"a":1}</script></body></html>')
        check('inert <script type=application/ld+json> not flagged (control)',
              _markup_fails(root) == [], _markup_fails(root))

    # CANARY 7: a meta-CSP hash exemption is INVALID in application/xhtml+xml (.xhtml/.xht) --
    # the browser ignores meta-CSP in XML, so the "pinned" inline script runs unconstrained
    # and MUST still be flagged (no exemption for the XML family).
    with tempfile.TemporaryDirectory() as root:
        body = 'console.log(1)'
        sha = next(h for h in check_site._inline_script_hashes(body)
                   if h.startswith('sha256-'))
        for ext in ('xhtml', 'xht'):
            _write(root, 'figures/pinned.%s' % ext,
                   '<?xml version="1.0"?>'
                   '<html xmlns="http://www.w3.org/1999/xhtml"><head>'
                   '<meta http-equiv="content-security-policy" '
                   'content="default-src \'none\'; script-src \'%s\'"/>'
                   '</head><body><script>%s</script></body></html>' % (sha, body))
        fails = _markup_fails(root)
        check('meta-CSP hash does NOT exempt inline script in .xhtml/.xht (XML ignores it)',
              sum('inline <script> body' in f for f in fails) == 2, fails)
    # ...and a .xht with a plain <script> is discovered + flagged (extension coverage).
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/x.xht',
               '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml">'
               '<body><script>alert(1)</script></body></html>')
        check('.xht figure <script> flagged (extension coverage)',
              any('inline <script> body' in f and 'figures/x.xht' in f
                  for f in _markup_fails(root)), _markup_fails(root))

    # CANARY 9: an <iframe srcdoc> in an .xhtml runs as a same-origin HTML child document, so
    # its script executes despite the XHTML parent. The XML scan must scan the srcdoc VALUE
    # (parity with the text/html path), catching BOTH an inline body and an external load.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'figures/srcdoc.xhtml',
               '<?xml version="1.0"?>'
               '<html xmlns="http://www.w3.org/1999/xhtml"><body><iframe srcdoc="'
               '&lt;script&gt;fetch(String.fromCharCode(47,47)+&apos;evil&apos;)&lt;/script&gt;'
               '&lt;script src=&apos;https://evil.example/x.js&apos;&gt;&lt;/script&gt;'
               '"></iframe></body></html>')
        fails = _markup_fails(root)
        check('xhtml <iframe srcdoc> inline script flagged (srcdoc parity in XML path)',
              any('inline <script> body' in f and 'figures/srcdoc.xhtml' in f for f in fails),
              fails)
        check('xhtml <iframe srcdoc> external script flagged (srcdoc parity in XML path)',
              any('external script' in f and 'figures/srcdoc.xhtml' in f for f in fails), fails)

    # PARTITION: a navigable .html the per-page check already audited (passed as the excluded
    # set, = all html_files for family/csr) is NOT re-scanned here; a .xhtml figure is.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'index.html', '<html><body><p>page</p></body></html>')
        _write(root, 'figures/x.xhtml',
               '<html xmlns="http://www.w3.org/1999/xhtml"><body><p>f</p></body></html>')
        audited = list(check_site.html_files(root))
        extra = [os.path.relpath(p, root)
                 for p in check_site._served_extra_markup(root, audited)]
        check('_served_extra_markup excludes an audited navigable .html (no double scan)',
              'index.html' not in extra, extra)
        check('_served_extra_markup includes the .xhtml figure',
              os.path.join('figures', 'x.xhtml') in extra, extra)

    # CANARY 8 (wiki uncurated gap): check_no_inline_script audits only the CURATED pages on
    # a wiki tree, so an UNCURATED .html with an inline <script> must be caught by the belt --
    # pass the curated page as the only audited one; the uncurated sibling must be flagged and
    # the curated one must NOT be double-scanned here.
    with tempfile.TemporaryDirectory() as root:
        _write(root, 'wiki/Curated.html', '<html><body><p>curated</p></body></html>')
        _write(root, 'wiki/Uncurated.html',
               '<html><body><script>steal()</script></body></html>')
        curated = [os.path.join(root, 'wiki', 'Curated.html')]
        fails = []
        check_site.check_served_markup_safety(root, fails, curated)
        check('uncurated wiki .html inline <script> flagged (curated-subset gap)',
              any('inline <script> body' in f and 'Uncurated.html' in f for f in fails), fails)
        check('curated wiki .html not re-scanned by the belt (no double scan)',
              not any('Curated.html' in f for f in fails), fails)

    check('check_served_markup_safety is invoked from main() with the audited pages',
          'check_served_markup_safety(root, failures, pages)' in main_body)

    # check_wiki_conformance: the mw-static-generator head + a11y invariants (frontend-checklist
    # fixes). A conformant page is clean; each missing/wrong invariant is flagged; tabindex 0/-1
    # are fine (ONLY a positive tabindex is flagged -- the canary).
    def _wiki_failures(head, body):
        with tempfile.TemporaryDirectory() as root:
            _write(root, 'wiki/Page.html',
                   '<!doctype html><html lang="en"><head>%s</head><body>%s</body></html>'
                   % (head, body))
            failures: list[str] = []
            check_site.check_wiki_conformance(root, failures)
            return failures

    _good_head = (
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="description" content="A representative page description.">'
        '<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">'
        '<meta name="theme-color" content="#16181b" media="(prefers-color-scheme: dark)">'
        '<meta name="twitter:card" content="summary">'
        '<meta property="og:url" content="https://wiki.example/wiki/Page">'
        '<link rel="canonical" href="https://wiki.example/wiki/Page">')
    _good_body = (
        '<a class="skip-link" href="#main-content">Skip to main content</a>'
        '<main id="main-content"><p>ok</p></main>')
    check('wiki conformance: a conformant page is clean',
          _wiki_failures(_good_head, _good_body) == [], _wiki_failures(_good_head, _good_body))
    check('wiki conformance: tabindex 0 and -1 are NOT flagged (canary)',
          _wiki_failures(_good_head, _good_body
                         + '<a href="#" tabindex="0">a</a><div tabindex="-1">b</div>') == [])
    check('missing skip-to-content link flagged',
          any('skip-to-content' in f for f in
              _wiki_failures(_good_head, '<main id="main-content"><p>x</p></main>')))
    check('skip link with no <main id=main-content> flagged',
          any('skip-to-content' in f for f in _wiki_failures(
              _good_head,
              '<a class="skip-link" href="#main-content">s</a><main><p>x</p></main>')))
    check('theme-color without a dark variant flagged',
          any('theme-color' in f for f in _wiki_failures(
              _good_head.replace(
                  '<meta name="theme-color" content="#16181b" media="(prefers-color-scheme: dark)">',
                  ''),
              _good_body)))
    check('missing twitter:card flagged',
          any('twitter:card' in f for f in _wiki_failures(
              _good_head.replace('<meta name="twitter:card" content="summary">', ''), _good_body)))
    check('zoom-disabling viewport flagged',
          any('pinch-zoom' in f for f in _wiki_failures(
              _good_head.replace('initial-scale=1', 'initial-scale=1, user-scalable=no'),
              _good_body)))
    check('<meta> inside <body> flagged',
          any('inside <body>' in f for f in
              _wiki_failures(_good_head, _good_body + '<meta name="robots" content="noindex">')))
    check('positive tabindex flagged',
          any('positive tabindex' in f for f in
              _wiki_failures(_good_head, _good_body + '<a href="#" tabindex="3">x</a>')))
    # A redirect stub (<meta http-equiv=refresh>) carries a deliberately minimal head and must be
    # SKIPPED -- not flagged for the missing skip-link/theme-color/twitter:card/viewport (the real
    # target page carries them). This is the deploy-stage full-tree case: on a whole-tree check the
    # stubs are iterated, so the skip has to live in the check, not only in the curated page set.
    _stub_head = '<meta charset="utf-8"><meta http-equiv="refresh" content="0; url=/wiki/Real">'
    check('wiki conformance: a redirect stub is SKIPPED (not flagged)',
          _wiki_failures(_stub_head, '<p>Redirecting...</p>') == [],
          _wiki_failures(_stub_head, '<p>Redirecting...</p>'))
    # Canary: the SAME minimal head WITHOUT the refresh meta is a real (broken) page -> still flagged,
    # so the skip is specific to redirect stubs, not a blanket pass for any sparse head.
    check('wiki conformance canary: minimal head WITHOUT refresh is still flagged',
          _wiki_failures('<meta charset="utf-8">', '<p>x</p>') != [])
    # regression (CodeRabbit r4551032140): the stub skip is earned ONLY by a content= that
    # NAVIGATES (a url= target, as the generator emits content="0; url=..."). A refresh meta
    # with empty content, a bare delay (self-reload, no url=), or no content attr is a REAL
    # content page -- it must NOT inherit the skip, else its missing head/a11y set false-GREENs.
    # OLD code set is_redirect for ANY refresh meta, so each of these was wrongly skipped.
    for _bad_refresh in ('content=""', 'content="5"', ''):
        check('wiki conformance: refresh meta (%s) without a url= target is NOT a stub -> still flagged'
              % (_bad_refresh or 'no content attr'),
              _wiki_failures('<meta charset="utf-8"><meta http-equiv="refresh" %s>' % _bad_refresh,
                             '<p>x</p>') != [])
    # regression: tabindex is parsed by HTML integer rules, deciding positivity WITHOUT int().
    #  - a superscript digit (U+00B2), "++1", and a 4301-digit value are NOT a positive integer a
    #    browser honors (and int() would raise on the superscript / the over-long value) -> ignored,
    #    no crash. A leading NBSP (U+00A0) is a parse error (only ASCII whitespace is skipped).
    _huge = '9' * 4301
    check('non-positive / malformed tabindex is ignored, never crashes (superscript / ++1 / NBSP / 4301-digit)',
          _wiki_failures(_good_head, _good_body
                         + '<a href="#" tabindex="' + chr(0xb2) + '">a</a>'
                         + '<span tabindex="++1">b</span>'
                         + '<span tabindex="' + chr(0xa0) + '1">c</span>'
                         + '<span tabindex="-' + _huge + '">d</span>') == [])
    #  - trailing junk is ignored: "1x" / "1.0" parse to a POSITIVE tabindex a browser honors
    check('tabindex with trailing junk (1x / 1.0) is a positive tabindex (flagged)',
          any('positive tabindex' in f for f in
              _wiki_failures(_good_head, _good_body + '<a href="#" tabindex="1x">x</a>')))
    #  - a huge all-digit value IS positive and must be flagged (decided without int(), no crash)
    check('an over-long positive tabindex is flagged, not a crash',
          any('positive tabindex' in f for f in
              _wiki_failures(_good_head, _good_body + '<span tabindex="' + _huge + '">x</span>')))
    #  - a duplicated attribute keeps the FIRST value, like a browser: <div tabindex="-1"
    #    tabindex="1"> is tabindex -1 (not positive), not the second value
    check('a duplicated tabindex uses the FIRST value (not flagged when the first is -1)',
          _wiki_failures(_good_head, _good_body
                         + '<div tabindex="-1" tabindex="1">x</div>') == [])
    # landmark-one-main: EXACTLY one <main> landmark. A second <main> is flagged (zero is already
    # caught by the skip-to-content assertion, which needs 'main-content' among the <main> ids).
    check('two <main> landmarks flagged (landmark-one-main)',
          any('landmark-one-main' in f for f in _wiki_failures(
              _good_head, _good_body + '<main id="extra"><p>y</p></main>')))
    check('exactly one <main> is NOT flagged for landmark-one-main (canary)',
          not any('landmark-one-main' in f for f in _wiki_failures(_good_head, _good_body)))
    # meta-description: a real page must carry a NON-EMPTY description meta (the generator derives
    # one from the lead when #seo omits it).
    check('missing meta-description flagged',
          any('meta-description' in f for f in _wiki_failures(
              _good_head.replace(
                  '<meta name="description" content="A representative page description.">', ''),
              _good_body)))
    check('an all-whitespace description meta is still flagged (canary)',
          any('meta-description' in f for f in _wiki_failures(
              _good_head.replace(
                  'content="A representative page description."', 'content="   "'),
              _good_body)))
    # og:url must byte-match the canonical URL when emitted (SEO og-url-match).
    check('og:url that disagrees with the canonical URL flagged (og-url-match)',
          any('og-url-match' in f for f in _wiki_failures(
              _good_head.replace(
                  '<meta property="og:url" content="https://wiki.example/wiki/Page">',
                  '<meta property="og:url" content="https://wiki.example/wiki/OTHER">'),
              _good_body)))
    check('a matching og:url + canonical is clean (canary)',
          not any('og-url-match' in f for f in _wiki_failures(_good_head, _good_body)))
    # A page with NO og:url is NOT compared (presence-gated) -- only a present-and-mismatched
    # og:url is the defect, so a canonical-only page does not false-fail here.
    check('a page without og:url is not flagged for og-url-match (canary)',
          not any('og-url-match' in f for f in _wiki_failures(
              _good_head.replace(
                  '<meta property="og:url" content="https://wiki.example/wiki/Page">', ''),
              _good_body)))
    # An empty-href <link rel=canonical> is not the canonical (matches _CanonicalParser); the
    # next real one is -- so it must not mask the live canonical (reviewer grok #2).
    check('an empty-href canonical is skipped; the next real canonical is used',
          not any('og-url-match' in f for f in _wiki_failures(
              _good_head.replace(
                  '<link rel="canonical" href="https://wiki.example/wiki/Page">',
                  '<link rel="canonical" href="">'
                  '<link rel="canonical" href="https://wiki.example/wiki/Page">'),
              _good_body)))
    # An empty og:url content is treated as ABSENT (not compared), so it cannot false-match an
    # empty canonical nor false-fail against a real one.
    check('an empty og:url content is treated as absent (not compared)',
          not any('og-url-match' in f for f in _wiki_failures(
              _good_head.replace(
                  '<meta property="og:url" content="https://wiki.example/wiki/Page">',
                  '<meta property="og:url" content="">'),
              _good_body)))

    # check_wiki_assets: the shared minified style.min.css / app.min.js invariants -- a print
    # stylesheet, a dark-mode block and :focus-visible rings in the CSS, and NO console.* left in
    # the JS. Runs once per site (the assets every page links), so its fixture writes the files.
    _good_css = (
        'body{color:#000}:focus-visible{outline:2px solid}'
        '@media print{body{color:#000}}'
        '@media(prefers-color-scheme:dark){body{background:#16181b}}')
    _good_js = '(function(){"use strict";var x=1;return x;})();'

    def _asset_failures(css, js, write_css=True, write_js=True):
        with tempfile.TemporaryDirectory() as root:
            if write_css:
                _write(root, 'style.min.css', css)
            if write_js:
                _write(root, 'app.min.js', js)
            failures: list[str] = []
            check_site.check_wiki_assets(root, failures)
            return failures

    check('wiki assets: a conformant style.min.css + app.min.js are clean',
          _asset_failures(_good_css, _good_js) == [], _asset_failures(_good_css, _good_js))
    check('no "@media print" rules flagged (css-print)',
          any('css-print' in f for f in _asset_failures(
              _good_css.replace('@media print{body{color:#000}}', ''), _good_js)))
    check('no "prefers-color-scheme: dark" rules flagged (dark-mode-css)',
          any('dark-mode-css' in f for f in _asset_failures(
              _good_css.replace(
                  '@media(prefers-color-scheme:dark){body{background:#16181b}}', ''), _good_js)))
    check('no ":focus-visible" rings flagged (focus-visible)',
          any('focus-visible' in f for f in _asset_failures(
              _good_css.replace(':focus-visible{outline:2px solid}', ''), _good_js)))
    check('a console.* call in app.min.js flagged (console-cleanup)',
          any('console-cleanup' in f for f in _asset_failures(
              _good_css, _good_js + 'console.warn("x");')))
    # Canary: a bare "console." substring inside a STRING (not a method call) is NOT flagged --
    # the regex matches named method calls only, so it does not false-fire on prose/data.
    check('a "console." substring that is not a method call is NOT flagged (canary)',
          not any('console-cleanup' in f for f in _asset_failures(
              _good_css, 'var s="open the console.";')))
    check('a missing style.min.css is flagged',
          any('missing the shipped minified stylesheet' in f for f in
              _asset_failures(_good_css, _good_js, write_css=False)))
    check('a missing app.min.js is flagged',
          any('missing the shipped minified script' in f for f in
              _asset_failures(_good_css, _good_js, write_js=False)))
    # Reviewer-driven hardening (grok round): CSS media types / feature values / pseudo-classes
    # are ASCII case-insensitive, comments must not satisfy a check, `dark` needs a word boundary,
    # the console count is a CALL count with a leading boundary, and a mis-encoded asset must not
    # abort the run.
    _upper_css = ('@media PRINT{body{color:#000}}:FOCUS-VISIBLE{outline:2px solid}'
                  '@media(prefers-color-scheme:Dark){body{background:#111}}')
    check('CSS checks are case-insensitive (uppercase PRINT/Dark/FOCUS-VISIBLE clean)',
          _asset_failures(_upper_css, _good_js) == [], _asset_failures(_upper_css, _good_js))
    check('@media print only inside a CSS comment does NOT satisfy css-print (canary)',
          any('css-print' in f for f in _asset_failures(
              '/* @media print{body{color:#000}} */@media screen{body{color:#000}}'
              ':focus-visible{outline:2px solid}'
              '@media(prefers-color-scheme:dark){body{background:#111}}', _good_js)))
    check('prefers-color-scheme:darkroom does NOT satisfy dark-mode-css (word boundary canary)',
          any('dark-mode-css' in f for f in _asset_failures(
              '@media print{body{color:#000}}:focus-visible{outline:2px solid}'
              '@media(prefers-color-scheme:darkroom){body{background:#111}}', _good_js)))
    check('console count reports CALLS not distinct methods (3 calls -> "3 console.* call")',
          any('3 console.* call' in f for f in _asset_failures(
              _good_css, _good_js + 'console.log(1);console.log(2);console.warn(3);')))
    check('an identifier ending in "console" (myconsole.log) is NOT flagged (boundary canary)',
          not any('console-cleanup' in f for f in _asset_failures(
              _good_css, _good_js + 'var myconsole={log:function(){}};myconsole.log(1);')))

    def _asset_failures_raw(css_bytes, js_text):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, 'style.min.css'), 'wb') as handle:
                handle.write(css_bytes)
            _write(root, 'app.min.js', js_text)
            failures: list[str] = []
            check_site.check_wiki_assets(root, failures)
            return failures

    check('a stray non-UTF-8 byte in style.min.css does not crash + rules still detected',
          _asset_failures_raw(b'\xff' + _good_css.encode('utf-8'), _good_js) == [],
          _asset_failures_raw(b'\xff' + _good_css.encode('utf-8'), _good_js))
    check('a UTF-16-BOM style.min.css is decoded (rules detected), not a crash',
          _asset_failures_raw(_good_css.encode('utf-16'), _good_js) == [],
          _asset_failures_raw(_good_css.encode('utf-16'), _good_js))
    check('check_wiki_assets is invoked from main() under the wiki policy',
          'check_wiki_assets(root' in inspect.getsource(check_site.main))

    check('check_wiki_conformance is invoked from main() under the wiki policy',
          'check_wiki_conformance(root' in inspect.getsource(check_site.main))

    passed = sum(1 for _n, ok, _d in results if ok)
    failed = len(results) - passed
    for name, ok, detail in results:
        status = 'pass' if ok else 'FAIL'
        line = 'check_site_test: %s %s' % (status, name)
        if not ok and detail:
            line += ' -- got %s' % detail
        (sys.stdout if ok else sys.stderr).write(line + '\n')
    sys.stdout.write('check_site_test: %d pass, %d fail, 0 skip\n' % (passed, failed))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(run())
