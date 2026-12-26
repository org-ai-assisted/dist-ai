#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Regression tests for webcheck.taptarget's pure (browser-free) WCAG 2.5.8 engine: the
under-size test, the spacing exception (circle-vs-circle AND circle-vs-rect), the inline
exception (a standalone link fails; an inline / non-candidate one never does), and the whole
evaluate() verdict. No browser -- the geometry decisions run on hand-built records, exactly the
records the in-page extractor returns. Also canaries the extractor JS so the inline-exempt
selectors and the viewport sweep cannot be silently dropped.

Run by the website-tests launcher (a required unit) or directly: ./check_taptarget_test.py"""
import asyncio
import contextlib
import inspect
import io
import os
import sys
import types
from typing import Any


def _load():
    _dp = os.path.normpath(os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        '..', '..', 'lib', 'python3', 'dist-packages'))
    if os.path.isdir(_dp) and _dp not in sys.path:
        sys.path.insert(0, _dp)
    from dist_ai.webcheck import taptarget
    return taptarget


tt = _load()


def _rec(x, y, w, h, candidate=True, standalone=True, sel="a", href="/p"):
    return {"x": float(x), "y": float(y), "w": float(w), "h": float(h),
            "candidate": candidate, "standalone": standalone, "sel": sel, "href": href}


def run() -> int:
    stats = {"pass": 0, "fail": 0}

    def ck(cond, label):
        stats["pass" if cond else "fail"] += 1
        status = "pass" if cond else "FAIL"
        (sys.stdout if cond else sys.stderr).write("check_taptarget_test: %s %s\n" % (status, label))

    # --- is_undersized: below 24 on EITHER edge is undersized; >=24 both is not ---------------
    ck(tt.is_undersized(_rec(0, 0, 200, 20)), "200x20 is undersized (short height)")
    ck(tt.is_undersized(_rec(0, 0, 20, 200)), "20x200 is undersized (narrow width)")
    ck(not tt.is_undersized(_rec(0, 0, 24, 24)), "24x24 is NOT undersized")
    ck(not tt.is_undersized(_rec(0, 0, 200, 24)), "200x24 is NOT undersized")

    # --- _circle_hits_rect: a 24px circle (radius 12) reaching into a box ----------------------
    # a point 10px from a box edge is inside a radius-12 circle; 20px away is outside.
    box = _rec(100, 100, 40, 40)
    ck(tt._circle_hits_rect(90, 120, 12.0, box), "circle 10px from box edge intersects")
    ck(not tt._circle_hits_rect(80, 120, 12.0, box), "circle 20px from box edge misses")

    # --- well_spaced: isolated small link passes; crowded one does not -------------------------
    lone = _rec(0, 0, 100, 20)
    ck(tt.well_spaced(lone, [lone]), "an isolated undersized link is well-spaced (passes)")
    # two undersized links whose CENTRES are < 24px apart -> circles intersect -> not well-spaced.
    a = _rec(0, 0, 100, 20)      # centre (50,10)
    b = _rec(0, 15, 100, 20)     # centre (50,25) -> 15px below -> < 24 -> crowded
    ck(not tt.well_spaced(a, [a, b]), "two undersized links 15px apart are not well-spaced")
    # push them to >=24px centre distance -> circle-circle clears; boxes must also clear.
    far = _rec(0, 40, 100, 20)   # centre (50,50) -> 40px below a's centre
    ck(tt.well_spaced(a, [a, far]), "two undersized links 40px apart are well-spaced")

    # --- evaluate(): the full verdict ----------------------------------------------------------
    # Standalone + undersized + crowded -> FAIL (both of the mutual pair).
    crowd = [_rec(34, 13004, 106, 20, href="/A"), _rec(61, 13014, 106, 20, href="/B")]
    fails = tt.evaluate(crowd)
    ck(len(fails) == 2, "two crowded standalone undersized links both FAIL (got %d)" % len(fails))

    # The SAME pair padded to 24px tall (the fix: fill the 24px line box) -> no longer undersized
    # -> PASS, even though still close. This is the canary that mirrors the real style.css fix.
    padded = [_rec(34, 13004, 106, 24, href="/A"), _rec(61, 13012, 106, 24, href="/B")]
    ck(tt.evaluate(padded) == [], "the same pair at 24px tall PASSES (the padding fix)")

    # Inline (in-sentence) link: undersized + crowded but standalone=False -> EXEMPT, never fails.
    inline = [_rec(34, 100, 40, 20, standalone=False, href="/x"),
              _rec(61, 108, 40, 20, standalone=False, href="/y")]
    ck(tt.evaluate(inline) == [], "inline (sentence) undersized links are WCAG-exempt (pass)")

    # A non-candidate neighbour (a nav/button target) is never itself a failure, but DOES crowd a
    # standalone candidate (so the exempt markers dev1497 owns still count for spacing).
    cand = _rec(0, 0, 40, 20, candidate=True, standalone=True, href="/c")  # centre (20,10)
    nbr = _rec(28, 0, 24, 24, candidate=False, standalone=False, href="#mark")  # box 8px from centre
    fails2 = tt.evaluate([cand, nbr])
    ck([f["href"] for f in fails2] == ["/c"],
       "a non-candidate neighbour crowds the candidate but is not itself flagged")

    # Crowding is purely geometric (destination-independent): the icon+text and gallery pairs are
    # sized by CSS, so the engine does not special-case same-href links. Two crowded standalone
    # undersized links both FAIL regardless of href.
    crowded = [_rec(0, 0, 40, 20, href="/same"), _rec(0, 8, 40, 20, href="/same")]
    ck(len(tt.evaluate(crowded)) == 2, "two crowded standalone undersized links both FAIL")
    # A size-adequate link (>=24x24) passes even when crowded -- the CSS fix lifts the real cases.
    sized = [_rec(0, 0, 40, 24, href="/a"), _rec(0, 8, 40, 24, href="/b")]
    ck(tt.evaluate(sized) == [], "a crowded but >=24x24 standalone link passes (size route)")

    # Neighbour set is drawn from the content SCOPE, not document-wide (chrome overlays excluded).
    ck("SCOPE.querySelectorAll(INTERACTIVE)" in tt.TAPTARGET_JS,
       "spacing neighbours are scoped to the content region")

    # An isolated standalone undersized link (no neighbour within 24px) PASSES (spacing exception).
    solo = [_rec(0, 0, 100, 20, href="/solo"), _rec(0, 200, 100, 20, href="/other")]
    ck(tt.evaluate(solo) == [], "isolated standalone undersized links pass (well-spaced)")

    # --- extractor JS canaries: the inline exemptions + dual viewport cannot silently vanish ---
    for marker in ("sup", ".reference", ".mw-cite-backlink", ".mw-editsection",
                   ".ext-link-to-archive"):
        ck(marker in tt.TAPTARGET_JS,
           "extractor excludes inline marker %s from candidacy" % marker)
    ck("closest(EXEMPT_MARKER)" in tt.TAPTARGET_JS, "extractor applies the marker exclusion")
    ck("summary" in tt.TAPTARGET_JS, "a native <summary> disclosure is a spacing neighbour")
    # Standalone classification reads RENDERED text (innerText), so a display:none/script/style
    # sibling does not count as sentence text and wrongly exempt a stacked link.
    ck("block.innerText" in tt.TAPTARGET_JS,
       "standalone text uses rendered innerText, not raw textContent")
    # An anchor is counted toward link-text ONLY when rendered in the block (not inside a
    # display:none subtree), so a display:none anchor's raw innerText (which blockText never counted)
    # cannot drive nonLink negative and wrongly mark an in-sentence link standalone, AND a boxless
    # display:contents anchor (whose text IS in blockText) is still subtracted. Browser-exercised in
    # check_taptarget_js_test.py; canaried here so a silent revert reddens on the host too.
    ck("renderedInBlock" in tt.TAPTARGET_JS,
       "link-text counts only anchors rendered in the block (hidden/contents double-count guard)")
    vnames = [n for n, _, _ in tt.VIEWPORTS]
    ck("mobile" in vnames and "desktop" in vnames,
       "measures BOTH a mobile and a desktop viewport")
    ck(abs(tt.MIN_PX - 24.0) < 1e-9, "the WCAG 2.5.8 minimum is 24 CSS px")

    # The per-(page,viewport) outer wall-clock MUST exceed the 45s inner goto budget with headroom
    # for the post-nav force-lazy + settle + evaluates, else a page whose networkidle lands near 45s
    # is cancelled before its successful measurement and falsely reported "wedged".
    ck(tt.HARD_TIMEOUT > 45, "per-page timeout has headroom over the 45s goto budget")

    # _skip raises SystemExit(77) (the shared env-unmet contract).
    try:
        tt._skip("canary")
        ck(False, "_skip raises SystemExit(77)")
    except SystemExit as exc:
        ck(exc.code == 77, "_skip raises SystemExit(77)")

    # --- check() RETRY under dual-lane contention (operator decision 2026-11-28) ------------------
    # The deploy runs the two site lanes in PARALLEL (one sandbox), so a transient contention WEDGE or
    # audit ERROR can hit a page that measures fine in isolation. check() delegates each (page,
    # viewport) to the shared _retry.audit_with_retry: BOTH fault kinds retry on a fresh browser,
    # reported only when EVERY attempt faults -- a real violation needs a COMPLETED measurement, so the
    # retry cannot mask one. Drive the REAL check() with _open_and_measure faked per (page, viewport);
    # a fake async_playwright supplies browsers.
    _pw_mod = sys.modules.setdefault("playwright.async_api", types.ModuleType("playwright.async_api"))
    _WBASE = "http://127.0.0.1:8000"

    class _FP:
        def __init__(self, width):
            self.width = width

        async def close(self):
            pass

    class _FB:
        def __init__(self, state):
            self._state = state

        async def new_page(self, viewport=None):
            return _FP((viewport or {}).get("width"))

        async def close(self):
            pass

    class _FC:
        def __init__(self, state):
            self._state = state

        async def launch(self, **_kwargs):
            self._state["launches"] += 1
            return _FB(self._state)

    class _FPW:
        def __init__(self, state):
            self.chromium = _FC(state)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

    def _run_check(paths, wedge_counts=None, error_counts=None, records=None, hard_timeout=1):
        # wedge_counts / error_counts: {(path,width): N} -- raise TimeoutError / RuntimeError the first
        # N measurements of that (page, viewport), then measure clean. records: the clean result's
        # extracted records (fed to evaluate()). Returns (failures, problems, measured, launches).
        wedge_counts = wedge_counts or {}
        error_counts = error_counts or {}
        records = records or {}
        state = {"launches": 0}
        seen: dict = {}

        async def _fake_open_and_measure(browser, url, width, height, settle_ms):
            path = url[len(_WBASE):] or "/"
            if not path.startswith("/"):
                path = "/" + path
            key = (path, width)
            seen[key] = seen.get(key, 0) + 1
            n = seen[key]
            if n <= error_counts.get(key, 0):
                raise RuntimeError("simulated taptarget evaluation error")
            if n <= wedge_counts.get(key, 0):
                raise asyncio.TimeoutError()
            return _FP(width), {"status": 200, "records": records.get(key, [])}

        _orig = tt._open_and_measure
        _orig_apw = getattr(_pw_mod, "async_playwright", None)
        setattr(_pw_mod, "async_playwright", lambda: _FPW(state))
        tt._open_and_measure = _fake_open_and_measure
        try:
            failures, problems, measured = asyncio.run(
                tt.check(_WBASE, list(paths), 0, hard_timeout))
        finally:
            tt._open_and_measure = _orig
            if _orig_apw is None:
                if hasattr(_pw_mod, "async_playwright"):
                    delattr(_pw_mod, "async_playwright")
            else:
                setattr(_pw_mod, "async_playwright", _orig_apw)
        return failures, problems, measured, state["launches"]

    # at least one retry is configured.
    ck(getattr(tt, "AUDIT_ATTEMPTS", 1) >= 2,
       "a fault gets at least one retry (AUDIT_ATTEMPTS >= 2): %r" % getattr(tt, "AUDIT_ATTEMPTS", 1))
    # a page that WEDGES once then measures clean is NOT a problem (transient flake absorbed).
    _f1, _p1, _m1, _l1 = _run_check(["/"], wedge_counts={("/", 390): 1})
    ck(_p1 == [], "wedge RETRY: a page that wedges once then measures clean is NOT a problem: %r" % _p1)
    ck(_l1 == 2, "wedge RETRY: one wedge triggers exactly one relaunch (1 initial + 1 retry): %r" % _l1)
    # a page WEDGING on every attempt is STILL reported (retry does not mask it).
    _f2, _p2, _m2, _l2 = _run_check(["/"], wedge_counts={("/", 390): 99})
    ck(_p2 == ["wedged: / [mobile]"],
       "wedge RETRY: a page wedging on every attempt is STILL reported: %r" % _p2)
    # a page that ERRORS once then measures clean is NOT a problem (transient error absorbed).
    _f3, _p3, _m3, _l3 = _run_check(["/"], error_counts={("/", 390): 1})
    ck(_p3 == [],
       "audit-error RETRY: a page that errors once then measures clean is NOT a problem: %r" % _p3)
    # a page ERRORING on every attempt is STILL reported (masking-safety).
    _f4, _p4, _m4, _l4 = _run_check(["/"], error_counts={("/", 390): 99})
    ck(_p4 == ["audit error: / [mobile]"],
       "audit-error RETRY: a page erroring on every attempt is STILL reported (no mask): %r" % _p4)
    # a COMPLETED measurement with a real undersized+crowded pair is STILL reported as a FAILURE even
    # when the page first wedged -- the retry absorbs only non-completions, never a real violation the
    # measurement found.
    _cp = [_rec(34, 13004, 106, 20, href="/A"), _rec(61, 13014, 106, 20, href="/B")]
    _f5, _p5, _m5, _l5 = _run_check(["/"], wedge_counts={("/", 390): 1}, records={("/", 390): _cp})
    ck(len(_f5) == 2 and _p5 == [],
       "a real violation on a page that first wedged is STILL reported after the retry completes: "
       "failures=%d problems=%r" % (len(_f5), _p5))
    # STRUCTURAL: check() delegates to the shared helper; _open_and_measure never closes its page (the
    # helper closes it OUTSIDE the budget, so a slow/failed teardown cannot discard a measurement).
    _check_src = inspect.getsource(tt.check)
    ck("audit_with_retry" in _check_src and "_open_and_measure" in _check_src,
       "check() delegates per-page measuring to the shared retry helper")
    ck("browser.new_page" not in _check_src,
       "check() creates no page outside the timed region (new_page lives in _open_and_measure)")
    ck(".close(" not in inspect.getsource(tt._open_and_measure),
       "_open_and_measure never closes the page (close is outside the timed measurement)")
    # DETERMINISM: the page finishes its DOM in requestIdleCallback, so the measurement must await that
    # idle work, not just sleep -- otherwise one build passes or fails by machine load.
    _order = []

    class _OrderPage:
        main_frame = object()

        async def route(self, _pattern, _handler):
            pass

        async def goto(self, _url, **_k):
            return types.SimpleNamespace(status=200)

        async def wait_for_timeout(self, _ms):
            _order.append("sleep")

        async def evaluate(self, src):
            _order.append("idle" if "requestIdleCallback" in src else
                          "measure" if src == tt.TAPTARGET_JS else "other")
            return []

    class _OrderBrowser:
        async def new_page(self, viewport=None):
            return _OrderPage()

    asyncio.run(tt._open_and_measure(_OrderBrowser(), "http://127.0.0.1:8000/", 390, 844, 0))
    ck("idle" in _order and _order.index("sleep") < _order.index("idle") < _order.index("measure"),
       "the page's idle work is awaited after the settle and before measuring: %r" % _order)

    # a redirect firing while the idle work is awaited destroys the execution context: still a
    # redirect skip, while the same error without a redirect stays an error.
    class _IdleRedirectPage(_OrderPage):
        def __init__(self, target):
            self._target = target
            self._handler: Any = None

        async def route(self, _pattern, handler):
            self._handler = handler

        async def _navigate(self, url):
            async def _noop():
                return None
            req = types.SimpleNamespace(url=url, frame=self.main_frame,
                                        is_navigation_request=lambda: True)
            await self._handler(types.SimpleNamespace(request=req, continue_=_noop, abort=_noop))

        async def goto(self, _url, **_k):
            await self._navigate(_url)
            return types.SimpleNamespace(status=200)

        async def evaluate(self, src):
            if "requestIdleCallback" in src:
                if self._target is not None:
                    await self._navigate(self._target)
                raise RuntimeError("Execution context was destroyed")
            return []

    class _IdleRedirectBrowser:
        def __init__(self, target):
            self._target = target

        async def new_page(self, viewport=None):
            return _IdleRedirectPage(self._target)

    _later = "http://127.0.0.1:8000/wiki/Later"
    _, _idle_redir = asyncio.run(
        tt._open_and_measure(_IdleRedirectBrowser(_later), "http://127.0.0.1:8000/", 390, 844, 0))
    ck(_idle_redir.get("redirect") == _later,
       "a redirect during the idle await is skipped, not an audit error: %r" % _idle_redir)
    try:
        asyncio.run(
            tt._open_and_measure(_IdleRedirectBrowser(None), "http://127.0.0.1:8000/", 390, 844, 0))
        ck(False, "a settle error without a redirect must propagate")
    except RuntimeError:
        ck(True, "a settle error without a redirect propagates")
    # codex+coderabbit+claude finding (2026-11-28): the RETRY line (shared helper) and the TIMEOUT /
    # ERROR diagnostics print the page-derived label + exception detail; a control char in a path /
    # exception must be stripped (like _safe_terminal) so it cannot inject a terminal escape. Erroring
    # on EVERY attempt exercises the RETRY line AND the final ERROR line.
    _evil = "/\x1b]52;c;SGk\x07\x1b[2J"
    _cap = io.StringIO()
    with contextlib.redirect_stdout(_cap):
        _run_check([_evil], error_counts={(_evil, 390): 99, (_evil, 1280): 99})
    _out = _cap.getvalue()
    ck("\x1b" not in _out and "\x07" not in _out,
       "a control-char page path is stripped from the RETRY + ERROR diagnostics (no escape injection): %r"
       % _out)
    # dev1877 CodeRabbit: check_roots prints each `problems` entry (a page-derived label) to stderr and
    # must strip control chars like the sibling `failures` line already does -- a C0/C1 char in a path
    # must not inject a terminal escape. Fake the per-site audit to return a control-char problem, drive
    # the REAL check_roots, capture stderr, assert stripped while the printable payload survives.
    import tempfile as _tempfile
    sys.modules.setdefault("playwright", types.ModuleType("playwright"))
    _orig_sac = tt._serve_and_check
    _evil2 = "/\x1b]52;c;SGk\x07\x1b[2J"
    tt._serve_and_check = lambda *_a, **_k: ([], ["audit error: %s [mobile]" % _evil2], 1)
    try:
        with _tempfile.TemporaryDirectory() as _root2:
            _cap2 = io.StringIO()
            with contextlib.redirect_stderr(_cap2):
                tt.check_roots([_root2])
            _err2 = _cap2.getvalue()
    finally:
        tt._serve_and_check = _orig_sac
    ck("\x1b" not in _err2 and "\x07" not in _err2,
       "check_roots sanitizes control chars in its stderr FAIL problem lines: %r" % _err2[-160:])
    ck("SGk" in _err2, "check_roots keeps the sanitized problem's printable payload: %r" % _err2[-160:])

    sys.stdout.write("check_taptarget_test: %d pass, %d fail, 0 skip\n"
                     % (stats["pass"], stats["fail"]))
    return 1 if stats["fail"] else 0


if __name__ == "__main__":
    sys.exit(run())
