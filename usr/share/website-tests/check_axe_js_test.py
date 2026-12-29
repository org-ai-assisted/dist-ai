#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Browser-backed regression for webcheck.axe's in-page preparation -- the half check_axe_test.py
cannot reach. Drives the REAL _audit_page (imported, never copied) with the real axe-core against
crafted pages served from loopback.

Regression target: a sticky bottom banner that covers part of a link at the first scroll position
made target-size report the link as too close to the next one, on any page whose length put a link
there.

Needs Playwright, chromium and axe-core, so it SKIPs(77) when one is absent (the sandbox harness
maps that to a failure). Trailing site-root args (the sandbox harness passes them) are ignored.

Run in the sandbox (website-tests-sandbox wires it to the Playwright venv python); directly:
  /home/user/.venvs/web-render/bin/python ./check_axe_js_test.py
"""
import asyncio
import http.server
import os
import sys
import threading


def _load():
    _dp = os.path.normpath(os.path.join(
        os.path.dirname(os.path.realpath(__file__)),
        '..', '..', 'lib', 'python3', 'dist-packages'))
    if os.path.isdir(_dp) and _dp not in sys.path:
        sys.path.insert(0, _dp)
    from dist_ai.webcheck import axe
    return axe


ax = _load()

_HEAD = """<!doctype html><html lang="en"><meta charset="utf-8"><title>t</title>
<style>
body { margin: 0; font: 14px/17px sans-serif; }
a { display: block; width: 90px; height: 17px; }
.banner { position: sticky; bottom: 0; height: 60px; z-index: 450; background: #333; }
</style>"""

# Two 17px high links in 24px rows: too small, but excused by their spacing. In a 720px high viewport
# the banner is stuck at 660-720 and covers the upper part of the first one (709-726). axe measures
# the rest only, whose centre is less than 24px from the second link.
_COVERED = """<div style="height: 709px"></div><a href="/covered">covered</a>
<a href="/below" style="margin-top: 7px">below</a><div style="height: 136px"></div>"""
_BANNER = '<div class="banner">notice</div>'
# 17px high links without a gap: too small and too close, wherever the banner is.
_CROWDED = '<a href="/one">one</a><a href="/two">two</a><a href="/three">three</a>'

PAGES = {
    "/covered-link": _HEAD + _COVERED + _BANNER,
    "/crowded-links": _HEAD + _CROWDED + _COVERED + _BANNER,
    "/crowded-in-banner": _HEAD + _COVERED + '<div class="banner">' + _CROWDED + '</div>',
}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):                         # noqa: N802 -- http.server's name
        body = PAGES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write((body or "").encode("utf-8"))

    def log_message(self, format, *args):     # noqa: A002 -- http.server's name
        pass


def _skip(reason):
    sys.stderr.write("check_axe_js_test: SKIP (%s)\n" % reason)
    ## style-ok: allow-skip: env-unmet -- Playwright/chromium/axe-core absent; the sandbox harness maps 77 to a failure so the browser gate cannot silently pass
    raise SystemExit(77)


async def _run_async(stats, base, axe_src):
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        _skip("python3-playwright not installed: %s" % exc)

    def ck(cond, label):
        stats["pass" if cond else "fail"] += 1
        (sys.stdout if cond else sys.stderr).write(
            "check_axe_js_test: %s %s\n" % ("pass" if cond else "FAIL", label))

    async with async_playwright() as p:
        try:
            browser = await p.chromium.launch(args=ax.chromium_launch_args())
        except Exception as exc:              # noqa: BLE001 -- engine not installed/launchable
            _skip("chromium engine unavailable: %s" % exc)

        async def flagged(path):
            page = await browser.new_page(viewport={"width": 1280, "height": 720})
            try:
                # _audit_page has no time limit of its own.
                result = await asyncio.wait_for(ax._audit_page(page, base + path, axe_src, 0), 60)
            finally:
                await page.close()
            return sorted(target for _path, rule, target in ax.result_keys(path, result["violations"])
                          if rule == "target-size")

        try:
            got = await flagged("/covered-link")
            ck(got == [], "a well spaced link half under a sticky banner is accepted: %r" % got)

            got = await flagged("/crowded-links")
            ck(any("one" in t for t in got) and any("two" in t for t in got),
               "crowded links are still found on a page with a sticky banner: %r" % got)

            got = await flagged("/crowded-in-banner")
            ck(any("one" in t for t in got) and any("two" in t for t in got),
               "crowded links inside the sticky banner are still found: %r" % got)

            # Without the preparation the first page must fail, or it proves nothing.
            unstick, ax._UNSTICK_JS = ax._UNSTICK_JS, "() => {}"
            try:
                got = await flagged("/covered-link")
            finally:
                ax._UNSTICK_JS = unstick
            ck(any("covered" in t for t in got),
               "the covered link is reported while the banner is stuck: %r" % got)
        finally:
            await browser.close()


def run():
    axe_source = ax.resolve_axe_source()
    if axe_source is None:
        _skip("axe.min.js not found")
    with open(axe_source, encoding="utf-8") as handle:
        axe_src = handle.read()
    stats = {"pass": 0, "fail": 0}
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        asyncio.run(_run_async(stats, "http://127.0.0.1:%d" % server.server_port, axe_src))
    finally:
        server.shutdown()
        server.server_close()
    sys.stdout.write("check_axe_js_test: %d pass, %d fail, 0 skip\n"
                     % (stats["pass"], stats["fail"]))
    return 1 if stats["fail"] else 0


if __name__ == "__main__":
    sys.exit(run())
