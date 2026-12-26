#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Rendered-layout guard for the GitHub Pages sites: load every page in a real
browser and assert the things the static suite cannot see because they depend on
layout and the computed cascade:
  - no horizontal body overflow at 320/390/768px (a wide table or code block
    must scroll inside its own container, never widen the body);
  - the sticky header stays a compact single bar at 390px (<= HEADER_MAX_PX),
    not a stack of rows that eats the phone viewport;
  - every rendered text node clears WCAG AA contrast against its effective
    background, in BOTH the light AND the prefers-color-scheme:dark palette
    (catches low contrast from any source, not only :root tokens);
  - no content box spills its own text past its padding edge (per-element
    overflow -- the body-overflow check cannot see an in-box spill);
  - no reveal panel (tooltip / disclosure / popover) overflows the body once
    OPENED -- the closed-state overflow check above measures a display:none panel
    as zero-width, so a panel that only overflows while open slips past it. A page
    OPTS IN per trigger with data-webcheck-open="hover|focus|click|popover"
    (default hover); pages without the attribute are unaffected;
  - no <img> is broken (404/decode-fail: blank, and not a console error);
  - with JS DISABLED the core content (<h1> + visible body text) and the layout
    still hold (progressive enhancement -- content/layout never gated behind JS);
  - no in-page #anchor target lands hidden under the sticky header (its
    scroll-margin-top, or the scroll container's scroll-padding-top, covers the
    header height);
  - the header items do not overlap across a width sweep.

Geometry audits (overflow / element-overflow / broken-image) run on EVERY engine
in WEBCHECK_BROWSERS (default `chromium`; the sandbox adds firefox/webkit where
provisioned), because layout is where the engines diverge. The color + header +
text-resize audits are engine-independent and run on the primary (chromium) only.

This needs a real browser (Playwright), so unlike check_site.py it is NOT
pure/static. It SKIPs (exit 77) cleanly when Playwright or every requested engine
is unavailable, so the static suite still runs everywhere; where a browser IS
present (CI, the sandbox) it gates the layout. A requested engine that fails to
launch while another engine runs is a loud failure, not a silent skip.

Sites are served over HTTP (not file://) so absolute asset paths resolve and
images load -- a broken image renders at its width attribute and would be a false
overflow. A subsite (git-diffs-lie) is served UNDER its parent's docroot at its
real mount path (/git-diffs-lie/) by a path-mapping HTTP handler, so its
cross-site assets (/style.css, /logo-wide.png, ...) resolve WITHOUT touching the
filesystem (no symlinks into the real checkout).

Usage: check_mobile.py <site-root> [<site-root> ...]
"""

import os
import sys
import functools
import http.server
import socketserver
import threading
import urllib.parse
from typing import Any, NoReturn

from dist_ai.printable import printable
from dist_ai.webcheck._browser import chromium_launch_args

# Navigation timeout. The result-gallery pages carry many images; waiting for the
# `load` event on a local mount is normally fast, but under sandbox contention it
# can brush the Playwright default (30s) and flake. 60s absorbs that without
# masking a genuine hang.
NAV_TIMEOUT_MS = 60000
# No-JS overflow lane: poll until linked stylesheets have APPLIED (link.sheet set)
# before measuring scrollWidth. domcontentloaded fires before external CSS applies, so
# an unstyled (hence wider) layout would false-flag overflow under host load. Bounded by
# CSS_APPLY_POLLS * CSS_APPLY_POLL_MS; the page is measured anyway if it never settles.
CSS_APPLY_POLLS = 100
CSS_APPLY_POLL_MS = 50
# Open-state overflow lane: after a trigger action, poll until scrollWidth has CHANGED from the
# pre-trigger (closed) width AND settled, before measuring it. A fixed wait races a panel
# revealed by a transition-delayed handler (it widens AFTER the wait -> a closed, non-overflowing
# measurement -> false green). Keying "landed" on the width DELTA from a baseline captured BEFORE
# the trigger catches a synchronous reveal fast yet still waits out a delayed one. Bounded by
# OPEN_SETTLE_POLLS * OPEN_SETTLE_POLL_MS; a non-overflowing reveal exhausts the bound and is
# measured as-is (nothing to catch).
OPEN_SETTLE_POLLS = 40
OPEN_SETTLE_POLL_MS = 50
VIEWPORT = 390                       # primary phone width (used in messages/checks)
# Body must never scroll sideways from a narrow phone up to a small tablet.
OVERFLOW_WIDTHS = (320, 390, 768)
# A mobile sticky header must stay a compact single bar, not a stack of rows.
HEADER_MAX_PX = 100
# Widths swept for header-overlap: phone through the mobile<->desktop handoff,
# where a toggle label, a status pill and the brand crowd each other. The header
# is uniform across a site's pages, so this sweeps the index once per site.
HEADER_SWEEP_WIDTHS = (340, 360, 414, 560, 680, 768, 900, 1100)
# Minimum gap (px) required between the toggle's icon and its label text.
_ICON_TEXT_MIN_GAP = 3

# Subsite dir basename -> (parent dir basename, mount path). Mirrors check_site.py.
SUBSITES: dict[str, tuple[str, str]] = {
}

# Widest overflowing elements, for a readable failure message.
_OVERFLOW_JS = (
    "(vw)=>{let o=[];document.querySelectorAll('*')"
    ".forEach(e=>{let r=e.getBoundingClientRect();"
    "if(r.right>vw+1)o.push((e.tagName+'.'+(e.getAttribute('class')||''))"
    ".slice(0,40)+'~'+Math.round(r.right))});"
    "return o.sort((a,b)=>parseInt(b.split('~')[1])-parseInt(a.split('~')[1])).slice(0,4)}"
)

# Open-state overflow: discover the opt-in reveal triggers. Each element carrying
# data-webcheck-open names how to open its panel; data-webcheck-sel (optional) is a
# human label for the failure line. Order is DOM order and stable across reloads, so
# the Nth spec maps to the Nth element handle after a re-navigation.
_OPEN_SPECS_JS = (
    "()=>[...document.querySelectorAll('[data-webcheck-open]')].map(el=>({"
    "mode:(el.getAttribute('data-webcheck-open')||'hover').trim().toLowerCase(),"
    "sel:el.getAttribute('data-webcheck-sel')||el.tagName.toLowerCase()"
    "+(el.id?'#'+el.id:(el.className?'.'+String(el.className).trim().split(/\\s+/)[0]:''))}))"
)
_OPEN_HAS_JS = "()=>!!document.querySelector('[data-webcheck-open]')"
# Open-state settle probe: just the document scrollWidth (the measured dimension). The settle
# loop keys "the reveal landed" ONLY on this width CHANGING from a baseline captured BEFORE the
# trigger. It deliberately does NOT key on any reveal-STARTED signal -- :target matching,
# :popover-open, or a scrollHeight delta -- because each of those becomes true the instant the
# trigger fires, BEFORE a transition-delayed panel has actually widened; keying on one lets the
# loop settle early on the still-closed width and miss a delayed overflow (the exact false green
# this lane exists to catch). A reveal whose width never moves in-bound exhausts the bound and is
# measured at base_sw (no hit) -- correct for the two cases that occur: (1) a reveal laid out when
# closed (opacity / max-height / transform), whose horizontal overflow already exists in the
# closed state where the closed-state audit catches it; (2) a display:none / :target / popover
# reveal that widens to a stable width within the bound -- captured at its FIRST stable change:
# the loop exits once scrollWidth moves off base_sw and then holds for one poll, so a multi-stage
# widening that pauses >=1 poll mid-way is measured at its first plateau (not a pattern here).
# OUT OF SCOPE (accepted): a display:none/collapsed reveal whose widening lands AFTER the bound (a
# reveal transition-delay > OPEN_SETTLE_POLLS*OPEN_SETTLE_POLL_MS ~= 2s) is hidden from the
# closed-state audit yet never moves scrollWidth in-bound, so it reads green. We do NOT make
# "sw stayed == base_sw" loud to catch it: that condition is ALSO clean case (1), so flagging it
# would re-introduce the false-REDs on opacity/max-height/transform reveals the width-delta design
# removed. No authored page uses a >2s reveal delay and the bound is generous.
# Mis-annotations are mostly measured SILENTLY, not loud: a misspelled mode falls back to hover
# (_OPEN_SPECS_JS defaults mode to hover) and data-webcheck-sel is only a report label, so neither
# raises. The one trigger that raises -- recorded as an open-failed hit -- is popover mode on an
# element with no valid popover attribute, where showPopover() throws.
_SCROLLWIDTH_JS = "()=>document.documentElement.scrollWidth"

# Height the sticky <header> occupies at the top of the viewport (null if none).
_HEADER_JS = (
    "()=>{const h=document.querySelector('header');"
    "return h?h.getBoundingClientRect().height:null}"
)

# Computed-style contrast audit: walk EVERY rendered text node and compare its
# actual foreground color against its effective (first opaque ancestor)
# background, flagging anything below WCAG AA (4.5:1 small, 3:1 large). Unlike
# check_site.py's token check this reads the RENDERED cascade, so it catches low
# contrast from ANY source -- inherited color, an inline style, a hardcoded hex
# -- not only :root tokens (the unknown-unknown catcher). Text over a gradient
# or image background (unknown luminance) and translucent text are skipped
# rather than guessed. Dedups by tag+class+ratio; caps the report.
_CONTRAST_JS = r"""
(dflt) => {
  const parse = (c) => {
    const m = c && c.match(/rgba?\(([^)]+)\)/);
    if (!m) return null;
    const p = m[1].split(',').map(x => parseFloat(x));
    return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 };
  };
  const lin = (v) => { v /= 255; return v <= 0.03928 ? v/12.92 : Math.pow((v+0.055)/1.055, 2.4); };
  const lum = (c) => 0.2126*lin(c.r) + 0.7152*lin(c.g) + 0.0722*lin(c.b);
  const ratio = (a, b) => { const L1 = lum(a)+0.05, L2 = lum(b)+0.05; return L1 > L2 ? L1/L2 : L2/L1; };
  const bgOf = (el) => {
    let n = el;
    while (n && n.nodeType === 1) {
      const s = getComputedStyle(n);
      if (s.backgroundImage && s.backgroundImage !== 'none') return null;
      const bg = parse(s.backgroundColor);
      if (bg && bg.a === 1) return bg;
      n = n.parentElement;
    }
    // No opaque background anywhere up to <html>: the UA canvas shows through.
    // That is white in light mode but a dark surface under color-scheme:dark, so
    // the caller passes the scheme-appropriate default -- assuming white in dark
    // mode mis-scored every transparent-background text node (false pass for dark
    // text, false fail for light).
    return dflt;
  };
  const out = [], seen = new Set();
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = w.nextNode())) {
    const txt = node.textContent.trim();
    if (!txt) continue;
    const el = node.parentElement;
    if (!el) continue;
    // Exempt themed code-sample rendering: a terminal/diff mockup (.term), a
    // command box (.copybox) or any <pre> is a stylized code surface (like an
    // editor color theme), not readable page chrome -- holding its dim comment
    // and prompt colors to AA would churn a deliberate palette and fight the
    // demo. Page chrome (headings, kickers, body, links) stays checked.
    if (el.closest('pre, .term, .copybox')) continue;
    const s = getComputedStyle(el);
    if (s.visibility === 'hidden' || s.display === 'none' || parseFloat(s.opacity) === 0) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) continue;
    const fg = parse(s.color);
    if (!fg || fg.a < 0.95) continue;
    const bg = bgOf(el);
    if (!bg) continue;
    const px = parseFloat(s.fontSize);
    const bold = (parseInt(s.fontWeight) || 400) >= 700;
    const large = px >= 24 || (px >= 18.66 && bold);
    const need = large ? 3.0 : 4.5;
    const cr = ratio(fg, bg);
    if (cr < need - 0.05) {
      const key = el.tagName + '|' + (el.className || '') + '|' + Math.round(cr*100);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ tag: el.tagName, cls: String(el.className || '').slice(0, 30),
                 text: txt.slice(0, 30), cr: Math.round(cr*100)/100, need: need });
    }
  }
  return out.slice(0, 12);
}
"""

# Header overlap audit (swept across widths): catches the menu-toggle label
# running into its own hamburger icon, and any two header items (brand, status,
# toggle, nav) whose boxes overlap. Args: (minGap) for the icon<->label spacing.
_HEADER_OVERLAP_JS = r"""
(minGap) => {
  const out = [];
  const hdr = document.querySelector('header');
  if (!hdr) return out;
  const shown = (el) => {
    const s = getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  // 1) the menu toggle's label text must not sit on top of its icon (::before)
  const btn = hdr.querySelector('.menubtn, summary');
  if (btn && shown(btn)) {
    const cs = getComputedStyle(btn);
    if (parseFloat(cs.fontSize) > 0) {                 // a text label is rendered
      const bf = getComputedStyle(btn, '::before');
      const iconW = parseFloat(bf.width) || 0;
      if (iconW > 0) {
        const r = btn.getBoundingClientRect();
        const iconVisualRight = r.left + (parseFloat(cs.paddingLeft) || 0) + iconW;
        const w = document.createTreeWalker(btn, NodeFilter.SHOW_TEXT);
        let node, textLeft = null;
        while ((node = w.nextNode())) {
          if (node.textContent.trim()) {
            const rng = document.createRange();
            rng.selectNodeContents(node);
            textLeft = rng.getBoundingClientRect().left;
            break;
          }
        }
        if (textLeft !== null && textLeft - iconVisualRight < minGap) {
          out.push('menu toggle label overlaps its icon (gap ' +
            Math.round(textLeft - iconVisualRight) + 'px < ' + minGap + 'px)');
        }
      }
    }
  }
  // 2) header items must not overlap each other (closed state: nav is a normal
  // inline row on desktop / hidden on mobile, so this compares what is visible)
  const name = (el) => el.tagName.toLowerCase() +
    (el.className ? '.' + String(el.className).split(' ')[0] : '');
  const kids = [...hdr.querySelectorAll('.brand, .status, .menubtn, summary, nav')]
    .filter(shown);
  for (let i = 0; i < kids.length; i++) {
    for (let j = i + 1; j < kids.length; j++) {
      if (kids[i].contains(kids[j]) || kids[j].contains(kids[i])) continue;
      const a = kids[i].getBoundingClientRect(), b = kids[j].getBoundingClientRect();
      const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
      const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
      if (ox > 2 && oy > 2) {
        out.push('header items overlap: ' + name(kids[i]) + ' & ' + name(kids[j]) +
          ' (' + Math.round(ox) + 'x' + Math.round(oy) + 'px)');
      }
    }
  }
  return out;
}
"""


# Browser engines to render under. chromium is the default and the PRIMARY
# (color/DOM-math audits run on it ONLY, engine-independent); geometry audits
# (overflow, element-overflow, broken-image) run on EVERY listed engine, because
# layout is where WebKit/Gecko diverge from Blink. WEBCHECK_BROWSERS is a
# space/comma list; the sandbox driver sets it to the engines it provisioned.
def _browsers_from_env() -> list[str]:
    raw = os.environ.get('WEBCHECK_BROWSERS', 'chromium')
    names = [n for n in raw.replace(',', ' ').split() if n]
    # chromium stays the primary: keep it first, dedup preserving order.
    ordered, seen = [], set()
    for n in (['chromium'] + names if 'chromium' in names else names):
        if n not in seen:
            seen.add(n)
            ordered.append(n)
    return ordered or ['chromium']


# Contrast must hold in BOTH color schemes: the sites ship a
# @media (prefers-color-scheme: dark) palette that the light-only render never
# exercises. The color math is engine-independent, so this runs on the primary
# engine only, once per scheme.
COLOR_SCHEMES = ('light', 'dark')
# Fallback canvas color per scheme for _CONTRAST_JS -- used only when no element
# up to <html> sets an opaque background (the UA canvas: white in light, a dark
# surface under color-scheme:dark).
_CANVAS_LIGHT = {'r': 255, 'g': 255, 'b': 255}
_CANVAS_DARK = {'r': 18, 'g': 18, 'b': 18}

# Per-ELEMENT content overflow: a content box laid out wider than its padding
# box (scrollWidth > clientWidth) -- text spilling past the box's right edge even
# when the PAGE itself does not scroll (the body-overflow check cannot see this).
# Ported from mw-static-generator/tools/check-mobile-overflow.py's _ELEMENT_OVERFLOW_JS
# (validated 0 false-positives on a live sweep); this module is the CANONICAL home
# so the two consumers cannot drift -- the wiki tool should import it from here.
# SCOPE is the family-site content boxes (the wiki tool passes its own classes);
# the FP-avoidance is engine-general, not scope-specific:
#   - only overflow-x:visible (the default) spills OUT; hidden/clip/auto/scroll
#     are not a visible spill, so measuring scrollWidth there is a false positive;
#   - a by-design scroll surface (pre/table/code viewport) is exempt;
#   - an overflow caused ONLY by an out-of-flow (absolute/fixed) descendant is not
#     a spill and is ignored.
# NOT flagged: the generic body-wide element-OVERLAP heuristic -- an inline element
# wrapped across lines has a bounding box spanning both lines, so two adjacent
# wrapped links read as "overlapping" to box math though they do not. That class
# is high-false-positive (AI-reviewer ranked) and deliberately omitted; the sound
# header-overlap sweep (flex/block items, no inline wrap) stays.
_ELEMENT_OVERFLOW_SCOPE = (".issue, .pcard, .inst, .ibody, .lead, .kv, .catdesc, .toc, "
                           ".info-box, .mbox")
_ELEMENT_OVERFLOW_EXEMPT = "pre, table, .term, .copybox, .code-select, .viewport"
# Returns STRUCTURED hits {sel, over, sw, cw, text} (the canonical shape the
# mw-static tool imports; each consumer formats its own line). Widened per the
# wiki owner: besides an IN-FLOW descendant past the padding edge, a TEXT-ONLY
# overflow with NO descendant past the edge (a long unbreakable token straight in
# the box -- the /wiki/ISO code-URL shape) is also a real spill. The ONLY skip is
# an overflow caused SOLELY by an out-of-flow (absolute/fixed) descendant. So
# track both flags and flag when (inFlowPast || !anyDescendantPast).
_ELEMENT_OVERFLOW_JS = r"""
(cfg) => {
  var SCOPE = cfg.scope, EXEMPT_ANCESTOR = cfg.exempt;
  var hits = [], seen = new Set();
  Array.prototype.forEach.call(document.querySelectorAll(SCOPE), function (el) {
    if (seen.has(el)) return;
    var cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') return;
    if (el.getClientRects().length === 0) return;
    if (cs.overflowX !== 'visible') return;
    if (el.closest(EXEMPT_ANCESTOR)) return;
    var over = el.scrollWidth - el.clientWidth;
    if (over <= 1) return;
    var pb = el.getBoundingClientRect();
    var edge = pb.right - parseFloat(cs.paddingRight || 0)
             - parseFloat(cs.borderRightWidth || 0) + 1;
    var inFlowPast = false, anyDescendantPast = false;
    Array.prototype.forEach.call(el.querySelectorAll('*'), function (c) {
      if (c.getBoundingClientRect().right > edge) {
        anyDescendantPast = true;
        var ccs = getComputedStyle(c);
        if (ccs.position !== 'absolute' && ccs.position !== 'fixed') inFlowPast = true;
      }
    });
    // Skip ONLY an overflow caused solely by an out-of-flow descendant.
    if (!inFlowPast && anyDescendantPast) return;
    seen.add(el);
    var s = el.tagName.toLowerCase();
    var cls = (el.getAttribute('class') || '').trim();
    if (cls) { s += '.' + cls.split(/\s+/).slice(0, 3).join('.'); }
    hits.push({ sel: s, over: Math.round(over), sw: el.scrollWidth, cw: el.clientWidth,
                text: (el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 45) });
  });
  return hits.slice(0, 8);
}
"""

# Broken / zero-dimension images: an <img> that 404'd or failed to decode renders
# blank. A FAILED image subresource is NOT a JS console error or CSP violation, so
# the console gate misses it -- a real gap. `complete && naturalWidth===0` is the
# raster broken signal, GATED on a non-empty currentSrc:
#   - currentSrc is '' until the browser SELECTS and begins fetching a source. A
#     loading=lazy image still below the viewport has not been fetched; WebKit
#     reports complete===true for it (Blink/Gecko report complete===false), so
#     complete && naturalWidth===0 alone false-flags EVERY below-fold lazy image
#     on WebKit (verified: live wiki ISO, 15 lazy imgs, all currentSrc=='').
#   - Requiring currentSrc!=='' excludes the never-fetched lazy image on every
#     engine (a no-op on Blink/Gecko, where such an image is already !complete)
#     while still catching any image that actually attempted a load and failed:
#     a 404/decode failure sets currentSrc to the selected URL (canary-verified
#     cross-engine). A below-fold lazy image that will 404 only once fetched is
#     intentionally not pre-flagged -- same coverage the Blink/Gecko !complete
#     gate already has, now consistent on WebKit.
#   - BOUNDED SCOPE: an image whose src was CLEARED after load (JS removeAttribute,
#     currentSrc back to '') is likewise not flagged. It is indistinguishable at
#     probe time from the unfetched-lazy case (both currentSrc=='' / complete /
#     naturalWidth 0), and keying on the src ATTRIBUTE instead would re-introduce
#     the WebKit lazy false positive. It is not a subresource failure and does not
#     occur on these static pages (no script clears an img src), so it is out of scope.
_BROKEN_IMG_JS = r"""
() => {
  var out = [];
  Array.prototype.forEach.call(document.querySelectorAll('img'), function (img) {
    // SVG is EXEMPT: a valid SVG with no intrinsic size (viewBox only, no
    // width/height) reports naturalWidth===0 on Gecko/WebKit (Blink defaults to
    // 300x150), so the broken signal is unreliable for SVG cross-engine -- it
    // would false-flag a fine SVG on firefox/webkit. Raster 404s (the common
    // case) still report naturalWidth===0 reliably.
    var cs = img.currentSrc || '';
    var src = cs || img.getAttribute('src') || '';
    if (/\.svgz?(\?|#|$)/i.test(src)) return;
    if (cs !== '' && img.complete && img.naturalWidth === 0) {
      out.push({ src: (src || '(inline)').slice(-80), alt: (img.alt || '').slice(0, 40) });
    }
  });
  return out.slice(0, 12);
}
"""

# No-JS lane: these sites are static HTML with JS as pure enhancement (copy
# button, hero animation, share). With scripting DISABLED the core content, the
# nav, and the layout must still hold -- a page that gates its content or layout
# behind JS is a progressive-enhancement failure (blank/broken without JS). The
# gate asserts, per page at the phone width with JS off: the <h1> renders, a
# minimum of visible body text is present (not a JS-injected shell), >=1 nav link
# is reachable, and the body does not overflow sideways. Primary engine only
# (JS-off behaviour is engine-independent). Minimum visible-text chars:
_NOJS_MIN_TEXT = 200
# Probed via page.evaluate, which runs through the automation protocol and still
# executes when the PAGE's own scripting is disabled (verified in the sandbox).
_NOJS_JS = r"""
(vw) => {
  // Ancestor-aware visibility: opacity/visibility are defeated by an ANCESTOR
  // (a `html{opacity:0}` / `body{visibility:hidden}` reveal-on-JS pattern leaves
  // every descendant with a non-zero box but invisible) -- exactly the no-JS
  // failure to catch. checkVisibility walks the chain (display/visibility/
  // opacity); pair it with a non-zero box. The no-JS lane runs on the primary
  // (chromium) engine, where checkVisibility is supported.
  const vis = (el) => {
    if (!el) return false;
    if (el.checkVisibility && !el.checkVisibility(
        { opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true }))
      return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  let textlen = 0;
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = w.nextNode())) {
    const t = n.textContent.trim();
    if (t && vis(n.parentElement)) textlen += t.length;
  }
  // No nav assertion: "a nav link must be reachable" is too markup-dependent to
  // gate without false positives (a navless standalone view; links in a sibling
  // list outside <header>/<nav>). Content-presence (h1 + visible text, both
  // ancestor-visibility-aware) and no-overflow are the robust no-JS invariants.
  // ANY visible <h1>, not just the first: a responsive page may place a hidden
  // <h1> before the shown one, so querySelector('h1') alone would false-fail.
  const h1 = [...document.querySelectorAll('h1')].some(vis);
  return {
    h1: h1,
    textlen: textlen,
    overflow: document.documentElement.scrollWidth > vw + 1
             ? document.documentElement.scrollWidth : 0,
  };
}
"""

# True once every linked stylesheet has loaded + parsed -- link.sheet is null until
# then, so this is the exact CSS-APPLIED signal. Polled on the no-JS page before
# measuring overflow; unlike the `load` event it never waits on images (which can
# exceed the nav timeout on a JS-off gallery).
_STYLESHEETS_READY_JS = """
Array.from(document.querySelectorAll('link[rel~="stylesheet"]')).every(function (l) {
  return !!l.sheet;
})
"""

# Anchor-under-sticky-header occlusion: with a sticky/fixed top header, navigating
# to an in-page #anchor can land the target UNDER the header unless scroll-margin /
# scroll-padding push it clear. Rather than STATICALLY model fragment-scroll
# positioning (root-vs-body scroll-padding, scroll-padding + scroll-margin
# additivity, %-values, scroll-range clamping, :target timing -- all easy to get
# wrong), MEASURE it: let the browser perform the real fragment navigation, then
# read where the target actually lands relative to the header's bottom edge. The
# engine does the hard part; we observe the result -- immune to the modelling
# pitfalls. Header band = the bottom-most top-pinned VISIBLE sticky/fixed element
# (stacked bars included). No sticky header -> no risk. Primary engine, phone width.
_ANCHOR_OCCLUSION_JS = r"""
() => {
  const root = document.documentElement;
  const prevBehavior = root.style.scrollBehavior;
  root.style.scrollBehavior = 'auto';           // force instant, synchronous scroll
  const headerBottom = () => {
    let b = 0;
    const vw = window.innerWidth;
    for (const el of document.querySelectorAll('*')) {
      const s = getComputedStyle(el);
      if (s.position !== 'sticky' && s.position !== 'fixed') continue;
      if (s.visibility === 'hidden' || s.display === 'none' || parseFloat(s.opacity) === 0) continue;
      const r = el.getBoundingClientRect();
      // A top HEADER BAR spans most of the width; a narrow full-height fixed SIDE
      // RAIL (also top-pinned) must NOT be counted as the header band -- its height
      // would mark every anchor occluded. Require >= half the viewport width.
      if (r.top <= 1 && r.height > 0 && r.width >= vw * 0.5 && r.bottom > b) b = r.bottom;
    }
    return b;
  };
  if (headerBottom() < 1) { root.style.scrollBehavior = prevBehavior; return []; }
  // Fragment targets from every same-document link (covers "#x", "/#x",
  // "index.html#x"); a cross-page fragment absent from THIS doc is skipped below.
  const frags = [];
  for (const a of document.querySelectorAll('a[href]')) {
    const href = a.getAttribute('href') || '';
    const h = href.indexOf('#');
    if (h >= 0 && href.slice(h + 1)) frags.push(href.slice(h + 1));
  }
  const out = [], seen = new Set(), savedY = window.scrollY;
  for (const raw of frags) {
    let dec; try { dec = decodeURIComponent(raw); } catch (e) { dec = raw; }
    if (seen.has(dec)) continue;
    seen.add(dec);
    let t = document.getElementById(raw) || document.getElementById(dec);
    if (!t) { try { t = document.querySelector('[name="' + CSS.escape(raw) + '"]'); } catch (e) {} }
    if (!t) continue;                           // dangling anchor = the links gate's job
    // Real browser fragment navigation, then measure the landed position.
    location.hash = '';
    location.hash = '#' + raw;
    const hb = headerBottom();                  // re-read (a sticky header may resize)
    const top = t.getBoundingClientRect().top;
    if (top < hb - 2) {
      out.push('#' + dec + ' lands at ' + Math.round(top) + 'px -- under the sticky header '
        + '(bottom ' + Math.round(hb) + 'px); add scroll-margin-top / scroll-padding-top');
    }
  }
  window.scrollTo(0, savedY);
  try { history.replaceState(null, '', location.pathname + location.search); } catch (e) {}
  root.style.scrollBehavior = prevBehavior;
  return out.slice(0, 8);
}
"""

def _skip(msg: str) -> NoReturn:
    sys.stderr.write('website-mobile-tests: SKIP (%s)\n' % printable(msg))
    raise SystemExit(77)


class _MountingTCPServer(socketserver.TCPServer):
    """TCPServer that carries the two attributes _MountHandler / main() stash
    on the instance (bare-declared: no class-level value, so this is a type
    declaration only -- plain socketserver.TCPServer does not declare them)."""

    mounts: dict[str, str]
    daemon_threads: bool

    def handle_error(self, request, client_address):
        # A browser cancelling an in-flight subresource breaks the response pipe --
        # normal when a no-JS page stops at domcontentloaded and aborts its pending
        # image loads, or when a page navigates away. That is client behaviour, not
        # a server fault, so swallow it rather than dump a traceback that reads as a
        # test failure. Any other error still surfaces.
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


class _MountHandler(http.server.SimpleHTTPRequestHandler):
    """Serve `directory` at /, plus each entry of the server's `mounts`
    (mount-path -> subsite-root) at its mount path -- so a subsite is served under
    its parent's docroot with no filesystem changes."""

    def log_message(self, *_args):
        pass                                     # quiet

    def translate_path(self, path):
        clean = urllib.parse.unquote(urllib.parse.urlsplit(path).path)
        mounts = getattr(self.server, 'mounts', {})
        fs = None
        for mount, subroot in mounts.items():
            if clean == mount.rstrip('/') or clean.startswith(mount):
                fs = os.path.normpath(os.path.join(subroot, clean[len(mount):].lstrip('/')))
                break
        if fs is None:
            fs = super().translate_path(path)
        # Containment via REALPATH: an in-tree symlink whose TARGET escapes every served root
        # (e.g. leak.txt -> /etc/passwd) must be refused, not served to the network-capable
        # browser -- a real exfil surface. normpath above only resolves '..' lexically, not
        # symlink targets, so the check is on the real path against the docroot + each subroot.
        allowed = [os.path.realpath(self.directory)]
        allowed += [os.path.realpath(s) for s in mounts.values()]
        real = os.path.realpath(fs)
        def _contained(p):
            return any(p == a or p.startswith(a + os.sep) for a in allowed)

        if not _contained(real):
            return os.path.join(self.directory, '__forbidden__')

        def _dir_index(d):
            # <d>/index.html as a CONTAINED REGULAR FILE, or a refusal. Judge the candidate by
            # whether it EXISTS AT ALL (lexists: a symlink counts, even one whose target is a dir or
            # is dangling) -- a PRESENT index.html that is not a contained regular file is REFUSED:
            # an escaping symlink (exfil), OR a symlink to a DIRECTORY (which SimpleHTTP would
            # directory-LIST, leaking the target). `isfile` alone conflated "present but a dir" with
            # "absent", letting the dir-target slip to the raw fallback. ONLY a genuinely-absent
            # index.html returns None (caller falls through / 404), so the raw-path fallback can
            # never serve a present-but-non-regular index.html.
            cand = os.path.join(d, 'index.html')
            if not os.path.lexists(cand):
                return None
            idx = os.path.realpath(cand)
            if os.path.isfile(idx) and _contained(idx):
                return idx
            return os.path.join(self.directory, '__forbidden__')

        # An EXPLICIT trailing-slash request (/wiki/KVM/) asks for the directory index, as nginx
        # serves it; honor <dir>/index.html over the flat <name>.html in that case only. (Our flat
        # output never ships both, and production 301s a trailing slash to the slash-less URL, so
        # this only matters for a future directory-index layout -- but it keeps the audit server
        # faithful either way.)
        if clean.endswith('/') and os.path.isdir(real):
            hit = _dir_index(real)
            if hit is not None:
                return hit
        # Resolve in production nginx's `try_files $uri $uri.html $uri/` ORDER: a regular file
        # wins; else the FLAT clean URL (/wiki/ISO -> wiki/ISO.html) -- which MUST be tried before
        # a same-named subpage directory, since a page with child pages has BOTH wiki/KVM.html AND
        # wiki/KVM/ (holding the children, no index.html); directory-index is the LAST resort. The
        # old dir-first order served wiki/KVM/index.html (absent -> 404) for /wiki/KVM, diverging
        # from production which serves wiki/KVM.html. The .html candidate stays within an allowed
        # root (same realpath containment as above -- no symlink escape via the fallback).
        if os.path.isfile(real):
            return real
        cand = os.path.realpath(real + '.html')
        if os.path.isfile(cand) and _contained(cand):
            return cand
        if os.path.isdir(real):
            hit = _dir_index(real)
            if hit is not None:
                return hit
            return os.path.join(real, 'index.html')   # no index.html -> 404 (preserve old behavior)
        return real


def _page_urls(root, mount=''):
    """The URL paths of every navigable page under `root`, prefixed by `mount`
    (the subsite's mount path, or '' for a top-level site)."""
    urls = []
    for base, dirs, files in os.walk(root):
        # Skip the git metadata dir by EXACT name (not a '/.git' substring test,
        # which also matches '.github'); prune in place so os.walk skips it.
        if '.git' in dirs:
            dirs.remove('.git')
        present = set(files)
        for name in files:
            if not name.endswith('.html'):
                continue
            # Skip an image-render template (logo.html -> logo.webp, og.html ->
            # og.png, ...): a .html with a same-basename image sibling renders an
            # image, it is not a navigable page. Mirror check_site.py.html_files
            # exactly -- checking only .png here let logo-wide.html (a wide logo
            # canvas with a .webp sibling) be page-checked and falsely overflow.
            stem = name[:-5]
            if any(stem + ext in present
                   for ext in ('.png', '.webp', '.jpg', '.jpeg', '.gif')):
                continue
            rel = os.path.relpath(os.path.join(base, name), root).replace(os.sep, '/')
            if rel.endswith('index.html'):
                rel = rel[:-len('index.html')]
            url = mount.rstrip('/') + '/' + rel.lstrip('/')
            urls.append(url if url.startswith('/') else '/' + url)
    return sorted(set(urls))


_ARCHIVE_PREFIX = '/automated-test-results/'
_ARCHIVE_SAMPLE = 3


def _sample_bulk_archive(urls):
    """Cap the auto-generated test-results archive to the archive index plus _ARCHIVE_SAMPLE run
    pages. Those run pages are dozens of UNIFORM pages from one generator (layout unit-tested in
    test-results-site-generate's generate_test); rendering all of them in EVERY browser engine
    dominates the mobile lane's wall-clock for no added coverage -- a regression in the template
    shows up on any one of them. Non-archive pages (and the archive index) are always kept."""
    kept, run_pages = [], []
    for u in sorted(set(urls)):
        # a run page is exactly /automated-test-results/<run-id>/ (one segment below the archive)
        if (u.startswith(_ARCHIVE_PREFIX) and u != _ARCHIVE_PREFIX
                and u.rstrip('/').count('/') == 2):
            run_pages.append(u)
        else:
            kept.append(u)
    return sorted(set(kept + run_pages[:_ARCHIVE_SAMPLE]))


def _open_one(page, handle, mode):
    """Open the reveal panel for one annotated trigger via a REAL user action, so a
    CSS :hover/:focus-within reveal (not settable from in-page JS) actually opens."""
    if mode == 'popover':
        handle.evaluate("el=>{ if (el.showPopover) el.showPopover(); }")
    elif mode == 'focus':
        handle.focus()
    elif mode == 'click':
        handle.click()
    else:  # hover (default)
        handle.hover()


def _wait_open_settled(op, base_sw):
    """After a trigger action, poll until scrollWidth has CHANGED from base_sw (the width read
    BEFORE the trigger) AND settled (unchanged across a poll), then return it. Keying only on
    the width delta -- not on a reveal-STARTED signal (:target / :popover-open / a scrollHeight
    reflow), each of which becomes true before a transition-delayed panel has widened -- is what
    makes a delayed overflow impossible to miss via an early settle. A reveal that never changes
    scrollWidth (no horizontal effect) exhausts the bound and is measured as-is: no overflow to
    find, and any it did have would already exist closed where the closed-state audit catches it."""
    prev_sw = None
    sw = base_sw
    for _ in range(OPEN_SETTLE_POLLS):
        sw = op.evaluate(_SCROLLWIDTH_JS)
        if sw != base_sw and sw == prev_sw:   # the width moved off closed and then stopped
            break
        prev_sw = sw
        op.wait_for_timeout(OPEN_SETTLE_POLL_MS)
    return sw


def _open_state_failures(browser, base, width):
    """Open each opt-in reveal panel on the page and report any that overflow the body.
    Returns a list of (selector-label, mode, scrollWidth) for the overflowing ones.

    Each trigger is exercised on a FRESH navigation so an earlier open panel (or a URL
    #fragment from a click/:target reveal) cannot leak into the next measurement. Runs
    on its own page object, so the caller's closed-state audits are untouched. Cost is
    paid ONLY by pages that carry the attribute (callers gate on _OPEN_HAS_JS first)."""
    hits = []
    op = browser.new_page(viewport={'width': width, 'height': 844})
    try:
        op.goto(base, timeout=NAV_TIMEOUT_MS)
        op.wait_for_timeout(200)
        specs = op.evaluate(_OPEN_SPECS_JS)
        for i, spec in enumerate(specs):
            op.goto(base, timeout=NAV_TIMEOUT_MS)
            op.wait_for_timeout(120)
            handles = op.query_selector_all('[data-webcheck-open]')
            if i >= len(handles):
                continue
            try:
                base_sw = op.evaluate(_SCROLLWIDTH_JS)   # closed width, BEFORE the trigger
                _open_one(op, handles[i], spec['mode'])
                sw = _wait_open_settled(op, base_sw)
                iw = op.evaluate('window.innerWidth')
                if sw > iw + 1:
                    hits.append((spec['sel'], spec['mode'], sw))
            except Exception as exc:  # a mis-annotated trigger must be loud, not silent
                hits.append((spec['sel'], spec['mode'] + ' (open failed: %s)' % exc, 0))
    finally:
        op.close()
    return hits


def main():
    roots = [os.path.abspath(r) for r in sys.argv[1:] if os.path.isdir(r)]
    if not roots:
        _skip('no site root found')
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        _skip('python3-playwright not installed')

    by_name = {os.path.basename(r): r for r in roots}
    # Group into docroots: each top-level site serves itself; a subsite is mounted
    # under its parent's docroot at its mount path (skipped if the parent is not
    # checked out -- its cross-site assets could not resolve).
    docroots: dict[str, dict[str, Any]] = {}     # docroot -> {'mounts': {mount: subroot}, 'urls': [..]}
    for root in roots:
        name = os.path.basename(root)
        sub = SUBSITES.get(name)
        if sub:
            parent_name, mount = sub
            parent = by_name.get(parent_name)
            if not parent:
                sys.stdout.write('  ....  %s skipped (parent %s not checked out)\n'
                                 % (name, parent_name))
                continue
            entry = docroots.setdefault(parent, {'mounts': {}, 'urls': []})
            entry['mounts'][mount] = root
            entry['urls'] += _page_urls(root, mount)
        else:
            entry = docroots.setdefault(root, {'mounts': {}, 'urls': []})
            entry['urls'] += _page_urls(root, '')

    # Sample the bulk auto-generated test-results archive so a family deploy does not render dozens
    # of uniform generated pages in every browser engine (the lane's dominant wall-clock cost).
    for entry in docroots.values():
        entry['urls'] = _sample_bulk_archive(entry['urls'])

    browsers = _browsers_from_env()
    failures = 0
    checked = 0
    with sync_playwright() as pw:
        # Launch every requested engine. An engine that will not launch is a
        # whole-lane SKIP (77) ONLY when NO engine launched (no browser at all);
        # a requested engine that fails while another already runs is a
        # provisioning bug for an EXPLICIT request -> a loud failure, never a
        # silent green (mirrors the runner's explicit-but-invalid rule).
        engines: list[tuple[str, Any]] = []
        for name in browsers:
            launcher = getattr(pw, name, None)
            if launcher is None:
                if not engines and name == browsers[-1]:
                    _skip('unknown browser engine(s): %s' % ' '.join(browsers))
                sys.stderr.write('FAIL: requested browser engine %r unknown\n' % name)
                failures += 1
                continue
            try:
                # Chromium-only memory-safe flags; firefox/webkit reject unknown switches.
                engines.append((name, launcher.launch(
                    args=chromium_launch_args() if name == 'chromium' else [])))
            except Exception as exc:            # noqa: BLE001 -- engine not installed
                if not engines and name == browsers[-1]:
                    _skip('no browser engine available (%s): %s' % (' '.join(browsers), exc))
                sys.stderr.write('FAIL: requested browser engine %r unavailable: %s\n'
                                 % (name, printable(exc)))
                failures += 1
        # Primary = the first engine that ACTUALLY launched (not browsers[0]). If the
        # requested primary (chromium) failed but another engine runs, the color /
        # header / dark audits must still run on SOME engine, and `checked` must be
        # non-zero so the recorded launch failure surfaces as exit 1 -- NOT be zeroed
        # into a _skip(77). Reaching here means at least one engine launched (an
        # all-fail launch already raised _skip above).
        primary = engines[0][0]
        for docroot, entry in docroots.items():
            handler = functools.partial(_MountHandler, directory=docroot)
            httpd = _MountingTCPServer(('127.0.0.1', 0), handler)
            httpd.mounts = entry['mounts']
            port = httpd.server_address[1]
            httpd.daemon_threads = True
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            try:
                for engine_name, browser in engines:
                    is_primary = engine_name == primary
                    tag = '' if is_primary else ' [%s]' % engine_name
                    for url in sorted(set(entry['urls'])):
                        shown_url = printable(url)
                        if is_primary:
                            checked += 1
                        base = 'http://127.0.0.1:%d%s' % (port, url)
                        for width in OVERFLOW_WIDTHS:
                            page = browser.new_page(viewport={'width': width, 'height': 844})
                            try:
                                resp = page.goto(base, timeout=NAV_TIMEOUT_MS)
                                if resp is not None and resp.status >= 400:
                                    failures += 1
                                    sys.stderr.write('FAIL %s%s: served %d (not a real page)\n'
                                                     % (shown_url, tag, resp.status))
                                    break
                                page.wait_for_timeout(400)
                                sw = page.evaluate('document.documentElement.scrollWidth')
                                iw = page.evaluate('window.innerWidth')
                                if sw > iw + 1:
                                    off = page.evaluate(_OVERFLOW_JS, width)
                                    failures += 1
                                    sys.stderr.write(
                                        'FAIL %s%s: horizontal overflow at %dpx '
                                        '(scrollWidth=%d); widest: %s\n'
                                        % (shown_url, tag, width, sw, printable(off)))
                                # Open-state overflow: a reveal panel is display:none
                                # when closed, so the body check above cannot see it.
                                # Only pages that opt in (data-webcheck-open) pay the cost.
                                if page.evaluate(_OPEN_HAS_JS):
                                    for osel, omode, osw in _open_state_failures(
                                            browser, base, width):
                                        failures += 1
                                        sys.stderr.write(
                                            'FAIL %s%s: open-state overflow at %dpx '
                                            'after opening %s (%s); scrollWidth=%d\n'
                                            % (shown_url, tag, width, printable(osel), printable(omode), osw))
                                if width != VIEWPORT:
                                    continue
                                # VIEWPORT-width audits. Geometry (element-overflow
                                # / broken-image) runs on EVERY engine; color +
                                # header on the primary only.
                                eo_cfg = {'scope': _ELEMENT_OVERFLOW_SCOPE,
                                          'exempt': _ELEMENT_OVERFLOW_EXEMPT}
                                for hit in page.evaluate(_ELEMENT_OVERFLOW_JS, eo_cfg):
                                    failures += 1
                                    sys.stderr.write(
                                        'FAIL %s%s: element overflow: %s overflows %dpx: %r '
                                        '(sw=%d cw=%d)\n'
                                        % (shown_url, tag, printable(hit['sel']), hit['over'], hit['text'],
                                           hit['sw'], hit['cw']))
                                for img in page.evaluate(_BROKEN_IMG_JS):
                                    failures += 1
                                    alt = ' alt=%r' % img['alt'] if img['alt'] else ''
                                    sys.stderr.write('FAIL %s%s: broken image: %s%s\n'
                                                     % (shown_url, tag, printable(img['src']), alt))
                                if not is_primary:
                                    continue
                                hh = page.evaluate(_HEADER_JS)
                                if hh is not None and hh > HEADER_MAX_PX:
                                    failures += 1
                                    sys.stderr.write(
                                        'FAIL %s: sticky header %dpx tall at %dpx '
                                        '(budget %dpx); collapse it\n'
                                        % (shown_url, round(hh), VIEWPORT, HEADER_MAX_PX))
                                for item in page.evaluate(_CONTRAST_JS, _CANVAS_LIGHT):
                                    failures += 1
                                    sys.stderr.write(
                                        'FAIL %s: text contrast %s:1 (need %s:1) '
                                        '<%s class=%r> %r (light)\n'
                                        % (shown_url, printable(item['cr']), printable(item['need']),
                                           printable(item['tag'].lower()), item['cls'], item['text']))
                                for msg in page.evaluate(_ANCHOR_OCCLUSION_JS):
                                    failures += 1
                                    sys.stderr.write('FAIL %s: anchor occluded: %s\n'
                                                     % (shown_url, printable(msg)))
                            finally:
                                page.close()
                        # Dark-scheme contrast: the prefers-color-scheme palette
                        # the light render never exercises. Primary engine only.
                        if is_primary:
                            dpage = browser.new_page(viewport={'width': VIEWPORT, 'height': 844},
                                                     color_scheme='dark')
                            try:
                                resp = dpage.goto(base, timeout=NAV_TIMEOUT_MS)
                                if resp is None or resp.status < 400:
                                    dpage.wait_for_timeout(400)
                                    for item in dpage.evaluate(_CONTRAST_JS, _CANVAS_DARK):
                                        failures += 1
                                        sys.stderr.write(
                                            'FAIL %s: text contrast %s:1 (need %s:1) '
                                            '<%s class=%r> %r (dark)\n'
                                            % (shown_url, printable(item['cr']), printable(item['need']),
                                               printable(item['tag'].lower()), item['cls'], item['text']))
                            finally:
                                dpage.close()
                            # No-JS: the page must render core content + nav +
                            # layout with scripting disabled (progressive
                            # enhancement). Separate page, JS off, phone width.
                            npage = browser.new_page(viewport={'width': VIEWPORT, 'height': 844},
                                                     java_script_enabled=False)
                            try:
                                # Wait for the parsed DOM, not the full `load`: an
                                # image-heavy gallery can exceed the load timeout
                                # with JS off, and the no-JS checks (content / nav /
                                # structural layout) only need the DOM. Image-driven
                                # overflow is already covered by the JS-on lane.
                                resp = npage.goto(base, wait_until='domcontentloaded', timeout=NAV_TIMEOUT_MS)
                                if resp is None or resp.status < 400:
                                    # Measure overflow against the APPLIED stylesheet, not the
                                    # transient unstyled (wider) layout: a fixed sleep races CSS
                                    # application under host load and false-flagged "no-JS
                                    # overflow". Poll link.sheet from Python -- evaluate and
                                    # wait_for_timeout both work with page JS disabled, whereas an
                                    # in-page raf/timer poll may not fire.
                                    for _ in range(CSS_APPLY_POLLS):
                                        if npage.evaluate(_STYLESHEETS_READY_JS):
                                            break
                                        npage.wait_for_timeout(CSS_APPLY_POLL_MS)
                                    npage.wait_for_timeout(150)
                                    nj = npage.evaluate(_NOJS_JS, VIEWPORT)
                                    if not nj['h1']:
                                        failures += 1
                                        sys.stderr.write('FAIL %s: no visible <h1> with JS '
                                                         'disabled (content gated behind JS?)\n' % shown_url)
                                    if nj['textlen'] < _NOJS_MIN_TEXT:
                                        failures += 1
                                        sys.stderr.write('FAIL %s: only %d visible text chars with '
                                                         'JS disabled (need >=%d; JS-injected shell?)\n'
                                                         % (shown_url, nj['textlen'], _NOJS_MIN_TEXT))
                                    if nj['overflow']:
                                        failures += 1
                                        sys.stderr.write('FAIL %s: horizontal overflow with JS '
                                                         'disabled (scrollWidth=%d)\n'
                                                         % (shown_url, nj['overflow']))
                            finally:
                                npage.close()
                    # Header-overlap sweep (per engine): the header is uniform
                    # across a site's pages, so check the index across a range of
                    # widths where the brand / status / toggle crowd each other.
                    for width in HEADER_SWEEP_WIDTHS:
                        page = browser.new_page(viewport={'width': width, 'height': 800})
                        try:
                            resp = page.goto('http://127.0.0.1:%d/' % port, timeout=NAV_TIMEOUT_MS)
                            if resp is not None and resp.status >= 400:
                                continue
                            page.wait_for_timeout(150)
                            for msg in page.evaluate(_HEADER_OVERLAP_JS, _ICON_TEXT_MIN_GAP):
                                failures += 1
                                sys.stderr.write('FAIL /%s header at %dpx: %s\n'
                                                 % (tag, width, printable(msg)))
                        finally:
                            page.close()
            finally:
                httpd.shutdown()
                httpd.server_close()
        for _name, browser in engines:
            browser.close()

    # A recorded failure wins over the no-pages skip: a launch failure (failures>0)
    # with zero navigable pages must surface as exit 1, never be zeroed into
    # _skip(77). A genuine no-pages run with no failures still SKIPs.
    if failures:
        sys.stdout.write('website-mobile-tests: %d failure(s) across %d pages\n'
                         % (failures, checked))
        return 1
    if checked == 0:
        _skip('no pages served (subsite parents absent?)')
    sys.stdout.write('website-mobile-tests: %d pages clean on [%s] -- no overflow at %s px, '
                     'header <=%dpx, WCAG-AA text contrast (%s), no element spill, '
                     'no broken images, content holds with JS off, '
                     'no anchor under the sticky header, no header overlap %s px\n'
                     % (checked, ' '.join(browsers),
                        '/'.join(str(w) for w in OVERFLOW_WIDTHS), HEADER_MAX_PX,
                        '+'.join(COLOR_SCHEMES),
                        '/'.join(str(w) for w in HEADER_SWEEP_WIDTHS)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
