// Unit + bug-fuzz tests for assets/app.js (the only JS), run with node:test under jsdom.
// CommonJS so `require('jsdom')` resolves the sandbox's GLOBAL jsdom via NODE_PATH (ESM import
// ignores NODE_PATH). app.js is a browser IIFE (no exports): we load it INTO a jsdom window with
// a DOM fixture, fire DOMContentLoaded, then assert behaviour / drive events.
// Run (confined): NODE_PATH="$(npm root -g)" c8 node --test "tools/js-tests/**/*.test.cjs"
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { JSDOM, VirtualConsole } = require("jsdom");

// Swallow jsdom's "Not implemented" notices (window.print, link navigation from the download
// modal's countdown) -- they are jsdom gaps, not app bugs, and app.js try/catches the real ones.
function quietConsole() {
  const vc = new VirtualConsole();
  vc.on("jsdomError", (e) => { if (!/Not implemented/.test(String(e && e.message))) throw e; });
  return vc;
}

// Dual-run subject resolution. app.js lives in mw-static-generator; this suite is centralized in
// dist-ai (single source), so it resolves the subject two ways:
//  - APP_JS env: the CROSS-REPO invoke from mw-static-generator's gate -- the pretty source, and
//    (built-tree lane) the minified app.min.js, so the WHOLE suite re-runs against served bytes
//    (minifier-integrity). This is app.js's primary commit-time gate.
//  - else: the dist-ai jscov LANE's staged wiki-stage root (belt-and-suspenders, when a stage root
//    is passed). Self-skip if that root lacks app.js (partial checkout); a missing APP_JS fails.
const { sitePath } = require("./harness.js");
const APP_JS = process.env.APP_JS
  ? path.resolve(process.env.APP_JS)
  : sitePath("kicksecure-stage.github.io", "app.js");
if (!process.env.APP_JS && !require("node:fs").existsSync(APP_JS)) { process.exit(0); }   // no subject -> self-skip (partial checkout / no stage root)
// //# sourceURL names the eval'd script so V8/c8 attribute coverage to app.js (else it is
// unmapped eval code and coverage reads 0/0).
// Raw source; vm.Script's `filename` option (in load()) attributes c8 coverage to app.js -- it
// also attributes the outer IIFE wrapper correctly, which a `w.eval(src + //# sourceURL)` load did
// NOT (the wrapper read 0, a measurement artifact, not dead code). Same loader as jscov/harness.js.
const SRC = readFileSync(APP_JS, "utf8");

// Build a jsdom window with `bodyHtml`, load app.js into it, fire DOMContentLoaded.
// `storage` seeds localStorage BEFORE load (so applyStoredTheme / pre-dismiss paths run).
function load(bodyHtml, opts) {
  opts = opts || {};
  const url = (opts.url || "https://x.test/wiki/Page") + (opts.hash || "");
  // Inert <link rel> carriers for the lazily-fetched search / preview JSON, present whenever a
  // test seeds that payload (mirrors the real head). headExtra injects extra head markup (e.g.
  // the instant.page module script for the rootPrefix look-alike test).
  const carriers =
    (opts.searchIndex !== undefined ? '<link rel="mw-search-index" href="/search-index.min.json">' : "") +
    (opts.previews !== undefined ? '<link rel="mw-page-previews" href="/page-previews.min.json">' : "") +
    (opts.manifest !== undefined ? '<link rel="mw-fulltext-manifest" href="/search/fulltext-manifest.min.json">' : "");
  const dom = new JSDOM(
    `<!doctype html><html class="client-js"><head>` +
    `<script src="` + (opts.appSrc || "../../app.js") + `"></script>` + (opts.headExtra || "") + carriers + `</head>` +
    `<body>${bodyHtml}</body></html>`,
    { url, runScripts: "outside-only", pretendToBeVisual: true, virtualConsole: quietConsole() });
  const w = dom.window;
  w.matchMedia = w.matchMedia || (() => ({ matches: false, addEventListener() {}, addListener() {} }));
  // Record each ResizeObserver so a test can fire its (batched) callback and inspect targets;
  // observe() still never auto-invokes, so every other test sees the former no-op behaviour.
  // The app's geometry batcher reads each entry's BORDER-box inlineSize (child scroll extent) and
  // CONTENT-box inlineSize (scroll-container visible width) -- free post-layout reads, never
  // scrollWidth/clientWidth which jsdom cannot compute. So `ro.cb()` with no args SYNTHESIZES one
  // entry per observed target from its stubbed sizes: content-box from `el.__inlineSize` (default 0)
  // and border-box from `el.__borderSize` when set, else `el.__inlineSize` (equal on an unpadded
  // element -- set `__borderSize` apart only to model padding, e.g. a caption's 10em side padding).
  // A test may still pass explicit entries (`ro.cb([{target, borderBoxSize | contentBoxSize | contentRect}])`).
  if (!w.ResizeObserver) {
    w.__resizeObservers = [];
    w.ResizeObserver = class {
      constructor(cb) {
        this.targets = []; this._cb = cb; w.__resizeObservers.push(this);
        this.cb = (entries) => this._cb(entries || this.targets.map((t) => ({
          target: t,
          borderBoxSize: [{ inlineSize: t.__borderSize != null ? t.__borderSize : (t.__inlineSize || 0) }],
          contentBoxSize: [{ inlineSize: t.__inlineSize || 0 }],
          contentRect: { width: t.__inlineSize || 0 },
        })));
      }
      observe(t, opts) { this.targets.push(t); (w.__roObserved || (w.__roObserved = [])).push({ el: t, box: opts && opts.box }); }
      unobserve() {} disconnect() {}
    };
  }
  if (!w.IntersectionObserver) w.IntersectionObserver = class { observe() {} unobserve() {} disconnect() {} };
  w.print = () => {};  // jsdom throws "Not implemented" otherwise
  w.scrollTo = () => {};
  // jsdom has no Popover API; the forced form neither throws nor flips an already matching state.
  w.HTMLElement.prototype.togglePopover = function (force) { this.__popoverOpen = force; return force; };
  // Lazy payloads load via a same-origin fetch (connect-src 'self'); jsdom ships no fetch, so
  // stub it to resolve the seeded JSON. An unseeded URL resolves {ok:false} -> app.js degrades
  // to an empty index (never throws). Matches by basename so the carrier's ?h=/relative form is
  // irrelevant.
  w.fetch = (u) => {
    u = String(u);
    const shard = u.match(/\/ft\/(\d+)\.json/);
    let data;
    if (/fulltext-manifest/.test(u)) data = opts.manifest;
    else if (shard) data = opts.shards && opts.shards[shard[1]];
    else if (/search-index/.test(u)) data = opts.searchIndex;
    else if (/page-previews/.test(u)) data = opts.previews;
    return Promise.resolve({ ok: data != null, json: () => Promise.resolve(data) });
  };
  try { w.localStorage.clear(); } catch (e) {}
  if (opts.storage) for (const k of Object.keys(opts.storage)) {
    try { w.localStorage.setItem(k, opts.storage[k]); } catch (e) {}
  }
  // Last-chance hook to shape the window just before the IIFE runs: used to exercise
  // branches that depend on host state read AT LOAD -- document.readyState (the `ready`
  // immediate path), window.requestIdleCallback (the `whenIdle` deferred path), a December
  // `Date` (the fly-in's month-11 schedule), a throwing localStorage (every storage catch),
  // or the absence of ResizeObserver (the wide-table resize fallback). Seeding has already run.
  if (opts.preEval) opts.preEval(w);
  new vm.Script(SRC, { filename: APP_JS }).runInContext(dom.getInternalVMContext());
  w.document.dispatchEvent(new w.Event("DOMContentLoaded", { bubbles: true }));
  return w;
}

const tick = () => new Promise((r) => setTimeout(r, 5));
// Wait for the hovercard to reach a state (default "shown"; "hidden" for a dismiss), or ~2s, then
// return the card (or null). Deterministic under load: the card opens/hides on a 200ms app timer,
// and a fixed wall-clock sleep racing a loaded event loop flakes (the timer can fire after the
// sleep). Polling the CONDITION means load only adds iterations; the cap turns a genuinely-stuck
// state into a real failure, not a hang. The 10ms macrotask steps also drain the preview-fetch
// microtask chain between checks, so a page card (fetch-then-200ms) is caught too.
const pollCard = async (w, want) => {
  const ok = () => {
    const c = w.document.querySelector(".hovercard");
    return want === "hidden" ? (!c || c.hidden) : (c && !c.hidden ? c : null);
  };
  let v = ok();
  for (let i = 0; i < 200 && !v; i++) { await new Promise((r) => setTimeout(r, 10)); v = ok(); }
  return v;
};
// Drive requestAnimationFrame SYNCHRONOUSLY (callback runs inline). app.js schedules deferred
// work via rAF (e.g. initBackToTop arms .btt-anim a frame after the hidden state paints, instead
// of a synchronous forced reflow); a sync rAF makes that deferral observable in a unit test
// without depending on jsdom's frame-timer cadence. Install via load()'s preEval.
const syncRaf = (w) => { w.requestAnimationFrame = (cb) => { cb(0); return 0; }; };

// ---- code-select / copy widgets ------------------------------------------------------------

test("code-select is enriched: copy button + viewport + .code, once", () => {
  const w = load('<span class="code-select" data-code="sudo apt update">sudo apt update</span>');
  const cs = w.document.querySelector(".code-select");
  assert.ok(cs.classList.contains("js-fully-loaded"), "marked js-fully-loaded");
  assert.ok(cs.querySelector(".cbutton"), "has a copy button");
  const code = cs.querySelector(".viewport > .code");
  assert.ok(code, "code is wrapped in a .viewport");
  assert.equal(code.textContent, "sudo apt update", "server-rendered code preserved in the viewport");
  assert.equal(cs.querySelector(".viewport").getAttribute("tabindex"), "0",
    "viewport is keyboard-focusable so a long value can be scrolled (scrollable-region-focusable)");
  w.document.dispatchEvent(new w.Event("DOMContentLoaded"));
  assert.equal(cs.querySelectorAll(".cbutton").length, 1, "not re-enriched");
});

test("code-select enrichment leaves one tab stop per box and keeps focus", () => {
  const w = load('<span tabindex="0" class="code-select" data-code="x">x</span>', {
    preEval: (win) => win.document.querySelector(".code-select").focus(),
  });
  const cs = w.document.querySelector(".code-select");
  assert.equal(cs.hasAttribute("tabindex"), false, "the outer box is no longer a tab stop");
  assert.equal(cs.querySelectorAll("[tabindex]").length, 1, "the viewport is the only scroll stop");
  assert.equal(cs.querySelector(".viewport").getAttribute("tabindex"), "0", "the viewport is reachable with Tab");
  assert.equal(w.document.activeElement, cs.querySelector(".viewport"), "focus follows the scroller");
});

test("code-select enrichment hands over focus before tabindex goes, and keeps the scroll offset", () => {
  // Losing tabindex blurs the box, which closes the :focus-within share menu around it.
  let boxStillFocusable = null;
  const w = load('<span tabindex="0" class="code-select" data-code="x">x</span>', {
    preEval: (win) => {
      const box = win.document.querySelector(".code-select");
      box.focus();
      box.scrollLeft = 120;
      win.document.addEventListener("focusin", (e) => {
        if (e.target.className === "viewport") boxStillFocusable = box.hasAttribute("tabindex");
      });
    },
  });
  assert.equal(boxStillFocusable, true, "the viewport takes focus while the box still holds it");
  assert.equal(w.document.querySelector(".viewport").scrollLeft, 120, "scroll offset carried over");
});

test("code-select without data-code falls back to its textContent", () => {
  const w = load('<span class="code-select">echo hi</span>');
  assert.equal(w.document.querySelector(".viewport > .code").textContent, "echo hi");
});

test("code-select preserves build-time syntax-highlight token spans (JS does not highlight)", () => {
  // Highlighting is done at BUILD time (Pygments -> token spans in the STATIC html). Enrichment
  // must MOVE those spans into the viewport intact, not flatten them to data-code text -- so the
  // colors survive with JS, exactly as they already render WITHOUT JS; copy still uses the raw code.
  const w = load('<span class="code-select code-highlighted" data-code="echo hi">'
    + '<span class="nb">echo</span><span class="w"> </span>hi</span>');
  const code = w.document.querySelector(".code-select .viewport > .code");
  assert.ok(code.querySelector("span.nb"), "the .nb token span survived enrichment (not flattened to text)");
  assert.equal(code.textContent, "echo hi", "displayed text is the highlighted code, intact");
});

test("code-select copy button: clicking marks .copied then clears (fallback path)", () => {
  const w = load('<span class="code-select" data-code="x">x</span>');
  const cs = w.document.querySelector(".code-select");
  cs.querySelector(".cbutton").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.ok(cs.classList.contains("copied"), "flashes copied on click");
});

// A copy button at `box` ({left, right, top, bottom}) with a 216x30 hint in a 360px wide screen. The code
// box around it is taller than any screen, so a hint placed by that box would miss the screen.
function copyHint(box) {
  const w = load('<span class="code-select" data-code="x">x</span>', { preEval: captureIO });
  const cs = w.document.querySelector(".code-select"), tip = cs.querySelector(".tooltip2");
  cs.getBoundingClientRect = () => ({ left: 0, right: 1000, width: 1000, top: -20, bottom: 4000, height: 4020 });
  cs.querySelector(".cbutton").getBoundingClientRect =
    () => ({ ...box, width: box.right - box.left, height: box.bottom - box.top });
  Object.defineProperty(tip, "offsetWidth", { value: 216 });
  Object.defineProperty(tip, "offsetHeight", { value: 30 });
  Object.defineProperty(w.document.documentElement, "clientWidth", { value: 360 });
  const fire = (type) => cs.querySelector(".cbutton").dispatchEvent(new w.Event(type));
  return { w, cs, tip, fire };
}

test("copy hint: a top-layer popover, centred above its button, the arrow on the button", () => {
  const { tip, fire } = copyHint({ left: 130, right: 230, top: 300, bottom: 330 });
  assert.equal(tip.getAttribute("popover"), "manual", "top layer: no tab pane or share menu cuts it off");
  fire("mouseenter");
  assert.equal(tip.__popoverOpen, true);
  assert.deepEqual([tip.style.left, tip.style.top], ["72px", "262px"]);
  assert.equal(tip.style.getPropertyValue("--arrow-x"), "108px");
  assert.equal(tip.classList.contains("tip-below"), false);
});

test("copy hint: stays inside the screen at the left, right and top edge", () => {
  const left = copyHint({ left: 10, right: 75, top: 300, bottom: 330 });
  left.fire("mouseenter");
  assert.equal(left.tip.style.left, "8px");
  assert.equal(left.tip.style.getPropertyValue("--arrow-x"), "34.5px", "the arrow still points at the button");
  const edge = copyHint({ left: -10, right: 10, top: 300, bottom: 330 });
  edge.fire("mouseenter");
  assert.equal(edge.tip.style.getPropertyValue("--arrow-x"), "13px", "the arrow stays on the hint");
  const right = copyHint({ left: 290, right: 355, top: 300, bottom: 330 });
  right.fire("mouseenter");
  assert.equal(right.tip.style.left, "136px");
  const top = copyHint({ left: 130, right: 230, top: 20, bottom: 50 });
  top.fire("mouseenter");
  assert.equal(top.tip.style.top, "58px", "below the button when there is no room above");
  assert.equal(top.tip.classList.contains("tip-below"), true);
});

test("copy hint: closes when its button is hidden, or it shows again with the next opening of the window", () => {
  const { w, cs, tip, fire } = copyHint({ left: 130, right: 230, top: 300, bottom: 330 });
  const watching = () => w.__ios.find((io) => io.seen.includes(cs.querySelector(".cbutton")));
  assert.equal(watching(), undefined, "nothing to watch while it is closed");
  fire("mouseenter");
  watching().cb([{ isIntersecting: true }]);
  assert.equal(tip.__popoverOpen, true, "a visible button keeps it");
  watching().cb([{ isIntersecting: true }, { isIntersecting: false }]);
  assert.equal(tip.__popoverOpen, false);
  assert.equal(watching(), undefined, "watches again only from the next opening");
  fire("mouseenter");
  assert.equal(tip.__popoverOpen, true);
  watching().cb([{ isIntersecting: false }]);
  assert.equal(tip.__popoverOpen, false, "closes the second time too");
});

test("copy hint: closes on leave, scroll and resize, and stays after a copy until its timer ends", (t) => {
  const { w, cs, tip, fire } = copyHint({ left: 130, right: 230, top: 300, bottom: 330 });
  fire("mouseenter"); fire("mouseleave");
  assert.equal(tip.__popoverOpen, false, "closes on leave");
  for (const type of ["scroll", "resize"]) {
    fire("mouseenter");
    assert.equal(tip.__popoverOpen, true, "opens again");
    w.dispatchEvent(new w.Event(type));
    assert.equal(tip.__popoverOpen, false, `closes on ${type}: the button moves away from it`);
  }
  const timers = [];
  w.setTimeout = (cb, ms) => timers.push({ cb, ms });
  fire("click"); fire("mouseleave");
  assert.equal(tip.__popoverOpen, true, "the copied message outlives the pointer");
  assert.deepEqual(timers.map((x) => x.ms), [3000], "only the copy timer closes it, not the leave");
  timers.forEach((x) => x.cb());
  assert.equal(tip.__popoverOpen, false);
  assert.equal(cs.classList.contains("copied"), false);
});

test("share copy-card: logo image button, raw text hidden, copies data-code", () => {
  const w = load('<span class="code-select cs-image" data-social="copy-mediawiki" '
    + 'data-code="[[P|T]]" data-button-image-src="/media/Mediawiki-logo.png.webp">[[P|T]]</span>');
  const cs = w.document.querySelector(".code-select");
  const btn = cs.querySelector(".cbutton");
  const img = btn.querySelector("img.cbutton-img");
  assert.ok(img, "the copy button is a logo <img>, not a glyph");
  assert.equal(img.getAttribute("src"), "/media/Mediawiki-logo.png.webp", "logo src from data-button-image-src");
  assert.ok(!btn.classList.contains("fa-clone"), "no clone glyph on the logo button");
  assert.equal(cs.querySelector(".viewport > .code").textContent, "[[P|T]]", "raw value kept for copy fallback");
  btn.dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.ok(cs.classList.contains("copied"), "flashes copied on click");
  assert.ok(btn.querySelector("img.cbutton-img"), "logo stays after copy (no glyph swap)");
});

test("per-heading share: first press clones the ONE proto, substitutes this heading's 7 values VERBATIM (no JS encoding), replaces the no-JS permalink", () => {
  // The heading's 7 data-sh-* are the FINAL per-context values -- chrome.share_menu_values already
  // applied every transform (raw direct, percent-encoded u/t, disambiguated aria, delimiter-stripped
  // wiki, encoded md/phpbb). app.js substitutes each of the 7 sentinels 1:1 with NO encoding. This
  // heading's anchor carries a ) so the two url contexts DIVERGE at the source: the direct copy field
  // keeps the literal ), the social url carries %29 -- proving JS adds no encoding and does not decode.
  const w = load(
    '<span class="share-tooltip" data-anchor="Sec"' +
    ' data-sh-direct="https://x.test/wiki/Page#See_)_now"' +
    ' data-sh-u="https%3A%2F%2Fx.test%2Fwiki%2FPage%23See_%29_now"' +
    ' data-sh-t="Sec" data-sh-aria="Introduction (2)"' +
    ' data-sh-wiki="[[Page#Sec|a bc]]"' +
    ' data-sh-md="[Sec](https://x.test/wiki/Page#See_%29_now)"' +
    ' data-sh-phpbb="[url=https://x.test/wiki/Page#See_%29_now]Sec[/url]">' +
    '<a class="headline-anchor" href="#Sec">s</a>' +
    '<span class="menu-wrapper"><span class="menu">' +
    '<span class="menu-headline">h</span>' +
    '<span class="code-select" data-code="https://x.test/wiki/Page#See_)_now">p</span>' +
    "</span></span></span>" +
    '<template class="share-proto">' +                                       // ONE page-level proto, 7 sentinels
    '<span class="menu-headline">H</span>' +                                 // text + class carry no sentinel
    '<span class="code-select cs-direct" data-code="ZZSHDIRECTZZ">D=ZZSHDIRECTZZ</span>' +  // raw direct in data-code + text
    '<span class="code-select cs-wiki" data-code="ZZSHWIKIZZ">w</span>' +    // pre-stripped wikitext value
    '<span class="code-select cs-md" data-code="ZZSHMDZZ">m</span>' +
    '<span class="code-select cs-phpbb" data-code="ZZSHPHPBBZZ">b</span>' +
    '<span class="share-social"><button class="share-icon" popovertarget="ZZSHIDZZ-x" aria-label="Share on X">x</button>' +
    '<div id="ZZSHIDZZ-x" popover class="share-open-panel">' +
    '<a class="share-open" href="https://soc.test/?u=ZZSHUZZ&amp;t=ZZSHTZZ" aria-label="Open in X: ZZSHARIAZZ">o</a></div></span>' +
    "</template>");
  const tip = w.document.querySelector(".share-tooltip");
  // template content is inert: querySelectorAll does NOT descend into it, so only the permalink
  // code-select is live at load -- the full menu costs no DOM/style/layout yet.
  assert.equal(w.document.querySelectorAll(".menu .code-select").length, 1,
    "only the permalink code-select is live before the share is pressed");
  assert.ok(!tip.getAttribute("data-sh-built"), "not built before first press");
  // first press: clone the proto, substitute this heading's values, drop the no-JS permalink.
  tip.dispatchEvent(new w.Event("pointerdown", { bubbles: true }));
  assert.equal(tip.getAttribute("data-sh-built"), "1", "built on first press");
  const menu = tip.querySelector(".menu");
  assert.ok(menu.innerHTML.indexOf("ZZSH") === -1,
    "every sentinel (7 per-context values + the popover id prefix) is substituted");
  const byCode = (sel) => menu.querySelector(sel).getAttribute("data-code");
  assert.equal(byCode(".cs-direct"), "https://x.test/wiki/Page#See_)_now",
    "the direct-link field copies the RAW url, literal ) intact -- JS does NOT url-encode");
  assert.equal(byCode(".cs-wiki"), "[[Page#Sec|a bc]]",
    "the wikitext field substitutes Python's pre-stripped value verbatim (JS does not strip/compose)");
  // EXACT href (not a substring): proves the origin is unchanged, u carries Python's
  // percent-encoded link verbatim (%29, not ), NOT double-encoded), t is substituted, and the
  // proto's &amp; round-trips to a single & -- a substring check would miss a wrong origin / an
  // extra param / a longer u or t.
  assert.equal(menu.querySelector("a.share-open").getAttribute("href"),
    "https://soc.test/?u=https%3A%2F%2Fx.test%2Fwiki%2FPage%23See_%29_now&t=Sec",
    "the social url is built by pure 1:1 substitution -- no encoding, no extra params, origin intact");
  assert.equal(menu.querySelector("a.share-open").getAttribute("aria-label"), "Open in X: Introduction (2)",
    "the social aria-label carries the disambiguated section name verbatim");
  // the popover id prefix (ZZSHIDZZ) is rewritten to a per-heading-unique prefix, and the button's
  // popovertarget still MATCHES its panel id -- a duplicate/left-as-sentinel id would break the popover.
  const popBtn = menu.querySelector("button.share-icon");
  const popPanel = menu.querySelector(".share-open-panel[popover]");
  assert.equal(popBtn.getAttribute("popovertarget"), popPanel.id,
    "the button's popovertarget matches its [popover] panel id after substitution");
  assert.ok(/^sh\d+-x$/.test(popPanel.id),
    "the popover id sentinel is rewritten to a unique sh<N>- prefix (not left as ZZSHIDZZ)");
  assert.ok(menu.querySelector(".code-select").classList.contains("js-fully-loaded"),
    "the injected copy fields are wired");
  // idempotent: a second press is a no-op (the data-sh-built guard), no rebuild/duplication
  const n = menu.querySelectorAll(".menu-headline").length;
  tip.dispatchEvent(new w.Event("pointerdown", { bubbles: true }));
  assert.equal(menu.querySelectorAll(".menu-headline").length, n, "no rebuild / duplication on re-press");
});

test("per-heading share: HOVER (pointerover) primes the full menu from the proto -- no click needed", () => {
  const w = load(
    '<span class="share-tooltip" data-anchor="Sec"' +
    ' data-sh-direct="https://x.test/#Sec" data-sh-u="https%3A%2F%2Fx.test%2F%23Sec"' +
    ' data-sh-t="Sec" data-sh-aria="Sec" data-sh-wiki="[[P#Sec|Sec]]"' +
    ' data-sh-md="[Sec](https://x.test/#Sec)" data-sh-phpbb="[url=https://x.test/#Sec]Sec[/url]">' +
    '<a class="headline-anchor" href="#Sec">s</a>' +
    '<span class="menu-wrapper"><span class="menu">' +
    '<span class="code-select" data-code="https://x.test/#Sec">p</span>' +
    "</span></span></span>" +
    '<template class="share-proto">' +
    '<span class="menu-headline">H</span>' +
    '<span class="share-social"><a href="https://soc.test/?u=ZZSHUZZ">x</a></span>' +
    "</template>");
  const tip = w.document.querySelector(".share-tooltip");
  // Hover ALONE (no press/click) must build the full menu so CSS :hover reveals it (desktop
  // hover-to-open). Regression: priming was gated on pointerdown, so hover showed only the
  // pre-rendered permalink and a click was required to expand.
  tip.querySelector(".headline-anchor").dispatchEvent(new w.Event("pointerover", { bubbles: true }));
  assert.equal(tip.getAttribute("data-sh-built"), "1", "hover alone builds the full menu (no click)");
  assert.ok(tip.querySelector(".share-social"), "social row present after hover alone");
});

test("per-heading share: tap/click toggles a persistent .share-open; outside press + Escape close it", () => {
  const w = load(
    '<span class="share-tooltip" data-anchor="Sec"' +
    ' data-sh-direct="https://x.test/#Sec" data-sh-u="https%3A%2F%2Fx.test%2F%23Sec"' +
    ' data-sh-t="Sec" data-sh-aria="Sec" data-sh-wiki="[[P#Sec|Sec]]"' +
    ' data-sh-md="[Sec](https://x.test/#Sec)" data-sh-phpbb="[url=https://x.test/#Sec]Sec[/url]">' +
    '<a class="headline-anchor" href="#Sec">s</a>' +
    '<span class="menu-wrapper"><span class="menu">' +
    '<span class="code-select" data-code="https://x.test/#Sec">p</span>' +
    "</span></span></span>" +
    '<template class="share-proto"><span class="code-select" data-code="ZZSHDIRECTZZ">y</span></template>' +
    '<p id="elsewhere">body</p>');
  const tip = w.document.querySelector(".share-tooltip");
  const anchor = tip.querySelector(".headline-anchor");
  const click = () => {
    const ev = new w.MouseEvent("click", { bubbles: true, cancelable: true });
    anchor.dispatchEvent(ev);
    return ev;
  };
  // A tap/click opens a PERSISTENT state -- a mobile tap holds neither :hover nor :focus-within,
  // so without this the menu never stays open on a phone.
  const first = click();
  assert.ok(tip.classList.contains("share-open"), "tap opens the menu persistently");
  assert.ok(first.defaultPrevented, "the anchor's #id jump is suppressed so the tap opens the menu");
  // a second tap toggles it closed
  click();
  assert.ok(!tip.classList.contains("share-open"), "a second tap closes it");
  // reopen, then an OUTSIDE press dismisses it
  click();
  assert.ok(tip.classList.contains("share-open"), "reopened");
  w.document.getElementById("elsewhere").dispatchEvent(new w.Event("pointerdown", { bubbles: true }));
  assert.ok(!tip.classList.contains("share-open"), "an outside press closes the menu");
  // reopen, Escape closes
  click();
  assert.ok(tip.classList.contains("share-open"), "reopened again");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.ok(!tip.classList.contains("share-open"), "Escape closes the menu");
});

test("per-heading share: a 2nd tap with the trigger FOCUSED closes it (blur releases :focus-within) + aria-expanded tracks", () => {
  // The per-heading trigger is a <button>. On touch a tap leaves it focused, and .menu-wrapper is
  // also revealed by :focus-within -- so dropping .share-open alone leaves the menu open. setOpen
  // blurs the focused trigger on close so it actually hides (the reported "2nd tap does not close").
  const w = load(
    '<span class="share-tooltip" data-anchor="Sec" data-sh-direct="https://x.test/#Sec"' +
    ' data-sh-wiki="[[P#Sec|Sec]]">' +
    '<button type="button" class="headline-anchor" aria-expanded="false">s</button>' +
    '<span class="menu-wrapper"><span class="menu">' +
    '<span class="code-select" data-code="https://x.test/#Sec">p</span></span></span></span>' +
    '<template class="share-proto"><span class="code-select" data-code="ZZSHDIRECTZZ">y</span></template>');
  const tip = w.document.querySelector(".share-tooltip");
  const btn = tip.querySelector(".headline-anchor");
  const click = () => btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  btn.focus();
  click();                                                     // open, trigger stays focused
  assert.ok(tip.classList.contains("share-open"), "focused tap opens the menu");
  assert.equal(btn.getAttribute("aria-expanded"), "true", "aria-expanded true when open");
  assert.equal(w.document.activeElement, btn, "the trigger holds focus after opening");
  click();                                                     // 2nd tap while still focused
  assert.ok(!tip.classList.contains("share-open"), "2nd tap closes it despite :focus-within");
  assert.notEqual(w.document.activeElement, btn, "the trigger is blurred on close so :focus-within releases");
  assert.equal(btn.getAttribute("aria-expanded"), "false", "aria-expanded reset to false on close");
});

test("per-heading share: Escape closes even when focus moved INTO the menu (blur the focused child, not just the trigger)", () => {
  // A keyboard user can open the menu then Tab to a social button inside it. Blurring only the
  // trigger would be a no-op (it is not focused), so :focus-within -- held by the focused menu
  // child -- would keep the menu open after .share-open drops. setOpen blurs document.activeElement.
  const w = load(
    '<span class="share-tooltip" data-anchor="Sec" data-sh-direct="https://x.test/#Sec"' +
    ' data-sh-wiki="[[P#Sec|Sec]]">' +
    '<button type="button" class="headline-anchor" aria-expanded="false">s</button>' +
    '<span class="menu-wrapper"><span class="menu">' +
    '<span class="code-select" data-code="https://x.test/#Sec">p</span></span></span></span>' +
    '<template class="share-proto">' +
    '<button type="button" class="share-icon" popovertarget="ZZSHIDZZ-x">x</button>' +
    '<span class="code-select" data-code="ZZSHDIRECTZZ">y</span></template>');
  const tip = w.document.querySelector(".share-tooltip");
  const btn = tip.querySelector(".headline-anchor");
  btn.focus();
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));  // open + build menu
  assert.ok(tip.classList.contains("share-open"), "opened");
  const menuBtn = tip.querySelector(".menu .share-icon");
  assert.ok(menuBtn, "the menu has a focusable child after the proto is cloned in");
  menuBtn.focus();                                             // keyboard Tab into the menu
  assert.equal(w.document.activeElement, menuBtn, "focus moved into the menu, off the trigger");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));  // closeAll(null)
  assert.ok(!tip.classList.contains("share-open"), "Escape drops .share-open");
  assert.notEqual(w.document.activeElement, menuBtn,
    "the focused menu child is blurred so :focus-within releases and the menu hides");
  assert.equal(btn.getAttribute("aria-expanded"), "false", "aria-expanded reset to false");
});

test("per-heading share: no-op without data-sh-direct, without a proto, or without a .menu", () => {
  // footer/authored menu: no data-sh-direct -> activate returns, the menu is untouched
  const w = load(
    '<span class="share-tooltip" data-anchor="F"><a class="headline-anchor" href="#F">f</a>' +
    '<span class="menu-wrapper"><span class="menu"><span class="code-select" data-code="X">x</span>' +
    "</span></span></span>");
  const tip = w.document.querySelector(".share-tooltip");
  tip.dispatchEvent(new w.Event("pointerdown", { bubbles: true }));
  assert.ok(!tip.getAttribute("data-sh-built"), "no data-sh-direct -> not built");
  assert.equal(w.document.querySelectorAll(".menu .code-select").length, 1, "menu untouched");
  // data-sh-direct present but NO proto in the document -> a no-op, never throws
  const w2 = load(
    '<span class="share-tooltip" data-sh-direct="https://x.test/#S" data-sh-wiki="[[P#S|S]]">' +
    '<a class="headline-anchor" href="#S">s</a>' +
    '<span class="menu-wrapper"><span class="menu"><span class="code-select" data-code="X">x</span>' +
    "</span></span></span>");
  const tip2 = w2.document.querySelector(".share-tooltip");
  assert.doesNotThrow(() => tip2.dispatchEvent(new w2.Event("pointerdown", { bubbles: true })));
  assert.ok(!tip2.getAttribute("data-sh-built"), "no proto -> not built");
  // data-sh-direct + proto present but the tooltip has NO .menu -> no-op (the `|| !menu` branch)
  const w3 = load(
    '<span class="share-tooltip" data-sh-direct="https://x.test/#S" data-sh-wiki="[[P#S|S]]">' +
    '<a class="headline-anchor" href="#S">s</a></span>' +
    '<template class="share-proto"><span class="code-select" data-code="ZZSHDIRECTZZ">y</span></template>');
  const tip3 = w3.document.querySelector(".share-tooltip");
  assert.doesNotThrow(() => tip3.dispatchEvent(new w3.Event("pointerdown", { bubbles: true })));
  assert.ok(!tip3.getAttribute("data-sh-built"), "no .menu -> not built");
});

const SHARE_MENU =
  '<span class="share-tooltip share-open" data-anchor="Sec">' +
  '<button type="button" class="headline-anchor" aria-expanded="true">s</button>' +
  '<span class="menu-wrapper">' +
  '<button type="button" class="menu-close" aria-label="Close"><i>x</i></button>' +
  '<span class="menu"><span class="code-select" data-code="X">p</span></span></span></span>';
// jsdom has no :hover, so stub matches(":hover") (native matches handles every other selector --
// the handler's closest()/matches() on other elements is untouched). Returns a live reading of `on`.
function stubHover(tip, on) {
  const real = tip.matches.bind(tip);
  tip.matches = (sel) => sel === ":hover" ? on() : real(sel);
}

test("per-heading share: the visible (x) closes the menu (setOpen false); display override only while :hover", () => {
  // The (x) is the discoverable, mobile-friendly close -- a tap outside / a 2nd tap on the trigger
  // also close, but neither is obvious on touch. It is a SIBLING of .menu (survives the proto clone).
  const w = load(SHARE_MENU);
  const tip = w.document.querySelector(".share-tooltip");
  assert.ok(tip.classList.contains("share-open"), "starts open");
  let hovered = true;
  stubHover(tip, () => hovered);
  // click the <i> inside the (x): closest(".menu-close") still resolves to the button, then its
  // .share-tooltip -> setOpen(tip,false) drops .share-open and resets aria-expanded.
  tip.querySelector(".menu-close i")
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.ok(!tip.classList.contains("share-open"), "the (x) drops .share-open");
  assert.equal(tip.querySelector(".headline-anchor").getAttribute("aria-expanded"), "false",
    "aria-expanded reset on close");
  // BUG3: while :hover, the (x) pins an inline display:none on .menu-wrapper so the sticky desktop
  // :hover (@media(hover:hover) .share-tooltip:hover .menu-wrapper{display:block}) cannot re-reveal it.
  assert.equal(tip.querySelector(".menu-wrapper").style.display, "none",
    "the (x) pins display:none to beat the sticky :hover");
  // a pointerleave fired WHILE still :hover (the collapse-churn leave Firefox emits) must NOT clear it
  tip.dispatchEvent(new w.Event("pointerleave"));
  assert.equal(tip.querySelector(".menu-wrapper").style.display, "none",
    "a spurious leave while still :hover keeps the override (no re-reveal flicker)");
  // a GENUINE leave (no longer :hover) clears it so a fresh hover re-opens; Firefox delivers the
  // genuine leave as mouseleave, not pointerleave
  hovered = false;
  tip.dispatchEvent(new w.Event("mouseleave"));
  assert.equal(tip.querySelector(".menu-wrapper").style.display, "",
    "a genuine leave (mouseleave, not :hover) clears the override so hover can re-open");

  // keyboard (x) with the pointer OUTSIDE the tooltip: not :hover -> NO override is pinned (setOpen's
  // blur + the hover:hover guard already hide it), so the menu is never left permanently stuck hidden.
  const wk = load(SHARE_MENU);
  const tk = wk.document.querySelector(".share-tooltip");
  stubHover(tk, () => false);
  tk.querySelector(".menu-close i")
    .dispatchEvent(new wk.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.ok(!tk.classList.contains("share-open"), "(x) still drops .share-open when not hovered");
  assert.equal(tk.querySelector(".menu-wrapper").style.display, "",
    "no override when not :hover -> never stuck hidden (keyboard activation / pointer outside)");

  // a .share-tooltip whose menu has no .menu-wrapper -> wrap is null -> override skipped, no throw
  const wn = load('<span class="share-tooltip share-open">' +
    '<button type="button" class="headline-anchor">s</button>' +
    '<button type="button" class="menu-close">x</button></span>');
  assert.doesNotThrow(() => wn.document.querySelector(".menu-close")
    .dispatchEvent(new wn.MouseEvent("click", { bubbles: true, cancelable: true })));
  // a stray .menu-close outside any .share-tooltip -> tip is null -> no-op, never throws
  const w2 = load('<button type="button" class="menu-close">x</button>');
  assert.doesNotThrow(() => w2.document.querySelector(".menu-close")
    .dispatchEvent(new w2.MouseEvent("click", { bubbles: true, cancelable: true })));
});

test("per-heading share: a keyboard reopen (focusin) clears the (x) override even while :hover", () => {
  // grok#1: the override is pinned for a KEYBOARD (x) too when the mouse happens to rest on the
  // tooltip. A focus return (Shift+Tab to the trigger -> :focus-within) must then reopen the menu
  // WITHOUT needing the mouse to move -- so focusin clears the override unconditionally.
  const w = load(SHARE_MENU);
  const tip = w.document.querySelector(".share-tooltip");
  stubHover(tip, () => true);                            // the mouse rests on the tooltip throughout
  tip.querySelector(".menu-close i")
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(tip.querySelector(".menu-wrapper").style.display, "none", "override pinned while :hover");
  // focus RETURNS to the trigger (Shift+Tab) -> a bubbling focusin reaches the tooltip's handler;
  // dispatch on the trigger, not the tooltip, so a future target-scoped handler cannot pass vacuously
  tip.querySelector(".headline-anchor").dispatchEvent(new w.Event("focusin", { bubbles: true }));
  assert.equal(tip.querySelector(".menu-wrapper").style.display, "",
    "focusin clears the override so :focus-within can reopen, even while still :hover");
});

// Click/tap-to-reveal the per-heading edit/share affordances, EVERY pointer. There is no '#'
// permalink glyph (operator removed it -- the revealed edit/share suffice); the heading ITSELF is
// the permalink. A click/tap on a content heading that HAS affordances NAVIGATES to its anchor
// (location.hash = encodeURIComponent(id)); CSS then reveals the cluster via :target, which -- being
// single -- re-hides any previously-targeted heading (single-active). The skip-redundant-nav guard
// DECODES the current fragment and compares it to the raw id (what :target itself matches), so it
// holds however the fragment was encoded -- urllib.quote TOC hrefs percent-encode `( ) ' ,` that
// encodeURIComponent leaves raw, and Firefox keeps the percent form in location.hash (no re-nav
// loop / duplicate history). A malformed %-sequence throws, caught -> raw compare. There is NO
// Escape handler (it would wipe any #fragment and scroll to top). A click on an affordance
// (edit/share) or any link/button, off a heading, on a heading with no affordances / no id, or on a
// heading outside .wiki-content, must NOT navigate.
test("heading reveal: a content-heading click navigates to its anchor (:target reveal); encoding-robust guard; affordance/non-heading clicks ignored", () => {
  const w = load(
    '<div class="wiki-content">' +
    '<h2 id="A">A<button type="button" id="bareBtn">x</button><a id="bareLink" href="#">l</a><span class="heading-actions"><span class="mw-editsection"><a href="#">e</a></span></span></h2>' +  // bare button/link DIRECTLY in the heading (not in .heading-actions): the a/button closest() arms
    '<h2 id="B">B<span class="heading-actions"><span class="mw-editsection"><a href="#">e</a></span></span></h2>' +
    '<h2 id="Anchor_(Template)">Anchor (Template)<span class="heading-actions"><a href="#">e</a></span></h2>' +  // MW keeps parens in ids; the TOC href encodes them as %28/%29, which encodeURIComponent does NOT
    '<h3 id="C">C</h3>' +                                   // a content heading carrying no affordance
    '<h2>NoId<span class="heading-actions"><a href="#">e</a></span></h2>' +   // a heading with no id
    '<p id="body">text</p></div>' +
    '<h2 id="Z">Z<span class="heading-actions"><a href="#">e</a></span></h2>');  // a heading OUTSIDE .wiki-content
  const d = w.document;
  const click = (el) => el.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const [hA, hB, hC, hZ] = ["A", "B", "C", "Z"].map((id) => d.getElementById(id));
  const hParen = d.getElementById("Anchor_(Template)");
  const hNoId = d.querySelector(".wiki-content h2:not([id])");
  // a click on a content heading navigates to its anchor (the reveal is CSS :target, driven by this)
  click(hA);
  assert.equal(w.location.hash, "#A", "a click on a content heading navigates to its anchor");
  // a second click on the SAME (already-targeted) heading does not re-navigate -- decoded cur === id
  click(hA);
  assert.equal(w.location.hash, "#A", "re-clicking the targeted heading is a no-op (hash unchanged)");
  // another heading re-targets -> single-active (the previous :target drops, CSS-side)
  click(hB);
  assert.equal(w.location.hash, "#B", "clicking another heading re-targets it (single-active via :target)");
  // encoding-robust guard: arriving via the heading's OWN TOC href `#Anchor_%28Template%29` (quote
  // encodes the parens) already matches the heading. The guard DECODES the fragment and must SKIP,
  // not re-navigate to encodeURIComponent's raw-paren form. FAILS on any single-form string compare:
  // encodeURIComponent("Anchor_(Template)") === "Anchor_(Template)" !== "Anchor_%28Template%29".
  w.location.hash = "Anchor_%28Template%29";
  click(hParen);
  assert.equal(w.location.hash, "#Anchor_%28Template%29", "a percent-encoded fragment already at the heading is not re-navigated to its raw form");
  // a MALFORMED existing %-sequence makes decodeURIComponent throw -> the try/catch falls back to a
  // raw compare and navigates (safe: the written hash is well-formed, so no loop)
  w.location.hash = "%ZZ";
  click(hA);
  assert.equal(w.location.hash, "#A", "a malformed existing fragment is handled (catch -> raw compare -> navigate)");
  // EVERY exempt pointer target returns before the hash write: the .heading-actions cluster AND a
  // bare link/button placed directly in the heading (the a/button arms of the closest() exemption).
  // Preset the hash to a NON-heading value so an exempt no-op (hash stays #zzz) is DISTINGUISHABLE
  // from navigate-to-the-heading (#A): dropping the a/button arm -- or the whole exemption -- would
  // rewrite it. (A preset of the heading's own id would skip anyway, hiding the regression.)
  w.location.hash = "zzz";
  assert.ok(click(d.getElementById("bareBtn")), "a bare <button> in a heading passes through un-prevented");
  assert.equal(w.location.hash, "#zzz", "a bare <button> tap in a heading is exempt (button arm), no navigate");
  assert.ok(click(d.getElementById("bareLink")), "a bare <a> in a heading passes through un-prevented (the link still acts)");
  assert.equal(w.location.hash, "#zzz", "a bare <a> tap in a heading is exempt (a arm), no navigate");
  assert.ok(click(hA.querySelector(".heading-actions .mw-editsection a")), "an edit control click passes through un-prevented");
  assert.equal(w.location.hash, "#zzz", "a click on an edit control (.heading-actions arm) does not navigate the heading");
  // none of these navigate either: an affordance-less heading, a heading with no id, a heading
  // outside .wiki-content, and a non-heading element (each returns before the hash write -- a nav
  // would move the hash off #zzz to the heading's own id, e.g. #C / #Z)
  click(hC);
  assert.equal(w.location.hash, "#zzz", "a content heading carrying no affordance does not navigate");
  click(hNoId);
  assert.equal(w.location.hash, "#zzz", "a heading with no id does not navigate");
  click(hZ);
  assert.equal(w.location.hash, "#zzz", "a heading outside .wiki-content does not navigate");
  click(d.getElementById("body"));
  assert.equal(w.location.hash, "#zzz", "a click off any heading does not navigate");
});

test("touch heading reveal: a hover-capable (desktop) pointer binds NO tap handler -- reveal stays pure CSS :hover", () => {
  const w = load(
    '<div class="wiki-content"><h2 id="A">A<a class="h-anchor" href="#A"></a>' +
    '<span class="heading-actions"><span class="mw-editsection"><a href="#">e</a></span></span></h2></div>',
    { preEval: (w) => { w.matchMedia = (q) => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }); } });
  const hA = w.document.getElementById("A");
  hA.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.ok(!hA.classList.contains("heading-active"),
    "no .heading-active toggle on a hover-capable pointer (desktop reveals via CSS :hover, not JS)");
});

// CSS anchor() positioning is Chromium-only; initPopoverTether re-positions the top-layer
// popovers via CSSOM on their `toggle` event. jsdom has no layout (offsetWidth/Height = 0, and
// clientWidth defaults to 0), so these DRIVE THE BRANCHES (below / flip-above / phone-centre /
// clamp, opener resolution, teardown) and assert the CSSOM writes, not pixel-exact geometry.
// A ToggleEvent is synthesized (jsdom does not fire the Popover API's); the capturing document
// listener receives it on the (connected) popover element.

test("popover tether: geometry -- below the opener + clamp, flip above, no-room fallback (desktop)", () => {
  const w = load('<button id="b1" popovertarget="p1">Open</button><div id="p1" popover>hi</div>');
  Object.defineProperty(w.document.documentElement, "clientWidth", { value: 1000, configurable: true });
  Object.defineProperty(w, "innerHeight", { value: 768, configurable: true });
  const pop = w.document.getElementById("p1");
  const open = (rect) => {
    w.document.getElementById("b1").getBoundingClientRect = () => rect;
    const e = new w.Event("toggle"); e.newState = "open"; pop.dispatchEvent(e);
  };
  // room below -> placed just below; opener off the left edge -> left clamped to the 8px margin
  open({ top: 100, bottom: 120, left: -50, right: -10, width: 40, height: 20 });
  assert.equal(pop.style.position, "fixed", "owns position:fixed over the UA top-layer centring");
  assert.equal(pop.style.transform, "none", "clears the phone-rule translate");
  assert.equal(pop.style.top, "126px", "below the opener (bottom 120 + 6 gap)");
  assert.equal(pop.style.left, "8px", "left clamped into the viewport");
  // no room below, room above -> flip above
  open({ top: 740, bottom: 760, left: 50, right: 90, width: 40, height: 20 });
  assert.ok(parseFloat(pop.style.top) < 740, "flipped above the low opener");
  // no room below AND none above -> stays below, clamped down to the bottom margin
  open({ top: 5, bottom: 762, left: 50, right: 90, width: 40, height: 20 });
  assert.ok(parseFloat(pop.style.top) <= 760, "clamped to the bottom margin when neither side has room");
});

test("popover tether: RTL anchors the inline-start edge to the opener (right edges align)", () => {
  const w = load('<button id="b1" popovertarget="p1">Open</button><div id="p1" popover>hi</div>');
  w.document.documentElement.setAttribute("dir", "rtl");
  Object.defineProperty(w.document.documentElement, "clientWidth", { value: 1000, configurable: true });
  Object.defineProperty(w, "innerHeight", { value: 768, configurable: true });
  const pop = w.document.getElementById("p1");
  // jsdom reports offsetWidth 0, which would let `r.right - pw` read as `r.right` and pass even if
  // the `- pw` were dropped. Stub a nonzero width so the assertion proves the RIGHT-EDGE alignment
  // (left = opener.right - pw), not merely left == opener.right.
  Object.defineProperty(pop, "offsetWidth", { value: 80, configurable: true });
  w.document.getElementById("b1").getBoundingClientRect =
    () => ({ top: 100, bottom: 120, left: 200, right: 240, width: 40, height: 20 });
  const e = new w.Event("toggle"); e.newState = "open"; pop.dispatchEvent(e);
  // RTL mirrors the anchor: left = opener.right(240) - popover.width(80) = 160, where LTR would use
  // opener.left (200). Drives place()'s RTL arm; a regression dropping `- pw` reads 240 and fails.
  assert.equal(pop.style.left, "160px", "RTL anchors the popover's right edge (left = opener.right - pw)");
  assert.equal(pop.style.top, "126px", "vertical placement is direction-independent");
});

test("popover tether: honours a LOCAL dir=rtl section (opener in an RTL block of an LTR page)", () => {
  // root stays LTR; only the wrapping section is RTL. place() must read the opener's OWN effective
  // direction (nearest [dir]), not document.documentElement.dir. CANARY: the root-dir code anchored
  // left=200 (LTR) here, mis-placing the panel for a locally-RTL opener.
  const w = load('<div dir="rtl"><button id="b1" popovertarget="p1">Open</button><div id="p1" popover>hi</div></div>');
  Object.defineProperty(w.document.documentElement, "clientWidth", { value: 1000, configurable: true });
  Object.defineProperty(w, "innerHeight", { value: 768, configurable: true });
  const pop = w.document.getElementById("p1");
  // nonzero width so the assertion proves right-edge alignment (left = opener.right - pw), not just
  // left == opener.right (jsdom offsetWidth is 0, which would mask a dropped `- pw`).
  Object.defineProperty(pop, "offsetWidth", { value: 80, configurable: true });
  w.document.getElementById("b1").getBoundingClientRect =
    () => ({ top: 100, bottom: 120, left: 200, right: 240, width: 40, height: 20 });
  const e = new w.Event("toggle"); e.newState = "open"; pop.dispatchEvent(e);
  assert.equal(pop.style.left, "160px", "local dir=rtl mirrors the anchor (left = opener.right - pw) though the root is LTR");
});

test("popover tether: centres the confirm on a phone viewport", () => {
  const w = load('<button id="b1" popovertarget="p1">Open</button><div id="p1" popover>hi</div>');
  Object.defineProperty(w.document.documentElement, "clientWidth", { value: 400, configurable: true });
  Object.defineProperty(w, "innerHeight", { value: 800, configurable: true });
  w.document.getElementById("b1").getBoundingClientRect =
    () => ({ top: 100, bottom: 120, left: 10, right: 50, width: 40, height: 20 });
  const pop = w.document.getElementById("p1");
  const e = new w.Event("toggle"); e.newState = "open"; pop.dispatchEvent(e);
  // pw/ph are 0 in jsdom -> centre = (vw/2, vh/2)
  assert.equal(pop.style.left, "200px", "centred horizontally on the phone");
  assert.equal(pop.style.top, "400px", "centred vertically on the phone");
});

test("popover tether: finds the opener past the hide control, follows it on scroll, stops on close", () => {
  // hide control FIRST in document order -> openerFor must skip it and take the real opener
  const w = load('<div id="p1" popover><button popovertarget="p1" popovertargetaction="hide">x</button></div>' +
    '<button id="b1" popovertarget="p1">Open</button>');
  Object.defineProperty(w.document.documentElement, "clientWidth", { value: 1000, configurable: true });
  Object.defineProperty(w, "innerHeight", { value: 768, configurable: true });
  const pop = w.document.getElementById("p1");
  const opener = w.document.getElementById("b1");
  opener.getBoundingClientRect = () => ({ top: 100, bottom: 120, left: 200, right: 240, width: 40, height: 20 });
  const o = new w.Event("toggle"); o.newState = "open"; pop.dispatchEvent(o);
  assert.equal(pop.style.top, "126px", "positioned off the opener, skipping the hide control");
  // scroll while open -> reposition tracks the opener's new rect
  opener.getBoundingClientRect = () => ({ top: 200, bottom: 220, left: 200, right: 240, width: 40, height: 20 });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(pop.style.top, "226px", "reposition follows the opener on scroll while open");
  // close -> stop tracking: a later scroll does not reposition
  const c = new w.Event("toggle"); c.newState = "closed"; pop.dispatchEvent(c);
  opener.getBoundingClientRect = () => ({ top: 500, bottom: 520, left: 200, right: 240, width: 40, height: 20 });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(pop.style.top, "226px", "no reposition after close (listener detached)");
});

test("popover tether: ignores non-popover toggles + un-invoked popovers; CSS.escape present or absent", () => {
  const w = load('<details id="d1"><summary>s</summary>x</details>' +
    '<div id="p2" popover>no opener</div>' +
    '<div popover class="noid">no id</div>' +
    '<button id="b3" popovertarget="p3">Open</button><div id="p3" popover>hi</div>');
  Object.defineProperty(w.document.documentElement, "clientWidth", { value: 1000, configurable: true });
  Object.defineProperty(w, "innerHeight", { value: 768, configurable: true });
  // a <details> ToggleEvent carries no popover attribute -> ignored
  const de = new w.Event("toggle"); de.newState = "open";
  assert.doesNotThrow(() => w.document.getElementById("d1").dispatchEvent(de));
  // CSS.escape ABSENT -> openerFor builds the selector from the raw id (fallback). p2 has an id
  // but no invoker -> left at the native default (no CSSOM write).
  w.CSS = undefined;
  const p2 = w.document.getElementById("p2");
  const e2 = new w.Event("toggle"); e2.newState = "open"; p2.dispatchEvent(e2);
  assert.equal(p2.style.position, "", "no opener -> popover left at the native default");
  // close while nothing is tracked -> no-op (active is null)
  const e2c = new w.Event("toggle"); e2c.newState = "closed";
  assert.doesNotThrow(() => p2.dispatchEvent(e2c));
  // a popover with NO id -> openerFor bails immediately -> native default
  const noid = w.document.querySelector(".noid");
  const en = new w.Event("toggle"); en.newState = "open"; noid.dispatchEvent(en);
  assert.equal(noid.style.position, "", "no id -> no tether");
  // CSS.escape PRESENT -> used to build the opener selector; p3 tethers
  w.CSS = { escape: (s) => s };
  w.document.getElementById("b3").getBoundingClientRect =
    () => ({ top: 100, bottom: 120, left: 200, right: 240, width: 40, height: 20 });
  const p3 = w.document.getElementById("p3");
  const e3 = new w.Event("toggle"); e3.newState = "open"; p3.dispatchEvent(e3);
  assert.equal(p3.style.position, "fixed", "tethered via the CSS.escape'd id selector");
  // close a DIFFERENT popover than the tracked one (p3) -> active.pop mismatch -> no untrack
  const e2c2 = new w.Event("toggle"); e2c2.newState = "closed";
  assert.doesNotThrow(() => p2.dispatchEvent(e2c2));
});

test("hash navigation reveals + scrolls a closed-<details> target; a plain target needs no JS scroll", () => {
  // Sections render in full now (no content-visibility estimate), so the browser's native #fragment
  // scroll lands correctly on a visible target -- JS only steps in to reveal + re-scroll a target
  // hidden inside a CLOSED <details>.
  const w = load('<p><a id="Plain">plain</a></p>'
    + '<details><summary>s</summary><h2 id="Deep">Deep</h2><p>y</p></details>');
  const deep = w.document.getElementById("Deep");
  let scrolled = 0; deep.scrollIntoView = () => { scrolled++; };   // spy (jsdom's is a no-op)
  try { w.history.replaceState(null, "", "#Deep"); } catch (e) { /* jsdom */ }
  w.dispatchEvent(new w.Event("hashchange"));
  assert.equal(scrolled, 1, "a target in a closed <details> is revealed and scrolled to");
  assert.ok(deep.closest("details").open, "the enclosing <details> is opened");
  // re-fire with the <details> already open -> the (d && !d.open) guard skips: no second scroll
  w.dispatchEvent(new w.Event("hashchange"));
  assert.equal(scrolled, 1, "an already-open details target is not re-opened or re-scrolled");
  // a plain target NOT inside a details -> no JS scroll (the native #fragment scroll lands right)
  const plain = w.document.getElementById("Plain");
  let s2 = 0; plain.scrollIntoView = () => { s2++; };
  try { w.history.replaceState(null, "", "#Plain"); } catch (e) {}
  w.dispatchEvent(new w.Event("hashchange"));
  assert.equal(s2, 0, "a plain fragment target needs no JS scroll");
  // w.location (NOT the bare realm `location`, undefined -> ReferenceError swallowed by the catch):
  // clear the fragment so the hashchange genuinely exercises the no-fragment -> no-op path.
  try { w.history.replaceState(null, "", w.location.pathname); } catch (e) {}
  w.dispatchEvent(new w.Event("hashchange"));
  assert.equal(s2, 0, "no fragment -> no scroll");
});

test("a closed-<details> target without scrollIntoView is still revealed (scroll guard, no throw)", () => {
  const w = load('<details><summary>s</summary><h2 id="D2">D2</h2></details>');
  const el = w.document.getElementById("D2");
  el.scrollIntoView = undefined;                       // exercise the `if (el.scrollIntoView)` false branch
  try { w.history.replaceState(null, "", "#D2"); } catch (e) {}
  w.dispatchEvent(new w.Event("hashchange"));
  assert.ok(el.closest("details").open, "the box is still opened even when scrollIntoView is absent");
});

test("print button invokes window.print without throwing", () => {
  let called = 0;
  const w = load('<button data-action="print">Print</button>');
  w.print = () => { called++; };
  w.document.querySelector('[data-action="print"]')
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(called, 1);
});

// ---- dark mode -----------------------------------------------------------------------------

test("dark-mode toggle flips data-theme and persists", () => {
  const w = load('<a href="#" data-darkmode>toggle</a>');
  const root = w.document.documentElement;
  w.document.querySelector("[data-darkmode]")
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(root.getAttribute("data-theme"), "dark");
  assert.equal(w.localStorage.getItem("theme"), "dark");
});

test("applyStoredTheme honours a stored light theme at load", () => {
  const w = load("<p>x</p>", { storage: { theme: "light" } });
  assert.equal(w.document.documentElement.getAttribute("data-theme"), "light");
});

// ---- collapsibles ---------------------------------------------------------------------------

test("native <details> collapsible needs no JS toggle (app.js leaves it alone)", () => {
  // Collapsibles are native <details class="mw-collapsible"> (render/collapsibles.py); the
  // <summary> is the toggle, so app.js must NOT inject the old .collapsible-toggle button.
  const w = load('<details class="mw-collapsible"><summary>H</summary><p>body</p></details>');
  const box = w.document.querySelector("details.mw-collapsible");
  assert.ok(box, "details collapsible present");
  assert.equal(box.querySelector(".collapsible-toggle"), null, "no injected toggle");
  assert.ok(box.querySelector("summary"), "native <summary> kept");
});

test("expand/collapse-all toggles every <details> + flips the label and arrow state", () => {
  const w = load(
    '<button class="expand-or-collapse-all-button">Expand all</button>' +
    '<details class="mw-collapsible"></details>' +
    '<details class="mw-collapsible" open></details>');
  const all = w.document.querySelector(".expand-or-collapse-all-button");
  const items = () => [...w.document.querySelectorAll("details.mw-collapsible")];
  all.dispatchEvent(new w.Event("click", { bubbles: true }));  // one closed -> open all
  assert.equal(items().filter((d) => !d.open).length, 0, "all open after expand");
  assert.equal(all.textContent, "Collapse all", "label flips to Collapse all");
  assert.ok(all.classList.contains("is-expanded"), "is-expanded set -> CSS shows the up arrow");
  all.dispatchEvent(new w.Event("click", { bubbles: true }));  // none closed -> close all
  assert.equal(items().filter((d) => d.open).length, 0, "all closed after collapse");
  assert.equal(all.textContent, "Expand all", "label flips back to Expand all");
  assert.ok(!all.classList.contains("is-expanded"), "is-expanded cleared -> down arrow");
});

// ---- tabs ----------------------------------------------------------------------------------

// The tab switcher pills are SERVER-rendered (page.py _build_tab_switchers); app.js only ENHANCES
// them (adds ARIA + handlers, inserts nothing -> zero CLS). Build the server-equivalent controller
// markup these app.js tests feed to load(): a <ul> of <a class="tcc-tab" href="#id"> pills + the
// stacked sections. The authoritative pill extraction (icon adoption, label stripping, % encoding)
// lives in page.py and is unit-tested there (test_page) + cross-checked on real pages by
// check-tab-pill-images; here we exercise app.js's ARIA/keyboard/click enhancement.
function tcc(secs, opts) {
  opts = opts || {};
  const pills = secs.map((s) => {
    const href = s.href != null ? s.href : s.id ? "#" + s.id : "#";
    return `<li><a class="tcc-tab${s.active ? " active" : ""}" href="${href}">` +
      `${s.icon || ""}${s.label == null ? "" : s.label}</a></li>`;
  }).join("");
  const sections = secs.map((s) => {
    const h = s.id ? `<h3 id="${s.id}">${s.label}</h3>` : `<h3>${s.label}</h3>`;
    return `<div class="tcc-section${s.active ? " active" : ""}"${s.sid ? ` id="${s.sid}"` : ""}` +
      `${s.linkid ? ` data-tcc-linkid="${s.linkid}"` : ""}>` +
      `<div class="tcc-image">${s.icon || ""}</div><div class="tcc-title">${h}</div>` +
      `<div class="tcc-content">${s.body || ""}</div></div>`;
  }).join("");
  return `<div class="tab-content-controller"${opts.id ? ` id="${opts.id}"` : ""}` +
    `${opts.linkid ? ` data-tcc-linkid="${opts.linkid}"` : ""}>` +
    `<div class="mininav mn-switcher"><ul>${pills}</ul></div>` +
    `<div class="tcc-content">${sections}</div></div>`;
}

test("tab controller enhances the server-rendered switcher and activates on click", () => {
  const w = load(tcc([{ id: "one", label: "One", active: true }, { id: "two", label: "Two" }]));
  const ctrl = w.document.querySelector(".tab-content-controller");
  const pills = ctrl.querySelectorAll(".mininav .tcc-tab");
  assert.equal(pills.length, 2, "one pill per section (server-rendered)");
  assert.equal(pills[0].textContent.trim(), "One", "server pill label preserved");
  pills[1].dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const secs = ctrl.querySelectorAll(".tcc-content > .tcc-section");
  assert.ok(secs[1].classList.contains("active"), "second section active after click");
  assert.ok(!secs[0].classList.contains("active"), "first no longer active");
  // ARIA tabs pattern (injected by JS; no-JS stays plain stacked sections)
  const ul = ctrl.querySelector(".mininav > ul");
  assert.equal(ul.getAttribute("role"), "tablist", "mininav ul is a tablist");
  assert.equal(pills[0].getAttribute("role"), "tab", "pill is role=tab");
  assert.equal(secs[1].getAttribute("role"), "tabpanel", "section is role=tabpanel");
  assert.equal(pills[1].getAttribute("aria-controls"), secs[1].id, "tab controls its panel");
  assert.equal(secs[1].getAttribute("aria-labelledby"), pills[1].id, "panel labelled by its tab");
  assert.equal(pills[1].getAttribute("aria-selected"), "true", "active tab aria-selected");
  assert.equal(pills[0].getAttribute("aria-selected"), "false", "inactive tab not selected");
  assert.equal(pills[1].tabIndex, 0, "active tab in the tab sequence");
  assert.equal(pills[0].tabIndex, -1, "inactive tab out of the tab sequence (roving)");
});

test("tab controller: Arrow/Home/End move focus and activate (roving tabindex)", () => {
  const w = load(tcc([
    { id: "a", label: "A", active: true }, { id: "b", label: "B" }, { id: "c", label: "C" },
  ]));
  const ctrl = w.document.querySelector(".tab-content-controller");
  const ul = ctrl.querySelector(".mininav > ul");
  const pills = ctrl.querySelectorAll(".mininav .tcc-tab");
  const secs = ctrl.querySelectorAll(".tcc-content > .tcc-section");
  assert.equal(pills[0].getAttribute("aria-selected"), "true", "starts on the authored-active tab");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(secs[1].classList.contains("active"), "ArrowRight activates the next tab");
  assert.equal(pills[1].tabIndex, 0, "roving tabindex follows (next tab tabbable)");
  assert.equal(pills[0].tabIndex, -1, "previous tab leaves the tab sequence");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "End", bubbles: true }));
  assert.ok(secs[2].classList.contains("active"), "End activates the last tab");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(secs[0].classList.contains("active"), "ArrowRight wraps to the first");
});

test("tab controller: honours a LOCAL dir=rtl section for arrow direction (RTL block in an LTR page)", () => {
  // root stays LTR; the tablist sits in an RTL section, so a visual ArrowRight moves to the PREVIOUS
  // item in reading order (mirrored) -- wrapping to the last. CANARY: the root-dir code read LTR and
  // advanced to the next tab for a locally-RTL tablist.
  const w = load('<div dir="rtl">' + tcc([
    { id: "a", label: "A", active: true }, { id: "b", label: "B" }, { id: "c", label: "C" },
  ]) + '</div>');
  const ctrl = w.document.querySelector(".tab-content-controller");
  const ul = ctrl.querySelector(".mininav > ul");
  const secs = ctrl.querySelectorAll(".tcc-content > .tcc-section");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(secs[2].classList.contains("active"), "local RTL: ArrowRight from the first wraps to the last (mirrored)");
});

test("tab controller: dir=auto with RTL content resolves RTL arrow direction (isRtl via computed direction)", () => {
  // CANARY for isRtl bug C: the old closest('[dir]') read node.dir === "auto" (never "rtl") and
  // drove the tablist LTR, so ArrowRight advanced instead of mirroring. getComputedStyle resolves
  // dir=auto by content (leading Hebrew -> rtl), so a visual ArrowRight mirrors to the previous
  // item (wrapping to the last).
  const w = load('<div dir="auto">\u05d0\u05d1\u05d2 ' + tcc([
    { id: "a", label: "A", active: true }, { id: "b", label: "B" }, { id: "c", label: "C" },
  ]) + '</div>');
  const ctrl = w.document.querySelector(".tab-content-controller");
  const ul = ctrl.querySelector(".mininav > ul");
  const secs = ctrl.querySelectorAll(".tcc-content > .tcc-section");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(secs[2].classList.contains("active"), "dir=auto RTL content: ArrowRight wraps to the last (mirrored)");
});

test("tab controller: an empty [dir] inside an RTL block inherits RTL (isRtl ignores the dropped attribute)", () => {
  // CANARY for isRtl bug C: the old closest('[dir]') stopped at the empty dir="" wrapper and read
  // node.dir === "" (never "rtl"), driving LTR though HTML drops an invalid [dir] and the element
  // inherits RTL from the ancestor. getComputedStyle inherits correctly, so ArrowRight mirrors.
  const w = load('<div dir="rtl"><div dir="">' + tcc([
    { id: "a", label: "A", active: true }, { id: "b", label: "B" }, { id: "c", label: "C" },
  ]) + '</div></div>');
  const ctrl = w.document.querySelector(".tab-content-controller");
  const ul = ctrl.querySelector(".mininav > ul");
  const secs = ctrl.querySelectorAll(".tcc-content > .tcc-section");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(secs[2].classList.contains("active"), "empty [dir] in an RTL block: ArrowRight wraps to the last (mirrored)");
});

// The index of the open section of the controller with this id.
function openTab(w, id) {
  const secs = w.document.querySelectorAll(`#${id} > .tcc-content > .tcc-section`);
  return Array.from(secs).findIndex((s) => s.classList.contains("active"));
}

test("linkid: controllers with the same linkid switch together, by tab number", () => {
  const tabs = (p, n) => Array.from({ length: n }, (_, i) => ({ id: p + i, label: p + i, active: i === 0 }));
  const w = load(
    tcc(tabs("a", 3), { id: "A", linkid: "os" }) + tcc(tabs("b", 3), { id: "B", linkid: "os" }) +
    tcc(tabs("c", 2), { id: "C", linkid: "os" }) + tcc(tabs("d", 3), { id: "D", linkid: "other" }) +
    tcc(tabs("e", 3), { id: "E" }) + tcc(tabs("f", 3), { id: "F" }));
  const state = () => ["A", "B", "C", "D", "E", "F"].map((id) => openTab(w, id)).join("");
  const click = (sel) => w.document.querySelector(sel)
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  click('.tcc-tab[href="#a1"]');
  assert.equal(state(), "111000", "a click switches every controller of the group, no other");
  const pill = w.document.querySelector('.tcc-tab[href="#b1"]');
  assert.equal(pill.getAttribute("aria-selected"), "true", "the linked tab is announced as selected");
  assert.equal(w.location.hash, "#a1", "the address names the tab that was clicked");
  click('.tcc-tab[href="#a0"]');
  assert.equal(state(), "000000", "the first tab is a tab number like any other");
  w.document.querySelector("#B > .mininav > ul")
    .dispatchEvent(new w.KeyboardEvent("keydown", { key: "End", bubbles: true }));
  assert.equal(state(), "220000", "the keyboard does it too; a controller without that tab stays");
  click('.tcc-tab[href="#e1"]');
  assert.equal(state(), "220010", "a controller without linkid switches alone");
});

// A controller whose tabs carry a linkid of their own: named("a", "x y") has the tabs a0 (x), a1 (y).
function named(id, links, opts) {
  return tcc(links.split(" ").map((linkid, i) => ({ id: id + i, label: "Tab " + id + i, linkid, active: i === 0 })),
    { id: id.toUpperCase(), ...opts });
}

test("linkid on the tabs: every sequence of clicks keeps the same tab open in both controllers", () => {
  const w = load(named("a", "host template app") + named("b", "host template app"));
  const pills = [...w.document.querySelectorAll(".tcc-tab")];
  for (const first of pills) {
    for (const second of pills) {
      for (const third of pills) {
        for (const pill of [first, second, third]) {
          pill.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
          const want = pills.indexOf(pill) % 3;
          assert.deepEqual([openTab(w, "A"), openTab(w, "B")], [want, want], "after a click on " + pill.hash);
        }
      }
    }
  }
});

test("linkid on the tabs: links by name, whatever the number and order of the tabs", () => {
  const w = load(named("a", "host template app") + named("b", "app host") + named("c", "other template"));
  const state = () => ["A", "B", "C"].map((id) => openTab(w, id)).join("");
  const click = (href) => w.document.querySelector(`.tcc-tab[href="${href}"]`)
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  click("#a2");
  assert.equal(state(), "200", "app is the first tab of B; C has no such tab");
  click("#a1");
  assert.equal(state(), "101", "B has no template tab and stays");
  click("#b1");
  assert.equal(state(), "011", "host is the first tab of A");
  click("#a2");
  assert.equal(state(), "201", "the third tab of A switches B, which has only two");
});

test("linkid on the tabs: a tab name wins over the number of the tab", () => {
  const w = load(named("a", "x y z", { linkid: "os" }) + named("b", "y x w", { linkid: "os" }));
  const click = (href) => w.document.querySelector(`.tcc-tab[href="${href}"]`)
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  click("#a0");
  assert.equal(openTab(w, "B"), 1);
  click("#a1");
  assert.equal(openTab(w, "B"), 0);
  click("#a2");
  assert.equal(openTab(w, "B"), 0, "B has no tab z and does not open its third tab instead");
});

test("linkid: the clicked controller stays in place when a linked one above it changes its height", () => {
  const w = load(named("a", "x y") + named("b", "x y"));
  const scrolled = [];
  w.scrollBy = (o) => { scrolled.push(o); };
  // B sits below A, whose second tab is 150px higher than its first.
  w.document.getElementById("B").getBoundingClientRect = () => ({ top: 400 + 150 * openTab(w, "A") });
  const click = (href) => w.document.querySelector(`.tcc-tab[href="${href}"]`)
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  click("#b1");
  assert.deepEqual(scrolled.map((o) => [o.top, o.behavior]), [[150, "instant"]]);
  click("#a0");
  assert.equal(scrolled.length, 1, "nothing above A changed, so nothing is scrolled");
  w.document.querySelector("#B > .mininav > ul")
    .dispatchEvent(new w.KeyboardEvent("keydown", { key: "End", bubbles: true }));
  assert.equal(scrolled[1].top, 150, "the keyboard does it too");
  click("#b0");
  assert.equal(scrolled[2].top, -150, "back up when the one above becomes lower");
});

test("linkid: each controller starts on its own active tab", () => {
  const w = load(
    tcc([{ id: "a0", label: "a", active: true }, { id: "a1", label: "b" }], { id: "A", linkid: "os" }) +
    tcc([{ id: "b0", label: "a" }, { id: "b1", label: "b", active: true }], { id: "B", linkid: "os" }));
  assert.equal(openTab(w, "A"), 0);
  assert.equal(openTab(w, "B"), 1);
});

test("linkid: a link to a tab switches the linked controllers", () => {
  const w = load(
    tcc([{ id: "a0", label: "a", active: true }, { id: "a1", label: "b" }], { id: "A", linkid: "os" }) +
    tcc([{ id: "b0", label: "a", active: true }, { id: "b1", label: "b" }], { id: "B", linkid: "os" }),
    { hash: "#a1" });
  assert.equal(openTab(w, "A"), 1);
  assert.equal(openTab(w, "B"), 1);
});

test("linkid: a stray section in a tab leaves the tabs as they are", () => {
  const stray = '<div class="tcc-section"><p id="stray">x</p></div>';
  const w = load(
    tcc([{ id: "a0", label: "a", active: true, body: stray }, { id: "a1", label: "b" }], { id: "A", linkid: "os" }) +
    tcc([{ id: "b0", label: "a", active: true }, { id: "b1", label: "b" }], { id: "B", linkid: "os" }),
    { hash: "#stray" });
  assert.equal(openTab(w, "A"), 0);
  assert.equal(openTab(w, "B"), 0);
});

test("linkid: a nested controller does not switch the one around it", () => {
  const inner = tcc([{ id: "i0", label: "a", active: true }, { id: "i1", label: "b" }], { id: "I", linkid: "os" });
  const w = load(tcc([{ id: "o0", label: "a", active: true, body: inner }, { id: "o1", label: "b" }],
    { id: "O", linkid: "os" }));
  w.document.querySelector('.tcc-tab[href="#i1"]')
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(openTab(w, "I"), 1);
  assert.equal(openTab(w, "O"), 0, "the chosen tab stays visible");
});

test("tab click anchors location.hash to the chosen section id", () => {
  const w = load(tcc([{ id: "one", label: "One", active: true }, { id: "two", label: "Two" }]));
  const pills = w.document.querySelectorAll(".mininav .tcc-tab");
  pills[1].dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(w.location.hash, "#two", "URL hash follows the chosen tab");
  pills[0].dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(w.location.hash, "#one", "hash updates on each tab switch");
});

test("tab click: location.hash follows the server pill's percent-encoded href (decode round-trips)", () => {
  // The server percent-encodes the heading id in the pill href (page.py); app.js reuses that href
  // on click, so a reload's syncTabsFromHash decodeURIComponent round-trips without throwing.
  const w = load(tcc([
    { id: "a", label: "A", active: true },
    { id: "100%_Done", label: "B", href: "#100%25_Done" },
  ]));
  const pills = w.document.querySelectorAll(".mininav .tcc-tab");
  assert.equal(pills[1].getAttribute("href"), "#100%25_Done", "server pill href is percent-encoded");
  pills[1].dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(w.location.hash, "#100%25_Done", "hash follows the pill's encoded href");
  assert.equal(decodeURIComponent(w.location.hash.slice(1)), "100%_Done");
});

test("hash tab-sync: target element reachable, no throw", () => {
  const w = load(tcc([
    { id: "t1", label: "a", sid: "s1" }, { id: "target", label: "b", sid: "s2" },
  ]), { hash: "#target" });
  assert.ok(w.document.getElementById("target"), "target present");
  w.dispatchEvent(new w.Event("hashchange"));
});

test("FUZZ: adversarial location.hash never throws", () => {
  const hostile = [
    '#a"]', "#a'])", "#*", "#..//", "#%E0%A4%A", "#" + "x".repeat(5000),
    "#<script>", "#a b c", "#]]{{", "#&amp;", "#%", "#%zz", "#:::", "#../../x",
  ];
  for (const h of hostile) {
    assert.doesNotThrow(() => {
      const w = load(tcc([{ id: "h", label: "x", active: true, sid: "s" }]), { hash: h });
      w.location.hash = h;
      w.dispatchEvent(new w.Event("hashchange"));
    }, `hash ${JSON.stringify(h)} must not throw`);
  }
});

// ---- nav / back-to-top / search -------------------------------------------------------------

test("nav toggle: Escape handler closes an open menu", () => {
  const w = load(`
    <header class="site-header"><div class="site-header-inner">
      <input type="checkbox" id="nav-toggle" class="nav-toggle">
      <nav class="site-nav"><a href="#x">link</a></nav>
    </div></header><main>body</main>`);
  const cb = w.document.getElementById("nav-toggle");
  cb.checked = true;
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.equal(cb.checked, false, "Escape closed the menu");
});

test("back-to-top: static anchor is wired hidden and reveals past the scroll threshold", () => {
  // Back-to-top is STATIC HTML now (page.py: <a class="back-to-top" href="#top">) so it works
  // with no JS; initBackToTop ENHANCES the existing element -- it marks the root js-capable
  // (floor steps aside) and fades the control via the .btt-hidden class instead of [hidden].
  // .btt-anim is armed via a double rAF (a frame after the hidden state paints, not a synchronous
  // forced reflow); syncRaf runs that deferral inline so it is observable here.
  const w = load('<main>x</main><a class="back-to-top" href="#top">Top</a>', { preEval: syncRaf });
  const btn = w.document.querySelector(".back-to-top");
  assert.ok(btn && btn.classList.contains("btt-hidden"), "present and hidden at top");
  assert.ok(w.document.documentElement.classList.contains("js"), "root marked js-capable");
  assert.ok(btn.classList.contains("btt-anim"), "fade transitions enabled after the initial hide");
  Object.defineProperty(w, "scrollY", { value: 800, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(btn.classList.contains("btt-hidden"), false, "revealed after scrolling down");
});

test("search filters the prebuilt index and renders result links", async () => {
  // The index is fetched (carrier + stubbed fetch) on first interaction, so drive the input
  // then await a tick to let ensureIndex().then(render) resolve.
  const w = load('<input id="search-input">',
    { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }] });
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const links = w.document.querySelectorAll(".search-results li:not(.search-all) a");
  assert.equal(links.length, 1, "one match for 'fire'");
  assert.equal(links[0].textContent, "Firewall");
});

// ---- The "search for all" dropdown footer -> Special:Search (the explicit route from the live
// header dropdown to the full ranked results page; Wikipedia Vector / MDN idiom). Canary: these
// fail on pre-change app.js (no footer row emitted). ----

test("search dropdown: a 'search for all' footer is the LAST option, linking to Special:Search#q=", async () => {
  // appSrc "../app.min.js" -> rootPrefix "../" (a real /wiki/ page), so the footer href is
  // "../wiki/Special:Search#q=fire", NOT "..//wiki/..." -- canaries the double-slash bug: the
  // footer must build its href EXACTLY like every other row (root + "wiki/...", no leading slash).
  const w = load('<input id="search-input">',
    { appSrc: "../app.min.js",
      searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }] });
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const results = w.document.querySelector(".search-results");
  const last = results.lastElementChild;
  assert.ok(last.classList.contains("search-all"), "the footer is the LAST option");
  assert.equal(last.getAttribute("role"), "option", "footer is a combobox option (arrow-reachable)");
  assert.equal(last.getAttribute("aria-selected"), "false", "footer starts unselected");
  assert.ok(last.id, "footer carries an id for aria-activedescendant");
  const a = last.firstElementChild;
  assert.equal(a.getAttribute("href"), "../wiki/Special:Search#q=fire",
    "footer -> Special:Search #q= deep link, relative like every row (no leading-slash double //)");
  assert.equal(a.textContent, 'Search for pages containing "fire"', "footer labels the query");
  // The footer is EXTRA: the real title hit still renders, before the footer.
  const pageRows = results.querySelectorAll("li:not(.search-all)");
  assert.equal(pageRows.length, 1, "the title hit renders before the footer");
  assert.equal(pageRows[0].firstElementChild.textContent, "Firewall");
});

test("search dropdown footer: carries the RAW query (un-lowercased), URL-encoded, in #q= and the label", async () => {
  const w = load('<input id="search-input">',
    { appSrc: "../../vendor-bundle.js",
      searchIndex: [{ t: "Tor and Privacy", u: "wiki/Tor/" }] });
  const input = w.document.getElementById("search-input");
  input.value = "  API & Tor  ";   // trimmed; case + '&' + inner space preserved RAW (not lowercased)
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const a = w.document.querySelector(".search-results li.search-all a");
  assert.equal(a.getAttribute("href"), "wiki/Special:Search#q=API%20%26%20Tor",
    "raw query percent-encoded into #q=: space -> %20, '&' -> %26, case preserved");
  assert.equal(a.textContent, 'Search for pages containing "API & Tor"',
    "the label shows the trimmed RAW query verbatim");
});

test("search dropdown footer: dropped when its Special:Search target is not same-origin (navSafe)", async () => {
  // A cross-origin app.js src makes rootPrefix a protocol-relative prefix, so the footer's
  // Special:Search href resolves to //host... -> navSafe drops it, exactly as it drops any
  // tampered row target (defense in depth beneath CSP + Trusted Types).
  const w = load('<input id="search-input">',
    { appSrc: "//evil.example/app.js",
      searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const results = w.document.querySelector(".search-results");
  assert.equal(results.querySelectorAll("li.search-all").length, 0,
    "the footer is dropped when its target is not same-origin");
  // Stronger than a footer-count: NOTHING navigable survives -- the protocol-relative rootPrefix
  // makes every row's href (the title hit too) cross-origin, so navSafe drops them all. Guards
  // against a regression that let ANY protocol-relative anchor through, not just the footer.
  assert.equal(results.querySelectorAll("li a").length, 0,
    "no navigable row survives: every target resolves protocol-relative -> all navSafe-dropped");
});

test("search dropdown footer: a lone surrogate in the query does not abort the render", async () => {
  // encodeURIComponent throws URIError on an unpaired surrogate (half a pasted astral char). It is
  // called while BUILDING the footer, which renderResults does FIRST -- so an unguarded throw would
  // take down the whole dropdown (no title rows either). The title carries the surrogate so it still
  // matches the tainted query (titleRank is substring); the guard must drop just the footer and let
  // the title row render. Canary: pre-change app.js throws here and renders nothing.
  const w = load('<input id="search-input">',
    { appSrc: "../../vendor-bundle.js",
      searchIndex: [{ t: "Tor\uD800", u: "wiki/Tor/" }] });
  const input = w.document.getElementById("search-input");
  input.value = "tor\uD800";                 // 2+ chars incl. the lone high surrogate
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const results = w.document.querySelector(".search-results");
  assert.equal(results.querySelectorAll("li.search-all").length, 0,
    "the footer is suppressed (encodeURIComponent would throw) -- not a broken render");
  assert.equal(results.querySelectorAll("li:not(.search-all)").length, 1,
    "the render survives the throw: the matching title row still appears");
  assert.ok(!results.hidden, "the panel still opens on the surviving title row");
});

test("search dropdown footer: an async body row cannot steal the active footer's Enter target", async () => {
  // activeIndex is a numeric index into the listbox. A body full-text row inserts BEFORE the footer
  // (keeping it last), so the footer's index moves; appendResult must bump activeIndex to track it.
  // Scenario: arrow onto the footer (the only row), THEN the gated body shard arrives and inserts
  // ahead of it. Pure-hash body href makes a WRONG Enter observable (jsdom navigates a hash, no-ops
  // a cross-doc path); the footer's Special:Search path nav is the swallowed no-op. Canary: pre-change
  // app.js leaves activeIndex on index 0 (now the body row) and Enter yanks to '#firewall'.
  const name = pad3(bktOf.anonymity);
  const shard = {}; shard[name] = { anonymity: [[0, 0, [3]]] };   // body-only hit on page 0 for 'anonymity'
  const sh = {}; sh[name] = "abc12345";
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",                              // rootPrefix "" -> footer href is "wiki/..."
    searchIndex: [{ t: "Firewall", u: "#firewall" }],             // title lacks 'anonymity' -> title pass empty; pure-hash u
    manifest: { v: 1, buckets: FX.buckets, docs: 1, avgdl: 10, dl: [10], base: "search/ft/", sh },
    shards: shard,
  });
  let releaseShard;
  const gate = new Promise((r) => { releaseShard = r; });
  const realFetch = w.fetch;
  w.fetch = (u) => (/\/ft\/\d+\.json/.test(String(u)) ? gate.then(() => realFetch(u)) : realFetch(u));
  const input = w.document.getElementById("search-input");
  input.value = "anonymity";
  input.dispatchEvent(new w.Event("input"));
  await tick();                                                    // title pass empty -> only the footer is shown
  const results = w.document.querySelector(".search-results");
  assert.equal(results.children.length, 1, "pre-insert: the footer is the sole (active) option");
  keydown(w, input, "ArrowDown");                                  // activate the footer (index 0)
  assert.equal(input.getAttribute("aria-activedescendant"), "mw-sr-all", "the footer is the active option");
  w.location.hash = "#sentinel";
  releaseShard();
  await tick(); await tick();                                      // body row inserts before the footer
  assert.ok(results.children[0].querySelector("a").getAttribute("href") === "#firewall",
    "the async body row landed at index 0, pushing the footer to index 1");
  assert.equal(results.querySelector("li.search-all").getAttribute("aria-selected"), "true",
    "the footer is still the selected option after the insert");
  keydown(w, input, "Enter");
  assert.equal(w.location.hash, "#sentinel",
    "Enter follows the still-active footer (a no-op path nav), NOT the body row's '#firewall'");
});

// ---- Suggestion-row layout: a narrow thumbnail, the title with the typed prefix highlighted, and
// a one-line summary (Wikipedia-style). Thumb + summary come from the prebuilt index (e.img, e.d).
// Canary: pre-change app.js renders a bare title link -- no .search-thumb, .match, or .search-row-desc. ----

test("search dropdown row: an img entry renders an <img> thumb, a highlighted prefix, and a summary", async () => {
  // A real /wiki/Page context (appSrc "../app.min.js" -> rootPrefix "../"), NOT a rootPrefix-""
  // setup: the index path is page-root-relative, so the code must PREPEND the page-to-root prefix.
  // With rootPrefix "" a missing-prepend bug is invisible (src stays correct); here it would leave
  // "media/thumb/..." which resolves under /wiki/ (wrong), so this pins the prepend.
  const w = load('<input id="search-input">',
    { url: "https://x.test/wiki/Page", appSrc: "../app.min.js",
      searchIndex: [{ t: "Tor Browser", u: "wiki/Tor_Browser/",
                      d: "Hardened browser that routes traffic through Tor.",
                      img: "media/thumb/Tor-128.webp" }] });
  const input = w.document.getElementById("search-input");
  input.value = "tor";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const a = w.document.querySelector(".search-results li:not(.search-all)").firstElementChild;
  const img = a.querySelector(".search-thumb img");
  assert.ok(img, "an entry with an img field renders an <img> thumbnail");
  assert.equal(img.getAttribute("src"), "../media/thumb/Tor-128.webp",
    "the thumb src has the page-to-root prefix prepended (rootPrefix '../')");
  assert.equal(img.src, "https://x.test/media/thumb/Tor-128.webp",
    "the prefixed thumb resolves to /media/thumb/... (NOT /wiki/media/thumb/... -- the missing-prepend bug)");
  assert.equal(img.getAttribute("alt"), "", "the thumbnail is decorative (the title names the result)");
  assert.equal(img.getAttribute("loading"), "lazy", "thumbnails load lazily");
  assert.equal(img.getAttribute("width"), "64", "the box is reserved so rows do not shift as thumbs load");
  const match = a.querySelector(".search-row-title .match");
  assert.ok(match, "the typed prefix is wrapped for highlighting");
  assert.equal(match.textContent, "Tor", "the highlighted run is the typed prefix (original case preserved)");
  assert.equal(a.querySelector(".search-row-title").textContent, "Tor Browser", "the full title renders");
  assert.equal(a.querySelector(".search-row-desc").textContent,
    "Hardened browser that routes traffic through Tor.", "the one-line summary renders below the title");
});

test("search dropdown row: an img thumb at a ROOT-level page (rootPrefix '') resolves at the site root", async () => {
  // Complement to the "../" case above: a root-level page (appSrc "app.min.js" -> rootPrefix "").
  // The index path is page-root-relative, so the "" prefix is a no-op and the src stays
  // "media/thumb/...", which at the root resolves to /media/thumb/.... A regression dropping the
  // <img> to the fallback at the root is invisible to the "../" case alone, so BOTH prefixes are pinned.
  const w = load('<input id="search-input">',
    { url: "https://x.test/Page", appSrc: "app.min.js",
      searchIndex: [{ t: "Tor Browser", u: "wiki/Tor_Browser/",
                      d: "Hardened browser that routes traffic through Tor.",
                      img: "media/thumb/Tor-128.webp" }] });
  const input = w.document.getElementById("search-input");
  input.value = "tor";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const img = w.document.querySelector(".search-results li:not(.search-all) .search-thumb img");
  assert.ok(img, "an img entry still renders an <img> thumbnail at a root-level page");
  assert.equal(img.getAttribute("src"), "media/thumb/Tor-128.webp",
    "rootPrefix '' leaves the page-root-relative index path unchanged (no spurious prefix)");
  assert.equal(img.src, "https://x.test/media/thumb/Tor-128.webp",
    "the thumb resolves at the site root (/media/thumb/..., not a /wiki/ subtree)");
});

test("search dropdown row: no img field -> the grey document-glyph fallback, no <img>", async () => {
  const w = load('<input id="search-input">',
    { appSrc: "../../vendor-bundle.js",
      searchIndex: [{ t: "Connecting to Tor", u: "wiki/Connecting/", d: "Established at boot." }] });
  const input = w.document.getElementById("search-input");
  input.value = "tor";                      // infix of "Connecting to Tor"
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const a = w.document.querySelector(".search-results li:not(.search-all)").firstElementChild;
  assert.equal(a.querySelectorAll("img").length, 0, "no <img> is built when the entry has no thumb");
  const thumb = a.querySelector(".search-thumb");
  assert.ok(thumb.classList.contains("search-thumb--fallback"), "the thumb box is the fallback variant");
  assert.ok(thumb.querySelector("i.fa-file-lines"), "the fallback is the document glyph (CSS, no asset)");
  assert.equal(a.querySelector(".search-row-title .match").textContent, "Tor",
    "the matched run is highlighted at its infix offset, not only a prefix");
});

test("search dropdown row: a cross-origin img url is dropped to the glyph (navSafe), row still links", async () => {
  const w = load('<input id="search-input">',
    { appSrc: "../../vendor-bundle.js",    // rootPrefix "" -> the row's own href stays same-origin
      searchIndex: [{ t: "Tor", u: "wiki/Tor/", d: "Anonymity network, long enough to show.",
                      img: "//evil.example/x.png" }] });   // tampered cross-origin thumb url
  const input = w.document.getElementById("search-input");
  input.value = "tor";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const a = w.document.querySelector(".search-results li:not(.search-all)").firstElementChild;
  assert.equal(a.querySelectorAll("img").length, 0, "a cross-origin thumb url renders no <img>");
  assert.ok(a.querySelector(".search-thumb--fallback i.fa-file-lines"),
    "the thumb falls back to the document glyph, exactly as a tampered href is navSafe-dropped");
  assert.equal(a.getAttribute("href"), "wiki/Tor/",
    "only the thumb was dropped -- the row still links to its same-origin target");
});

test("search dropdown row: a backslash-authority img url is dropped too (navSafe, not just //)", async () => {
  // Browsers normalize a backslash to '/' in a URL, so "\\evil.example/x.png" and "/\evil..."
  // resolve cross-origin exactly like "//evil...". navSafe must reject all four leading-pair
  // forms; the old slice(0,2)==="//" check let the backslash forms through (false same-origin).
  // All FOUR leading-pair forms resolve to the same cross-origin authority once the browser
  // normalizes backslashes; navSafe (/^[/\\]{2}/) must reject each. Testing only `\\` would still
  // pass a guard regressed to slice(0,2) === "//" plus a lone `\\` special-case.
  for (const lead of ["//", "\\\\", "/\\", "\\/"]) {
    const w = load('<input id="search-input">',
      { appSrc: "../../vendor-bundle.js",
        searchIndex: [{ t: "Tor", u: "wiki/Tor/", d: "Anonymity network, long enough to show.",
                        img: lead + "evil.example/x.png" }] });
    const input = w.document.getElementById("search-input");
    input.value = "tor";
    input.dispatchEvent(new w.Event("input"));
    await tick();
    const a = w.document.querySelector(".search-results li:not(.search-all)").firstElementChild;
    assert.equal(a.querySelectorAll("img").length, 0,
      `a leading-pair '${lead}' authority thumb url renders no <img>`);
    assert.ok(a.querySelector(".search-thumb--fallback i.fa-file-lines"),
      `the '${lead}' cross-origin thumb falls back to the glyph, same as //`);
  }
});

test("search dropdown row: a title whose lower-case changes length is not mis-highlighted", async () => {
  // U+0130 (Turkish I-with-dot) lower-cases to TWO code units, so an offset found in the
  // lower-cased title would mis-slice the original-case title. The highlight is cosmetic, so
  // such a title renders plain (no .match span) rather than with a shifted/garbled boundary.
  const w = load('<input id="search-input">',
    { appSrc: "../../vendor-bundle.js",
      searchIndex: [{ t: "\u0130stanbul", u: "wiki/Istanbul/", d: "A city, long enough to show here." }] });
  const input = w.document.getElementById("search-input");
  input.value = "stanbul";                   // matches via the lower-cased ranking, but length differs
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const a = w.document.querySelector(".search-results li:not(.search-all)").firstElementChild;
  assert.equal(a.querySelector(".search-row-title .match"), null,
    "a length-changing-lowercase title is not highlighted (no mis-sliced .match)");
  assert.equal(a.querySelector(".search-row-title").textContent, "\u0130stanbul",
    "the full original-case title still renders intact");
});

// ---- Trailing controls: the clear-x (#search-clear, shown only while the field holds text) and
// the "Search" submit (#search-submit, whose #q= href tracks the typed query). These fixtures carry
// both controls so the clearBtn/submitLink-PRESENT branches run; the minimal '<input id=...>'
// fixtures above exercise the absent branches. Esc and the clear-x both empty the field. ----

function searchWithControls(opts) {
  return load(
    '<span class="site-search"><input id="search-input">' +
    '<button id="search-clear" hidden></button>' +
    '<a id="search-submit" href="/wiki/Special:Search"></a></span>', opts);
}

test("search controls: the clear-x is revealed only while the field holds text", async () => {
  const w = searchWithControls({ searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  const clear = w.document.getElementById("search-clear");
  assert.ok(clear.hasAttribute("hidden"), "clear-x hidden for an empty field at init (syncControls ran once)");
  input.value = "fire"; input.dispatchEvent(new w.Event("input"));
  assert.ok(!clear.hasAttribute("hidden"), "clear-x shown once the field has text");
  input.value = "  "; input.dispatchEvent(new w.Event("input"));
  assert.ok(clear.hasAttribute("hidden"), "clear-x hidden again when the field is whitespace-only (trimmed empty)");
});

test("search controls: the submit #q= tracks the typed query and falls back to the bare page", async () => {
  const w = searchWithControls({ appSrc: "../app.min.js", searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  const submit = w.document.getElementById("search-submit");
  assert.equal(submit.getAttribute("href"), "../wiki/Special:Search",
    "empty field -> the bare results page (relative, no #q=), never dead");
  input.value = "fire & ice"; input.dispatchEvent(new w.Event("input"));
  assert.equal(submit.getAttribute("href"), "../wiki/Special:Search#q=fire%20%26%20ice",
    "non-empty -> #q= with the RAW query percent-encoded, the SAME target as the dropdown footer row");
  input.value = ""; input.dispatchEvent(new w.Event("input"));
  assert.equal(submit.getAttribute("href"), "../wiki/Special:Search", "emptied -> back to the bare page");
});

test("search controls: a cross-origin root prefix makes the submit inert, never a cross-origin sink", async () => {
  // A protocol-relative app.js src makes rootPrefix cross-origin -> specialSearchHref returns null
  // AND the bare fallback is not same-origin, so the href attribute is REMOVED (a true non-link:
  // a click does nothing) rather than emitting a //evil.example link OR an href="" -- the latter
  // is NOT inert, it resolves to the current document and navigates there, stripping the fragment.
  // Mirrors the footer row dropping itself when not same-origin.
  const w = searchWithControls({ appSrc: "//evil.example/app.js", searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  const submit = w.document.getElementById("search-submit");
  input.value = "fire"; input.dispatchEvent(new w.Event("input"));
  assert.ok(!submit.hasAttribute("href"), "unsafe prefix -> href REMOVED (not emptied), so the anchor is a non-link");
  assert.equal(submit.getAttribute("href"), null, "no cross-origin #q=, no bare link, no inert-looking href=\"\"");
});

test("search controls: a mousedown on the clear-x / submit is prevented, so the focus-gated control survives the click", () => {
  // Both controls surface only on :focus-within. A default mousedown would blur #search-input, drop
  // :focus-within, and remove the control from layout before mouseup -- the click would never land.
  // app.js calls preventDefault on their mousedown to keep focus in the field.
  const w = searchWithControls({ appSrc: "../app.min.js", searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const clear = w.document.getElementById("search-clear");
  const submit = w.document.getElementById("search-submit");
  for (const el of [clear, submit]) {
    const ev = new w.MouseEvent("mousedown", { bubbles: true, cancelable: true });
    el.dispatchEvent(ev);
    assert.ok(ev.defaultPrevented, "mousedown default is prevented (focus stays in the field)");
  }
});

test("search controls: the clear-x empties the field, resets the controls, and closes the dropdown", async () => {
  const w = searchWithControls({ appSrc: "../app.min.js", searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  const clear = w.document.getElementById("search-clear");
  const submit = w.document.getElementById("search-submit");
  input.value = "fire"; input.dispatchEvent(new w.Event("input"));
  await tick();
  const results = w.document.querySelector(".search-results");
  assert.ok(!results.hidden, "dropdown open after a query");
  clear.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.equal(input.value, "", "clear-x empties the field");
  assert.ok(clear.hasAttribute("hidden"), "clear-x hides itself (no text)");
  assert.equal(submit.getAttribute("href"), "../wiki/Special:Search", "submit falls back to the bare page");
  assert.ok(results.hidden, "clear-x closes the dropdown (clearField -> closeResults)");
  assert.equal(w.document.activeElement, input, "focus stays in the field for a fresh query");
});

test("search Enter on an EMPTY field activates the submit -> the bare Special:Search page", async () => {
  // Wikipedia/Vector idiom: Enter on an empty search box goes to the full Special:Search page.
  // app.js activates the (already href-synced) submit; we observe the click rather than the real
  // cross-document nav (jsdom cannot). Canary: pre-change empty-Enter returns early -> no click.
  const w = searchWithControls({ appSrc: "../app.min.js", searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  const submit = w.document.getElementById("search-submit");
  let clicked = null;
  submit.addEventListener("click", (e) => { e.preventDefault(); clicked = submit.getAttribute("href"); });
  input.value = "";
  input.focus();
  keydown(w, input, "Enter");
  await tick();
  assert.equal(clicked, "../wiki/Special:Search",
    "empty-field Enter activates the Search submit -> the bare Special:Search results page");
});

test("search Enter on an empty field with no submit control is inert (no throw)", async () => {
  // The minimal fixture has no #search-submit, so empty-Enter finds nothing to activate: it must
  // simply no-op (never throw). Covers the submitLink-absent branch of the empty-Enter guard.
  const w = load('<input id="search-input">', { appSrc: "../app.min.js", searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  input.value = "";
  input.focus();
  w.location.hash = "#sentinel";
  keydown(w, input, "Enter");
  await tick();
  assert.equal(w.location.hash, "#sentinel", "empty-Enter without a submit control does nothing (no nav, no throw)");
});

// ---- Special:Search results PAGE (setupResultsPage) -- a standalone box + inline list that
// reuses the same index + ranking as the header dropdown. The page needs BOTH a #search-input
// (so initSearch runs instead of early-returning) and a [data-search-page] container. ----

test("Special:Search page: renders ranked results from the #q= URL query", async () => {
  const w = load(
    '<input id="search-input"><div data-search-page><noscript>x</noscript></div>',
    { hash: "#q=fire",
      searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const list = w.document.getElementById("search-page-results");
  const links = list.querySelectorAll("li a");
  assert.equal(links.length, 1, "one title match for 'fire'");
  assert.equal(links[0].textContent, "Firewall");
  assert.equal(list.firstElementChild.getAttribute("role"), null,
    "page results are plain <li>, not combobox role=option");
  assert.equal(w.document.getElementById("search-page-input").value, "fire",
    "the field is prefilled from #q=");
  assert.equal(w.document.querySelector(".search-page-status").textContent, "1 result",
    "the status announces the count (singular)");
});

// Canary: the Special:Search PAGE shares the dropdown's ONE rich row builder (thumbnail + bold
// title + one-line intro), NOT a bare title link. Pre-change app.js rendered a.textContent only --
// no .search-thumb / .match / .search-row-desc -- so this fails on it. The combobox ARIA stays
// dropdown-only: a page row is a plain <li> (no role=option), a navigable list not a listbox.
test("Special:Search page row: the SAME rich row as the dropdown (thumb + highlighted title + intro), no role=option", async () => {
  const w = load(
    '<input id="search-input"><div data-search-page></div>',
    { url: "https://x.test/wiki/Special:Search", appSrc: "../app.min.js", hash: "#q=tor",
      searchIndex: [{ t: "Tor Browser", u: "wiki/Tor_Browser/",
                      d: "Hardened browser that routes traffic through Tor.",
                      img: "media/thumb/Tor-128.webp" }] });
  await tick();
  const li = w.document.querySelector("#search-page-results li");
  assert.equal(li.getAttribute("role"), null, "a page row is a plain <li>, not a combobox role=option");
  const a = li.firstElementChild;
  const img = a.querySelector(".search-thumb img");
  assert.ok(img, "the page row renders the same <img> thumbnail as the dropdown");
  assert.equal(img.getAttribute("src"), "../media/thumb/Tor-128.webp",
    "the thumb src has the page-to-root prefix prepended (rootPrefix '../'), like the dropdown");
  assert.equal(a.querySelector(".search-row-title .match").textContent, "Tor",
    "the typed prefix is highlighted in the title (original case preserved)");
  assert.equal(a.querySelector(".search-row-title").textContent, "Tor Browser", "the full bold title renders");
  assert.equal(a.querySelector(".search-row-desc").textContent,
    "Hardened browser that routes traffic through Tor.", "the non-bold one-line intro renders below the title");
});

test("Special:Search page: typing re-renders; a <2-char query clears the list + status", async () => {
  const w = load(
    '<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Firestarter", u: "wiki/Firestarter/" }] });
  const input = w.document.getElementById("search-page-input");
  const list = w.document.getElementById("search-page-results");
  const status = w.document.querySelector(".search-page-status");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(list.querySelectorAll("li a").length, 2, "two matches for 'fire'");
  assert.equal(status.textContent, "2 results", "plural count");
  input.value = "f";                 // below the 2-char floor
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(list.children.length, 0, "a <2-char query clears the list");
  assert.equal(status.textContent, "", "and clears the status");
});

test("Special:Search page: a query with no match shows 'No results found.'", async () => {
  const w = load(
    '<input id="search-input"><div data-search-page></div>',
    { hash: "#q=zzzz", searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  assert.equal(w.document.getElementById("search-page-results").children.length, 0);
  assert.equal(w.document.querySelector(".search-page-status").textContent, "No results found.");
});

test("Special:Search page: re-entrant init builds the box once (no duplicate rows)", async () => {
  const w = load(
    '<input id="search-input"><div data-search-page></div>',
    { hash: "#q=tor",
      searchIndex: [{ t: "Tor", u: "wiki/Tor/" }, { t: "Firewall", u: "wiki/Firewall/" }] });
  await tick();
  // The harness fires DOMContentLoaded twice; setupResultsPage must build the box ONCE: exactly one
  // input + one list, so a query cannot see duplicate rows.
  assert.equal(w.document.querySelectorAll("#search-page-input").length, 1, "one search box (idempotent init)");
  assert.equal(w.document.querySelectorAll("#search-page-results").length, 1, "one results list");
  const links = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(links.length, 1, "one match for 'tor'");
  assert.equal(links[0].textContent, "Tor");
});

test("Special:Search page: with no #q=, the field is empty and nothing renders until typed", async () => {
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  assert.equal(w.document.getElementById("search-page-input").value, "", "no prefill without a query");
  assert.equal(w.document.getElementById("search-page-results").children.length, 0, "nothing rendered yet");
});

test("Special:Search page: a '+' in #q= stays literal; a malformed escape falls back to the raw token", async () => {
  // #q= is NOT form-urlencoded, so '+' is a literal plus -- e.g. [[Special:Search#q=C++]] searches
  // "c++", not "c  ". (There is no ?q= path: the query lives only in the fragment.)
  const wf = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=a+b", searchIndex: [] });
  await tick();
  assert.equal(wf.document.getElementById("search-page-input").value, "a+b",
    "a '+' in the #q= fragment stays a literal '+'");
  const wm = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=%E0%A4", searchIndex: [] });
  await tick();
  assert.equal(wm.document.getElementById("search-page-input").value, "%E0%A4",
    "a malformed percent-escape in the fragment falls back to the raw token (no throw)");
});

test("Special:Search page: '#q=C++' searches the literal 'c++' and matches a C++ page", async () => {
  const w = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=C++",
      searchIndex: [{ t: "C++", u: "wiki/C++/" }, { t: "Firewall", u: "wiki/Firewall/" }] });
  await tick();
  const links = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(links.length, 1, "the literal 'c++' title-matches the C++ page (not stripped to 'c')");
  assert.equal(links[0].textContent, "C++");
});

test("Special:Search page: a raw '&' in the #q= fragment stays part of the term (Chromium EscapePath)", async () => {
  // Chromium substitutes {searchTerms} into an OpenSearch fragment with EscapePath, which leaves '&'
  // RAW: searching "R&D" navigates to #q=R&D. The fragment value runs to END-OF-STRING, so the '&'
  // is part of the term -- not a separator that would truncate it to "R" (which is also <2 chars).
  const w = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=R&D",
      searchIndex: [{ t: "R&D", u: "wiki/R&D/" }, { t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  assert.equal(w.document.getElementById("search-page-input").value, "R&D",
    "the whole 'R&D' term survives a raw '&' (not truncated to 'R')");
  const links = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(links.length, 1, "the full term title-matches the R&D page");
  assert.equal(links[0].textContent, "R&D");
});

test("Special:Search page: an address-bar re-search (hashchange) re-runs without a reload", async () => {
  // Changing #q= on the same page is a fragment-only navigation (no document reload), so without a
  // hashchange listener the box keeps the first query's results. An OpenSearch keyword re-search from
  // the address bar -- or an in-page dropdown pick -- must re-sync the field and re-render.
  const w = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=Tor",
      searchIndex: [{ t: "Tor", u: "wiki/Tor/" }, { t: "Firewall", u: "wiki/Firewall/" }] });
  await tick();
  let links = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(links.length, 1, "initial #q=Tor renders Tor");
  assert.equal(links[0].textContent, "Tor");
  w.location.hash = "#q=Firewall";
  w.dispatchEvent(new w.Event("hashchange"));
  await tick();
  assert.equal(w.document.getElementById("search-page-input").value, "Firewall",
    "the field re-syncs to the new fragment");
  links = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(links.length, 1, "the results re-render for the new query");
  assert.equal(links[0].textContent, "Firewall");
});

test("Special:Search page: an unrelated fragment nav (skip-link) does NOT clear the search", async () => {
  // The hashchange handler guards on the fragment carrying q=. Activating the page's skip-link
  // (#main-content) or a TOC jump changes the fragment but must leave the query + results intact
  // -- without the guard, urlQuery() returns "" and the box would wipe itself on every anchor click.
  const w = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=Tor",
      searchIndex: [{ t: "Tor", u: "wiki/Tor/" }, { t: "Firewall", u: "wiki/Firewall/" }] });
  await tick();
  assert.equal(w.document.querySelectorAll("#search-page-results li a").length, 1, "Tor renders first");
  w.location.hash = "#main-content";       // a skip-link / TOC navigation -- no q=
  w.dispatchEvent(new w.Event("hashchange"));
  await tick();
  assert.equal(w.document.getElementById("search-page-input").value, "Tor",
    "the query survives an unrelated fragment navigation");
  const links = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(links.length, 1, "the results are not wiped");
  assert.equal(links[0].textContent, "Tor");
});

test("Special:Search page: a typed query survives an anchor nav + Back (no force-clear on empty)", async () => {
  // The page input is NEVER written to the URL, so an empty/non-q fragment carries no query intent.
  // Typing 'cat', jumping to #main-content (skip-link), then Back to the bare URL must NOT wipe the
  // typed query -- force-syncing from an empty fragment would be input data loss. (The handler reacts
  // ONLY to a q= fragment; an empty fragment is deliberately a no-op, accepting stale results on Back
  // as the lesser evil vs destroying in-progress input.)
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Cat", u: "wiki/Cat/" }, { t: "Dog", u: "wiki/Dog/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  input.value = "cat";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const catLinks = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(catLinks.length, 1, "'cat' renders");
  assert.equal(catLinks[0].textContent, "Cat", "the single result is Cat (not Dog)");
  w.location.hash = "#main-content";       // a skip-link / TOC anchor nav -- no q=
  w.dispatchEvent(new w.Event("hashchange"));
  await tick();
  w.location.hash = "";                    // Back to the bare URL -- empty fragment, no q=
  w.dispatchEvent(new w.Event("hashchange"));
  await tick();
  assert.equal(input.value, "cat", "the typed query survives the anchor nav + Back (not wiped)");
  const afterLinks = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(afterLinks.length, 1, "the results are preserved");
  assert.equal(afterLinks[0].textContent, "Cat",
    "the SAME result (Cat) is preserved -- a changed single result (Dog) must fail");
});

// ---- Special:Search page trailing controls: a blue Search submit + an inside-right clear-x (the
// Codex cdx-search-input idiom), matching the header. The submit pins the query into #q=; the
// clear-x shows only while the field holds text. ----

test("Special:Search page: builds the blue submit + a clear-x inside a role=search box", async () => {
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const box = w.document.querySelector(".search-page-box");
  assert.equal(box.getAttribute("role"), "search", "the box is the role=search landmark (no <form> under CSP)");
  assert.equal(box.getAttribute("aria-label"), "Search the wiki",
    "the landmark carries a distinct accessible name (the header's role=search is unlabeled -> landmark-unique)");
  const submit = box.querySelector(".search-page-submit");
  assert.ok(submit && submit.textContent === "Search", "a Search submit button is present");
  const clear = w.document.querySelector(".search-page-clear");
  assert.ok(clear, "a clear-x button is present");
  assert.ok(clear.querySelector("i.fa-xmark"), "the clear-x carries the same X glyph as the header");
  assert.ok(clear.hidden, "the clear-x is hidden for an empty field at init");
  assert.equal(w.document.querySelector(".search-page-field input"), w.document.getElementById("search-page-input"),
    "the input sits inside the field wrapper (so the absolute clear-x overlays its right end)");
});

test("Special:Search page: the clear-x is revealed only while the field holds text", async () => {
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  const clear = w.document.querySelector(".search-page-clear");
  input.value = "tor"; input.dispatchEvent(new w.Event("input"));
  assert.ok(!clear.hidden, "clear-x shown once the field has text");
  input.value = "  "; input.dispatchEvent(new w.Event("input"));
  assert.ok(clear.hidden, "clear-x hidden again when the field is whitespace-only (trimmed empty)");
});

test("Special:Search page: the clear-x empties the field, re-renders empty, and keeps focus", async () => {
  const w = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=tor", searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  const clear = w.document.querySelector(".search-page-clear");
  const list = w.document.getElementById("search-page-results");
  assert.equal(list.querySelectorAll("li a").length, 1, "prefilled #q=tor renders a result");
  clear.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  await tick();
  assert.equal(input.value, "", "clear-x empties the field");
  assert.ok(clear.hidden, "clear-x hides itself (no text)");
  assert.equal(list.children.length, 0, "the results clear to the empty state");
  assert.equal(w.document.activeElement, input, "focus returns to the field for a fresh query");
});

test("Special:Search page: the blue submit pins the query into #q= and renders", async () => {
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  const submit = w.document.querySelector(".search-page-submit");
  input.value = "fire";                      // typed but not yet reflected in the URL
  input.dispatchEvent(new w.Event("input"));
  await tick();
  submit.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  await tick();
  assert.equal(w.location.hash, "#q=fire", "submit pins the typed query into a shareable #q= fragment");
  const links = w.document.querySelectorAll("#search-page-results li a");
  assert.equal(links.length, 1, "the matching result is rendered");
  assert.equal(links[0].textContent, "Firewall");
  assert.equal(w.document.activeElement, input, "focus stays in the field after submit");
});

test("Special:Search page: submit on an empty field with no fragment stays empty (no spurious #q=)", async () => {
  // No prior fragment (location.hash === ""): an empty submit must neither pin a q= nor create a
  // spurious fragment -- it leaves the bare URL and the empty state as-is.
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  const submit = w.document.querySelector(".search-page-submit");
  assert.equal(w.location.hash, "", "no fragment at the start");
  input.value = "";
  submit.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  await tick();
  assert.equal(w.location.hash, "", "an empty submit with no fragment adds none (no spurious #q=)");
  assert.equal(w.document.getElementById("search-page-results").children.length, 0, "no results for an empty submit");
});

test("Special:Search page: a lone-surrogate submit DROPS the fragment (no stale/lying #q=)", async () => {
  // encodeURIComponent throws URIError on a lone surrogate (half a pasted emoji). submitPage must
  // swallow it AND drop the fragment -- NOT leave the prior #q= in place, which would make the URL
  // claim a query that is not the one being searched. Canary: the prior code left #q=old behind.
  const w = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=old", searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  const submit = w.document.querySelector(".search-page-submit");
  input.value = "\uD800ab";                   // a lone high surrogate -> encodeURIComponent throws
  submit.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  await tick();
  assert.equal(w.location.hash, "", "the unencodable query drops the fragment (the URL never lies about the query)");
});

test("Special:Search page: submit updates the URL IN PLACE (replaceState -- no Back-history entry)", async () => {
  // Written with replaceState, not location.hash, so a submit never pushes a Back entry (which would
  // let Back land on a stale URL whose field/results disagree with it). Canary: the location.hash
  // version never called replaceState, so the spy stays null.
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Alpha", u: "wiki/Alpha/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  const submit = w.document.querySelector(".search-page-submit");
  let repl = null;
  const orig = w.history.replaceState.bind(w.history);
  w.history.replaceState = (s, t, u) => { repl = u; return orig(s, t, u); };
  input.value = "alpha";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  submit.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  await tick();
  assert.equal(repl, "#q=alpha", "submit commits the query via replaceState (in place), not a new history entry");
  assert.equal(w.location.hash, "#q=alpha", "and the URL reflects it");
});

test("Special:Search page: submitting an emptied field DROPS a stale #q= (no stale-restore on reload)", async () => {
  // Prefilled #q=tor, clear the field, then Submit: the stale q= fragment must be dropped so a
  // reload does not restore the abandoned query. Canary: the old submitPage only SET the hash for a
  // non-empty query, leaving #q=tor behind.
  const w = load('<input id="search-input"><div data-search-page></div>',
    { hash: "#q=tor", searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  const clear = w.document.querySelector(".search-page-clear");
  const submit = w.document.querySelector(".search-page-submit");
  assert.equal(input.value, "tor", "prefilled from #q=tor");
  clear.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));   // empties the field (not the URL)
  submit.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));  // committing empty drops the fragment
  await tick();
  assert.equal(w.location.hash, "", "an empty submit clears the stale q= fragment");
  assert.equal(w.document.getElementById("search-page-results").children.length, 0, "and the results stay empty");
});

test("Special:Search page: Enter in the field commits the query to #q= (like the Search button)", async () => {
  // Canary: pre-change the page input had NO keydown handler, so Enter left the URL untouched.
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  keydown(w, input, "Enter");
  await tick();
  assert.equal(w.location.hash, "#q=fire", "Enter commits the typed query to #q=, same as the button");
});

test("Special:Search page: a non-Enter key and an IME-composing Enter do NOT commit", async () => {
  const w = load('<input id="search-input"><div data-search-page></div>',
    { searchIndex: [{ t: "Tor", u: "wiki/Tor/" }] });
  await tick();
  const input = w.document.getElementById("search-page-input");
  input.value = "tor";
  w.location.hash = "#sentinel";
  keydown(w, input, "a");                               // a non-Enter key
  keydown(w, input, "Enter", { isComposing: true });   // IME composition (isComposing)
  keydown(w, input, "Enter", { keyCode: 229 });        // IME composition (Safari keyCode fallback)
  await tick();
  assert.equal(w.location.hash, "#sentinel",
    "no commit from a non-Enter key or an IME-composing Enter (isComposing / keyCode 229)");
});

test("search: unchecking the magnifier toggle hides AND clears the results dropdown", async () => {
  const w = load(
    '<span class="site-search"><input type="checkbox" id="search-toggle"><input id="search-input"></span>',
    { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const toggle = w.document.getElementById("search-toggle");
  const input = w.document.getElementById("search-input");
  const results = w.document.querySelector(".search-results");
  // open the box and run a query so the dropdown is visible + populated
  toggle.checked = true;
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.ok(!results.hidden, "results dropdown is open after a query");
  assert.ok(results.querySelector("li a"), "results are populated");
  // a USER unchecking the magnifier (collapsing the box) fires 'change' -> must FULLY close:
  // hide + clear, else the dropdown (now showing full-text body rows) lingers over the page
  toggle.checked = false;
  toggle.dispatchEvent(new w.Event("change"));
  assert.ok(results.hidden, "results dropdown is hidden after unchecking the toggle");
  assert.equal(results.querySelector("li a"), null, "results are cleared on close");
});

function searchBox() {
  const w = load(
    '<span class="site-search"><input type="checkbox" id="search-toggle">' +
    '<label for="search-toggle" class="search-icon"></label><input id="search-input"></span>',
    { searchIndex: [] });
  return { w: w, toggle: w.document.getElementById("search-toggle"), input: w.document.getElementById("search-input"),
           label: w.document.querySelector('label[for="search-toggle"]') };
}

test("search: opening the magnifier focuses the field immediately (keyboard pops on touch)", () => {
  const { w, toggle, input } = searchBox();
  // CAPTURE frame callbacks rather than running them inline: the whole point of the fix is that the
  // focus + transition drop happen SYNCHRONOUSLY in the tap gesture (deferring either into a frame
  // breaks the iOS keyboard). A synchronous rAF mock would hide exactly that regression.
  const rafs = [];
  w.requestAnimationFrame = (cb) => { rafs.push(cb); return rafs.length; };
  const timers = [];
  w.setTimeout = (cb) => { timers.push(cb); return 0; };    // capture the deferred re-focus too
  // The lens label dispatches a click to the toggle with .checked ALREADY flipped.
  toggle.checked = true;
  toggle.dispatchEvent(new w.Event("click"));
  // BEFORE draining any frame callback: focus must have landed AND the width transition must have
  // been dropped, both synchronously. A handler that deferred the focus (or the transition drop)
  // into the rAF would fail here, since rafs are still pending.
  assert.equal(w.document.activeElement, input,
    "the field is focused synchronously on open, inside the gesture (not deferred to a frame)");
  assert.equal(input.style.transition, "none",
    "the width transition is dropped synchronously so the field is focusable at once");
  assert.ok(rafs.length > 0, "a frame callback was scheduled to restore the transition");
  // Now drain the frame callback -> the transition is restored so the box still animates on close.
  rafs.forEach((cb) => cb(0));
  assert.equal(input.style.transition, "",
    "the width transition is restored after focus so the box still animates on close");
  // The deferred re-focus re-asserts the caret past WebKit's label->checkbox focus steal, so the
  // user types with no second click.
  input.blur();
  timers.forEach((cb) => cb());
  assert.equal(w.document.activeElement, input,
    "the deferred re-focus lands the caret in the field (beats the label-focus steal)");
});

test("search: the deferred re-focus is skipped if the box was closed before it fires", () => {
  const { w, toggle, input } = searchBox();
  w.requestAnimationFrame = (cb) => { cb(0); return 0; };
  const timers = [];
  w.setTimeout = (cb) => { timers.push(cb); return 0; };
  toggle.checked = true;
  toggle.dispatchEvent(new w.Event("click"));
  // user collapses the box again before the 0ms re-focus timer runs
  toggle.checked = false;
  input.blur();
  timers.forEach((cb) => cb());
  assert.notEqual(w.document.activeElement, input,
    "no re-focus once the box is closed (the guard short-circuits)");
});

test("search: a mouse pointerdown on the lens is prevented (stops the desktop focus-steal); touch is left alone", () => {
  const { w, label } = searchBox();
  function fire(pointerType) {
    const e = new w.Event("pointerdown", { bubbles: true, cancelable: true });
    Object.defineProperty(e, "pointerType", { value: pointerType });
    label.dispatchEvent(e);
    return e.defaultPrevented;
  }
  assert.ok(fire("mouse"),
    "a mouse pointerdown is prevented so the label does not move focus to the hidden checkbox");
  assert.ok(!fire("touch"),
    "a touch pointerdown is NOT prevented, else the tap would never toggle the box open on mobile");
});

test("search: a closing click (toggle now unchecked) does NOT focus the field", () => {
  const { w, toggle, input } = searchBox();
  // Tapping the lens again collapses the box: .checked is false by the time the click lands, so
  // focus must be left alone (re-focusing a closing field would re-pop the keyboard).
  toggle.checked = false;
  toggle.dispatchEvent(new w.Event("click"));
  assert.notEqual(w.document.activeElement, input,
    "collapsing the search box must not re-focus the field");
});

test("search hides namespaced (n:1) pages unless the query is namespace-qualified", async () => {
  async function run(query) {
    const w = load('<input id="search-input">',
      { searchIndex: [{ t: "Box", u: "wiki/Box/" },
                      { t: "Template:Box", u: "wiki/Template:Box/", n: 1 }] });
    const input = w.document.getElementById("search-input");
    input.value = query;
    input.dispatchEvent(new w.Event("input"));
    await tick();
    return Array.from(w.document.querySelectorAll(".search-results li:not(.search-all) a")).map((a) => a.textContent);
  }
  // plain query: only the main-namespace page, Template: hidden
  assert.deepEqual(await run("box"), ["Box"], "plain query must not surface the Template: page");
  // namespace-qualified query: the Template: page is surfaced
  assert.ok((await run("template:box")).includes("Template:Box"),
    "a namespace-qualified query must surface the Template: page");
});

test("search namespace filter matches the entry's namespace, not just any colon", async () => {
  async function run(query) {
    const w = load('<input id="search-input">',
      { searchIndex: [{ t: "Template:Foo:Bar", u: "wiki/Template:Foo:Bar/", n: 1 }] });
    const input = w.document.getElementById("search-input");
    input.value = query;
    input.dispatchEvent(new w.Event("input"));
    await tick();
    return Array.from(w.document.querySelectorAll(".search-results li:not(.search-all) a")).map((a) => a.textContent);
  }
  // a colon that is NOT the page's namespace must not surface it (query ns "foo" != "template")
  assert.deepEqual(await run("foo:bar"), [],
    "a non-namespace colon query must not surface a namespaced page");
  // the page's own namespace does surface it
  assert.ok((await run("template:foo")).includes("Template:Foo:Bar"),
    "the page's own namespace query surfaces it");
});

test("search result href uses the root prefix from app.min.js (deployed), not doubling /wiki/", async () => {
  // Deployed pages load app.min.js (minified). rootPrefix must match it, else a /wiki/ page
  // gets root="" and the search link "wiki/<t>" resolves against /wiki/ -> /wiki/wiki/<t>.
  const w = load('<input id="search-input">',
    { appSrc: "../app.min.js", url: "https://x.test/wiki/Bitcoin",
      searchIndex: [{ t: "Firewall", u: "wiki/Firewall" }] });
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const a = w.document.querySelector(".search-results li:not(.search-all) a");
  assert.ok(a, "a result link is rendered");
  // depth-1 page -> root "../"; href must be "../wiki/Firewall", NOT "wiki/Firewall" (which
  // the browser would resolve to /wiki/wiki/Firewall).
  assert.equal(a.getAttribute("href"), "../wiki/Firewall",
    "search href must carry the ../ root prefix (app.min.js matched)");
});

test("offline icon sheet: loaded on file:// from the site root, never requested online", () => {
  const sheets = (w) => [...w.document.querySelectorAll('link[rel="stylesheet"]')]
    .map((l) => l.getAttribute("href"));
  for (const [appSrc, page, href] of [
    ["app.min.js?h=187f5d81", "file:///srv/site/index.html", "style-offline.min.css"],
    ["../app.min.js?h=187f5d81", "file:///srv/site/wiki/About.html", "../style-offline.min.css"],
  ]) {
    assert.deepEqual(sheets(load("", { appSrc, url: page })), [href], page);
  }
  assert.deepEqual(sheets(load("", { appSrc: "../app.min.js", url: "https://x.test/wiki/About" })), [],
    "an online page must not request the embedded-icon sheet");
});

test("links made by the script name the page's file on file://, its served name online", () => {
  const body = '<a class="download-button-v2 dlbtn-modal" href="https://dl.test/f.iso">Get</a>'
    + '<input id="search-input"><a id="search-submit" href="/wiki/Special:Search"></a>';
  for (const [appSrc, url, prefix, ext] of [
    ["app.min.js", "file:///srv/site/index.html", "", ".html"],
    ["../app.min.js", "file:///srv/site/wiki/KVM.html", "../", ".html"],
    ["../../app.min.js", "https://x.test/wiki/Dev/KVM", "../../", ""],
  ]) {
    const w = load(body, { appSrc, url });
    w.document.querySelector("a.dlbtn-modal")
      .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
    const donate = [...w.document.querySelectorAll(
      "#download-button-modal .eoy-donate-button, #download-button-modal .dl-methods")];
    assert.deepEqual(donate.map((a) => a.getAttribute("href")),
      [`${prefix}wiki/Donate${ext}`, `${prefix}wiki/Donate${ext}`], url);
    const input = w.document.getElementById("search-input");
    const submit = w.document.getElementById("search-submit");
    assert.equal(submit.getAttribute("href"), `${prefix}wiki/Special:Search${ext}`, url);
    input.value = "tor";
    input.dispatchEvent(new w.Event("input"));
    assert.equal(submit.getAttribute("href"), `${prefix}wiki/Special:Search${ext}#q=tor`, url);
  }
});

test("download modal: donation links get no href when the root prefix leads off-origin", () => {
  for (const appSrc of ["//evil.test/app.min.js", "https://evil.test/app.min.js", "/\\evil.test/app.min.js"]) {
    const w = load('<a class="download-button-v2 dlbtn-modal" href="https://dl.test/f.iso">Get</a>', { appSrc });
    w.document.querySelector("a.dlbtn-modal")
      .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
    const links = [...w.document.querySelectorAll(
      "#download-button-modal .eoy-donate-button, #download-button-modal .dl-methods")];
    assert.deepEqual(links.map((l) => l.hasAttribute("href")), [false, false], appSrc);
  }
});

const DISK_CARRIERS = '<link rel="mw-search-index" href="../search-index.min.json?h=1">'
  + '<link rel="mw-page-previews" href="../page-previews.min.json?h=2">';
// A page opened from disk: fetch is refused there, so the payloads come from the offline-data.js
// script. jsdom does not run it, so `answer` plays the browser once the script element appears.
function loadFromDisk(body, answer, { trustedTypes, ...opts } = {}) {
  const fetched = [];
  const w = load(body, { appSrc: "../app.min.js", url: "file:///srv/site/wiki/About.html",
    headExtra: DISK_CARRIERS, preEval: (win) => {
      win.fetch = (url) => { fetched.push(url); return Promise.reject(new Error("refused on file://")); };
      if (trustedTypes) win.trustedTypes = trustedTypes;
    }, ...opts });
  const scripts = () => [...w.document.querySelectorAll("script")]
    .filter((s) => /offline-data/.test(s.src));
  assert.equal(scripts().length, 0, "nothing is loaded before the first use");
  return { w, scripts, run: async () => { await tick(); answer(w, scripts()[0]); await tick(); await tick();
    assert.deepEqual(fetched, [], "fetch must not be used on file://"); } };
}
const DISK_DATA = {
  "search-index.min.json": JSON.stringify([{ t: "Homepage", u: "" }, { t: "Tor Home", u: "wiki/Tor" }]),
  "page-previews.min.json": JSON.stringify({ "": { t: "Homepage", d: "Start here" }, "wiki/Tor": { t: "Tor", d: "Onion routing" } }),
};

test("search from disk: one script supplies the index, results name files", async () => {
  for (const trusted of [false, true]) {
    let scriptURLs = 0;
    const d = loadFromDisk('<input id="search-input">',
      (w) => w.mwOfflineData(DISK_DATA),
      { trustedTypes: trusted && { createPolicy: (n, p) => ({
        createScriptURL: (u) => { scriptURLs += 1; return p.createScriptURL(u); } }) } });
    const input = d.w.document.getElementById("search-input");
    input.value = "home";
    input.dispatchEvent(new d.w.Event("focus"));
    input.dispatchEvent(new d.w.Event("input"));
    await d.run();
    assert.deepEqual(d.scripts().map((s) => s.getAttribute("src")), ["../offline-data.js"]);
    assert.equal(scriptURLs, trusted ? 1 : 0, "the script URL goes through the policy when there is one");
    assert.deepEqual([...d.w.document.querySelectorAll(".search-results li:not(.search-all) a")]
      .map((a) => a.getAttribute("href")), ["../index.html", "../wiki/Tor.html"]);
  }
});

test("search from disk: missing or damaged data means no results, not an error", async () => {
  const cases = [
    [(w, s) => s.dispatchEvent(new w.Event("error")), {}, 1],
    [(w) => w.mwOfflineData({ "search-index.min.json": "{bad" }), {}, 1],
    [() => {}, { appSrc: "//evil.example/app.min.js" }, 0],   // tampered root prefix: no script at all
  ];
  for (const [answer, opts, scripts] of cases) {
    const d = loadFromDisk('<input id="search-input">', answer, opts);
    const input = d.w.document.getElementById("search-input");
    input.value = "home";
    input.dispatchEvent(new d.w.Event("input"));
    await d.run();
    assert.equal(d.scripts().length, scripts);
    assert.equal(d.w.document.querySelectorAll(".search-results li:not(.search-all)").length, 0);
  }
});

test("search from disk: a script that supplies nothing still ends the search", async () => {
  const d = loadFromDisk('<input id="search-input"><div data-search-page></div>',
    (w, s) => s.dispatchEvent(new w.Event("load")));
  const input = d.w.document.getElementById("search-page-input");
  input.value = "home";
  input.dispatchEvent(new d.w.Event("input"));
  await d.run();
  assert.equal(d.w.document.querySelector(".search-page-status").textContent, "No results found.");
});

test("link previews from disk: a link that names the file finds its preview", async () => {
  const home = { appSrc: "app.min.js", url: "file:///srv/site/index.html",
    headExtra: DISK_CARRIERS.replaceAll("../", "") };
  for (const [href, title, opts] of [["Tor.html", "Tor"], ["../index.html", "Homepage"],
    ["wiki/Tor.html", "Tor", home]]) {
    const d = loadFromDisk(`<div class="wiki-content"><a id="t" href="${href}">x</a></div>`,
      (w) => w.mwOfflineData(DISK_DATA), opts);
    d.w.document.getElementById("t").dispatchEvent(new d.w.MouseEvent("mouseover", { bubbles: true }));
    await d.run();
    await pollCard(d.w);
    assert.equal(d.w.document.querySelector(".hovercard-title").textContent, title);
  }
});

test("search root prefix survives the post-build ?h= cache-buster (real deployed page)", async () => {
  // The fingerprint pass (assets.py) appends ?h=<hash> to every asset src, so the deployed
  // src is "../app.min.js?h=<hex>", NOT a bare "../app.min.js". A $-anchored rootPrefix regex
  // fails to match that -> root="" -> /wiki/wiki/<target>. Mirror a real deployed head: the
  // app.min.js src carries the query, alongside the instant.page module script -- the dangerous
  // look-alike that must NOT be mistaken for app.js. (The search/preview indexes are now inert
  // <link> carriers, not <script>, so rootPrefix's script scan never even sees them.)
  const w = load('<input id="search-input">', {
    appSrc: "../app.min.js?h=187f5d81",
    url: "https://x.test/wiki/Bitcoin",
    headExtra: '<script type="module" src="../libs/instant.page/instantpage.min.js"></script>',
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall" }],
  });
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const a = w.document.querySelector(".search-results li:not(.search-all) a");
  assert.ok(a, "a result link is rendered");
  assert.equal(a.getAttribute("href"), "../wiki/Firewall",
    "fingerprinted app.min.js?h= must still yield the ../ root prefix (no /wiki/ doubling)");
  // And the resolved URL is single-/wiki/, exactly what the browser would navigate to.
  assert.equal(new w.URL(a.getAttribute("href"), w.location.href).pathname,
    "/wiki/Firewall", "resolved search href must not double /wiki/");
});

test("search dropdown ranks exact + prefix title matches above infix (ISO bug #211)", async () => {
  // Titles arrive in the index ALPHABETICALLY (builder.py sorts them), which once buried the
  // exact "ISO" page under infix hits ("Compar-ISO-n") and a prefix hit ("ISO-lation" pages).
  // The dropdown must rank exact > prefix > infix (shorter title breaks ties), not index order.
  const w = load('<input id="search-input">', {
    searchIndex: [
      { t: "Comparison of Hardware Wallets", u: "wiki/Comparison_of_Hardware_Wallets/" },
      { t: "Comparison with Others", u: "wiki/Comparison_with_Others/" },
      { t: "Dev/Strong Linux User Account Isolation", u: "wiki/Dev/Strong_Linux_User_Account_Isolation/" },
      { t: "ISO", u: "wiki/ISO/" },
      { t: "ISO Live Mode", u: "wiki/ISO_Live_Mode/" },
      { t: "Mobile", u: "wiki/Mobile/" },   // no "iso" -> excluded from the title results
    ],
  });
  const input = w.document.getElementById("search-input");
  input.value = "iso";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const titles = Array.from(w.document.querySelectorAll(".search-results li:not(.search-all) a")).map((a) => a.textContent);
  assert.equal(titles[0], "ISO", "exact title 'ISO' must lead for query 'iso' (not the alphabetical infix hit)");
  assert.ok(titles.indexOf("ISO Live Mode") < titles.indexOf("Comparison with Others"),
    "prefix 'ISO Live Mode' must rank above the infix 'Comparison...' matches");
  assert.ok(!titles.includes("Mobile"), "a non-matching title is not in the title results");
});

test("search closes on outside click and Escape, clearing the live results", async () => {
  const w = load('<div class="site-search"><input type="checkbox" id="search-toggle">' +
    '<input id="search-input"></div><p id="elsewhere">x</p>',
    { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }] });
  const toggle = w.document.getElementById("search-toggle");
  const input = w.document.getElementById("search-input");
  const results = w.document.querySelector(".search-results");
  // open + type -> results shown (await the index fetch)
  toggle.checked = true;
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(results.hidden, false, "results shown after typing");
  // a click INSIDE the widget keeps it open
  input.dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(toggle.checked, true, "inside click stays open");
  // a click OUTSIDE unchecks the toggle AND hides + clears the results
  w.document.getElementById("elsewhere").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(toggle.checked, false, "outside click unchecks the toggle");
  assert.ok(results.hidden && results.children.length === 0, "outside click hides+clears results");
  // reopen, then Escape. A keyboard user's Escape ORIGINATES at the focused input, so the input's
  // own handler runs first and owns a two-stage clear-then-close (Carbon/Apple): the FIRST Escape
  // clears the field + dropdown but LEAVES the box open to retype; a SECOND closes it. The input
  // handler stopPropagation()s stage 1, so the document-level global-Escape handler does NOT also
  // fire and collapse the box in one press. Dispatch ON the input (not document) to exercise this.
  toggle.checked = true;
  input.value = "tor";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(results.hidden, false, "reopened results shown");
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.ok(input.value === "" && results.hidden, "1st Escape clears the field and dropdown");
  assert.equal(toggle.checked, true, "1st Escape leaves the box OPEN to retype (stage 1 clears, does not close)");
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.equal(toggle.checked, false, "2nd Escape on the now-clear field closes the box (compact tier)");
  // a global Escape NOT originating in the field (focus elsewhere) still closes an open box in one
  // press, via the document-level handler -- that path has no two-stage, so it collapses directly.
  toggle.checked = true;
  input.value = "tor";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape" }));
  assert.equal(toggle.checked, false, "a document-level Escape (focus elsewhere) closes the box in one press");
});

// ---- banners (consent / stage / sitenotice) -------------------------------------------------

test("consent banner: checkbox change persists / un-persists the dismissal", () => {
  // No-JS dismiss is the CSS checkbox-hack (sr-only #consent-dismiss-cb + OK label); the hide
  // is pure CSS (:checked + .consent-banner). JS only persists the toggle across pages.
  const w = load('<div class="bottom-stack">' +
    '<input type="checkbox" id="consent-dismiss-cb" class="banner-dismiss-cb">' +
    '<div class="consent-banner"><label for="consent-dismiss-cb" data-consent-dismiss>OK</label>' +
    '</div></div>');
  const cb = w.document.getElementById("consent-dismiss-cb");
  cb.checked = true;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("legal-agreement-banner-dismissed"), "1", "checking persists");
  cb.checked = false;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("legal-agreement-banner-dismissed"), null, "unchecking un-persists");
});

test("consent banner: a persisted dismissal pre-checks the box on load", () => {
  const w = load('<div class="bottom-stack">' +
    '<input type="checkbox" id="consent-dismiss-cb" class="banner-dismiss-cb">' +
    '<div class="consent-banner"><label for="consent-dismiss-cb" data-consent-dismiss>OK</label>' +
    '</div></div>', { storage: { "legal-agreement-banner-dismissed": "1" } });
  assert.ok(w.document.getElementById("consent-dismiss-cb").checked,
    "persisted dismissal pre-checks the box (CSS :checked then hides the banner)");
});

test("stage banner: checkbox change persists the dismissal", () => {
  // No-JS dismiss is the CSS checkbox-hack (hide is pure CSS); JS persists across pages.
  const w = load('<div class="bottom-stack">' +
    '<input type="checkbox" id="stage-dismiss-cb" class="banner-dismiss-cb">' +
    '<div class="stage-banner" role="alert"><label for="stage-dismiss-cb" data-stage-dismiss>OK</label>' +
    '</div></div>');
  const cb = w.document.getElementById("stage-dismiss-cb");
  cb.checked = true;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("stage-notice-dismissed"), "1", "checking persists");
  cb.checked = false;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("stage-notice-dismissed"), null, "unchecking un-persists");
});

test("sitenotice: checking the dismiss box stores the id, unchecking clears it, a stored id pre-checks", () => {
  // The dismiss is now a CSS checkbox-hack (sr-only #sitenotice-dismiss-cb + label); JS only
  // reflects the stored choice into the checkbox and persists a toggle across pages.
  const w = load('<input type="checkbox" id="sitenotice-dismiss-cb" class="banner-dismiss-cb">' +
    '<div id="siteNotice"><div class="sitenotice-banner" data-banner-id="38">promo</div></div>');
  const cb = w.document.getElementById("sitenotice-dismiss-cb");
  cb.checked = true;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("sitenotice-dismissed"), "38", "checking stores the id");
  cb.checked = false;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("sitenotice-dismissed"), null, "unchecking clears it (re-shows)");
  const w2 = load('<input type="checkbox" id="sitenotice-dismiss-cb" class="banner-dismiss-cb">' +
    '<div id="siteNotice"><div class="sitenotice-banner" data-banner-id="38">promo</div></div>',
    { storage: { "sitenotice-dismissed": "38" } });
  assert.ok(w2.document.getElementById("sitenotice-dismiss-cb").checked, "same stored id pre-checks the box");
});

test("sitenotice force-show ignores a stored dismissal", () => {
  const w = load('<input type="checkbox" id="sitenotice-dismiss-cb" class="banner-dismiss-cb">' +
    '<div id="siteNotice"><div class="sitenotice-banner force-show" data-banner-id="eoy">x</div></div>',
    { storage: { "sitenotice-dismissed": "eoy" } });
  assert.ok(!w.document.getElementById("sitenotice-dismiss-cb").checked, "force-show leaves the box unchecked (banner stays)");
});

// ---- fly-in toast --------------------------------------------------------------------------

test("fly-in toast: test-settings forces it to show, close button hides + persists", async () => {
  const w = load(
    '<div id="fly-in-notification-panel" hidden>' +
    '<button class="close-panel">x</button></div>' +
    '<div id="fly-in-notification-test-settings" data-waitinseconds="0" ' +
    'data-dismissfordays="3" data-now="1700000500000"></div>');
  await tick();
  const panel = w.document.getElementById("fly-in-notification-panel");
  assert.equal(panel.hidden, false, "toast shown after the (0s) wait");
  panel.querySelector(".close-panel").dispatchEvent(new w.Event("click", { bubbles: true }));
  // Privacy: the dismissal timestamp is rounded DOWN to the day (the read only compares at
  // day granularity), so the stored value is day-aligned and within the dismissal day.
  const stored = parseInt(w.localStorage.getItem("flyin-last-dismissed"), 10);
  const DAY = 86400000, now = 1700000500000;
  assert.equal(stored % DAY, 0, "dismissal timestamp rounded to the day (privacy)");
  assert.ok(stored <= now && now - stored < DAY, "rounded value is within the dismissal day");
});

// fly-in robust close (#169): the toast must never get stuck visible if its transition is zeroed
// (reduced-motion), interrupted (transitioncancel), or never fires. Visible geometry is verified
// in-browser; here we drive the duration-aware hide() branches.
const FLYIN = '<div id="fly-in-notification-panel" hidden><button class="close-panel">x</button></div>' +
  '<div id="fly-in-notification-test-settings" data-waitinseconds="0" data-dismissfordays="3" data-now="1700000500000"></div>';

test("fly-in toast: no transition -> hides synchronously (reduced-motion / jsdom)", async () => {
  const w = load(FLYIN);
  await tick();
  const panel = w.document.getElementById("fly-in-notification-panel");
  assert.equal(panel.hidden, false, "shown after the 0s wait");
  panel.querySelector(".close-panel").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(panel.hidden, true, "no transition duration -> hidden synchronously");
});

test("fly-in toast: a real transition defers the hide; bubbled child transitions are ignored; hide is idempotent", async () => {
  const w = load(FLYIN);
  await tick();
  const panel = w.document.getElementById("fly-in-notification-panel");
  w.getComputedStyle = () => ({ transitionDuration: "0.2s", transitionDelay: "0s" });
  panel.querySelector(".close-panel").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(panel.hidden, false, "a real transition defers the hide");
  // a child's transitionend bubbles to the panel but must be ignored (e.target !== panel)
  panel.querySelector(".close-panel").dispatchEvent(new w.Event("transitionend", { bubbles: true }));
  assert.equal(panel.hidden, false, "a bubbled child transitionend does not hide the panel");
  // the panel's OWN transitionend hides it; a second event is a no-op (idempotent)
  panel.dispatchEvent(new w.Event("transitionend"));
  assert.equal(panel.hidden, true, "the panel's own transitionend completes the hide");
  assert.doesNotThrow(() => panel.dispatchEvent(new w.Event("transitionend")), "double-fire is a no-op");
});

test("fly-in toast: transitioncancel hides it; a wall-clock fallback hides it if nothing fires", async () => {
  const w = load(FLYIN);
  await tick();
  const panel = w.document.getElementById("fly-in-notification-panel");
  w.getComputedStyle = () => ({ transitionDuration: "0.2s", transitionDelay: "0s" });
  panel.querySelector(".close-panel").dispatchEvent(new w.Event("click", { bubbles: true }));
  panel.dispatchEvent(new w.Event("transitioncancel"));
  assert.equal(panel.hidden, true, "transitioncancel also completes the hide");
  // separate window: no transition event at all -> the timeout fallback fires
  const w2 = load(FLYIN);
  await tick();
  const panel2 = w2.document.getElementById("fly-in-notification-panel");
  w2.getComputedStyle = () => ({ transitionDuration: "0.01s", transitionDelay: "0s" });
  panel2.querySelector(".close-panel").dispatchEvent(new w2.Event("click", { bubbles: true }));
  await new Promise((r) => setTimeout(r, 90));   // > 0.01s*1000 + 50ms fallback
  assert.equal(panel2.hidden, true, "the wall-clock fallback hides it when no transitionend fires");
});

test("fly-in toast: Escape dismisses it (no multi-day suppression); ignores defaultPrevented / non-Escape / post-hide", async () => {
  const w = load(FLYIN);
  await tick();
  const panel = w.document.getElementById("fly-in-notification-panel");
  // an Escape already consumed by a higher layer (modal/menu/search) must not also eat the toast
  const consumed = new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true });
  consumed.preventDefault();
  w.document.dispatchEvent(consumed);
  assert.equal(panel.hidden, false, "a defaultPrevented Escape is ignored");
  // a non-Escape key is ignored
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "a", bubbles: true }));
  assert.equal(panel.hidden, false, "a non-Escape key is ignored");
  // a real Escape dismisses THIS view but must NOT write the multi-day suppression (that is the x's
  // job); an incidental Esc meant for another layer otherwise suppressed the toast for days.
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.equal(panel.hidden, true, "Escape dismisses the shown toast");
  assert.equal(w.localStorage.getItem("flyin-last-dismissed"), null,
    "an incidental Escape does NOT persist the multi-day suppression");
  assert.doesNotThrow(() => w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true })),
    "a 2nd Escape once hidden is a no-op");
  assert.equal(panel.hidden, true, "still hidden");
});

test("fly-in toast: a dismiss landing before the show frame cancels it (no slide-in)", async () => {
  // grok#2: the show timer queues a rAF to add .flyin-shown; dismiss must cancel it, else the SHOW
  // animation slides the just-dismissed toast in. Capture the rAF without running it, record cancel.
  const w = load(FLYIN);
  let rafId = 0, cancelled = null;
  w.requestAnimationFrame = () => (rafId = 77);
  w.cancelAnimationFrame = (id) => { cancelled = id; };
  await tick();                                          // the 0s show timer fires: hidden=false + showRaf set
  const panel = w.document.getElementById("fly-in-notification-panel");
  assert.equal(panel.hidden, false, "shown after the 0s wait");
  assert.equal(rafId, 77, "the show frame was actually requested (else the cancel assert is vacuous)");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.equal(cancelled, rafId, "dismiss cancels the pending show rAF");
  assert.ok(!panel.classList.contains("flyin-shown"), "the show animation never starts");
});

test("fly-in toast: a dismiss before the show timer fires persists the dismissal (no-cancel branch)", async () => {
  // showRaf is still 0: await init (so the close handler IS attached) but keep the show timer 30s
  // out (unfired), so dismiss takes the no-frame-to-cancel branch. The persisted dismissal proves
  // the real handler ran -- a no-op click on a missing handler (the vacuous case) would not persist.
  const w = load(FLYIN.replace('data-waitinseconds="0"', 'data-waitinseconds="30"'));
  await tick();                                          // init runs; show timer scheduled 30s out, unfired
  const panel = w.document.getElementById("fly-in-notification-panel");
  assert.equal(panel.hidden, true, "not shown yet (30s show timer still pending)");
  panel.querySelector(".close-panel").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(panel.hidden, true, "dismiss leaves it hidden");
  assert.ok(w.localStorage.getItem("flyin-last-dismissed"),
    "the dismissal persisted -> the real handler ran, not a no-op click");
});

// ---- modals (generic / download / table-expand) --------------------------------------------

test("generic modal: a trigger opens it, Escape closes it", () => {
  const w = load('<button data-modal-open="m1">open</button>' +
    '<div id="m1" class="mini-modal" hidden><div class="underlay"></div>' +
    '<button class="mm-close">x</button></div>');
  w.document.querySelector("[data-modal-open]")
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const m = w.document.getElementById("m1");
  assert.ok(m.classList.contains("active"), "opened");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.ok(!m.classList.contains("active"), "Escape closed it");
});

test("download modal: dlbtn click is intercepted and opens a modal", () => {
  const w = load('<a class="download-button-v2 dlbtn-modal" href="https://dl.test/f.iso">Get</a>');
  w.document.querySelector("a.dlbtn-modal")
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.ok(w.document.getElementById("download-button-modal"), "download modal created");
});

test("table expand: caption gets an Expand button that opens a cloned-table modal", () => {
  const w = load('<div class="wiki-content"><table><caption>Compare</caption>' +
    '<tr id="row1"><td>a</td></tr></table></div>');
  const btn = w.document.querySelector(".expand-table-button");
  assert.ok(btn, "expand button inserted into caption");
  btn.dispatchEvent(new w.Event("click", { bubbles: true }));
  const modal = w.document.querySelector(".table-expand-modal");
  assert.ok(modal && modal.classList.contains("active"), "modal opened");
  assert.ok(!modal.querySelector("#row1"), "ids stripped from the clone");
});

test("table expand: a link to a spot on this page closes the modal, other clicks do not", () => {
  const w = load('<div class="wiki-content"><table><caption>Compare</caption><tr><td>text ' +
    '<a class="page" href="./Other.html#x">o</a> <a class="dead" href="#">d</a> ' +
    '<a class="note" href="#cite_note-1">[1]</a> <a class="self">s</a></td></tr></table>' +
    '<ol><li id="cite_note-1">note</li></ol></div>');
  w.document.querySelector("a.self").href = w.location.pathname + "#cite_note-1";
  // Stop jsdom from navigating; the app's own handler was added to the window before.
  w.addEventListener("click", (e) => e.preventDefault());
  const expand = () => {
    w.document.querySelector(".expand-table-button").dispatchEvent(new w.Event("click", { bubbles: true }));
    return w.document.querySelector(".table-expand-modal.active");
  };
  const click = (n, init) => n.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true, ...init }));
  let modal = expand();
  for (const sel of ["td", "a.page", "a.dead"]) click(modal.querySelector(sel));
  for (const key of ["ctrlKey", "metaKey", "shiftKey"]) click(modal.querySelector("a.note"), { [key]: true });
  const used = modal.querySelector("a.note");
  used.addEventListener("click", (e) => e.preventDefault(), { once: true });
  click(used);
  assert.ok(modal.classList.contains("active"), "nothing on this page was opened, so the modal stays");
  for (const sel of ["a.note", "a.self"]) {
    modal = expand();
    assert.ok(w.document.body.classList.contains("mini-modal-active"), "the page cannot scroll while it is open");
    click(modal.querySelector(sel));
    assert.ok(!modal.classList.contains("active"), sel + ": the target is behind the modal, so it closes");
    assert.ok(!w.document.body.classList.contains("mini-modal-active"), "the page can scroll again");
  }
});

test("comparison-more: JS reveals the control, collapses extras, button toggles them", () => {
  const w = load('<div class="wiki-content"><table class="comparison-table"><tbody>' +
    '<tr><td>Primary</td></tr>' +
    '<tr class="cmp-more-ctrl" hidden><td colspan="3">' +
    '<button type="button" class="cmp-more-btn" aria-expanded="false">Compare more features</button></td></tr>' +
    '<tr class="cmp-extra"><td>Extra A</td></tr>' +
    '<tr class="cmp-extra"><td>Extra B</td></tr>' +
    '<tr><td>Pricing</td></tr></tbody></table></div>');
  const table = w.document.querySelector(".comparison-table");
  const ctrl = w.document.querySelector(".cmp-more-ctrl");
  const btn = w.document.querySelector(".cmp-more-btn");
  // on load: control revealed (was hidden for no-JS), extras collapsed
  assert.equal(ctrl.hidden, false, "control row revealed by JS");
  assert.ok(table.classList.contains("cmp-collapsed"), "extras collapsed on load");
  assert.equal(btn.getAttribute("aria-expanded"), "false");
  // click -> expand
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(!table.classList.contains("cmp-collapsed"), "click expands the extra rows");
  assert.equal(btn.getAttribute("aria-expanded"), "true");
  // click -> collapse again
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(table.classList.contains("cmp-collapsed"), "click re-collapses");
  assert.equal(btn.getAttribute("aria-expanded"), "false");
});

// ---- hovercards / storage viewer / wide tables ----------------------------------------------

test("hovercards: hovering a reference link builds a card from the footnote", async () => {
  const w = load('<div class="wiki-content"><sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<li id="fn1">A footnote. <span class="mw-cite-backlink">^</span></li></div>');
  const a = w.document.querySelector("sup.reference a");
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await pollCard(w);
  const card = w.document.querySelector(".hovercard .hovercard-ref");
  assert.ok(card, "ref hovercard built");
  assert.ok(/A footnote/.test(card.textContent), "footnote text carried over");
  assert.ok(!/\^/.test(card.textContent), "backlink caret dropped");
});

test("hovercards: a reference card carries a prev/next navigator that browses all notes in place", async () => {
  const w = load('<div class="wiki-content">' +
    '<sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<sup class="reference"><a href="#fn2">[2]</a></sup>' +
    '<sup class="reference"><a href="#fn3">[3]</a></sup>' +
    '<li id="fn1">First note.</li><li id="fn2">Second note.</li><li id="fn3">Third note.</li></div>');
  const a = w.document.querySelectorAll("sup.reference a")[0];
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await pollCard(w);
  let card = w.document.querySelector(".hovercard");
  assert.ok(/First note/.test(card.textContent), "opens on the hovered note");
  assert.ok(card.querySelector(".hovercard-nav"), "nav present when the page has >1 note");
  assert.ok(/1 \/ 3/.test(card.querySelector(".hovercard-pos").textContent), "position reads 1 / 3");
  // next -> note 2, content flips in place (same card element) AND the card stays open.
  // Regression: the click/tap-outside light-dismiss handler must NOT fire for a nav click. The
  // button rebuilds the card synchronously (showRef -> fill), detaching e.target, so a bubble-phase
  // containment test would read the click as "outside" and hide the just-flipped card. app.js runs
  // that handler in the CAPTURE phase to keep e.target attached; this asserts the card stays shown.
  card.querySelectorAll(".hovercard-navbtn")[1].dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  card = w.document.querySelector(".hovercard");
  assert.ok(!card.hidden, "card stays open after a pointer nav click (light-dismiss did not hide it)");
  assert.ok(/Second note/.test(card.textContent) && /2 \/ 3/.test(card.querySelector(".hovercard-pos").textContent), "next flips to note 2 / 3");
  // prev from note 1 wraps to the last: 2 -> 1 -> 3
  card.querySelectorAll(".hovercard-navbtn")[0].dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  w.document.querySelector(".hovercard").querySelectorAll(".hovercard-navbtn")[0].dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  card = w.document.querySelector(".hovercard");
  assert.ok(!card.hidden, "card stays open after wrapping prev nav clicks");
  assert.ok(/Third note/.test(card.textContent), "prev wraps to the last note");
});

test("hovercards: a citation low in the viewport flips the card ABOVE and caps to the room", async () => {
  const w = load('<div class="wiki-content"><sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<li id="fn1">A footnote.</li></div>');
  const a = w.document.querySelector("sup.reference a");
  // Put the citation near the viewport bottom: above(=top-14)=686 > below(=innerHeight-bottom-14)=34
  // and above>160, so place() takes the useAbove=true path (flip above, cap maxHeight to the room).
  a.getBoundingClientRect = () => ({ top: 700, bottom: 720, left: 10, right: 30, width: 20, height: 20 });
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await pollCard(w);
  const card = w.document.querySelector(".hovercard");
  assert.ok(card, "card built");
  // maxHeight capped to the (large) room ABOVE, not the tiny room below -> useAbove branch taken.
  assert.ok(parseFloat(card.style.maxHeight) > 120, "maxHeight capped to the room above, not below");
  assert.ok(parseFloat(card.style.top) < 700, "card placed above the low citation");
});

test("hero video: clicking the poster overlay hides it and plays the video", () => {
  const w = load('<div class="overview-image-and-video-player">' +
    '<span class="overview-image"><img src="p.jpg" alt=""></span>' +
    '<video src="v.mp4"></video></div>');
  const overlay = w.document.querySelector(".overview-image");
  const video = w.document.querySelector("video");
  let played = 0;
  video.play = () => { played++; };
  overlay.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.equal(overlay.style.display, "none", "poster overlay hidden on click");
  assert.equal(played, 1, "video.play() called on reveal");
});

test("hero video: a player missing its <video> is skipped without error", () => {
  // exercises the !overlay||!video guard: loading + idle-init must not throw on a malformed widget
  const w = load('<div class="overview-image-and-video-player">' +
    '<span class="overview-image"><img src="p.jpg" alt=""></span></div>');
  assert.ok(w.document.querySelector(".overview-image"), "built without throwing");
});

test("endorsement show-more: collapses the grid and the button toggles it", () => {
  let cards = "";
  for (let i = 0; i < 8; i++) cards += '<div class="endorsement-card">c' + i + "</div>";
  const w = load('<div class="endorsement-grid">' + cards + "</div>" +
    '<button class="endorsement-more" hidden aria-expanded="false">Show more</button>');
  const grid = w.document.querySelector(".endorsement-grid");
  const btn = w.document.querySelector(".endorsement-more");
  assert.ok(grid.classList.contains("endorsement-collapsed"), "grid collapsed when >6 cards");
  assert.equal(btn.hidden, false, "button revealed");
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(!grid.classList.contains("endorsement-collapsed"), "click expands");
  assert.equal(btn.textContent, "Show less");
  assert.equal(btn.getAttribute("aria-expanded"), "true");
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(grid.classList.contains("endorsement-collapsed"), "second click collapses again");
  assert.equal(btn.textContent, "Show more");
});

test("endorsement show-more: no collapse when 6 or fewer cards", () => {
  let cards = "";
  for (let i = 0; i < 4; i++) cards += '<div class="endorsement-card">c</div>';
  const w = load('<div class="endorsement-grid">' + cards + "</div>" +
    '<button class="endorsement-more" hidden>Show more</button>');
  assert.ok(!w.document.querySelector(".endorsement-grid").classList.contains("endorsement-collapsed"),
    "not collapsed with few cards");
  assert.equal(w.document.querySelector(".endorsement-more").hidden, true, "button stays hidden");
});

test("hovercards: reference card has a 'Footnote N' headline, nav on top, arrow + Escape keys", async () => {
  const w = load('<div class="wiki-content">' +
    '<sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<sup class="reference"><a href="#fn2">[2]</a></sup>' +
    '<li id="fn1">First note.</li><li id="fn2">Second note.</li></div>');
  w.document.querySelectorAll("sup.reference a")[0]
    .dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await pollCard(w);
  const card = w.document.querySelector(".hovercard");
  const title = card.querySelector(".hovercard-title");
  assert.ok(title && /^Footnote 1$/.test(title.textContent.trim()), "headline reads 'Footnote 1'");
  // nav bar sits ABOVE the note text (DOM order: nav precedes the ref body)
  const kids = [].slice.call(card.children);
  assert.ok(kids.indexOf(card.querySelector(".hovercard-nav")) < kids.indexOf(card.querySelector(".hovercard-ref")),
    "nav bar is on top (before the note text)");
  // ArrowRight steps to note 2 in place; headline tracks the shown note
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(/Second note/.test(w.document.querySelector(".hovercard").textContent), "ArrowRight flips to note 2");
  assert.ok(/^Footnote 2$/.test(w.document.querySelector(".hovercard .hovercard-title").textContent.trim()),
    "headline updates to 'Footnote 2'");
  // ArrowLeft steps back to note 1
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
  assert.ok(/First note/.test(w.document.querySelector(".hovercard").textContent), "ArrowLeft steps back to note 1");
  // Escape dismisses the card
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.ok(w.document.querySelector(".hovercard").hidden, "Escape hides the card");
});

test("hovercards: click/tap outside an open card dismisses it; inside keeps it; no-op when closed (light dismiss)", async () => {
  const w = load('<div class="wiki-content"><sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<li id="fn1">A footnote.</li></div><p id="elsewhere">body text</p>');
  const a = w.document.querySelector("sup.reference a");
  const outside = w.document.getElementById("elsewhere");
  // Before any card exists, an outside click is a harmless no-op (the !card early-return).
  outside.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(!w.document.querySelector(".hovercard"), "no card before hover; click is a no-op");
  // Open the card, then POLL for it rather than sleeping a fixed wall-clock span: under a loaded
  // event loop the app's 200ms showTimer can fire later than any guessed sleep, racing the assert.
  // The loop waits on the CONDITION, so load only makes it iterate more, never flake; the ~2s cap
  // turns a never-shown card into a real failure, not a hang.
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  let card = null;
  for (let i = 0; i < 200 && !(card && !card.hidden); i++) {
    await new Promise((r) => setTimeout(r, 10));
    card = w.document.querySelector(".hovercard");
  }
  assert.ok(card && !card.hidden, "card opened on hover");
  // A click INSIDE the card does NOT dismiss it (links / the prev-next nav stay usable).
  card.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(!card.hidden, "click inside the card keeps it open");
  // A click OUTSIDE (a tap, on touch) dismisses it -- the Popover-API `auto` light-dismiss idiom.
  // The dismiss is synchronous in the handler, so no further wait is needed.
  outside.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(card.hidden, "click outside the card dismisses it");
  // With the card already dismissed, a further outside click stays a no-op (card.hidden branch).
  outside.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(card.hidden, "a click while already dismissed stays a no-op");
});

test("hovercards: a FOCUSED citation opens the same card (keyboard parity, WCAG 2.1.1)", async () => {
  const w = load('<div class="wiki-content"><sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<li id="fn1">A footnote.</li></div>');
  w.document.querySelector("sup.reference a").dispatchEvent(new w.Event("focusin", { bubbles: true }));
  await pollCard(w);
  const card = w.document.querySelector(".hovercard .hovercard-ref");
  assert.ok(card, "focus opens the reference card");
  assert.ok(/A footnote/.test(card.textContent), "footnote text carried over");
});

test("hovercards: focus into the card keeps it; focus away dismisses it; no relatedTarget is handled", async () => {
  const w = load('<div class="wiki-content"><sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<li id="fn1">A footnote.</li></div>');
  const a = w.document.querySelector("sup.reference a");
  a.dispatchEvent(new w.Event("focusin", { bubbles: true }));
  await pollCard(w);
  const card = w.document.querySelector(".hovercard");
  assert.ok(card && !card.hidden, "focus opened the card");
  // focus moves INTO the card -> stays open (relatedTarget inside the card)
  const into = new w.Event("focusout", { bubbles: true });
  Object.defineProperty(into, "relatedTarget", { value: card, configurable: true });
  a.dispatchEvent(into);
  // A wrongful hide would fire on the 200ms hideSoon timer; poll for hidden and assert it never
  // comes (load only delays a would-be hide, so this still catches a regression; it times out at
  // the cap when the card correctly stays open).
  assert.ok(!(await pollCard(w, "hidden")) && !card.hidden, "focus entering the card does not dismiss it");
  // focus moves to an element OUTSIDE the card -> dismiss
  const away = new w.Event("focusout", { bubbles: true });
  Object.defineProperty(away, "relatedTarget", { value: w.document.body, configurable: true });
  a.dispatchEvent(away);
  await pollCard(w, "hidden");
  assert.ok(card.hidden, "focus leaving the card dismisses it");
  // a focusout with no relatedTarget is handled too (no throw, stays hidden)
  const none = new w.Event("focusout", { bubbles: true });
  Object.defineProperty(none, "relatedTarget", { value: null, configurable: true });
  assert.doesNotThrow(() => a.dispatchEvent(none));
  assert.ok(card.hidden, "still hidden");
});

test("hovercards: a focusout before any card is built is a no-op", () => {
  const w = load('<div class="wiki-content"><sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<li id="fn1">A footnote.</li></div>');
  const a = w.document.querySelector("sup.reference a");
  const e = new w.Event("focusout", { bubbles: true });
  Object.defineProperty(e, "relatedTarget", { value: null, configurable: true });
  assert.doesNotThrow(() => a.dispatchEvent(e), "no card yet -> focusout does not throw");
});

test("hovercards: hovering an internal link builds a page card from the fetched preview index", async () => {
  // Previews are lazy: fetched (carrier + stubbed fetch) on first in-content hover, then the
  // card renders once resolved + the 200ms dwell elapses. Depth-1 page (app.min.js at ../),
  // so rootPrefix="../" -> site root; the relative anchor "Firewall/" resolves to the index key
  // "wiki/Firewall/".
  const w = load('<div class="wiki-content"><p><a href="Firewall/">Firewall</a></p></div>',
    { appSrc: "../app.min.js",
      previews: { "wiki/Firewall/": { t: "Firewall", d: "Blocks unwanted traffic." } } });
  const a = w.document.querySelector(".wiki-content a");
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await tick();                                   // let ensurePreviews() resolve
  await pollCard(w);
  const card = w.document.querySelector(".hovercard .hovercard-page");
  assert.ok(card, "page-preview hovercard built from the fetched index");
  assert.ok(/Blocks unwanted traffic/.test(card.textContent), "summary carried over");
});

test("hovercards: page-preview summary renders whitelisted inline formatting as DOM (the {{os}} <u>)", async () => {
  // A summary may carry a tiny whitelist of inline tags ({{os}} -> "<u>o</u>perating"); page-
  // previews.js rebuilds them as REAL DOM (createElement/createTextNode, TT-safe) so the underline
  // shows instead of a literal tag, and decodes the &amp; the generator emitted.
  const w = load('<div class="wiki-content"><p><a href="Download/">Download</a></p></div>',
    { appSrc: "../app.min.js",
      previews: { "wiki/Download/": { t: "Download",
        d: "host <u>o</u>perating <u>s</u>ystem (OS) &amp; more" } } });
  const a = w.document.querySelector(".wiki-content a");
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await tick();
  await pollCard(w);
  const extract = w.document.querySelector(".hovercard-extract");
  assert.ok(extract, "page-preview card shown");
  const us = extract.querySelectorAll("u");
  assert.equal(us.length, 2, "both <u> rendered as real elements");
  assert.equal(us[0].textContent, "o");
  assert.equal(us[1].textContent, "s");
  assert.ok(/operating system \(OS\) & more/.test(extract.textContent),
    "visible text is clean and the &amp; is decoded");
  assert.ok(!/<u>/.test(extract.textContent), "no literal tag in the visible text");
});

test("hovercards: page-preview summary drops non-whitelisted tags + tolerates unbalanced ones (XSS-safe)", async () => {
  // A tampered index entry: a non-whitelisted event-handler tag is dropped (text kept, no element,
  // no attribute leaked); a whitelisted close with no open on the stack is ignored; a close of a
  // DIFFERENT open tag does not pop it; an already-escaped <x> stays literal text, never an element.
  const w = load('<div class="wiki-content"><p><a href="X/">X</a></p></div>',
    { appSrc: "../app.min.js",
      previews: { "wiki/X/": { t: "X",
        d: '</u>a<span class=c onmouseover="evil()">b</span><b>c</u>d <em>&lt;x&gt;</em>' } } });
  const a = w.document.querySelector(".wiki-content a");
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await tick();
  await pollCard(w);
  const extract = w.document.querySelector(".hovercard-extract");
  assert.ok(extract, "card shown");
  assert.equal(extract.querySelectorAll("span").length, 0, "non-whitelisted span dropped");
  assert.ok(!/onmouseover/.test(extract.innerHTML), "no attribute/handler leaked");
  assert.equal(extract.querySelectorAll("b").length, 1, "the <b> still opens");
  assert.equal(extract.querySelectorAll("em").length, 1, "whitelisted <em> kept");
  assert.equal(extract.textContent.replace(/\s+/g, ""), "abcd<x>", "text preserved across dropped tags");
  assert.ok(/<x>/.test(extract.textContent), "escaped angle brackets stay literal text, not an element");
});

test("storage viewer: renders a row per registry key; shows VALUES; Delete-all clears", () => {
  // Use a value that is NOT a substring of any registry label, so the assertion proves the
  // value cell renders (a label like "Color theme (dark / light)" would match a naive /dark/).
  const w = load('<div data-storage-viewer></div>',
    { storage: { "flyin-last-dismissed": "1700000000", theme: "dark" } });
  const mount = w.document.querySelector("[data-storage-viewer]");
  const rows = mount.querySelectorAll("tbody tr");
  assert.ok(rows.length >= 5, "at least one row per known key");
  assert.ok(/1700000000/.test(mount.textContent), "shows the stored value (not just the label)");
  assert.ok(mount.querySelector(".storage-del"), "a set key gets a per-item Delete button");
  mount.querySelector(".storage-clear").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(w.localStorage.length, 0, "Delete-all emptied storage");
});

test("gallery lightbox: a.glb-link click opens overlay (nav prevented); next wraps; link= opts out", () => {
  const w = load(
    '<div class="gallery">' +
    '<span class="gallerybox"><a class="glb-link" href="a.webp"><span class="thumb">' +
    '<img src="a.webp" alt="A"></span></a><span class="gallerytext">Alpha</span></span>' +
    '<span class="gallerybox"><a class="glb-link" href="b.webp"><span class="thumb">' +
    '<img src="b.webp" alt="B"></span></a><span class="gallerytext">Beta</span></span>' +
    '<span class="gallerybox"><a href="/wiki/Donate"><span class="thumb">' +
    '<img src="c.webp" alt="C"></span></a><span class="gallerytext">Gamma</span></span>' +
    '</div>');
  const links = w.document.querySelectorAll(".gallery .gallerybox > a");
  assert.ok(links[0].classList.contains("glb-link"), "eligible thumb wrapped in a.glb-link");
  assert.ok(!links[2].classList.contains("glb-link"), "link= thumb opted out of the lightbox");
  // clicking an eligible anchor opens the modal instead of navigating to the image
  const ev = new w.MouseEvent("click", { bubbles: true, cancelable: true });
  links[1].dispatchEvent(ev);
  assert.ok(ev.defaultPrevented, "navigation prevented on a lightbox anchor");
  const lb = w.document.querySelector(".gallery-lightbox");
  assert.ok(lb && lb.classList.contains("active"), "lightbox opened");
  assert.equal(lb.querySelector(".glb-image").getAttribute("src"), "b.webp", "opened at clicked index");
  assert.equal(lb.querySelector(".glb-caption").textContent, "Beta");
  lb.querySelector(".glb-next").dispatchEvent(new w.Event("click", { bubbles: true }));
  // only 2 eligible items (Gamma excluded) -> next from Beta(idx1) wraps to Alpha(idx0)
  assert.equal(lb.querySelector(".glb-image").getAttribute("src"), "a.webp", "next wraps around");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.equal(lb.querySelector(".glb-image").getAttribute("src"), "b.webp", "ArrowRight advances");
});

test("gallery lightbox: single-image gallery opens on click, no prev/next", () => {
  const w = load('<div class="gallery"><span class="gallerybox"><a class="glb-link" href="solo.webp">' +
    '<span class="thumb"><img src="solo.webp" alt="S"></span></a>' +
    '<span class="gallerytext">Solo</span></span></div>');
  const a = w.document.querySelector(".gallery .gallerybox > a.glb-link");
  const ev = new w.MouseEvent("click", { bubbles: true, cancelable: true });
  a.dispatchEvent(ev);
  assert.ok(ev.defaultPrevented, "navigation prevented");
  assert.ok(w.document.querySelector(".gallery-lightbox.active"), "click opens the lightbox");
  assert.ok(!w.document.querySelector(".glb-nav"), "no nav buttons for a lone image");
});

test("expand-table clone neutralizes a.glb-link so a cloned gallery thumb is inert", () => {
  const w = load('<div class="wiki-content"><table><caption>Compare</caption>' +
    '<tr><td><div class="gallery"><span class="gallerybox"><a class="glb-link" href="a.webp">' +
    '<span class="thumb"><img src="a.webp" alt="A"></span></a><span class="gallerytext">A</span></span>' +
    '</div></td></tr></table></div>');
  // the in-page thumb is lightbox-eligible (wrapped in a.glb-link)...
  assert.ok(w.document.querySelector(".gallery .gallerybox > a.glb-link"), "in-page thumb is a.glb-link");
  w.document.querySelector(".expand-table-button").dispatchEvent(new w.Event("click", { bubbles: true }));
  const clonedA = w.document.querySelector(".table-expand-modal .gallery .gallerybox > a");
  assert.ok(clonedA, "cloned gallery present in modal");
  assert.ok(!clonedA.classList.contains("glb-link"), "clone glb-link class stripped");
  assert.equal(clonedA.getAttribute("href"), null, "clone href stripped -> inert, no navigation");
});

test("wide-table scroll init is total on a table (no throw)", () => {
  assert.doesNotThrow(() =>
    load('<div class="wiki-content"><table><tr><td>x</td></tr></table></div>'));
});

// jsdom computes no layout; app.js reads each child's BORDER-box inlineSize (scroll extent) and the
// table's CONTENT-box inlineSize (visible width) from the RO entry -- free post-layout reads, never
// scrollWidth/clientWidth which would force a layout AND which jsdom cannot compute. stubTableGeom
// sets the stubbed sizes the RO mock synthesizes into entries: a ROW GROUP's box is the CONTENT
// width (it lays out full-width while the table scrolls; unpadded, so border == content), the
// TABLE's box is the VISIBLE width. `forcedReads`, if given, records ANY layout-forcing geometry
// read on the table or its row group -- scrollWidth/clientWidth/offsetWidth/getBoundingClientRect,
// each of which forces a synchronous layout. In the RO path it must stay EMPTY: the fix reads only
// the RO entry (free), so a regression to ANY of these -- not just scrollWidth -- is caught.
function stubTableGeom(table, content, visible, forcedReads) {
  const rg = table.tBodies[0] || table.tHead || table.tFoot;
  rg.__inlineSize = content;
  table.__inlineSize = visible;
  if (forcedReads) {
    const trapProp = (el, name, label) => Object.defineProperty(el, name,
      { configurable: true, get() { forcedReads.push(label); return content; } });
    for (const el of [["table", table], ["rg", rg]]) {
      for (const prop of ["scrollWidth", "clientWidth", "offsetWidth"]) {
        trapProp(el[1], prop, `${el[0]}.${prop}`);
      }
      el[1].getBoundingClientRect = () => {
        forcedReads.push(`${el[0]}.getBoundingClientRect`);
        return { width: content, height: 0, top: 0, left: 0, right: content, bottom: 0 };
      };
    }
  }
}

test("wide tables: the RO callback reads cached entry sizes (free post-layout read, NEVER scrollWidth)", () => {
  const w = load('<div class="wiki-content">' +
    '<table id="wide"><tbody><tr><td>x</td></tr></tbody></table>' +
    '<table id="fits"><tbody><tr><td>y</td></tr></tbody></table></div>');
  // Batched design: a SINGLE shared observer over every table (the old code made one per
  // table, each interleaving read->write->read -> the ~83ms forced synchronous layout).
  assert.equal(w.__resizeObservers.length, 1, "one shared ResizeObserver for all tables");
  const ro = w.__resizeObservers[0];
  const wide = w.document.getElementById("wide");
  const fits = w.document.getElementById("fits");
  // It observes each TABLE (visible width) AND each of its scroll-extent children (here one tbody).
  assert.ok(ro.targets.includes(wide) && ro.targets.includes(wide.tBodies[0]),
    "observes each table and its row group");
  assert.equal(ro.targets.length, 4, "two tables x (table + its one row group)");

  // The rail is built UP FRONT (before any resize), hidden until measured overwide -- NOT lazily in
  // the callback. Building outside the RO callback keeps the callback free of DOM-structure mutation.
  const railBefore = wide.previousElementSibling;
  assert.ok(railBefore && railBefore.classList.contains("table-scroll-top"), "rail built up front");
  assert.equal(railBefore.style.display, "none", "rail hidden until the table is measured overwide");

  const forcedReads = [];
  stubTableGeom(wide, 400, 200, forcedReads);  // content 400 > visible 200 -> overwide
  stubTableGeom(fits, 150, 200, forcedReads);  // content 150 < visible 200 -> fits
  ro.cb();

  // REGRESSION (PageSpeed "forced reflow", app.min.js's old scrollWidth read): the measure must come
  // from the RO entry (cached border/content box) -- a free, post-layout read -- NEVER any layout-
  // forcing geometry read (scrollWidth/clientWidth/offsetWidth/getBoundingClientRect). The sentinel
  // traps ALL of those on the table and its row group; empty proves none fired. The old code read
  // scrollWidth here, and a regression to clientWidth/offsetWidth would be equally forcing -- all caught.
  assert.deepEqual(forcedReads, [], "no layout-forcing geometry read in the RO callback -> no forced reflow");

  // Behaviour preserved: the overwide table's rail is shown, spacer == scroll extent; the fitting
  // table's rail stays hidden.
  const rail = wide.previousElementSibling;
  assert.equal(rail.style.display, "", "overwide table's rail shown");
  assert.equal(rail.firstChild.style.width, "400px", "spacer width == widest child's border-box (scroll extent)");
  assert.equal(wide.style.marginTop, "0px", "overwide table pinned under the rail");
  assert.equal(fits.previousElementSibling.style.display, "none", "fitting table's rail stays hidden");
});

test("wide tables: the ROW GROUP is observed so an in-cell reflow re-measures free (the image itself is not observed)", () => {
  const w = load('<div class="wiki-content"><table id="wide"><tbody><tr><td>' +
    '<img id="late" src="/late.webp"></td></tr></tbody></table></div>', {
    preEval: (win) => {
      Object.defineProperty(win.document.getElementById("late"), "complete", { get() { return false; } });
    },
  });
  const ro = w.__resizeObservers[0];
  const wide = w.document.getElementById("wide");
  const rg = wide.tBodies[0];
  const late = w.document.getElementById("late");
  // REGRESSION (PageSpeed "forced reflow"): a late in-table image grows the ROW GROUP's content box
  // on decode. Observing the row group (not each image, not a rAF) delivers that as a FREE post-
  // layout re-measure -- any in-cell reflow (image, font swap) changes the row group's box. The old
  // code observed each pending image AND read scrollWidth; the single row-group observe subsumes both.
  assert.ok(ro.targets.includes(rg), "the row group is observed for a free re-measure on any in-cell reflow");
  assert.ok(!ro.targets.includes(late), "a pending image is NOT separately observed (the row group covers it)");
  stubTableGeom(wide, 400, 200);
  ro.cb();
  assert.equal(wide.previousElementSibling.style.display, "",
    "the RO callback shows the rail from the row-group content-box read");
});

test("wide tables: observes the caption + EVERY row group; a caption-less row-less table is skipped", () => {
  const w = load('<div class="wiki-content">' +
    '<table id="hb"><thead><tr><th>h</th></tr></thead></table>' +   // thead-only
    '<table id="fb"><tfoot><tr><td>f</td></tr></tfoot></table>' +   // tfoot-only
    '<table id="empty"></table></div>');                           // no caption, no row group
  const ro = w.__resizeObservers[0];
  const hb = w.document.getElementById("hb");
  const fb = w.document.getElementById("fb");
  const empty = w.document.getElementById("empty");
  // The scroll extent can come from any child, so EVERY row group is observed (not just tbody[0]).
  assert.ok(ro.targets.includes(hb.tHead), "thead-only table: the thead is observed");
  assert.ok(ro.targets.includes(fb.tFoot), "tfoot-only table: the tfoot is observed");
  assert.ok(!ro.targets.includes(empty), "a caption-less row-less table is skipped (no overflow source)");
  assert.ok(!(empty.previousElementSibling &&
    empty.previousElementSibling.classList.contains("table-scroll-top")), "no rail for that table");
  stubTableGeom(hb, 400, 200); stubTableGeom(fb, 400, 200);
  ro.cb();
  assert.equal(hb.previousElementSibling.style.display, "", "thead-driven overwide shows the rail");
  assert.equal(fb.previousElementSibling.style.display, "", "tfoot-driven overwide shows the rail");
});

test("wide tables: a wide CAPTION drives overwide by its BORDER box (padding-inclusive), not content box", () => {
  // REGRESSION (codex + grok, both real-browser-verified): a table overflows through its CAPTION
  // while the row group fits. The caption carries 10em side padding (style.css), so its CONTENT box
  // excludes that padding and understates the scroll extent -- only its BORDER box == the table's
  // scrollWidth. The fix reads the child's border box. Diverge the two: caption content 150 (would
  // read as FITTING, 150 < 200), border 400 (the real extent). The shown rail + 400px spacer prove
  // the BORDER box drove both the overwide verdict AND the spacer (so the rail's scroll range spans
  // the full scrollWidth, not 20em short). A content-box read would hide the rail here -> RED.
  const w = load('<div class="wiki-content"><table id="t">' +
    '<caption>wide caption</caption><tbody><tr><td>x</td></tr></tbody></table></div>');
  const ro = w.__resizeObservers[0];
  const t = w.document.getElementById("t");
  assert.ok(ro.targets.includes(t.caption), "the caption is observed as a scroll-extent child");
  t.caption.__inlineSize = 150; t.caption.__borderSize = 400;  // content fits; border (padding-incl) overflows
  t.tBodies[0].__inlineSize = 150;   // row group fits
  t.__inlineSize = 200;              // visible (table content box)
  ro.cb();
  assert.equal(t.previousElementSibling.style.display, "", "the caption BORDER box (400) drives the rail, not content (150)");
  assert.equal(t.previousElementSibling.firstChild.style.width, "400px", "spacer == caption border box (full scroll extent)");
});

test("wide tables: overwide is the MAX over ALL row groups (the widest is not the first/visible one)", () => {
  // REGRESSION (codex + grok): content must be max over EVERY row group, not tBodies[0] or the first
  // match. Fixture with the widest group SECOND so a first-match impl is caught: thead 100,
  // tbody[0] 10 (narrow), tbody[1] 400 (the real extent). `tHead || tBodies[0]` reads 100,
  // `size(tBodies[0])` reads 10 -- both < visible 200 -> rail hidden -> RED. Only the true max (400)
  // shows the rail with a 400px spacer.
  const w = load('<div class="wiki-content"><table id="t">' +
    '<thead><tr><th>h</th></tr></thead>' +
    '<tbody><tr><td>x</td></tr></tbody>' +
    '<tbody id="wideb"><tr><td>y</td></tr></tbody></table></div>');
  const ro = w.__resizeObservers[0];
  const t = w.document.getElementById("t");
  assert.equal(t.tBodies.length, 2, "both tbodies are present");
  assert.ok(ro.targets.includes(t.tBodies[1]), "the second (widest) tbody is observed too");
  t.tHead.__inlineSize = 100;        // fits
  t.tBodies[0].__inlineSize = 10;    // narrow (first)
  t.tBodies[1].__inlineSize = 400;   // the real scroll extent (not first)
  t.__inlineSize = 200;              // visible
  ro.cb();
  assert.equal(t.previousElementSibling.style.display, "", "max over all row groups -> rail shown");
  assert.equal(t.previousElementSibling.firstChild.style.width, "400px", "spacer == the widest row group (2nd tbody)");
});

test("wide tables: a CAPTION-ONLY table (no row group) is NOT skipped -- the caption builds + drives the rail", () => {
  // REGRESSION (grok): the skip guard is "neither caption nor row group", not "no row group". A
  // caption-only table (Chromium does not stretch a row group to a wide caption; a row-less table
  // cannot at all) must still observe the caption and build a rail. A "skip unless row group" impl
  // builds nothing here -> RED.
  const w = load('<div class="wiki-content"><table id="c"><caption>wide</caption></table></div>');
  const ro = w.__resizeObservers[0];
  const c = w.document.getElementById("c");
  assert.ok(ro.targets.includes(c.caption), "the caption-only table's caption is observed (table not skipped)");
  const rail = c.previousElementSibling;
  assert.ok(rail && rail.classList.contains("table-scroll-top"), "a rail is built for the caption-only table");
  c.caption.__inlineSize = 150; c.caption.__borderSize = 400;  // border (padding-incl) overflows
  c.__inlineSize = 200;                                        // visible
  ro.cb();
  assert.equal(rail.style.display, "", "the caption-only overwide shows the rail");
  assert.equal(rail.firstChild.style.width, "400px", "spacer == caption border box");
});

test("wide tables: a child's width is RETAINED across a partial RO delivery that omits it", () => {
  // REGRESSION (codex): a real RO callback delivers only the CHANGED targets, not every observed one.
  // The batcher caches each delivered size and reuses it for targets absent from a later callback, so
  // measure sees the widest child even when only the table was re-delivered. Prime wide-enough-to-fit
  // (caption 400, table 500 -> hidden), then deliver ONLY the table shrinking to 200: the retained
  // caption 400 now exceeds 200 -> rail shown. An impl reading only the current callback's entries
  // loses the caption (not in the partial delivery) -> rail stays hidden -> RED.
  const w = load('<div class="wiki-content"><table id="t">' +
    '<caption>cap</caption><tbody><tr><td>x</td></tr></tbody></table></div>');
  const ro = w.__resizeObservers[0];
  const t = w.document.getElementById("t");
  t.caption.__inlineSize = 150; t.caption.__borderSize = 400; t.tBodies[0].__inlineSize = 150; t.__inlineSize = 500;
  ro.cb();  // full delivery: table 500 fits the 400 caption extent
  assert.equal(t.previousElementSibling.style.display, "none", "primed hidden (caption 400 < visible 500)");
  // Partial delivery: ONLY the table changed (shrank to 200); the caption is NOT re-delivered.
  ro.cb([{ target: t, borderBoxSize: [{ inlineSize: 200 }], contentBoxSize: [{ inlineSize: 200 }], contentRect: { width: 200 } }]);
  assert.equal(t.previousElementSibling.style.display, "", "retained caption 400 > new visible 200 -> rail shown");
  assert.equal(t.previousElementSibling.firstChild.style.width, "400px", "spacer == retained caption border box");
});

test("wide tables: a page whose only table has no rows initializes with no rail (and no throw)", () => {
  const w = load('<div class="wiki-content"><table id="empty"></table></div>');
  const empty = w.document.getElementById("empty");
  assert.ok(!(empty.previousElementSibling &&
    empty.previousElementSibling.classList.contains("table-scroll-top")),
    "no rail built when every table is row-less (items empty -> early return)");
});

test("geometry batcher: a child lacking borderBoxSize falls back to offsetWidth (border-box), NOT contentRect", () => {
  // REGRESSION (codex, mw-static round-3): a ResizeObserver WITHOUT box-size support (Safari
  // 14-15.3 / older WebKit) exposes only contentRect (the CONTENT box). A padded child -- a caption
  // has 10em side gutters -- then has contentRect == its text width, far short of its border box.
  // The CHILD border must fall back to offsetWidth (border-box), matching the no-RO path; a
  // contentRect fallback would lose the padding and miss the rail. contentRect stays the fallback
  // for the TABLE's visible width (content box == clientWidth).
  const w = load('<div class="wiki-content"><table id="t"><caption>c</caption><tbody><tr><td>x</td></tr></tbody></table></div>');
  const ro = w.__resizeObservers[0];
  const t = w.document.getElementById("t");
  const cap = t.caption, rg = t.tBodies[0];
  Object.defineProperty(cap, "offsetWidth", { value: 400, configurable: true });  // border box, padding-incl
  Object.defineProperty(rg, "offsetWidth", { value: 120, configurable: true });
  ro.cb([
    { target: cap, contentRect: { width: 120 } },   // no borderBoxSize -> border falls to offsetWidth (400)
    { target: rg, contentRect: { width: 120 } },
    { target: t, contentRect: { width: 200 } },      // table visible 200 (content box) via contentRect
  ]);
  const rail = t.previousElementSibling;
  assert.equal(rail.style.display, "", "caption offsetWidth border-box (400) drives overwide, not contentRect (120)");
  assert.equal(rail.firstChild.style.width, "400px", "spacer == caption offsetWidth border-box (400)");
});

test("geometry batcher: wide-table children are observed border-box, the table content-box", () => {
  // F2 (codex): a child's border box can change WITHOUT its content box (a caption's 10em gutters
  // collapsing at the 560px media query). A content-box observation would miss that and leave the
  // cached scroll extent stale, so children are observed {box:'border-box'}; the table is observed
  // content-box (its visible width == clientWidth == content box).
  const w = load('<div class="wiki-content"><table id="t"><caption>c</caption><tbody><tr><td>x</td></tr></tbody></table></div>');
  const t = w.document.getElementById("t");
  const boxOf = (el) => { const r = (w.__roObserved || []).find((o) => o.el === el); return r ? r.box : "UNOBSERVED"; };
  assert.equal(boxOf(t.caption), "border-box", "caption observed border-box");
  assert.equal(boxOf(t.tBodies[0]), "border-box", "row group observed border-box");
  assert.equal(boxOf(t), undefined, "table observed content-box (default, no box option)");
});

test("geometry batcher: the table's VISIBLE width is read from contentBoxSize, NOT contentRect", () => {
  // REGRESSION (coderabbit, dist-ai #874): the default mock derives contentBoxSize AND contentRect
  // from the same __inlineSize, so neither can tell a contentBoxSize read from a contentRect-only
  // read. This explicit entry makes them DIFFER on the TABLE (visible width = contentBox) to PIN the
  // structured read: contentBoxSize 200 vs contentRect 400. A child border box of 300 overflows the
  // real 200 viewport -> rail shown; a regression reading contentRect (400) would see 400 wide ->
  // 300 fits -> rail hidden -> RED. The 200!=400 divergence is SYNTHETIC: in horizontal writing mode
  // (the wiki's only mode) contentBoxSize.inlineSize === contentRect.width, so a real browser never
  // diverges -- the entry exists only to lock which field app.js reads. (Missing-box fallback above
  // stays separate.)
  const w = load('<div class="wiki-content"><table id="t"><tbody><tr><td>x</td></tr></tbody></table></div>');
  const ro = w.__resizeObservers[0];
  const t = w.document.getElementById("t");
  const rg = t.tBodies[0];
  ro.cb([
    { target: rg, borderBoxSize: [{ inlineSize: 300 }], contentBoxSize: [{ inlineSize: 300 }], contentRect: { width: 300 } },
    { target: t, borderBoxSize: [{ inlineSize: 220 }], contentBoxSize: [{ inlineSize: 200 }], contentRect: { width: 400 } },
  ]);
  const rail = t.previousElementSibling;
  assert.equal(rail.style.display, "", "visible read from table contentBoxSize (200), not contentRect (400) -> overwide");
  assert.equal(rail.firstChild.style.width, "300px", "spacer == child border-box scroll extent (300)");
});

test("geometry batcher: bottom-stack + wide table SHARE one observer, all reads before any writes", () => {
  const w = load('<div class="bottom-stack" id="bs"></div><a class="back-to-top" href="#top">Top</a>' +
    '<div class="wiki-content"><table id="wide"><tbody><tr><td>x</td></tr></tbody></table></div>');
  // One shared ResizeObserver for BOTH widgets. Per-widget observers interleave in a single
  // dispatch: one callback writes a style (dirtying layout), then the other reads geometry -> a
  // forced synchronous reflow (PageSpeed, on a page like Dev/wikitest).
  assert.equal(w.__resizeObservers.length, 1, "bottom-stack + wide table share ONE ResizeObserver");
  const ro = w.__resizeObservers[0];
  const stack = w.document.getElementById("bs");
  const wide = w.document.getElementById("wide");
  assert.ok(ro.targets.includes(stack) && ro.targets.includes(wide) && ro.targets.includes(wide.tBodies[0]),
    "the shared observer watches the bottom-stack, the table, and its row group");
  // The bottom-stack's offsetHeight is a LIVE read (it forces layout). It must run BEFORE any write
  // that dirties layout: at read time the back-to-top is not lifted and the rail still hidden. AND
  // no layout-forcing read of the table/row group at all (the table width comes from the RO entry).
  const btt = w.document.querySelector(".back-to-top");
  const stackReadState = [];
  Object.defineProperty(stack, "offsetHeight", { configurable: true, get() {
    stackReadState.push({ lift: btt.style.bottom, rail: wide.previousElementSibling.style.display });
    return 50;
  } });
  const forcedReads = [];
  stubTableGeom(wide, 400, 200, forcedReads);
  ro.cb();
  assert.deepEqual(forcedReads, [], "the table width came from the RO entry, not a forced geometry read");
  assert.ok(stackReadState.length > 0, "the bottom-stack height was measured in the shared callback");
  assert.ok(stackReadState.every((s) => s.lift === "" && s.rail === "none"),
    "every bottom-stack read ran before any write (back-to-top not lifted, table rail still hidden)");
  // Both widgets applied.
  assert.equal(btt.style.bottom, "70px", "back-to-top lifted above the 50px stack");
  assert.equal(wide.previousElementSibling.style.display, "", "overwide table's rail shown");
});

// ---- totality ------------------------------------------------------------------------------

test("init is total on a minimal document (no throw)", () => {
  assert.doesNotThrow(() => load("<p>nothing to enhance</p>"));
});

// ---- header nav keyboard (#69): idiomatic menubar arrow-key navigation ----------------------

const NAV = '<header><nav class="site-nav"><ul>' +
  '<li class="nav-group"><a class="nav-top" href="/a">A</a><ul class="nav-submenu">' +
  '<li><a href="/a1">A1</a></li><li><a href="/a2">A2</a></li></ul></li>' +
  '<li class="nav-group"><a class="nav-top" href="/b">B</a><ul class="nav-submenu">' +
  '<li><a href="/b1">B1</a></li></ul></li></ul></nav></header>';

function navSetup() {
  const w = load(NAV);
  const nav = w.document.querySelector(".site-nav > ul");
  const tops = [...nav.querySelectorAll(":scope > li > .nav-top")];
  const key = (el, k) => el.dispatchEvent(new w.KeyboardEvent("keydown", { key: k, bubbles: true }));
  return { w, nav, tops, key };
}

test("nav keyboard: menubar roles + roving tabindex applied", () => {
  const { nav, tops } = navSetup();
  assert.equal(nav.getAttribute("role"), "menubar");
  assert.equal(tops[0].getAttribute("role"), "menuitem");
  assert.equal(tops[0].tabIndex, 0, "first top item is the single tab stop");
  assert.equal(tops[1].tabIndex, -1, "other top items out of the tab sequence");
  assert.equal(tops[0].getAttribute("aria-haspopup"), "true");
  assert.equal(tops[0].getAttribute("aria-expanded"), "false");
});

test("nav keyboard: ArrowRight/Left move between top items (wrap)", () => {
  const { tops, key } = navSetup();
  tops[0].focus();
  key(tops[0], "ArrowRight");
  assert.equal(tops[1].tabIndex, 0, "ArrowRight moves roving focus to the next top item");
  assert.equal(tops[0].tabIndex, -1);
  key(tops[1], "ArrowRight");
  assert.equal(tops[0].tabIndex, 0, "ArrowRight wraps to the first");
  key(tops[0], "ArrowLeft");
  assert.equal(tops[1].tabIndex, 0, "ArrowLeft wraps to the last");
});

test("nav keyboard: ArrowDown opens submenu + focuses first item; Escape returns", () => {
  const { w, tops, key } = navSetup();
  tops[0].focus();
  key(tops[0], "ArrowDown");
  const g0 = tops[0].closest("li");
  assert.ok(g0.classList.contains("kb-open"), "ArrowDown opens the submenu");
  assert.equal(tops[0].getAttribute("aria-expanded"), "true");
  assert.equal(w.document.activeElement.textContent, "A1", "first submenu item focused");
  key(w.document.activeElement, "ArrowDown");
  assert.equal(w.document.activeElement.textContent, "A2", "ArrowDown moves within the submenu");
  key(w.document.activeElement, "Escape");
  assert.ok(!g0.classList.contains("kb-open"), "Escape closes the submenu");
  assert.equal(tops[0].getAttribute("aria-expanded"), "false");
  assert.equal(w.document.activeElement, tops[0], "Escape returns focus to the top item");
});

test("nav keyboard: inert with fewer than 2 top items", () => {
  const w = load('<nav class="site-nav"><ul><li><a href="/only">Only</a></li></ul></nav>');
  assert.notEqual(w.document.querySelector(".site-nav > ul").getAttribute("role"), "menubar");
});

// ---- load lifecycle (ready / whenIdle) ------------------------------------------------------

test("ready(): inits immediately when the document is already loaded (not 'loading')", () => {
  // readyState !== "loading" at IIFE time -> ready() calls the init synchronously, no DOMContentLoaded wait.
  const w = load('<span class="code-select" data-code="x">x</span>', {
    preEval: (win) => Object.defineProperty(win.document, "readyState", { value: "complete", configurable: true }),
  });
  assert.ok(w.document.querySelector(".code-select").classList.contains("js-fully-loaded"),
    "enrichment ran at load time without a DOMContentLoaded dispatch");
});

test("whenIdle(): defers through requestIdleCallback when the engine provides it", () => {
  let idleCalls = 0;
  const w = load('<span class="code-select" data-code="x">x</span>', {
    preEval: (win) => { win.requestIdleCallback = (fn) => { idleCalls++; fn(); }; },
  });
  assert.ok(idleCalls > 0, "the idle-deferred setup went through requestIdleCallback");
  assert.ok(w.document.querySelector(".code-select").classList.contains("js-fully-loaded"),
    "the deferred code-select enrichment still ran");
});

// ---- theme edge paths -----------------------------------------------------------------------

test("dark-mode toggle returns to light on a second click", () => {
  const w = load('<a href="#" data-darkmode>t</a>');
  const root = w.document.documentElement;
  const link = w.document.querySelector("[data-darkmode]");
  const click = () => link.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  click();
  assert.equal(root.getAttribute("data-theme"), "dark");
  click();
  assert.equal(root.getAttribute("data-theme"), "light", "second click flips dark -> light");
  assert.equal(w.localStorage.getItem("theme"), "light");
});

test("applyStoredTheme honours prefers-color-scheme:dark when nothing is stored", () => {
  const w = load("<p>x</p>", {
    preEval: (win) => { win.matchMedia = () => ({ matches: true, addEventListener() {}, addListener() {} }); },
  });
  assert.equal(w.document.documentElement.getAttribute("data-theme"), "dark",
    "the system dark preference applies the dark theme with no stored choice");
});

test("applyStoredTheme honours prefers-color-scheme:dark when storage is blocked", () => {
  const w = load("<p>x</p>", {
    preEval: (win) => {
      win.matchMedia = () => ({ matches: true, addEventListener() {}, addListener() {} });
      // Blocked storage: the browser throws on the property access itself.
      Object.defineProperty(win, "localStorage",
        { get() { throw new win.DOMException("denied", "SecurityError"); }, configurable: true });
    },
  });
  assert.equal(w.document.documentElement.getAttribute("data-theme"), "dark",
    "the system dark preference applies the dark theme with storage blocked");
});

// ---- copy widgets: clipboard + selection fallbacks ------------------------------------------

test("code-select copy uses the async clipboard API when present (marks copied, swaps glyph)", async () => {
  const w = load('<span class="code-select" data-code="hello">x</span>', {
    preEval: (win) => { win.navigator.clipboard = { writeText: () => Promise.resolve() }; },
  });
  const cs = w.document.querySelector(".code-select");
  const btn = cs.querySelector(".cbutton");
  btn.dispatchEvent(new w.Event("click", { bubbles: true }));
  await tick();
  assert.ok(cs.classList.contains("copied"), "a successful clipboard write marks copied");
  assert.ok(btn.classList.contains("fa-check"), "the glyph swaps to a check on copy");
});

test("code-select copy falls back to selecting the text when the clipboard write rejects", async () => {
  const w = load('<span class="code-select" data-code="hello">x</span>', {
    preEval: (win) => { win.navigator.clipboard = { writeText: () => Promise.reject(new Error("denied")) }; },
  });
  const cs = w.document.querySelector(".code-select");
  cs.querySelector(".cbutton").dispatchEvent(new w.Event("mouseenter"));
  cs.querySelector(".cbutton").dispatchEvent(new w.Event("click", { bubbles: true }));
  await tick();
  assert.equal(cs.querySelector(".tooltip2").__popoverOpen, false, "a tap has no leave that closes the hint");
  assert.ok(!cs.classList.contains("copied"), "a rejected clipboard write does not claim success");
  assert.ok(w.getSelection().rangeCount > 0, "the code text is selected as the fallback");
});

test("code-select copy tolerates a null getSelection (still flashes copied)", () => {
  const w = load('<span class="code-select" data-code="x">x</span>', {
    preEval: (win) => { win.getSelection = () => null; },
  });
  const cs = w.document.querySelector(".code-select");
  cs.querySelector(".cbutton").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.ok(cs.classList.contains("copied"), "no selection available -> still marks copied, no throw");
});

test("print button swallows a throwing window.print", () => {
  const w = load('<button data-action="print">P</button>');
  w.print = () => { throw new Error("no print"); };
  assert.doesNotThrow(() => w.document.querySelector('[data-action="print"]')
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true })),
    "a throwing print is caught, not propagated");
});

// ---- hash -> details / nav + tools toggles --------------------------------------------------

test("openHashDetails opens a <details> that encloses the hash target", () => {
  const w = load('<details id="box"><summary>H</summary><p id="inner">body</p></details>', { hash: "#inner" });
  assert.ok(w.document.getElementById("box").open, "the enclosing details opens for the fragment target");
});

test("nav toggle click handler: nav-link + outside clicks close, other header clicks keep open", () => {
  const w = load('<header class="site-header"><div class="site-header-inner">' +
    '<input type="checkbox" id="nav-toggle" class="nav-toggle">' +
    '<nav class="site-nav"><a href="#x">link</a></nav>' +
    '<span class="brand">B</span></div></header><main>body</main>');
  const cb = w.document.getElementById("nav-toggle");
  cb.checked = true;
  w.document.querySelector(".brand").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, true, "a non-link header click keeps the menu open");
  w.document.querySelector(".site-nav a").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, false, "choosing a nav link closes the menu");
  cb.checked = true;
  w.document.querySelector("main").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, false, "an outside click closes the menu");
  w.document.querySelector("main").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, false, "a click while already closed is a no-op");
});

test("tools supermenu toggle: inside stays open; tools-item link, outside tap and Escape close", () => {
  const w = load('<div class="tools"><input type="checkbox" id="tools-toggle">' +
    '<div class="tools-menu"><a class="tools-item" href="/x">item</a><span class="pad">p</span></div>' +
    '</div><main>out</main>');
  const cb = w.document.getElementById("tools-toggle");
  cb.checked = true;
  w.document.querySelector(".pad").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, true, "a tap inside the menu keeps it open");
  w.document.querySelector("a.tools-item").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, false, "choosing a tools-item closes the menu");
  cb.checked = true;
  w.document.querySelector("main").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, false, "an outside tap closes the menu");
  cb.checked = true;
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.equal(cb.checked, false, "Escape closes the menu");
  w.document.querySelector("main").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.equal(cb.checked, false, "a click while already closed is a no-op");
});

test("back-to-top: click smooth-scrolls to top; scrolling near the top re-hides it", () => {
  let scrolledTop = 0, lastBehavior = null;
  const w = load('<main>x</main><a class="back-to-top" href="#top">Top</a>');
  w.scrollTo = (o) => { if (o && o.top === 0) { scrolledTop++; lastBehavior = o.behavior; } };
  const btn = w.document.querySelector(".back-to-top");
  Object.defineProperty(w, "scrollY", { value: 800, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(btn.classList.contains("btt-hidden"), false, "revealed past the threshold");
  const ev = new w.MouseEvent("click", { bubbles: true, cancelable: true });
  btn.dispatchEvent(ev);
  assert.ok(ev.defaultPrevented, "click is intercepted");
  assert.equal(scrolledTop, 1, "click smooth-scrolls to the top");
  assert.equal(lastBehavior, "smooth", "smooth scroll by default (no reduced-motion)");
  Object.defineProperty(w, "scrollY", { value: 100, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(btn.classList.contains("btt-hidden"), true, "re-hidden when scrolled back near the top");
});

test("back-to-top: reduced-motion makes the scroll-to-top instant (behavior auto)", () => {
  // Covers the reduced-motion branch of the click handler: matchMedia present AND matching ->
  // behavior "auto" instead of "smooth" (the default test above has no matchMedia -> smooth).
  let lastBehavior = null;
  const w = load('<main>x</main><a class="back-to-top" href="#top">Top</a>');
  w.matchMedia = (q) => ({ matches: /prefers-reduced-motion/.test(q) });
  w.scrollTo = (o) => { lastBehavior = o && o.behavior; };
  const btn = w.document.querySelector(".back-to-top");
  const ev = new w.MouseEvent("click", { bubbles: true, cancelable: true });
  btn.dispatchEvent(ev);
  assert.ok(ev.defaultPrevented, "click is intercepted");
  assert.equal(lastBehavior, "instant", "reduced-motion -> forced instant jump (behavior instant, not auto)");
});

test("back-to-top: a POINTER click releases focus so the control does not linger at the top", () => {
  // A pointer click focuses the <a>; without releasing it, the focus-guard would suppress the
  // scroll-to-top's own hide(), leaving the control sitting (and catching clicks) at the top.
  // detail > 0 marks a pointer click (keyboard-activated clicks report detail 0).
  const w = load('<main>x</main><a class="back-to-top" href="#top">Top</a>');
  w.scrollTo = () => {};
  const btn = w.document.querySelector(".back-to-top");
  Object.defineProperty(w, "scrollY", { value: 800, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  btn.focus();
  assert.equal(w.document.activeElement, btn, "focused before the click");
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true, detail: 1 }));
  assert.notEqual(w.document.activeElement, btn, "pointer click released focus");
  Object.defineProperty(w, "scrollY", { value: 100, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(btn.classList.contains("btt-hidden"), true, "hidden once near the top after the click");
});

test("back-to-top: a KEYBOARD activation keeps focus (not discarded to the body)", () => {
  // Keyboard-activated clicks report detail 0, so the control keeps focus -- blurring a keyboard
  // user mid-navigation would discard their place rather than move it to a sensible target.
  const w = load('<main>x</main><a class="back-to-top" href="#top">Top</a>');
  w.scrollTo = () => {};
  const btn = w.document.querySelector(".back-to-top");
  Object.defineProperty(w, "scrollY", { value: 800, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  btn.focus();
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true, detail: 0 }));
  assert.equal(w.document.activeElement, btn, "keyboard activation kept focus on the control");
});

test("back-to-top: a focused control is not hidden by the threshold/idle hide", () => {
  // Covers the focus-guard in hide(): while the control holds keyboard focus, a hide (idle
  // timer or scroll-below-threshold) is a no-op, so focus is never yanked mid-activation.
  const w = load('<main>x</main><a class="back-to-top" href="#top">Top</a>');
  const btn = w.document.querySelector(".back-to-top");
  Object.defineProperty(w, "scrollY", { value: 800, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(btn.classList.contains("btt-hidden"), false, "shown past the threshold");
  btn.focus();
  assert.equal(w.document.activeElement, btn, "control holds focus");
  Object.defineProperty(w, "scrollY", { value: 100, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  assert.equal(btn.classList.contains("btt-hidden"), false, "focused control stays shown");
});

test("back-to-top: blur near the top re-hides it; blur while scrolled down does not", () => {
  // Covers both sides of the blur handler's threshold check.
  const w = load('<main>x</main><a class="back-to-top" href="#top">Top</a>');
  const btn = w.document.querySelector(".back-to-top");
  Object.defineProperty(w, "scrollY", { value: 800, configurable: true });
  w.dispatchEvent(new w.Event("scroll"));
  btn.focus();
  btn.blur();
  assert.equal(btn.classList.contains("btt-hidden"), false, "blur while scrolled down keeps it shown");
  btn.focus();
  Object.defineProperty(w, "scrollY", { value: 100, configurable: true });
  btn.blur();
  assert.equal(btn.classList.contains("btt-hidden"), true, "blur near the top re-hides it");
});

// ---- search: root prefix, degradation, Enter/best-match -------------------------------------

test("rootPrefix is empty when no script resembles app.js (search href stays unprefixed)", async () => {
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",
    headExtra: "<script></script>",
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall" }],
  });
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(w.document.querySelector(".search-results li:not(.search-all) a").getAttribute("href"), "wiki/Firewall",
    "no app.js-like script (and a src-less one) -> empty root prefix");
});

test("search degrades to an empty index when no search-index carrier is present", async () => {
  const w = load('<input id="search-input">');
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(w.document.querySelectorAll(".search-results li").length, 0, "no carrier -> no results, no throw");
});

test("search tolerates a non-ok index fetch (empty index, no throw)", async () => {
  const w = load('<input id="search-input">', { searchIndex: null });  // carrier present, fetch resolves !ok
  const input = w.document.getElementById("search-input");
  input.value = "fire";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(w.document.querySelectorAll(".search-results li").length, 0, "non-ok fetch -> empty index");
});

// location.assign is non-configurable in jsdom (cannot be spied), but a pure-hash target IS
// navigated (jsdom implements hash-only navigation). With root="" (a non-app.js script) the
// best-match href is a bare "#frag", so the Enter navigation is observable as location.hash.
test("search Enter navigates to the best match: exact title beats a substring hit", async () => {
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",   // no app.js match -> rootPrefix "" -> bare-hash hrefs
    searchIndex: [{ t: "Firewall API", u: "#firewall-api" }, { t: "API", u: "#api" }],
  });
  const input = w.document.getElementById("search-input");
  input.focus();
  await tick();
  input.value = "api";
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  await tick();
  assert.equal(w.location.hash, "#api", "exact (case-insensitive) title match wins over the substring");
});

test("search Enter: among same-tier (infix) matches the shorter title wins (ranked bestMatch)", async () => {
  // No exact/prefix match for "xy" -> all three are infix (tier 2); the ranked bestMatch must pick
  // the SHORTEST title ("CxyD"), exercising the tie-break both ways (the longer earlier match is
  // replaced; the longer later one is not).
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",   // no app.js match -> rootPrefix "" -> bare-hash hrefs
    searchIndex: [
      { t: "AxyB longer title", u: "#long" },
      { t: "CxyD", u: "#short" },
      { t: "ExyFghij", u: "#long2" },
    ],
  });
  const input = w.document.getElementById("search-input");
  input.focus();
  await tick();
  input.value = "xy";
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  await tick();
  assert.equal(w.location.hash, "#short", "shortest same-tier (infix) title wins the Enter best-match");
});

test("search Enter: substring fallback; short, non-Enter, IME and no-match presses are inert", async () => {
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",
    searchIndex: [{ t: "Firewall", u: "#firewall" }],
  });
  const input = w.document.getElementById("search-input");
  input.focus();
  await tick();
  input.value = "fire";
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  await tick();
  assert.equal(w.location.hash, "#firewall", "falls back to the first substring match");
  // Reset the observable, then prove every inert case leaves the hash untouched.
  w.location.hash = "#sentinel";
  input.value = "f";                        // sub-2 chars
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  input.value = "fire";
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "a" }));     // non-Enter
  const ime = new w.KeyboardEvent("keydown", { key: "Enter" });          // IME composition
  Object.defineProperty(ime, "isComposing", { value: true });
  input.dispatchEvent(ime);
  input.value = "zzzznomatch";              // no match -> bestMatch null
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  await tick();
  assert.equal(w.location.hash, "#sentinel",
    "no navigation from a short query, a non-Enter key, an IME-composing Enter, or a no-match query");
});

test("search Enter unifies with the dropdown: an unsafe top-ranked target is skipped, not a dead Enter", async () => {
  // bestMatch and the dropdown share ONE source of truth (rankedTitleIds + navSafe): the
  // top-ranked id ("Xy", exact) has a cross-origin (unsafe) target, so the dropdown drops it
  // AND Enter falls through to the next ranked NAV-SAFE row ("XyZ"). The old split bestMatch
  // returned the unsafe href (exact-returns-first, no navSafe filter) and Enter no-op'd when
  // location.assign's navSafe gate rejected it -- Enter and the visible first row disagreed.
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",   // rootPrefix "" -> bare hrefs; the absolute one stays cross-origin
    searchIndex: [
      { t: "Xy", u: "https://evil.example/" },   // exact tier 0, ranks first, but navSafe(false) rejects it
      { t: "XyZ", u: "#safe" },                  // prefix tier 1, the first NAV-SAFE row
    ],
  });
  const input = w.document.getElementById("search-input");
  input.focus();
  await tick();
  input.value = "xy";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(w.document.querySelector(".search-results li:not(.search-all) a").getAttribute("href"), "#safe",
    "dropdown drops the unsafe top-ranked row; its first row is the safe one");
  w.location.hash = "#sentinel";
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  await tick();
  assert.equal(w.location.hash, "#safe",
    "Enter navigates to the dropdown's first safe row, not a no-op on the unsafe top match");
});

test("search hides and clears results for a sub-2-character query", async () => {
  const w = load('<input id="search-input">', { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }] });
  const input = w.document.getElementById("search-input");
  const results = () => w.document.querySelector(".search-results");
  input.value = "fire"; input.dispatchEvent(new w.Event("input")); await tick();
  assert.equal(results().hidden, false, "results shown for a real query");
  input.value = "f"; input.dispatchEvent(new w.Event("input")); await tick();
  assert.ok(results().hidden && results().children.length === 0, "short query hides and clears the results");
});

// ---- search combobox keyboard navigation (ARIA list-autocomplete) --------------------------
// Open a 3-result dropdown ("al" hits Alpha, Alfie, Album -- all prefix, equal length, so the
// ranked order equals index order) and return the pieces.
// Forces document.readyState=complete so app.js's ready() takes the IMMEDIATE single-init path:
// jsdom otherwise fires its OWN DOMContentLoaded on top of the harness's manual one, double-running
// initSearch into two widgets (two keydown handlers) -- a harness artifact, not production (where
// the script inits once). The combobox logic is identical on either ready() branch.
async function comboOpen(extra) {
  extra = extra || {};
  const userPre = extra.preEval;
  const opts = Object.assign({
    searchIndex: [{ t: "Alpha", u: "wiki/Alpha/" }, { t: "Alfie", u: "wiki/Alfie/" },
                  { t: "Album", u: "wiki/Album/" }],
  }, extra);
  opts.preEval = (win) => {
    Object.defineProperty(win.document, "readyState", { value: "complete", configurable: true });
    if (userPre) userPre(win);
  };
  const w = load('<input id="search-input">', opts);
  const input = w.document.getElementById("search-input");
  input.value = "al";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  return { w: w, input: input, results: w.document.querySelector(".search-results") };
}
const keydown = (w, el, key, extra) => {
  const e = new w.KeyboardEvent("keydown", { key: key, bubbles: true, cancelable: true });
  if (extra) for (const k of Object.keys(extra)) Object.defineProperty(e, k, { value: extra[k] });
  el.dispatchEvent(e);
  return e;
};

test("search combobox: ARIA roles/attrs wire up and aria-expanded tracks the dropdown", async () => {
  const { w, input, results } = await comboOpen();
  assert.equal(input.getAttribute("role"), "combobox");
  assert.equal(input.getAttribute("aria-autocomplete"), "list");
  assert.ok(results.id, "listbox has an id");
  assert.equal(input.getAttribute("aria-controls"), results.id, "input points at the listbox");
  assert.equal(results.getAttribute("role"), "listbox");
  assert.ok(results.getAttribute("aria-label"), "the listbox has an accessible name");
  assert.equal(input.getAttribute("aria-expanded"), "true", "expanded while results show");
  const first = results.children[0];
  assert.equal(first.getAttribute("role"), "option");
  assert.equal(first.getAttribute("aria-selected"), "false", "options start unselected");
  assert.ok(first.id, "each option carries an id for aria-activedescendant");
  assert.equal(input.getAttribute("aria-activedescendant"), "", "nothing active until an arrow press");
  input.value = "a"; input.dispatchEvent(new w.Event("input")); await tick();
  assert.equal(input.getAttribute("aria-expanded"), "false", "collapsed for a sub-2-char query");
});

test("search combobox: ArrowDown cycles none -> first .. last -> none -> first, painting the active option", async () => {
  // Stub scrollIntoView (jsdom omits it) so the active-option "scroll into view" call runs here;
  // the other arrow tests leave it absent, covering the guard's other branch.
  let scrolled = 0;
  const { w, input, results } = await comboOpen({
    preEval: (win) => { win.Element.prototype.scrollIntoView = function (o) { scrolled++; this.__arg = o; }; },
  });
  const a0 = results.children[0].firstElementChild;
  keydown(w, input, "ArrowDown");
  assert.equal(input.getAttribute("aria-activedescendant"), results.children[0].id, "first ArrowDown activates option 0");
  assert.equal(results.children[0].getAttribute("aria-selected"), "true");
  assert.ok(scrolled > 0, "the active option is scrolled into view");
  assert.equal(results.children[0].__arg.block, "nearest", "scrolled with block:nearest (minimal scroll)");
  assert.equal(a0.style.outlineOffset, "-2px", "active option painted with the inset ring (offset reliably stored)");
  keydown(w, input, "ArrowDown");
  assert.equal(input.getAttribute("aria-activedescendant"), results.children[1].id, "steps to option 1");
  assert.equal(results.children[0].getAttribute("aria-selected"), "false", "previous option deselected");
  assert.equal(a0.style.outlineOffset, "", "previous option's paint cleared");
  keydown(w, input, "ArrowDown");   // option 2 (Album)
  assert.equal(input.getAttribute("aria-activedescendant"), results.children[2].id);
  keydown(w, input, "ArrowDown");   // option 3 -- the "search for all" footer (last option)
  assert.equal(input.getAttribute("aria-activedescendant"), results.children[3].id, "the footer is the last navigable option");
  assert.ok(results.children[3].classList.contains("search-all"), "the last option is the search-for-all footer");
  keydown(w, input, "ArrowDown");   // wrap off the end -> none (the typed query)
  assert.equal(input.getAttribute("aria-activedescendant"), "", "stepping past the last option returns to the query");
  assert.equal(results.querySelectorAll('[aria-selected="true"]').length, 0, "no option selected at the none step");
  keydown(w, input, "ArrowDown");   // re-enter at the top
  assert.equal(input.getAttribute("aria-activedescendant"), results.children[0].id, "re-enters the list at the first option");
});

test("search combobox: ArrowUp enters at the last option and steps back up to none", async () => {
  const { w, input, results } = await comboOpen();
  keydown(w, input, "ArrowUp");
  assert.equal(input.getAttribute("aria-activedescendant"),
    results.children[results.children.length - 1].id, "ArrowUp from none activates the LAST option (the footer)");
  // from the footer (last), step up through Album, Alfie, Alpha to the first option.
  keydown(w, input, "ArrowUp"); keydown(w, input, "ArrowUp"); keydown(w, input, "ArrowUp");
  assert.equal(input.getAttribute("aria-activedescendant"), results.children[0].id, "stepped up to the first option");
  keydown(w, input, "ArrowUp");                                  // -> none
  assert.equal(input.getAttribute("aria-activedescendant"), "", "ArrowUp from the first option returns to the query");
});

test("search combobox: Enter follows the active option's href, overriding the bestMatch", async () => {
  // root="" (no app.js-like script) -> bare-hash hrefs, which jsdom actually navigates.
  const { w, input, results } = await comboOpen({
    appSrc: "../../vendor-bundle.js",
    searchIndex: [{ t: "Alpha", u: "#alpha" }, { t: "Alfie", u: "#alfie" }, { t: "Album", u: "#album" }],
  });
  keydown(w, input, "ArrowDown"); keydown(w, input, "ArrowDown");   // activate option 1 (Alfie)
  assert.equal(input.getAttribute("aria-activedescendant"), results.children[1].id, "Alfie is the active option");
  keydown(w, input, "Enter");
  await tick();
  assert.equal(w.location.hash, "#alfie", "Enter navigates to the highlighted option, not the first-row bestMatch");
});

test("search combobox: two-stage Escape owns both stages and never leaks to other layers", async () => {
  // The search OWNS its Escape, so neither stage reaches the document-level Escape handlers that
  // also close the nav / tools / toast / modal. Stage 1 (field has text): one Escape empties the
  // field + hides the dropdown but LEAVES the overlay open and focused to retype (clearField ->
  // closeResults, no uncheck). Stage 2 (field already clear, overlay still open): the INPUT handler
  // closeSearch'es, unchecking the toggle. Both stages stopPropagation, so the co-open nav drawer
  // stays up. readyState=complete -> single init. Canary: pre-fix app.js collapsed the overlay on
  // the FIRST Escape, and its stage-2 Escape PROPAGATED to the document handlers, unchecking the nav.
  const w = load(
    '<header class="site-header"><div class="site-header-inner">' +
      '<input type="checkbox" id="nav-toggle" class="nav-toggle">' +
      '<nav class="site-nav"><a href="#x">link</a></nav>' +
      '<span class="site-search"><input type="checkbox" id="search-toggle"><input id="search-input"></span>' +
    '</div></header><main>body</main>',
    { searchIndex: [{ t: "Alpha", u: "wiki/Alpha/" }, { t: "Album", u: "wiki/Album/" }],
      preEval: (win) => Object.defineProperty(win.document, "readyState", { value: "complete", configurable: true }) });
  const navToggle = w.document.getElementById("nav-toggle");
  const toggle = w.document.getElementById("search-toggle");
  const input = w.document.getElementById("search-input");
  const results = w.document.querySelector(".search-results");
  navToggle.checked = true;   // nav drawer co-open with the search overlay
  toggle.checked = true;
  input.value = "al"; input.dispatchEvent(new w.Event("input")); await tick();
  assert.ok(!results.hidden, "dropdown open after a query");
  keydown(w, input, "Escape");
  assert.equal(input.value, "", "stage 1: Escape CLEARS the field (not the old keep-query behaviour)");
  assert.ok(results.hidden, "stage 1: Escape hides the dropdown");
  assert.equal(results.children.length, 0, "and clears its rows");
  assert.equal(input.getAttribute("aria-expanded"), "false");
  assert.equal(toggle.checked, true, "stage 1: overlay STAYS open (closeResults does not collapse the lens)");
  assert.equal(navToggle.checked, true, "stage 1: stopPropagation keeps the co-open nav drawer up");
  // Stage 2: a second Escape on the now-empty field closeSearch'es from the INPUT handler and
  // stopPropagation's, so only the search collapses -- the nav drawer is untouched.
  keydown(w, input, "Escape");
  assert.equal(toggle.checked, false, "stage 2: the empty-field Escape collapses the search overlay");
  assert.equal(input.value, "", "and leaves the field empty");
  assert.equal(navToggle.checked, true, "stage 2: closeSearch runs in the INPUT handler + stopPropagation -- the nav drawer is NOT closed");
});

test("search combobox: on the desktop tier a STALE checked toggle does NOT swallow Escape", () => {
  // A toggle left :checked from a prior narrow width is STALE on the desktop tier (there the toggle
  // is display:none and the field is persistent, so the style.css reveal is mobile-scoped). Stage 2
  // is compact-tier-gated on matchMedia("(min-width:960px)"), so an Escape on the empty desktop field
  // PROPAGATES to the document handlers -- a co-open layer (here the nav drawer) still closes.
  // Canary: pre-fix app.js read the stale checked toggle as an open overlay and consumed the Escape,
  // so the nav drawer stayed up. matchMedia is read lazily in the handler, so stubbing it post-load is fine.
  const w = load(
    '<header class="site-header"><div class="site-header-inner">' +
      '<input type="checkbox" id="nav-toggle" class="nav-toggle">' +
      '<nav class="site-nav"><a href="#x">link</a></nav>' +
      '<span class="site-search"><input type="checkbox" id="search-toggle"><input id="search-input"></span>' +
    '</div></header><main>body</main>');
  w.matchMedia = (q) => ({ matches: /min-width:\s*960px/.test(q), media: q, addEventListener() {}, addListener() {} });
  const navToggle = w.document.getElementById("nav-toggle");
  const toggle = w.document.getElementById("search-toggle");
  const input = w.document.getElementById("search-input");
  const results = w.document.querySelector(".search-results");
  navToggle.checked = true;   // a co-open layer on the desktop tier
  toggle.checked = true;      // STALE: checked, but the desktop tier hides the toggle (no overlay)
  assert.equal(input.value, "", "empty field");
  assert.ok(results.hidden, "dropdown closed");
  keydown(w, input, "Escape");
  assert.equal(navToggle.checked, false, "Escape PROPAGATES to the nav handler, not swallowed by the stale search toggle");
});

test("search combobox: mouse hover syncs the active option; hovering the panel padding is a no-op", async () => {
  const { w, input, results } = await comboOpen();
  const second = results.children[1];
  const mousemove = (target) => target.dispatchEvent(new w.MouseEvent("mousemove", { bubbles: true }));
  mousemove(second.firstElementChild);   // hover the <a> inside option 1
  assert.equal(input.getAttribute("aria-activedescendant"), second.id, "hover makes the pointed row the active option");
  assert.equal(second.getAttribute("aria-selected"), "true");
  assert.equal(second.firstElementChild.style.outlineOffset, "-2px", "hovered row shares the keyboard highlight");
  mousemove(results);   // target is the <ul> itself -> no <li> ancestor -> ignored
  assert.equal(input.getAttribute("aria-activedescendant"), second.id, "moving over the panel padding does not change the active option");
});

test("search combobox: a new query resets the active option (no dangling aria-activedescendant)", async () => {
  const { w, input, results } = await comboOpen();
  keydown(w, input, "ArrowDown");
  assert.ok(input.getAttribute("aria-activedescendant"), "an option is active after ArrowDown");
  input.value = "alb"; input.dispatchEvent(new w.Event("input")); await tick();   // narrows to Album
  assert.equal(input.getAttribute("aria-activedescendant"), "", "active option reset on the new render");
  assert.equal(results.querySelectorAll('[aria-selected="true"]').length, 0, "no stale selection survives the re-render");
});

test("search combobox: arrows are inert while hidden and ignored mid-IME (keyCode 229)", async () => {
  const { w, input, results } = await comboOpen();
  input.value = "a"; input.dispatchEvent(new w.Event("input")); await tick();   // collapse (short query)
  assert.ok(results.hidden, "dropdown hidden for the short query");
  keydown(w, input, "ArrowDown");
  assert.equal(input.getAttribute("aria-activedescendant"), "", "ArrowDown is inert while the dropdown is hidden");
  input.value = "al"; input.dispatchEvent(new w.Event("input")); await tick();   // reopen
  keydown(w, input, "ArrowDown", { keyCode: 229 });   // IME keydown
  assert.equal(input.getAttribute("aria-activedescendant"), "", "a 229-keyCode ArrowDown does not move the highlight");
});

// ---- storage resilience (every localStorage access is try/caught) ---------------------------

test("storage failures are swallowed: theme, banners, sitenotice and the viewer all degrade", () => {
  const boom = () => { throw new Error("blocked"); };
  const throwing = { get length() { boom(); }, getItem: boom, setItem: boom, removeItem: boom, clear: boom, key: boom };
  const w = load(
    '<a href="#" data-darkmode>t</a>' +
    '<div class="bottom-stack">' +
    '<input type="checkbox" id="consent-dismiss-cb" class="banner-dismiss-cb">' +
    '<div class="consent-banner"><label for="consent-dismiss-cb" data-consent-dismiss>OK</label></div>' +
    '<input type="checkbox" id="stage-dismiss-cb" class="banner-dismiss-cb">' +
    '<div class="stage-banner"><label for="stage-dismiss-cb" data-stage-dismiss>OK</label></div>' +
    '</div>' +
    '<input type="checkbox" id="sitenotice-dismiss-cb" class="banner-dismiss-cb">' +
    '<div id="siteNotice"><div class="sitenotice-banner" data-banner-id="9">p</div></div>' +
    '<div data-storage-viewer></div>',
    { preEval: (win) => Object.defineProperty(win, "localStorage", { value: throwing, configurable: true }) });
  w.document.querySelector("[data-darkmode]").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(w.document.documentElement.getAttribute("data-theme"), "dark", "theme flips in-memory despite storage throwing");
  const cc = w.document.getElementById("consent-dismiss-cb"); cc.checked = true;
  assert.doesNotThrow(() => cc.dispatchEvent(new w.Event("change", { bubbles: true })), "consent change swallows the throw");
  const sc = w.document.getElementById("stage-dismiss-cb"); sc.checked = true;
  assert.doesNotThrow(() => sc.dispatchEvent(new w.Event("change", { bubbles: true })), "stage change swallows the throw");
  const nc = w.document.getElementById("sitenotice-dismiss-cb"); nc.checked = true;
  assert.doesNotThrow(() => nc.dispatchEvent(new w.Event("change", { bubbles: true })), "sitenotice change swallows the throw");
  assert.ok(/unavailable/i.test(w.document.querySelector("[data-storage-viewer]").textContent),
    "the storage viewer reports unavailability instead of crashing");
});

// ---- bottom-stack lift ----------------------------------------------------------------------

test("bottom-stack lift: ResizeObserver-driven (no init-time forced reflow), lifts back-to-top", () => {
  const w = load('<div class="bottom-stack"><div class="stage-banner">s</div></div>' +
    '<a class="back-to-top" href="#top">Top</a>');
  const btt = w.document.querySelector(".back-to-top");
  const stack = w.document.querySelector(".bottom-stack");
  // The stack is measured in a ResizeObserver callback (runs AFTER the browser's layout), NOT
  // synchronously at init, where an offsetHeight read forces a ~51ms reflow. So observe() sets
  // nothing; firing the RO is the frame's measure delivery (init + resize + any banner-dismiss
  // reflow all route through it).
  const ro = w.__resizeObservers.find((o) => o.targets.includes(stack));
  assert.ok(ro, "a ResizeObserver observes the bottom-stack");
  ro.cb();
  assert.ok(/px$/.test(btt.style.bottom), "back-to-top is lifted above the stack");
});

test("bottom-stack lift: no-ResizeObserver fallback recomputes on resize (rAF-coalesced)", async () => {
  const w = load('<div class="bottom-stack"><div class="stage-banner">s</div></div>' +
    '<a class="back-to-top" href="#top">Top</a>',
    { preEval: (win) => { delete win.ResizeObserver; } });
  const btt = w.document.querySelector(".back-to-top");
  // No RO: the first read is rAF-deferred (still no SYNCHRONOUS init reflow) and a resize
  // recomputes, coalesced to one remeasure per frame (the second resize returns early).
  w.dispatchEvent(new w.Event("resize"));
  w.dispatchEvent(new w.Event("resize"));
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(/px$/.test(btt.style.bottom), "back-to-top is lifted above the stack");
});

test("bottom-stack lift: reads the cached border-box blockSize (no offsetHeight reflow) when present", () => {
  const w = load('<div class="bottom-stack"><div class="stage-banner">s</div></div>' +
    '<a class="back-to-top" href="#top">Top</a>');
  const stack = w.document.querySelector(".bottom-stack");
  const btt = w.document.querySelector(".back-to-top");
  const ro = w.__resizeObservers.find((o) => o.targets.includes(stack));
  assert.ok(ro, "a ResizeObserver observes the bottom-stack");
  // A real RO delivery carries the border-box blockSize; app.js reads it from the cache instead of
  // forcing an offsetHeight reflow. jsdom offsetHeight stays 0, so a lift by 50px PROVES the
  // cached-blockSize path ran (not the offsetHeight fallback).
  ro.cb([{ target: stack, borderBoxSize: [{ inlineSize: 0, blockSize: 50 }], contentBoxSize: [{ inlineSize: 0 }] }]);
  assert.equal(btt.style.bottom, "70px", "back-to-top lifted to blockSize + 20");
  // Height added to the page after load makes a #fragment jump miss its target.
  assert.equal(w.document.body.getAttribute("style"), null, "the page's own height is left alone");
});

test("bottom-stack lift: batched measure collapses when the stack leaves the DOM (no throw)", () => {
  const w = load('<div class="bottom-stack"><div class="stage-banner">s</div></div>' +
    '<a class="back-to-top" href="#top">Top</a>');
  const stack = w.document.querySelector(".bottom-stack");
  const btt = w.document.querySelector(".back-to-top");
  const ro = w.__resizeObservers.find((o) => o.targets.includes(stack));
  assert.ok(ro, "a ResizeObserver observes the bottom-stack");
  stack.remove();  // a later RO delivery fires after the stack left the DOM
  assert.doesNotThrow(() => ro.cb());
  assert.equal(btt.style.bottom, "20px", "no stack -> back-to-top resets to the 20px floor");
});

test("bottom-stack remeasure tolerates no stack present (consent banner outside a bottom-stack)", () => {
  // The consent change handler calls remeasure unconditionally; with no .bottom-stack it must
  // leave a (missing) back-to-top alone -- no throw.
  const w = load('<input type="checkbox" id="consent-dismiss-cb" class="banner-dismiss-cb">' +
    '<div class="consent-banner"><label for="consent-dismiss-cb" data-consent-dismiss>OK</label></div>');
  const cb = w.document.getElementById("consent-dismiss-cb");
  cb.checked = true;
  assert.doesNotThrow(() => cb.dispatchEvent(new w.Event("change", { bubbles: true })));
});

// ---- banner pre-checks ----------------------------------------------------------------------

test("stage banner: a persisted dismissal pre-checks the box on load", () => {
  const w = load('<div class="bottom-stack">' +
    '<input type="checkbox" id="stage-dismiss-cb" class="banner-dismiss-cb">' +
    '<div class="stage-banner"><label for="stage-dismiss-cb" data-stage-dismiss>OK</label></div></div>',
    { storage: { "stage-notice-dismissed": "1" } });
  assert.ok(w.document.getElementById("stage-dismiss-cb").checked, "persisted stage dismissal pre-checks the box");
});

test("sitenotice: inert when there is no banner with a data-banner-id", () => {
  const w = load('<input type="checkbox" id="sitenotice-dismiss-cb" class="banner-dismiss-cb">' +
    '<div id="siteNotice"><p>no banner id here</p></div>');
  const cb = w.document.getElementById("sitenotice-dismiss-cb");
  cb.checked = true;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("sitenotice-dismissed"), null,
    "no banner with a data-banner-id -> no change listener wired, nothing stored, no throw");
});

test("sitenotice: a banner with an empty id still wires dismissal", () => {
  const w = load('<input type="checkbox" id="sitenotice-dismiss-cb" class="banner-dismiss-cb">' +
    '<div id="siteNotice"><div class="sitenotice-banner" data-banner-id="">p</div></div>');
  const cb = w.document.getElementById("sitenotice-dismiss-cb");
  cb.checked = true;
  cb.dispatchEvent(new w.Event("change", { bubbles: true }));
  assert.equal(w.localStorage.getItem("sitenotice-dismissed"), "", "stores the empty id");
});

// ---- fly-in toast: real (non-test) scheduling + close keyboard + transitionend --------------

test("fly-in toast (non-test): December uses the shorter wait; a fresh visitor is scheduled", () => {
  const waits = [];
  load('<div id="fly-in-notification-panel" hidden><button class="close-panel">x</button></div>', {
    preEval: (win) => {
      const R = win.Date;
      win.Date = class extends R { getMonth() { return 11; } };   // December
      win.Date.now = R.now;
      win.setTimeout = (fn, ms) => { waits.push(ms); return 0; };  // capture the schedule, do not fire
    },
  });
  assert.ok(waits.includes(60000), "December schedules the slide-in after the shortened 60s wait");
});

test("fly-in toast (non-test): a recent dismissal suppresses the toast", () => {
  const now = 1700000000000;
  const w = load('<div id="fly-in-notification-panel" hidden><button class="close-panel">x</button></div>', {
    storage: { "flyin-last-dismissed": String(now - 1000) },
    preEval: (win) => { const R = win.Date; win.Date = class extends R {}; win.Date.now = () => now; },
  });
  assert.equal(w.document.getElementById("fly-in-notification-panel").hidden, true,
    "a dismissal within the window keeps the toast hidden (no schedule)");
});

// ---- modal focus trap + close affordances ---------------------------------------------------

test("modal focus trap: Tab wraps to the first, Shift+Tab wraps to the last focusable", () => {
  const w = load('<button data-modal-open="m1">open</button>' +
    '<div id="m1" class="mini-modal" hidden><div class="underlay"></div>' +
    '<button class="mm-close">x</button><a href="#a">A</a><a href="#b">B</a></div>');
  w.document.querySelector("[data-modal-open]").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const m = w.document.getElementById("m1");
  // jsdom computes no layout, so present the dialog controls as visible (offsetParent !== null).
  const items = [...m.querySelectorAll("button, a[href]")];
  items.forEach((el) => Object.defineProperty(el, "offsetParent", { value: w.document.body, configurable: true }));
  const first = items[0], last = items[items.length - 1];
  last.focus();
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
  assert.equal(w.document.activeElement, first, "Tab from the last focusable wraps to the first");
  first.focus();
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Tab", shiftKey: true, bubbles: true }));
  assert.equal(w.document.activeElement, last, "Shift+Tab from the first wraps to the last");
  // focus escaped the dialog entirely (onto the opener): Tab pulls it back inside.
  const opener = w.document.querySelector("[data-modal-open]");
  opener.focus();
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
  assert.equal(w.document.activeElement, first, "Tab from outside the dialog is pulled back to the first focusable");
  opener.focus();
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Tab", shiftKey: true, bubbles: true }));
  assert.equal(w.document.activeElement, last, "Shift+Tab from outside is pulled back to the last focusable");
});

test("modal focus trap: a dialog with no visible focusables keeps Tab contained", () => {
  const w = load('<button data-modal-open="m1">open</button>' +
    '<div id="m1" class="mini-modal" hidden><div class="underlay"></div><p>text only</p></div>');
  w.document.querySelector("[data-modal-open]").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const ev = new w.KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true });
  assert.doesNotThrow(() => w.document.dispatchEvent(ev));
  assert.ok(ev.defaultPrevented, "Tab is contained even with nothing focusable");
});

test("modal: underlay click and close-button click both dismiss; a missing target is a no-op", () => {
  const w = load('<button data-modal-open="m1">open</button>' +
    '<button data-modal-open="ghost">bad</button>' +
    '<div id="m1" class="mini-modal" hidden><div class="underlay"></div><button class="mm-close">x</button></div>');
  const m = w.document.getElementById("m1");
  const openM1 = () => w.document.querySelector('[data-modal-open="m1"]')
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  openM1();
  m.querySelector(".underlay").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.ok(!m.classList.contains("active"), "underlay click closes");
  openM1();
  m.querySelector(".mm-close").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.ok(!m.classList.contains("active"), "close-button click closes");
  // a trigger whose target id does not exist opens nothing (open(null) early return)
  assert.doesNotThrow(() => w.document.querySelector('[data-modal-open="ghost"]')
    .dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true })));
});

test("modal: opening a second modal closes the first (one at a time)", () => {
  const w = load('<button data-modal-open="m1">1</button><button data-modal-open="m2">2</button>' +
    '<div id="m1" class="mini-modal" hidden><button class="mm-close">x</button></div>' +
    '<div id="m2" class="mini-modal" hidden><button class="mm-close">x</button></div>');
  w.document.querySelector('[data-modal-open="m1"]').dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.ok(w.document.getElementById("m1").classList.contains("active"));
  w.document.querySelector('[data-modal-open="m2"]').dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.ok(!w.document.getElementById("m1").classList.contains("active"), "first modal closed");
  assert.ok(w.document.getElementById("m2").classList.contains("active"), "second modal open");
});

// ---- download modal: href guard, filename decode, countdown --------------------------------

test("download modal: a blank href is ignored (no modal)", () => {
  const w = load('<a class="download-button-v2 dlbtn-modal" href="">Get</a>');
  w.document.querySelector("a.dlbtn-modal").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(w.document.getElementById("download-button-modal"), null, "no modal for a blank href");
});

test("download modal: an undecodable filename falls back to the raw href (no throw)", () => {
  const w = load('<a class="download-button-v2 dlbtn-modal" href="/files/bad%E0%A4%A.iso">Get</a>');
  w.document.querySelector("a.dlbtn-modal").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const modal = w.document.getElementById("download-button-modal");
  assert.ok(modal, "modal still opens despite the undecodable name");
  assert.ok(/bad/.test(modal.querySelector(".dl-filename").textContent), "shows the raw filename as a fallback");
});

test("download modal: countdown ticks, pauses while hidden, and proceeds at zero", () => {
  let captured = null;
  const w = load('<a class="download-button-v2 dlbtn-modal" href="https://dl.test/f.iso">Get</a>', {
    preEval: (win) => {
      win.setInterval = (fn) => { captured = fn; return 1; };
      win.clearInterval = () => {};
    },
  });
  w.document.querySelector("a.dlbtn-modal").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const modal = w.document.getElementById("download-button-modal");
  const count = modal.querySelector(".dl-count");
  let proceeded = 0;
  modal.querySelector(".dl-proceed").click = () => { proceeded++; };
  assert.ok(captured, "a countdown interval was scheduled");
  // tab hidden: the tick is a no-op (countdown paused)
  Object.defineProperty(w.document, "hidden", { value: true, configurable: true });
  captured();
  assert.equal(count.textContent, "5", "no decrement while the tab is hidden");
  // tab visible: it counts 5 -> 0 then clicks through to proceed
  Object.defineProperty(w.document, "hidden", { value: false, configurable: true });
  for (let i = 0; i < 5; i++) captured();
  assert.equal(proceeded, 1, "reaching zero clicks the proceed link (rel=noreferrer navigation)");
});

// ---- tabs: enhancement guards, href encoding edges, keyboard --------------------------------

test("tab controller enhancement is skipped when it has no server switcher or no sections", () => {
  const w = load('<div class="tab-content-controller"><div class="tcc-content"></div></div>');
  const ctrl = w.document.querySelector(".tab-content-controller");
  assert.equal(ctrl.querySelector(".mininav"), null, "app.js enhances only; it builds no switcher");
});

test("tab controller enhancement is skipped when the server pill count and section count disagree", () => {
  // Defensive: a malformed server tree (pills != sections) must not get half-wired ARIA.
  const w = load('<div class="tab-content-controller"><div class="mininav mn-switcher"><ul>' +
    '<li><a class="tcc-tab active" href="#one">One</a></li></ul></div><div class="tcc-content">' +
    '<div class="tcc-section active"><div class="tcc-title"><h3 id="one">One</h3></div></div>' +
    '<div class="tcc-section"><div class="tcc-title"><h3 id="two">Two</h3></div></div></div></div>');
  const ul = w.document.querySelector(".mininav > ul");
  assert.equal(ul.getAttribute("role"), null, "mismatch leaves the switcher un-enhanced (no role=tablist)");
});

test("tab click leaves the address alone when history.replaceState throws", () => {
  // Safari and Firefox refuse too many calls. A hashchange would run later and undo a newer click.
  const w = load(tcc([{ id: "one", label: "One", active: true }, { id: "two", label: "Two" }]), {
    preEval: (win) => { win.history.replaceState = () => { throw new Error("blocked"); }; },
  });
  const pills = w.document.querySelectorAll(".mininav .tcc-tab");
  const click = new w.MouseEvent("click", { bubbles: true, cancelable: true });
  pills[1].dispatchEvent(click);
  assert.ok(click.defaultPrevented, "the browser does not follow the link either");
  assert.equal(pills[1].getAttribute("aria-selected"), "true", "the tab opens");
  assert.equal(w.location.hash, "", "no hashchange is caused");
});

test("tab keyboard: ArrowLeft and Home move/activate; a non-navigation key is ignored", () => {
  const w = load(tcc([
    { id: "a", label: "A", active: true }, { id: "b", label: "B" }, { id: "c", label: "C" },
  ]));
  const ul = w.document.querySelector(".mininav > ul");
  const secs = w.document.querySelectorAll(".tcc-content > .tcc-section");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
  assert.ok(secs[2].classList.contains("active"), "ArrowLeft from the first wraps to the last");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Home", bubbles: true }));
  assert.ok(secs[0].classList.contains("active"), "Home activates the first tab");
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "z", bubbles: true }));
  assert.ok(secs[0].classList.contains("active"), "a non-navigation key leaves the selection unchanged");
});

test("syncTabsFromHash activates nested tab sections for a deep fragment", () => {
  // Inner controller lives in the outer's NON-active section; a #deep load must switch BOTH the
  // outer (to reveal the inner controller) and the inner (to the deep target) -- outermost first.
  const inner = tcc([
    { id: "i1", label: "I1", active: true, sid: "is1" },
    { id: "deep", label: "Deep", sid: "is2" },
  ], { id: "inner" });
  const w = load(tcc([
    { id: "o1", label: "O1", sid: "os1", body: inner },
    { id: "o2", label: "O2", active: true, sid: "os2" },
  ], { id: "outer" }), { hash: "#deep" });
  assert.ok(w.document.getElementById("os1").classList.contains("active"), "the outer section is activated");
  assert.ok(w.document.getElementById("is2").classList.contains("active"), "the nested target section is activated");
});

test("search Enter skips a namespaced entry for a plain query (bestMatch ns filter)", async () => {
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",
    searchIndex: [{ t: "Template:Box", u: "#tmpl", n: 1 }, { t: "Box", u: "#box" }],
  });
  const input = w.document.getElementById("search-input");
  input.focus();
  await tick();
  input.value = "box";
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  await tick();
  assert.equal(w.location.hash, "#box", "a plain query skips the namespaced entry, landing on the main-namespace page");
});

// ---- hovercards: reference edge cases + dismissal + page-preview guards ----------------------

test("hovercards: citation edge cases (empty/missing/external) show no card; mouseout dismisses", async () => {
  const w = load('<div class="wiki-content">' +
    '<sup class="reference"><a href="#">bad</a></sup>' +
    '<sup class="reference"><a href="#nope">gone</a></sup>' +
    '<sup class="reference"><a href="https://ext/">ext</a></sup>' +
    '<sup class="reference"><a href="#fn1">[1]</a></sup>' +
    '<li id="fn1">Real note.</li></div>');
  const content = w.document.querySelector(".wiki-content");
  const sups = w.document.querySelectorAll("sup.reference a");
  const dwell = () => new Promise((r) => setTimeout(r, 240));
  content.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));   // non-anchor target: ignored
  sups[0].dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true })); await dwell();
  assert.equal(w.document.querySelector(".hovercard-ref"), null, "empty-id citation -> no card");
  sups[1].dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true })); await dwell();
  assert.equal(w.document.querySelector(".hovercard-ref"), null, "missing-target citation -> no card");
  sups[2].dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true })); await dwell();
  assert.equal(w.document.querySelector(".hovercard-ref"), null, "external-href citation -> no card");
  sups[3].dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true })); await dwell();
  const card = w.document.querySelector(".hovercard");
  assert.ok(/Real note/.test(card.textContent), "a resolvable citation opens");
  content.dispatchEvent(new w.MouseEvent("mouseout", { bubbles: true }));
  await dwell();
  assert.ok(card.hidden, "mouseout hides the card after the dwell");
});

test("hovercards: page-preview guards (external/protocol-relative/no-summary/hash/undecodable); title falls back to key", async () => {
  const w = load('<div class="wiki-content">' +
    '<a id="ext" href="https://evil/wiki/Firewall/">x</a>' +
    '<a id="proto" href="//cdn/wiki/Firewall/">x</a>' +
    '<a id="nosum" href="NoSummary/">x</a>' +
    '<a id="badpct" href="Bad%E0%A4%A/">x</a>' +
    '<a id="hashonly" href="#frag">x</a>' +
    '<a id="ok" href="Firewall/">x</a></div>',
    { appSrc: "../app.min.js",
      previews: { "wiki/Firewall/": { d: "Blocks traffic." }, "wiki/NoSummary/": { t: "NS" } } });
  const hover = (id) => w.document.getElementById(id).dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  const settle = async () => { await tick(); await new Promise((r) => setTimeout(r, 230)); };
  for (const id of ["ext", "proto", "nosum", "badpct", "hashonly"]) {
    hover(id); await settle();
    assert.equal(w.document.querySelector(".hovercard-page"), null, id + " -> no page card");
  }
  hover("ok"); await settle();
  const card = w.document.querySelector(".hovercard-page");
  assert.ok(card && /Blocks traffic/.test(card.textContent), "a resolvable internal link shows its summary");
  assert.ok(/Firewall/.test(card.querySelector(".hovercard-title").textContent), "title falls back to the key when t is absent");
});

test("hovercards: a link resolving outside the output root shows no card", async () => {
  const d = loadFromDisk('<div class="wiki-content"><a id="out" href="../../peer/wiki/Tor.html">x</a></div>',
    (w) => w.mwOfflineData(DISK_DATA));   // site root /srv/site/; /srv/peer/ is as long, so only the root check rejects it
  d.w.document.getElementById("out").dispatchEvent(new d.w.MouseEvent("mouseover", { bubbles: true }));
  await d.run();
  await new Promise((r) => setTimeout(r, 230));
  assert.equal(d.w.document.querySelector(".hovercard-page"), null, "a page outside the site is skipped");
});

test("hovercards: previews fetch that resolves before the pointer leaves vs after", async () => {
  const w = load('<div class="wiki-content"><a id="a" href="Firewall/">x</a><a id="b" href="Tor/">y</a></div>',
    { appSrc: "../app.min.js",
      previews: { "wiki/Firewall/": { t: "Firewall", d: "FW." } } });
  const a = w.document.getElementById("a");
  // enter a, then immediately leave (pointer moves to b) before the fetch resolves -> no stale card
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  w.document.querySelector(".wiki-content").dispatchEvent(new w.MouseEvent("mouseout", { bubbles: true }));
  await tick();
  await new Promise((r) => setTimeout(r, 230));
  assert.equal(w.document.querySelector(".hovercard-page"), null, "a preview that lands after the pointer left shows nothing");
});

// ---- storage viewer: unrecognized key + per-item delete -------------------------------------

test("storage viewer: lists an unrecognized key and a per-item Delete removes just that key", () => {
  const w = load('<div data-storage-viewer></div>',
    { storage: { "theme": "dark", "some-mystery-key": "v1" } });
  const mount = w.document.querySelector("[data-storage-viewer]");
  assert.ok(/some-mystery-key/.test(mount.textContent), "an unrecognized stored key is surfaced");
  assert.ok(/unrecognized/i.test(mount.textContent), "it is labelled unrecognized");
  // click the Delete for the first set key, then confirm storage shrank + re-rendered
  const before = w.localStorage.length;
  mount.querySelector(".storage-del").dispatchEvent(new w.Event("click", { bubbles: true }));
  assert.ok(w.localStorage.length < before, "the per-item Delete removed exactly one key");
  assert.ok(/Deleted/.test(mount.textContent), "the viewer re-renders with a 'Deleted' note");
});

// ---- wide tables: resize fallback, scroll-sync lock, fits-after-overwide --------------------

test("wide tables: without ResizeObserver, build via sync(), re-sync on a coalesced resize + image load", () => {
  // Deterministic frame-running: capture requestAnimationFrame and RUN the scheduled frame ourselves,
  // instead of racing a fixed delay against the browser's frame -- a frame that fires late would let
  // the assertion run before the fallback re-measures (a spurious pass/flake). Each stimulus must
  // QUEUE a frame; we assert that, run it, then check the effect on the SAME rail (app.js builds a
  // rail once up front and re-measures it in place -- it never re-inserts, so we assert the spacer
  // re-measure, not a rebuilt element). With no RO there are no entries, so the fallback reads
  // offsetWidth (content, on the row group) and clientWidth (visible, on the table) directly.
  const rafs = [];
  const w = load('<div class="wiki-content"><table id="wide"><tbody><tr><td>x' +
    '<img id="late" src="/wide.webp"></td></tr></tbody></table></div>', {
    preEval: (win) => {
      win.ResizeObserver = undefined;
      win.requestAnimationFrame = (cb) => { rafs.push(cb); return rafs.length; };   // capture, do not run
      // jsdom does not load images; force the fixture image not-complete so the no-RO fallback
      // wires its load/error re-sync listeners (the legacy rAF path).
      Object.defineProperty(win.document.getElementById("late"), "complete", { get() { return false; } });
    },
  });
  const wide = w.document.getElementById("wide");
  const rg = wide.tBodies[0];
  // Mutable geometry: a later image "growing" the row group is then observable in the re-sync.
  const geom = { content: 400, visible: 200 };
  Object.defineProperty(rg, "offsetWidth", { configurable: true, get() { return geom.content; } });
  Object.defineProperty(wide, "clientWidth", { configurable: true, get() { return geom.visible; } });
  const drain = () => { while (rafs.length) { rafs.shift()(0); } };
  drain();   // flush any frame queued during init (the init sync() read offsetWidth 0 -> hidden)

  const rail = wide.previousElementSibling;
  assert.ok(rail && rail.classList.contains("table-scroll-top"), "rail built up front");
  assert.equal(rail.style.display, "none", "init measured 0 (unstubbed geometry) -> rail hidden");

  w.dispatchEvent(new w.Event("resize"));
  w.dispatchEvent(new w.Event("resize"));   // coalesced by the rAF guard
  assert.equal(rafs.length, 1, "two resizes coalesce into exactly one scheduled frame");
  drain();   // RUN the scheduled frame -- no fixed delay
  assert.equal(rail.style.display, "", "the resize re-sync showed the now-overwide rail");
  assert.equal(rail.firstChild.style.width, "400px", "the rail spacer matches the row-group offsetWidth");

  // A late in-table image grows the row group; its load re-syncs on the no-RO path (the legacy rAF
  // read), re-measuring and widening the EXISTING rail's spacer.
  geom.content = 600;
  w.document.getElementById("late").dispatchEvent(new w.Event("load"));
  assert.equal(rafs.length, 1, "a late image load schedules its own re-sync frame");
  drain();
  assert.equal(rail.firstChild.style.width, "600px", "the image-load re-sync re-measured and widened the rail spacer");

  // Prove the VISIBLE width comes from the TABLE (clientWidth), not an unstubbed row-group clientWidth
  // (0, which would read every table as overwide). Shrink the content BELOW the visible width: the
  // table now fits, so the rail must hide. A fallback comparing the row group's offsetWidth to the
  // row group's own clientWidth (0 in jsdom) would keep it wrongly shown; the hidden rail rules that out.
  geom.content = 120; geom.visible = 500;
  w.dispatchEvent(new w.Event("resize"));
  drain();
  assert.equal(rail.style.display, "none",
    "fits once content < table.clientWidth -> rail hidden (visible width came from the table)");
  assert.equal(wide.style.marginTop, "", "the overwide pin is released when it fits");
});

test("wide tables: the top rail and the table mirror each other's scrollLeft (re-entrancy guarded)", () => {
  const w = load('<div class="wiki-content"><table id="wide"><tbody><tr><td>x</td></tr></tbody></table></div>');
  const wide = w.document.getElementById("wide");
  const rail = wide.previousElementSibling;   // built up front, scroll listeners already wired
  assert.ok(rail && rail.classList.contains("table-scroll-top"), "rail built up front");
  // Setting scrollLeft normally fires no scroll event in jsdom; make it do so, which also
  // re-enters the sibling's handler while the sync lock is held (exercising the lock guard).
  const reflect = (el) => {
    let v = 0;
    Object.defineProperty(el, "scrollLeft", {
      configurable: true,
      get() { return v; },
      set(n) { v = n; el.dispatchEvent(new w.Event("scroll")); },
    });
  };
  reflect(rail); reflect(wide);
  wide.scrollLeft = 123;
  assert.equal(rail.scrollLeft, 123, "scrolling the table syncs the rail");
  rail.scrollLeft = 45;
  assert.equal(wide.scrollLeft, 45, "scrolling the rail syncs the table");
});

test("wide tables: a rail-bearing table that later fits is hidden again", () => {
  const w = load('<div class="wiki-content"><table id="wide"><tbody><tr><td>x</td></tr></tbody></table></div>');
  const wide = w.document.getElementById("wide");
  const ro = w.__resizeObservers[0];
  const rail = wide.previousElementSibling;
  stubTableGeom(wide, 400, 200);   // overwide
  ro.cb();
  assert.equal(rail.style.display, "", "rail shown while overwide");
  assert.equal(wide.style.marginTop, "0px", "overwide table pinned");
  stubTableGeom(wide, 150, 200);   // now the row-group content fits inside the visible table
  ro.cb();
  assert.equal(rail.style.display, "none", "rail hidden once the table fits");
  assert.equal(wide.style.marginTop, "", "the overwide pin is released");
});

// ---- gallery lightbox: defensive unwrapped thumb, skipped boxes, caption + keys --------------

test("gallery lightbox: an unwrapped thumb is made its own trigger (click + Enter open)", () => {
  const w = load('<div class="gallery">' +
    '<span class="gallerybox"><span class="thumb"></span></span>' +        // no img -> skipped
    '<span class="gallerybox"><span class="thumb"><img src="solo.webp" alt="Solo"></span></span>' +  // no <a>, no caption -> alt caption
    '</div>');
  const img = w.document.querySelector(".gallery img");
  assert.ok(img.classList.contains("glb-thumb"), "the unwrapped thumb is marked glb-thumb");
  assert.equal(img.getAttribute("role"), "button", "and exposed as a button");
  const click = new w.MouseEvent("click", { bubbles: true, cancelable: true });
  img.dispatchEvent(click);
  assert.ok(click.defaultPrevented, "clicking the thumb opens the lightbox (prevents default)");
  let lb = w.document.querySelector(".gallery-lightbox.active");
  assert.ok(lb, "lightbox opened on click");
  assert.equal(lb.querySelector(".glb-caption").textContent, "Solo", "caption falls back to the img alt");
  // close, then re-open via keyboard Enter on the thumb
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  const key = new w.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
  img.dispatchEvent(key);
  assert.ok(key.defaultPrevented, "Enter on the thumb opens the lightbox");
  assert.ok(w.document.querySelector(".gallery-lightbox.active"), "lightbox re-opened via keyboard");
});

test("gallery lightbox: ArrowLeft pages backward and the overlay closes cleanly", () => {
  const w = load('<div class="gallery">' +
    '<span class="gallerybox"><a class="glb-link" href="a.webp"><span class="thumb"><img src="a.webp" alt="A"></span></a></span>' +
    '<span class="gallerybox"><a class="glb-link" href="b.webp"><span class="thumb"><img src="b.webp" alt="B"></span></a></span>' +
    '</div>');
  const first = w.document.querySelector(".gallery .gallerybox > a.glb-link");
  first.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const lb = w.document.querySelector(".gallery-lightbox");
  assert.equal(lb.querySelector(".glb-image").getAttribute("src"), "a.webp", "opened at the first image");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
  assert.equal(lb.querySelector(".glb-image").getAttribute("src"), "b.webp", "ArrowLeft wraps backward to the last");
  // Escape closes: the onClose callback removes the keydown listener + the modal node
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.ok(!w.document.querySelector(".gallery-lightbox"), "closing removes the lightbox node");
});

// ---- nav keyboard: top Home/End/Escape, submenu motion, no-submenu top, focusout -------------

const NAV3 = '<header><nav class="site-nav"><ul>' +
  '<li class="nav-group"><a class="nav-top" href="/a">A</a><ul class="nav-submenu">' +
  '<li><a href="/a1">A1</a></li><li><a href="/a2">A2</a></li></ul></li>' +
  '<li class="nav-group"><a class="nav-top" href="/b">B</a><ul class="nav-submenu">' +
  '<li><a href="/b1">B1</a></li></ul></li>' +
  '<li><a class="nav-top" href="/c">C</a></li></ul></nav></header>';

test("nav keyboard: Home/End jump between top items and Escape on a top item is inert-safe", () => {
  const w = load(NAV3);
  const tops = [...w.document.querySelectorAll(".site-nav > ul > li > .nav-top")];
  const key = (el, k) => el.dispatchEvent(new w.KeyboardEvent("keydown", { key: k, bubbles: true }));
  tops[0].focus();
  key(tops[0], "End");
  assert.equal(tops[2].tabIndex, 0, "End moves roving focus to the last top item");
  key(tops[2], "Home");
  assert.equal(tops[0].tabIndex, 0, "Home moves roving focus to the first top item");
  assert.doesNotThrow(() => key(tops[0], "Escape"), "Escape on a top item does not throw");
});

test("nav keyboard: a top item with no submenu does not open, and within-submenu arrows/Home/End move", () => {
  const w = load(NAV3);
  const tops = [...w.document.querySelectorAll(".site-nav > ul > li > .nav-top")];
  const key = (el, k) => el.dispatchEvent(new w.KeyboardEvent("keydown", { key: k, bubbles: true }));
  // the submenu-less top item: ArrowDown must not throw and sets no kb-open
  tops[2].focus();
  key(tops[2], "ArrowDown");
  assert.ok(!tops[2].closest("li").classList.contains("kb-open"), "a submenu-less top item does not open");
  // open the first group's submenu and walk it with Home/End/Arrows, then move groups with ArrowRight
  tops[0].focus();
  key(tops[0], "ArrowDown");
  const subA = [...w.document.querySelectorAll(".nav-group .nav-submenu")][0].querySelectorAll("a");
  key(w.document.activeElement, "End");
  assert.equal(w.document.activeElement, subA[1], "End focuses the last submenu item");
  key(w.document.activeElement, "Home");
  assert.equal(w.document.activeElement, subA[0], "Home focuses the first submenu item");
  key(w.document.activeElement, "ArrowUp");  // from the first item, Up closes + returns to the top
  assert.equal(w.document.activeElement, tops[0], "ArrowUp from the first item returns to the top");
  // ArrowRight from within a submenu opens the next group's submenu
  key(tops[0], "ArrowDown");
  key(w.document.activeElement, "ArrowRight");
  assert.ok(tops[1].closest("li").classList.contains("kb-open"), "ArrowRight opens the next group's submenu");
  key(w.document.activeElement, "ArrowLeft");
  assert.ok(tops[0].closest("li").classList.contains("kb-open"), "ArrowLeft opens the previous group's submenu");
});

test("nav keyboard: focusout to outside the bar closes any open submenu", () => {
  const w = load(NAV3);
  const tops = [...w.document.querySelectorAll(".site-nav > ul > li > .nav-top")];
  const nav = w.document.querySelector(".site-nav > ul");
  tops[0].focus();
  tops[0].dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
  assert.ok(tops[0].closest("li").classList.contains("kb-open"), "submenu open");
  // focus leaves the nav entirely (relatedTarget outside) -> closeAll
  const out = w.document.querySelector("header");
  nav.dispatchEvent(new w.FocusEvent("focusout", { bubbles: true, relatedTarget: out }));
  assert.ok(!tops[0].closest("li").classList.contains("kb-open"), "leaving the bar closes the submenu");
});

// ---- remaining edge branches ----------------------------------------------------------------

test("openHashDetails tolerates a hash target that lacks .closest (no throw)", () => {
  const w = load('<p id="t">x</p>');
  const el = w.document.getElementById("t");
  Object.defineProperty(el, "closest", { value: undefined, configurable: true });
  w.location.hash = "#t";
  assert.doesNotThrow(() => w.dispatchEvent(new w.Event("hashchange")), "no .closest -> treated as no enclosing details");
});

test("syncTabsFromHash scrolls the target into view and skips a controller-less .tcc-section", () => {
  const w = load('<div class="tcc-section" id="stray"><div class="tcc-title"><h3 id="s">S</h3></div></div>', { hash: "#stray" });
  const el = w.document.getElementById("stray");
  let scrolled = 0;
  el.scrollIntoView = () => { scrolled++; };
  w.dispatchEvent(new w.Event("hashchange"));
  assert.ok(scrolled >= 1, "the fragment target is scrolled into view (no controller to activate)");
});

test("bottom-stack: a measured stack height lifts the back-to-top above it", () => {
  const w = load('<div class="bottom-stack"><div class="stage-banner">s</div></div>' +
    '<a class="back-to-top" href="#top">Top</a>');
  const stack = w.document.querySelector(".bottom-stack");
  Object.defineProperty(stack, "offsetHeight", { value: 50, configurable: true });
  // Fire the ResizeObserver (the measure delivery) -> a 50px stack lifts the back-to-top to
  // 50+20px (exercises the non-zero-height branch of the lift).
  w.__resizeObservers.find((o) => o.targets.includes(stack)).cb();
  assert.equal(w.document.querySelector(".back-to-top").style.bottom, "70px", "back-to-top sits 20px above the 50px stack");
});

test("fly-in tolerates storage failures on both the dismissal read and the dismissal write", async () => {
  const boom = () => { throw new Error("blocked"); };
  const throwing = { get length() { boom(); }, getItem: boom, setItem: boom, removeItem: boom, clear: boom, key: boom };
  // non-test panel: the dismissal READ throws and is swallowed; load() itself returning proves no crash.
  const w1 = load('<div id="fly-in-notification-panel" hidden><button class="close-panel">x</button></div>', {
    preEval: (win) => Object.defineProperty(win, "localStorage", { value: throwing, configurable: true }),
  });
  assert.equal(w1.document.getElementById("fly-in-notification-panel").hidden, true, "init survived the throwing read");
  // test-settings panel shows immediately; closing it has its dismissal WRITE throw, swallowed.
  const w2 = load('<div id="fly-in-notification-panel" hidden><button class="close-panel">x</button></div>' +
    '<div id="fly-in-notification-test-settings" data-waitinseconds="0" data-now="1700000000000"></div>', {
    preEval: (win) => Object.defineProperty(win, "localStorage", { value: throwing, configurable: true }),
  });
  await tick();
  const panel = w2.document.getElementById("fly-in-notification-panel");
  assert.equal(panel.hidden, false, "shown despite storage being unavailable");
  assert.doesNotThrow(() => panel.querySelector(".close-panel").dispatchEvent(new w2.Event("click", { bubbles: true })),
    "the dismissal write throw is swallowed on close");
});

test("download modal: a trailing-slash href falls back to the full href as the filename", () => {
  const w = load('<a class="download-button-v2 dlbtn-modal" href="https://dl.test/dir/">Get</a>');
  w.document.querySelector("a.dlbtn-modal").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const modal = w.document.getElementById("download-button-modal");
  assert.ok(/dl\.test\/dir\//.test(modal.querySelector(".dl-filename").textContent),
    "an empty basename falls back to showing the full href");
});

test("hovercards: with no previews carrier the index resolves to empty (no card, no throw)", async () => {
  const w = load('<div class="wiki-content"><a href="Firewall/">Firewall</a></div>', { appSrc: "../app.min.js" });
  w.document.querySelector(".wiki-content a").dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await tick();
  await new Promise((r) => setTimeout(r, 230));
  assert.equal(w.document.querySelector(".hovercard-page"), null, "no carrier -> empty index -> no page card");
});

test("storage viewer: per-item Delete and Delete-all swallow a throwing remove/clear", () => {
  const boom = () => { throw new Error("blocked"); };
  const backing = { theme: "dark" };
  const keys = Object.keys(backing);
  const storage = {
    get length() { return keys.length; },
    key(i) { return keys[i]; },
    getItem(k) { return k in backing ? backing[k] : null; },
    setItem() {}, removeItem: boom, clear: boom,
  };
  const w = load('<div data-storage-viewer></div>', {
    preEval: (win) => Object.defineProperty(win, "localStorage", { value: storage, configurable: true }),
  });
  const mount = w.document.querySelector("[data-storage-viewer]");
  assert.ok(mount.querySelector(".storage-del"), "rows render with a Delete button");
  assert.doesNotThrow(() => mount.querySelector(".storage-del").dispatchEvent(new w.Event("click", { bubbles: true })),
    "a throwing removeItem is swallowed, viewer re-renders");
  assert.doesNotThrow(() => mount.querySelector(".storage-clear").dispatchEvent(new w.Event("click", { bubbles: true })),
    "a throwing clear is swallowed, viewer re-renders");
});

test("gallery lightbox: a thumb with no caption/alt/src yields empty strings; Space opens it", () => {
  const w = load('<div class="gallery"><span class="gallerybox"><span class="thumb"><img></span></span></div>');
  const img = w.document.querySelector(".gallery img");
  const key = new w.KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true });
  img.dispatchEvent(key);
  assert.ok(key.defaultPrevented, "Space on the thumb opens the lightbox");
  const lb = w.document.querySelector(".gallery-lightbox.active");
  assert.ok(lb, "lightbox opened");
  assert.equal(lb.querySelector(".glb-image").getAttribute("src"), "", "no src -> empty image src");
  assert.equal(lb.querySelector(".glb-caption").textContent, "", "no caption or alt -> empty caption");
});

test("nav keyboard: a keydown on the bar itself is inert; ArrowDown/ArrowUp(mid)/ArrowRight-to-plain in a submenu", () => {
  const w = load(NAV3);
  const nav = w.document.querySelector(".site-nav > ul");
  const tops = [...nav.querySelectorAll(":scope > li > .nav-top")];
  const key = (el, k) => el.dispatchEvent(new w.KeyboardEvent("keydown", { key: k, bubbles: true }));
  assert.doesNotThrow(() => nav.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true })),
    "a keydown whose target is neither a top item nor a submenu link is ignored");
  tops[0].focus();
  key(tops[0], "ArrowDown");
  const subA = [...nav.querySelectorAll(".nav-group .nav-submenu")][0].querySelectorAll("a");
  assert.equal(w.document.activeElement, subA[0], "first submenu item focused");
  key(w.document.activeElement, "ArrowDown");
  assert.equal(w.document.activeElement, subA[1], "ArrowDown moves to the next submenu item");
  key(w.document.activeElement, "ArrowUp");
  assert.equal(w.document.activeElement, subA[0], "ArrowUp from a mid item moves up one (not back to the top)");
  key(tops[1], "ArrowDown");
  key(w.document.activeElement, "ArrowRight");
  assert.equal(w.document.activeElement, tops[2], "ArrowRight to a submenu-less group focuses that top item");
});

// ---- full-text search: sharded inverted index + BM25/proximity scorer -----------------------
// The parity block is the HARD cross-language gate: app.js's OWN tokenizer/hash (window.mwSearch)
// must reproduce mwstatic/tests/fixtures/search-parity.json byte-for-byte -- the SAME fixture the
// Python indexer test asserts against. A drift in either language fails its lane.
// Intentionally UNGUARDED: the fixture co-ships with this suite, so a missing one is a packaging
// bug that MUST fail loud here (a plain ENOENT) -- do NOT add a top-level `if (!existsSync) return`
// self-skip: this is NOT the tail (28 test()s follow, ~18 fixture-INDEPENDENT), so a module-top
// return would silently DROP them -> a fabricated green, worse than a loud ENOENT.
const FX = JSON.parse(readFileSync(
  path.join(__dirname, "fixtures/search-parity.json"),   // co-located in dist-ai jscov/fixtures/
  "utf8"));
const pad3 = (n) => ("00" + n).slice(-3);
const bktOf = (() => { const m = {}; FX.hash.forEach(([t, _h, b]) => { m[t] = b; }); return m; })();

test("search primitives reproduce the Python parity fixture exactly (cross-language gate)", () => {
  const S = load("<main>x</main>").mwSearch;
  assert.ok(S && S.tokenize && S.ftHash && S.ftBucket, "mwSearch primitives exposed");
  // Compare via JSON: tokenize/Object.keys return arrays from the jsdom realm, whose Array
  // prototype differs from node's, so assert.deepEqual (strict) would reject equal-content arrays.
  assert.equal(JSON.stringify(Object.keys(S.stopwords).sort()), JSON.stringify(FX.stopwords),
    "STOPWORDS identical to Python");
  for (const [src, expected] of FX.tokenize) {
    assert.equal(JSON.stringify(S.tokenize(src)), JSON.stringify(expected),
      "tokenize parity: " + JSON.stringify(src));
  }
  for (const [term, h, b] of FX.hash) {
    assert.equal(S.ftHash(term), h, "ftHash parity: " + term);
    assert.equal(S.ftBucket(term, FX.buckets), b, "ftBucket parity: " + term);
  }
});

test("scoreBM25: title boost, proximity bonus, and AND-intersection", () => {
  const score = load("<main>x</main>").mwSearch.score;
  // title boost: page 1 carries the term in its title (titleTf 1) -> ranks above body-only page 0.
  const r1 = score({ docs: 2, avgdl: 10, dl: [10, 10] }, ["tor"], [[[0, 0, [5]], [1, 1, [5]]]]);
  assert.equal(r1[0][0], 1, "title-boosted page ranks first");
  // proximity: terms adjacent (abs 2 then 3) on page 0, scattered (2, 9) on page 1 -> page 0 wins.
  const r2 = score({ docs: 2, avgdl: 4, dl: [4, 4] }, ["a", "b"],
    [[[0, 0, [2]], [1, 0, [2]]], [[0, 0, [3]], [1, 0, [9]]]]);
  assert.equal(r2[0][0], 0, "adjacent-term page wins on the proximity bonus");
  // AND: a page present in only one term's list is excluded from the intersection.
  const r3 = score({ docs: 3, avgdl: 5, dl: [5, 5, 5] }, ["a", "b"],
    [[[0, 0, [1]], [1, 0, [1]]], [[0, 0, [1]], [2, 0, [1]]]]);
  assert.equal(JSON.stringify(r3.map((x) => x[0])), "[0]", "only the page in BOTH term lists survives");
});

test("full-text appends body-only matches after title hits, BM25-ranked", async () => {
  const name = pad3(bktOf.anonymity);
  const shard = {}; shard[name] = { anonymity: [[1, 0, [5]], [2, 0, [2]]] };
  const sh = {}; sh[name] = "abc12345";
  const w = load('<input id="search-input">', {
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" },
                  { t: "Networking Guide", u: "wiki/Networking_Guide/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 3, avgdl: 53.33, dl: [50, 10, 100],
                base: "search/ft/", sh },
    shards: shard,
  });
  const input = w.document.getElementById("search-input");
  input.value = "anonymity";                   // no title contains it -> title pass renders nothing
  input.dispatchEvent(new w.Event("input"));
  await tick(); await tick();
  const links = [...w.document.querySelectorAll(".search-results li:not(.search-all) a")].map((a) => a.textContent);
  assert.deepEqual(links, ["Tor", "Networking Guide"],
    "body-only matches appended; shorter doc (Tor, dl 10) outranks the longer (dl 100)");
});

test("Special:Search page: a dropdown search does not cancel the page's in-flight body hits", async () => {
  // Regression: the page + dropdown once shared ONE generation counter, so a dropdown keystroke
  // bumped it and the page's still-pending full-text batch was dropped (gen !== queryGen). Each
  // surface now has its own counter, so a concurrent dropdown search cannot tear out page rows.
  const name = pad3(bktOf.anonymity);
  const shard = {}; shard[name] = { anonymity: [[1, 0, [5]]] };   // body-only hit on page 1 (Tor)
  const sh = {}; sh[name] = "abc12345";
  const w = load('<input id="search-input"><div data-search-page></div>', {
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 2, avgdl: 30, dl: [50, 10], base: "search/ft/", sh },
    shards: shard,
  });
  // Gate the SHARD fetch so the page's full-text pass is still in flight when the dropdown bumps.
  let releaseShard;
  const gate = new Promise((r) => { releaseShard = r; });
  const realFetch = w.fetch;
  w.fetch = (u) => (/\/ft\/\d+\.json/.test(String(u)) ? gate.then(() => realFetch(u)) : realFetch(u));
  // Page query (a body-only term): the title pass finds nothing; full-text parks on the gated shard.
  const pinput = w.document.getElementById("search-page-input");
  pinput.value = "anonymity";
  pinput.dispatchEvent(new w.Event("input"));
  await tick();
  // A header-dropdown keystroke bumps the DROPDOWN's generation while the page batch is pending.
  const hinput = w.document.getElementById("search-input");
  hinput.value = "zz";
  hinput.dispatchEvent(new w.Event("input"));
  await tick();
  // Release the shard: the page's body hit must still land (the old shared counter dropped it).
  releaseShard();
  await tick(); await tick();
  const links = [...w.document.querySelectorAll("#search-page-results li a")].map((a) => a.textContent);
  assert.deepEqual(links, ["Tor"], "the page's body-only hit survives a concurrent dropdown search");
});

test("full-text merges with title hits without double-listing a page", async () => {
  const name = pad3(bktOf.tor);
  const shard = {}; shard[name] = { tor: [[0, 0, [3]], [1, 1, [0]]] };  // page0 body, page1 title+body
  const sh = {}; sh[name] = "deadbeef";
  const w = load('<input id="search-input">', {
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 2, avgdl: 20, dl: [30, 10], base: "search/ft/", sh },
    shards: shard,
  });
  const input = w.document.getElementById("search-input");
  input.value = "tor";
  input.dispatchEvent(new w.Event("input"));
  await tick(); await tick();
  const links = [...w.document.querySelectorAll(".search-results li:not(.search-all) a")].map((a) => a.textContent);
  assert.deepEqual(links, ["Tor", "Firewall"],
    "title hit Tor first, then body-only Firewall; Tor (already shown) not duplicated");
});

test("a namespace-qualified query stays title-only (full-text skipped)", async () => {
  const name = pad3(bktOf.tor);
  const shard = {}; shard[name] = { tor: [[0, 0, [1]]] };   // Homepage body has 'tor'
  const sh = {}; sh[name] = "cafe0001";
  const w = load('<input id="search-input">', {
    searchIndex: [{ t: "Homepage", u: "" }, { t: "Template:Tor", u: "wiki/Template:Tor/", n: 1 }],
    manifest: { v: 1, buckets: FX.buckets, docs: 1, avgdl: 10, dl: [10, 0], base: "search/ft/", sh },
    shards: shard,
  });
  const input = w.document.getElementById("search-input");
  input.value = "template:tor";
  input.dispatchEvent(new w.Event("input"));
  await tick(); await tick();
  const links = [...w.document.querySelectorAll(".search-results li:not(.search-all) a")].map((a) => a.textContent);
  assert.deepEqual(links, ["Template:Tor"],
    "only the namespaced title hit; the body (Homepage) match is NOT appended");
});

test("full-text degrades gracefully on a shard miss and an empty bucket", async () => {
  const name = pad3(bktOf.anonymity);
  // Case A: sh advertises the bucket but the shard body is not served (fetch ok:false -> null).
  const shMiss = {}; shMiss[name] = "11112222";
  const wA = load('<input id="search-input">', {
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 1, avgdl: 10, dl: [10], base: "search/ft/", sh: shMiss },
    shards: {},
  });
  const iA = wA.document.getElementById("search-input");
  iA.value = "anonymity";
  iA.dispatchEvent(new wA.Event("input"));
  await tick(); await tick();
  assert.equal(wA.document.querySelectorAll(".search-results li:not(.search-all) a").length, 0,
    "shard miss -> no results, no throw");
  // Case B: the term's bucket is absent from sh -> ensureShard returns null WITHOUT fetching.
  const wB = load('<input id="search-input">', {
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 1, avgdl: 10, dl: [10], base: "search/ft/", sh: {} },
    shards: {},
  });
  const iB = wB.document.getElementById("search-input");
  iB.value = "anonymity";
  iB.dispatchEvent(new wB.Event("input"));
  await tick(); await tick();
  assert.equal(wB.document.querySelectorAll(".search-results li:not(.search-all) a").length, 0,
    "empty bucket -> no results");
});

test("a <2-char query renders nothing (full-text never runs)", async () => {
  const w = load('<input id="search-input">', {
    searchIndex: [{ t: "Tor", u: "wiki/Tor/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 1, avgdl: 5, dl: [5], base: "search/ft/", sh: {} },
    shards: {},
  });
  const input = w.document.getElementById("search-input");
  input.value = "t";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.equal(w.document.querySelectorAll(".search-results li:not(.search-all) a").length, 0, "no results for 1 char");
});

test("a shard batch resolving AFTER close does not reopen the search panel", async () => {
  const name = pad3(bktOf.anonymity);
  const sh = {}; sh[name] = "h1";
  const manifest = { v: 1, buckets: FX.buckets, docs: 1, avgdl: 10, dl: [10], base: "search/ft/", sh };
  const w = load('<div class="site-search"><input type="checkbox" id="search-toggle">' +
    '<input id="search-input"></div>', { searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }], manifest });
  // Controllable fetch: manifest + index resolve now; the shard waits until we release it, so we
  // can close the panel WHILE the full-text batch is still in flight.
  let releaseShard;
  const shardGate = new Promise((r) => { releaseShard = r; });
  w.fetch = (u) => {
    u = String(u);
    if (/fulltext-manifest/.test(u)) return Promise.resolve({ ok: true, json: () => Promise.resolve(manifest) });
    if (/\/ft\/\d+\.json/.test(u)) return shardGate.then(() => ({ ok: true, json: () => Promise.resolve({ anonymity: [[0, 0, [5]]] }) }));
    if (/search-index/.test(u)) return Promise.resolve({ ok: true, json: () => Promise.resolve([{ t: "Firewall", u: "wiki/Firewall/" }]) });
    return Promise.resolve({ ok: false, json: () => Promise.resolve(undefined) });
  };
  const input = w.document.getElementById("search-input");
  input.value = "anonymity";                   // no title hit; the shard fetch is pending on the gate
  input.dispatchEvent(new w.Event("input"));
  await tick();
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  const results = w.document.querySelector(".search-results");
  assert.ok(results.hidden, "panel closed on Escape");
  releaseShard();                              // the body shard arrives LATE
  await tick(); await tick();
  assert.ok(results.hidden, "a late shard batch must NOT reopen the closed panel");
  assert.equal(results.querySelectorAll("li a").length, 0, "no stale body rows appended after close");
});

test("search combobox: Escape clears the field and invalidates an in-flight shard so a late batch cannot reopen the panel", async () => {
  // Regression: the input-keydown Escape (clear the field) stopPropagation's the document handler,
  // so the document Escape never runs -- the queryGen bump that invalidates a late batch must come
  // from clearField -> closeResults, else a full-text shard batch still in flight resolves and
  // reopens the panel the user just dismissed. Two pages: a title hit (page 0 "Anonymity") OPENS the
  // panel; the shard holds a BODY-ONLY hit for a DIFFERENT page (page 1 "Download", not in the title
  // results' shownIds), so the late batch has a row to append -- that is what reopens it on old code.
  const idx = [{ t: "Anonymity", u: "wiki/Anonymity/" }, { t: "Download", u: "wiki/Download/" }];
  const name = pad3(bktOf.anonymity);
  const sh = {}; sh[name] = "h1";
  const manifest = { v: 1, buckets: FX.buckets, docs: 2, avgdl: 10, dl: [10, 10], base: "search/ft/", sh };
  const w = load('<div class="site-search"><input type="checkbox" id="search-toggle">' +
    '<input id="search-input"></div>', { searchIndex: idx, manifest });
  let releaseShard;
  const shardGate = new Promise((r) => { releaseShard = r; });
  w.fetch = (u) => {
    u = String(u);
    if (/fulltext-manifest/.test(u)) return Promise.resolve({ ok: true, json: () => Promise.resolve(manifest) });
    if (/\/ft\/\d+\.json/.test(u)) return shardGate.then(() => ({ ok: true, json: () => Promise.resolve({ anonymity: [[1, 0, [5]]] }) }));
    if (/search-index/.test(u)) return Promise.resolve({ ok: true, json: () => Promise.resolve(idx) });
    return Promise.resolve({ ok: false, json: () => Promise.resolve(undefined) });
  };
  const input = w.document.getElementById("search-input");
  const results = w.document.querySelector(".search-results");
  input.value = "anonymity";                   // title-hits page 0; the shard (body hit on page 1) stays pending on the gate
  input.dispatchEvent(new w.Event("input"));
  await tick();
  assert.ok(!results.hidden, "panel open on the title hit while the shard is in flight");
  // Stage-1 Escape ON THE INPUT (dropdown open) -- stopPropagation keeps closeSearch from running.
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.ok(results.hidden, "Escape closes the panel");
  assert.equal(input.value, "", "Escape clears the field");
  assert.equal(input.getAttribute("aria-expanded"), "false", "aria-expanded cleared on Escape");
  releaseShard();                              // the body shard arrives LATE
  await tick(); await tick();
  assert.ok(results.hidden, "a late shard batch must NOT reopen the Escape-dismissed panel");
  assert.equal(results.querySelectorAll("li a").length, 0, "no stale body rows appended after Escape");
});

test("hovercards: a citation anchor with no href resolves to no footnote (href defaults to empty)", async () => {
  const w = load('<div class="wiki-content"><sup class="reference"><a>no href</a></sup>' +
    '<li id="fn1">note</li></div>');
  w.document.querySelector("sup.reference a").dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await new Promise((r) => setTimeout(r, 240));
  assert.equal(w.document.querySelector(".hovercard-ref"), null, "an href-less citation anchor yields no card");
});

test("modal: closing tolerates an opener that cannot be focused (progressive-enhancement guard)", () => {
  const w = load('<button data-modal-open="m1">open</button>' +
    '<div id="m1" class="mini-modal" hidden><button class="mm-close">x</button></div>');
  const trigger = w.document.querySelector("[data-modal-open]");
  trigger.focus();   // so the modal records this trigger as the opener to refocus on close
  Object.defineProperty(trigger, "focus", { value: undefined, configurable: true });  // ...but it has no usable focus()
  trigger.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const m = w.document.getElementById("m1");
  assert.ok(m.classList.contains("active"), "modal opened");
  assert.doesNotThrow(() => w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true })),
    "close tolerates an opener lacking focus()");
  assert.ok(!m.classList.contains("active"), "modal closed cleanly");
});

test("modal: closing tolerates a null document.activeElement opener (no refocus, clean close)", () => {
  // A real browser can report document.activeElement === null (detached/blurred document); the
  // opener is read AT OPEN, so force it null to drive close()'s `opener && ...` left (falsy) arm.
  const w = load('<button data-modal-open="m1">open</button>' +
    '<div id="m1" class="mini-modal" hidden><button class="mm-close">x</button></div>');
  Object.defineProperty(Object.getPrototypeOf(w.document), "activeElement", { configurable: true, get: () => null });
  assert.equal(w.document.activeElement, null, "activeElement forced null (opener will be falsy)");
  const trigger = w.document.querySelector("[data-modal-open]");
  trigger.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const m = w.document.getElementById("m1");
  assert.ok(m.classList.contains("active"), "modal opened with a null opener");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  assert.ok(!m.classList.contains("active") && m.hidden, "modal closes cleanly with no opener to refocus");
});

test("modal: a throwing opener.focus() on close is swallowed (refocus try/catch)", () => {
  // opener is truthy AND has a focus() (if-true -> enter the try), but focus() throws -> the catch
  // clause runs. A pre-focused input is the recorded opener so the click default does not disturb it.
  const w = load('<input id="prefocus"><button data-modal-open="m1">open</button>' +
    '<div id="m1" class="mini-modal" hidden><button class="mm-close">x</button></div>');
  const pre = w.document.getElementById("prefocus");
  pre.focus();                                   // activeElement = pre -> recorded as the opener
  Object.defineProperty(pre, "focus", { configurable: true, value: () => { throw new Error("boom"); } });
  const trigger = w.document.querySelector("[data-modal-open]");
  trigger.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const m = w.document.getElementById("m1");
  assert.ok(m.classList.contains("active"), "modal opened");
  assert.doesNotThrow(() => w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true })),
    "a throwing refocus is caught, not propagated");
  assert.ok(!m.classList.contains("active") && m.hidden, "modal closed despite the throwing refocus");
});

test("comparison-more: a .cmp-more-btn not inside a .cmp-more-ctrl row is left untouched", () => {
  // table ancestor present, ctrl row absent -> initComparisonMore's `!row` guard returns early.
  const w = load('<div class="wiki-content"><table class="comparison-table"><tbody>' +
    '<tr><td><button type="button" class="cmp-more-btn">Compare more</button></td></tr>' +
    '</tbody></table></div>');
  const table = w.document.querySelector(".comparison-table");
  const btn = w.document.querySelector(".cmp-more-btn");
  assert.ok(!table.classList.contains("cmp-collapsed"), "no ctrl row -> table not collapsed");
  assert.equal(btn.getAttribute("aria-expanded"), null, "no aria-expanded wired on the orphan button");
  btn.dispatchEvent(new w.MouseEvent("click", { bubbles: true }));
  assert.ok(!table.classList.contains("cmp-collapsed"), "click is inert (no toggle handler bound)");
});

test("tab keyboard: a keydown bubbling from a NESTED tablist is ignored by the ancestor tablist", () => {
  // The roving-tabindex handler is scoped via closest('[role=tablist]') === ul; a key event whose
  // nearest tablist is a different (nested) one must not steal the ancestor's selection.
  const w = load(tcc([{ id: "o1", label: "O1", active: true }, { id: "o2", label: "O2" }]));
  const ctrl = w.document.querySelector(".tab-content-controller");
  const ul = ctrl.querySelector(".mininav > ul");
  const secs = ctrl.querySelectorAll(".tcc-content > .tcc-section");
  // Graft a nested tablist inside the first pill's <li>, then fire a key from inside it.
  const nested = w.document.createElement("div");
  nested.setAttribute("role", "tablist");
  const innerBtn = w.document.createElement("button");
  nested.appendChild(innerBtn);
  ul.querySelector("li").appendChild(nested);
  innerBtn.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(secs[0].classList.contains("active") && !secs[1].classList.contains("active"),
    "ancestor tablist selection unchanged (nested-tablist key not stolen)");
});

test("tab keyboard: an arrow key is inert once the tablist has no .tcc-tab children", () => {
  // After the pills are removed, the live keydown read finds zero tabs -> `!tabs.length` return.
  const w = load(tcc([{ id: "a", label: "A", active: true }, { id: "b", label: "B" }]));
  const ctrl = w.document.querySelector(".tab-content-controller");
  const ul = ctrl.querySelector(".mininav > ul");
  const secs = ctrl.querySelectorAll(".tcc-content > .tcc-section");
  while (ul.firstChild) ul.removeChild(ul.firstChild);   // strip every pill
  ul.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(secs[0].classList.contains("active") && !secs[1].classList.contains("active"),
    "no tabs -> handler bails, active section unchanged");
});

test("syncTabsFromHash tolerates a hash target whose enclosing .tcc-section has a null parent", () => {
  // documentElement carries class tcc-section + the hash id -> its parentElement is null, driving
  // the `p && p.closest ? ... : null` else arm. The chain's section has no controller, so a real
  // body tab controller must be left at its default.
  const w = load(tcc([{ id: "one", label: "One", active: true }, { id: "two", label: "Two" }]), {
    hash: "#rootsec", preEval: (win) => {
      win.document.documentElement.id = "rootsec";
      win.document.documentElement.classList.add("tcc-section");
    } });
  const secs = w.document.querySelectorAll(".tab-content-controller .tcc-content > .tcc-section");
  assert.ok(secs[0].classList.contains("active") && !secs[1].classList.contains("active"),
    "root-level pseudo-section hash activates nothing; body controller stays on its default tab");
});

test("tokenize returns [] for a punctuation-only string (no [a-z0-9] match)", () => {
  const S = load("<main>x</main>").mwSearch;
  assert.equal(JSON.stringify(S.tokenize("!!!")), "[]", "no word chars -> empty token list");
  assert.equal(JSON.stringify(S.tokenize("   ")), "[]", "whitespace-only -> empty token list");
});

test("scoreBM25 defaults docs/avgdl/dl when the manifest omits them", () => {
  // n||1, avgdl||1, dl||[] all fall back; dl[id]||avgdl supplies the missing doc length.
  const score = load("<main>x</main>").mwSearch.score;
  const r = score({}, ["a"], [[[0, 0, [1]]]]);
  assert.equal(r.length, 1, "the single candidate survives with a bare manifest");
  assert.equal(r[0][0], 0, "page 0 scored");
  // With n=1, df=1, tf=1, docLen=avgdl=1: score reduces exactly to idf = ln(4/3).
  assert.ok(Math.abs(r[0][1] - Math.log(4 / 3)) < 1e-9, "defaulted fields yield the ln(4/3) BM25 score");
});

test("scoreBM25 intersects by scanning the shorter posting list", () => {
  // list[1] (len 1) is shorter than list[0] (len 2) -> shortest updates to 1; only the page in
  // BOTH lists survives the AND.
  const score = load("<main>x</main>").mwSearch.score;
  const r = score({ docs: 2, avgdl: 4, dl: [4, 4] }, ["a", "b"],
    [[[0, 0, [1]], [1, 0, [1]]], [[1, 0, [1]]]]);
  assert.equal(JSON.stringify(r.map((x) => x[0])), "[1]",
    "page 1 (in both lists) kept; page 0 (only in the longer list) excluded");
});

test("scoreBM25 breaks an exact score tie by ascending pageId", () => {
  // Two identical postings -> equal scores -> the `y[1]-x[1] || x[0]-y[0]` tie-break orders by id.
  const score = load("<main>x</main>").mwSearch.score;
  const r = score({ docs: 2, avgdl: 10, dl: [10, 10] }, ["x"], [[[0, 0, [1]], [1, 0, [1]]]]);
  assert.equal(r[0][1], r[1][1], "the two pages score identically");
  assert.equal(JSON.stringify(r.map((x) => x[0])), "[0,1]", "tie broken deterministically by pageId asc");
});

test("full-text: a repeated query token is deduplicated (behaves as the single term)", async () => {
  const name = pad3(bktOf.tor);
  const shard = {}; shard[name] = { tor: [[0, 0, [3]], [1, 1, [0]]] };  // page0 body, page1 title+body
  const sh = {}; sh[name] = "deadbeef";
  const w = load('<input id="search-input">', {
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 2, avgdl: 20, dl: [30, 10], base: "search/ft/", sh },
    shards: shard,
  });
  const input = w.document.getElementById("search-input");
  input.value = "tor tor";                  // no title holds "tor tor" -> title pass renders nothing
  input.dispatchEvent(new w.Event("input"));
  await tick(); await tick();
  const links = [...w.document.querySelectorAll(".search-results li:not(.search-all) a")].map((a) => a.textContent);
  assert.deepEqual(links, ["Tor", "Firewall"],
    "the duplicate 'tor' is dropped; results match the single-term 'tor' query");
});

test("search Enter falls back to the first rendered body row when no title matches", async () => {
  // bestMatch returns null (no title holds the query), but the full-text pass rendered body rows,
  // so Enter navigates to the first rendered row (the `if (firstLink)` true arm). Hash hrefs +
  // bundle appSrc (rootPrefix "") make the navigation observable.
  const name = pad3(bktOf.anonymity);
  const shard = {}; shard[name] = { anonymity: [[1, 0, [5]], [2, 0, [2]]] };
  const sh = {}; sh[name] = "abc12345";
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",
    searchIndex: [{ t: "Firewall", u: "#firewall" }, { t: "Tor", u: "#tor" },
                  { t: "Networking Guide", u: "#net" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 3, avgdl: 53.33, dl: [50, 10, 100],
                base: "search/ft/", sh },
    shards: shard,
  });
  const input = w.document.getElementById("search-input");
  input.value = "anonymity";
  input.dispatchEvent(new w.Event("input"));
  await tick(); await tick();
  const first = w.document.querySelector(".search-results li:not(.search-all) a").getAttribute("href");
  assert.ok(first && first[0] === "#", "a body row is on screen with a hash href");
  input.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Enter" }));
  await tick();
  assert.equal(w.location.hash, first, "Enter with no title match navigates to the first body row");
});

test("hovercards: a reference anchor with empty text yields a bare 'Footnote' headline", async () => {
  // refList[idx].textContent is "" -> the `|| ""` empty arm -> number-less 'Footnote' title.
  const w = load('<div class="wiki-content"><sup class="reference"><a href="#fn1"></a></sup>' +
    '<li id="fn1">The note body.</li></div>');
  w.document.querySelector("sup.reference a").dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await pollCard(w);
  const card = w.document.querySelector(".hovercard");
  assert.ok(card && !card.hidden, "card shown for the empty-label citation");
  assert.ok(/The note body/.test(card.textContent), "footnote body carried over");
  assert.equal(card.querySelector(".hovercard-title").textContent.trim(), "Footnote",
    "empty citation label -> bare 'Footnote' headline (no number)");
});

test("hovercards: arrow keys are inert while a PAGE-preview card is shown (curRef stays -1)", async () => {
  const w = load('<div class="wiki-content"><p><a href="Firewall/">Firewall</a></p></div>',
    { appSrc: "../app.min.js", previews: { "wiki/Firewall/": { t: "Firewall", d: "Blocks traffic." } } });
  w.document.querySelector(".wiki-content a").dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  await tick();
  await pollCard(w);
  assert.ok(w.document.querySelector(".hovercard .hovercard-page"), "page-preview card shown");
  w.document.dispatchEvent(new w.KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  assert.ok(w.document.querySelector(".hovercard .hovercard-page"), "card unchanged (curRef<0 -> arrow ignored)");
  assert.equal(w.document.querySelectorAll(".hovercard-ref").length, 0, "no footnote card rendered by the arrow");
});

test("share tooltip: a document click outside any .headline-anchor opens no menu (onToggle a-guard)", () => {
  // onToggle's target has no .headline-anchor ancestor -> a is null -> `a && a.closest` short-
  // circuits (no tip) -> early return, nothing toggled.
  const w = load('<div class="wiki-content"><h2><span class="share-tooltip">' +
    '<a class="headline-anchor" href="#s">#</a></span> Heading</h2>' +
    '<p id="plain">body text</p></div>');
  w.document.getElementById("plain").dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  assert.equal(w.document.querySelectorAll(".share-tooltip.share-open").length, 0,
    "a click with no .headline-anchor ancestor opens no share menu");
});

test("share tooltip: a click whose target is the document node is tolerated (e.target.closest guard)", () => {
  // Dispatching on the document itself gives e.target === document, which has no .closest ->
  // `e.target && e.target.closest` is falsy -> the ternary's else (a = null) runs, nothing opens.
  const w = load('<div class="wiki-content"><h2><span class="share-tooltip">' +
    '<a class="headline-anchor" href="#s">#</a></span> Heading</h2></div>');
  assert.doesNotThrow(() => w.document.dispatchEvent(new w.MouseEvent("click", { bubbles: true })),
    "a document-targeted click does not throw");
  assert.equal(w.document.querySelectorAll(".share-tooltip.share-open").length, 0,
    "no share menu toggled for a target that lacks .closest");
});

test("full-text: a stopword-only query tokenizes to nothing and appends no body rows", async () => {
  // tokenize('the www') -> [] (both are stopwords), so fullText's `if (!terms.length) return`
  // fires -- no shard is fetched and no body row is appended.
  const name = pad3(bktOf.tor);
  const shard = {}; shard[name] = { tor: [[0, 0, [3]]] };
  const sh = {}; sh[name] = "feed0001";
  const w = load('<input id="search-input">', {
    searchIndex: [{ t: "Firewall", u: "wiki/Firewall/" }, { t: "Tor", u: "wiki/Tor/" }],
    manifest: { v: 1, buckets: FX.buckets, docs: 2, avgdl: 20, dl: [30, 10], base: "search/ft/", sh },
    shards: shard,
  });
  const input = w.document.getElementById("search-input");
  input.value = "the www";                  // 2+ chars, no colon -> reaches fullText; all stopwords
  input.dispatchEvent(new w.Event("input"));
  await tick(); await tick();
  const results = w.document.querySelector(".search-results");
  assert.equal(results.querySelectorAll("li:not(.search-all) a").length, 0, "no title and no body rows for a stopword-only query");
  // The always-present "search for all" footer (index non-empty) keeps the panel open with just
  // that one escalation row -- no page hits, but a route to Special:Search (Wikipedia/MDN idiom).
  assert.ok(!results.hidden, "the search-for-all footer keeps the panel open");
  assert.equal(results.querySelectorAll("li.search-all").length, 1, "only the footer row remains");
});

test("hovercards: a page link whose href is cleared mid-fetch yields no card (href || \"\" guard)", async () => {
  // onEnter's sync guard sees the href, schedules the previews fetch; the attribute is removed
  // before it resolves, so pageNodes reads a null href -> `|| ""` -> empty -> new URL("") throws
  // -> caught -> no card.
  const w = load('<div class="wiki-content"><p><a href="Firewall/">Firewall</a></p></div>',
    { appSrc: "../app.min.js", previews: { "wiki/Firewall/": { t: "Firewall", d: "Blocks traffic." } } });
  const a = w.document.querySelector(".wiki-content a");
  a.dispatchEvent(new w.MouseEvent("mouseover", { bubbles: true }));
  a.removeAttribute("href");                 // cleared after the guard, before the fetch resolves
  await tick();   // drain the fetch `.then`: the show-or-not decision (pageNodes -> null) is made here
  // A NEGATIVE assertion has no card state to poll FOR, so it must OUTLAST the window in which a
  // regressed guard could still pop one: a wrongly-returned card shows on the app's 200ms showTimer,
  // armed inside the now-drained fetch microtask. A wait LONGER than 200ms, armed AFTER that drain,
  // is guaranteed by setTimeout ordering to fire AFTER any such timer, so a regressed stale card
  // appears before this resolves and trips the assert. previews are pre-seeded (the timer arms on a
  // microtask, no variable fetch latency), which keeps this bound tight; a ~0ms drain -- the earlier
  // form -- asserted at ~5ms and would MISS a 200ms card.
  await new Promise((r) => setTimeout(r, 260));  // > the 200ms showTimer, armed after the microtask drain
  assert.equal(w.document.querySelector(".hovercard .hovercard-page"), null,
    "an anchor that lost its href resolves to no preview card");
});

// ---- navSafe URL-safety guard: tampered same-origin index/attribute targets are DROPPED --------
// navSafe(h, allowAbsolute) is the defense-in-depth guard beneath CSP+TT. A tampered index entry
// or href (non-string, protocol-relative //host, or a javascript:/data: scheme) must never be
// rendered as a search row or auto-driven by the download-modal nav sink. Each test asserts the
// real DROP (no <li>, count unchanged, no modal/nav) and fails if the guard were removed.

test("navSafe rejects a non-string target (tampered index entry whose u is not a string)", () => {
  const navSafe = load("<main>x</main>").mwSearch.navSafe;
  assert.equal(navSafe(123, false), false, "a number is not a safe target");
  assert.equal(navSafe(null, false), false, "null is not a safe target");
  assert.equal(navSafe(undefined, true), false, "undefined is not safe even with allowAbsolute");
  assert.equal(navSafe({}, true), false, "a non-string object is not a safe target");
  // control: a plain relative string IS safe, proving the above falses come from the type guard,
  // not a blanket reject (and that removing the guard would throw on .replace, failing this test).
  assert.equal(navSafe("wiki/Firewall/", false), true, "a plain relative string is same-origin safe");
});

test("navSafe rejects a protocol-relative //host target (cross-origin)", () => {
  const navSafe = load("<main>x</main>").mwSearch.navSafe;
  assert.equal(navSafe("//evil.com/x", false), false, "//host is cross-origin, dropped");
  assert.equal(navSafe("//evil.com/x", true), false,
    "//host stays dropped even with allowAbsolute (it is not an explicit http(s) scheme)");
  // control: the same host behind an explicit https scheme IS allowed under allowAbsolute, proving
  // the falses above are the // guard specifically, not the absolute-target path.
  assert.equal(navSafe("https://evil.com/x", true), true, "explicit https absolute is permitted when allowAbsolute");
});

test("search drops a title hit whose target fails navSafe (tampered javascript: u -> no row)", async () => {
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",   // rootPrefix "" -> href is e.u verbatim (no relative prefix to neutralise the scheme)
    searchIndex: [{ t: "Firewall", u: "javascript:alert(1)" }],
  });
  const input = w.document.getElementById("search-input");
  input.value = "firewall";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const results = w.document.querySelector(".search-results");
  assert.equal(results.querySelectorAll("li:not(.search-all)").length, 0, "the tampered javascript: target is dropped: no page row appended");
  // Only the always-safe "search for all" footer remains (its href is a same-origin Special:Search
  // link, navSafe-clean); the panel stays open on that one escalation row.
  assert.equal(results.querySelectorAll("li.search-all").length, 1, "only the safe search-for-all footer remains");
  // Positively assert the surviving footer's OWN href is safe (not just that the tampered row went):
  // a regression emitting a javascript:/protocol-relative footer would slip past a count alone.
  assert.equal(results.querySelector("li.search-all a").getAttribute("href"), "wiki/Special:Search#q=firewall",
    "the footer's own href is the same-origin Special:Search link, not an unsafe scheme");
  assert.ok(!results.hidden, "the footer keeps the panel open; the tampered hit is still dropped");
});

test("search renders safe title hits but drops the tampered //host one (count = real rows only)", async () => {
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",
    searchIndex: [{ t: "Firewall Guide", u: "wiki/Firewall_Guide/" },
                  { t: "Firewall Evil", u: "//evil.com/phish" }],
  });
  const input = w.document.getElementById("search-input");
  input.value = "firewall";
  input.dispatchEvent(new w.Event("input"));
  await tick();
  const links = [...w.document.querySelectorAll(".search-results li:not(.search-all) a")].map((a) => a.textContent);
  assert.equal(JSON.stringify(links), JSON.stringify(["Firewall Guide"]),
    "only the same-origin hit renders; the //evil.com title hit is dropped, not counted");
});

test("full-text drops a body-only match whose target fails navSafe (tampered //host u -> no append)", async () => {
  const name = pad3(bktOf.anonymity);
  const shard = {}; shard[name] = { anonymity: [[0, 0, [2]]] };   // page 0 is a body hit for 'anonymity'
  const sh = {}; sh[name] = "abc12345";
  const w = load('<input id="search-input">', {
    appSrc: "../../vendor-bundle.js",   // rootPrefix "" -> href is e.u verbatim, so //evil.com fails navSafe
    searchIndex: [{ t: "Networking Guide", u: "//evil.com/phish" }],   // title lacks 'anonymity' -> title pass is empty
    manifest: { v: 1, buckets: FX.buckets, docs: 1, avgdl: 10, dl: [10], base: "search/ft/", sh },
    shards: shard,
  });
  const input = w.document.getElementById("search-input");
  input.value = "anonymity";
  input.dispatchEvent(new w.Event("input"));
  await tick(); await tick();
  const results = w.document.querySelector(".search-results");
  assert.equal(results.querySelectorAll("li:not(.search-all) a").length, 0,
    "the BM25-ranked body hit has a tampered target -> appendResult drops it, no page row added");
  // The safe "search for all" footer remains (same-origin Special:Search); panel stays open on it.
  assert.equal(results.querySelectorAll("li.search-all").length, 1, "only the safe search-for-all footer remains");
  // Positively assert the footer's OWN href is safe, not merely that the tampered body row dropped.
  assert.equal(results.querySelector("li.search-all a").getAttribute("href"), "wiki/Special:Search#q=anonymity",
    "the footer's own href is the same-origin Special:Search link, not an unsafe scheme");
  assert.ok(!results.hidden, "the footer keeps the panel open; the tampered body hit is still dropped");
});

test("download modal: a tampered javascript: href is not navigated (nav sink dropped, no modal)", () => {
  const w = load('<a class="download-button-v2 dlbtn-modal" href="javascript:alert(1)">Get</a>');
  const link = w.document.querySelector("a.dlbtn-modal");
  const ev = new w.MouseEvent("click", { bubbles: true, cancelable: true });
  link.dispatchEvent(ev);
  assert.equal(w.document.getElementById("download-button-modal"), null,
    "navSafe(href,true) false -> handler returns before building/driving the modal");
  assert.equal(ev.defaultPrevented, false,
    "the click is NOT intercepted (no preventDefault), so app.js never auto-drives the javascript: target");
});

// ---- image warm-ahead (below-fold lazy images) -------------------------------------------
// Capturing IntersectionObserver: records each instance so a test can fire its callback with
// synthetic entries (observe() still never auto-invokes, matching the real browser's deferral).
function captureIO(w) {
  w.__ios = [];
  w.IntersectionObserver = class {
    constructor(cb, opts) { this.cb = cb; this.opts = opts || {}; this.seen = []; w.__ios.push(this); }
    observe(t) { this.seen.push(t); }
    unobserve(t) { this.seen = this.seen.filter((x) => x !== t); }
    disconnect() { this.seen = []; }
  };
}
// Match the warm-ahead observer by its vertical rootMargin and expose the lead in viewports so a test can pin it. Regression: a 1.5-viewport
// margin only warmed the image about to enter view on Firefox/Safari (their native lazy-load uses
// a tiny margin), so below-fold images still popped in on scroll -- warm-ahead must lead by
// several viewports to actually finish the fetch+decode first.
const WARM_MARGIN_RE = /^(\d+)% 0px$/;
const warmIO = (w) => w.__ios && w.__ios.find((o) => WARM_MARGIN_RE.test(o.opts.rootMargin || ""));
const warmViewports = (io) => Number(WARM_MARGIN_RE.exec(io.opts.rootMargin)[1]) / 100;

test("warm-ahead: an intersecting lazy image is promoted to eager + low priority + decoded; others untouched", async () => {
  const w = load(
    '<img id="a" loading="lazy" src="/a.webp"><img id="b" loading="lazy" src="/b.webp">' +
    '<img id="c" loading="lazy" src="/c.webp"><img id="d" loading="lazy" src="/d.webp">',
    { preEval: (w) => {        // connection explicitly undefined -> exercises the `c &&` FALSE branch
      captureIO(w);
      Object.defineProperty(w.navigator, "connection", { value: undefined, configurable: true });
    } });
  const io = warmIO(w);
  assert.ok(io, "warm-ahead constructed its observer");
  assert.ok(warmViewports(io) >= 3, "warms at least ~3 viewports ahead (not the too-small 1.5)");
  assert.equal(io.seen.length, 4, "all four lazy images observed");
  const $ = (id) => w.document.getElementById(id);
  let aDecoded = 0;
  $("a").decode = () => { aDecoded++; return Promise.resolve(); };  // decode present, resolves
  $("b").decode = () => Promise.reject(new Error("x"));    // decode present, rejects -> .catch() runs
  $("c").decode = undefined;                               // decode absent -> not called
  io.cb([
    { isIntersecting: true, target: $("a") },
    { isIntersecting: true, target: $("b") },
    { isIntersecting: true, target: $("c") },
    { isIntersecting: false, target: $("d") },
  ]);
  await tick();   // let the rejected decode() settle into its .catch()
  assert.equal($("a").loading, "eager");                 // the property app.js sets (jsdom may not mirror to the attr)
  assert.equal($("a").getAttribute("fetchpriority"), "low");
  assert.equal(aDecoded, 1, "a warmed image's decode() is called to pre-fetch+decode it");
  assert.equal($("c").loading, "eager", "warmed even without decode()");
  assert.equal($("d").getAttribute("loading"), "lazy", "non-intersecting image is left alone");
  // Guard the property too: a jsdom build that does not reflect `loading` to the attribute
  // would let a regression setting d.loading = "eager" slip past the attribute check above.
  assert.notEqual($("d").loading, "eager", "non-intersecting image is not promoted");
  assert.equal($("d").getAttribute("fetchpriority"), null, "non-intersecting image gets no fetch priority");
});

test("warm-ahead: no-op when IntersectionObserver is unavailable", () => {
  const w = load('<img id="a" loading="lazy" src="/a.webp">',
    { preEval: (w) => { w.IntersectionObserver = undefined; } });
  assert.equal(w.document.getElementById("a").getAttribute("loading"), "lazy");
});

test("warm-ahead: skipped on Save-Data / 2g links, runs on an ordinary connection", () => {
  const mk = (conn) => load('<img id="a" loading="lazy" src="/a.webp">', {
    preEval: (w) => {
      captureIO(w);
      Object.defineProperty(w.navigator, "connection", { value: conn, configurable: true });
    },
  });
  assert.equal(!!warmIO(mk({ saveData: true })), false, "Save-Data: no warm-ahead observer");
  assert.equal(!!warmIO(mk({ saveData: false, effectiveType: "2g" })), false, "2g: no warm-ahead observer");
  assert.equal(!!warmIO(mk({ saveData: false })), true, "ordinary link (no effectiveType): warm-ahead runs");
});

// ---- bfcache eligibility guard -------------------------------------------------------------
// app.js must register NO "unload"/"beforeunload" listener: either one makes the page ineligible
// for the back/forward cache (bfcache), so a back navigation reloads instead of restoring the live
// page instantly. Source-text guard over the loaded SRC (same idea as mw-static-generator's
// test_rootprefix.py), matching the REGISTRATION form -- an addEventListener(...) call or an
// on<event> handler assignment -- so it never false-matches the word in a comment or the
// bfcache-safe "pagehide"/"pageshow". A new registration fails CI (app.js's primary gate runs this
// suite against the local source via APP_JS).

test("app.js registers no unload/beforeunload listener (bfcache stays eligible)", () => {
  const addListener = /addEventListener\s*\(\s*["'](?:before)?unload["']/g;
  const onHandler = /\bon(?:before)?unload\s*=/g;
  const hits = (SRC.match(addListener) || []).concat(SRC.match(onHandler) || []);
  assert.deepEqual(hits, [],
    "a bfcache-breaking (before)unload listener was added to app.js; use pagehide/pageshow instead");
});

// ---- #158 book-nav keyboard page-turn (guarded Left/Right over the WikiBookIndex chain) --------
// Target read from the inert <link rel=mw-book-prev/mw-book-next> carriers in <head> -- a CUSTOM
// rel (NOT rel=prev/next) so Firefox network.prefetch-next never speculatively loads the next page
// into the strict default-src 'none' CSP (see page.py). The handler is a PROGRESSIVE layer over
// the visible .wiki-book-index buttons. Observable: the handler calls preventDefault ONLY when it
// navigates, so e.defaultPrevented == "it acted". jsdom cannot spy location.assign (see the app.js
// note), so direction is proven via single-sided link presence: with only the next carrier,
// ArrowRight acts and ArrowLeft no-ops -> Right=next, Left=prev.

// Dispatch a keydown at `target` (bubbles to document) and report whether the handler acted.
function bookKey(w, target, key, opts) {
  const ev = new w.KeyboardEvent("keydown", Object.assign({ key, bubbles: true, cancelable: true }, opts || {}));
  target.dispatchEvent(ev);
  return ev.defaultPrevented;
}
const BK_BOTH = '<link rel="mw-book-prev" href="/wiki/Prev"><link rel="mw-book-next" href="/wiki/Next">';
const BK_NEXT = '<link rel="mw-book-next" href="/wiki/Next">';
const BK_PREV = '<link rel="mw-book-prev" href="/wiki/Prev">';

test("book-nav: Left/Right turn the page when a mw-book-prev/next carrier target exists", () => {
  const w = load("<p>body</p>", { headExtra: BK_BOTH });
  assert.equal(bookKey(w, w.document.body, "ArrowRight"), true, "ArrowRight navigates to the next carrier");
  assert.equal(bookKey(w, w.document.body, "ArrowLeft"), true, "ArrowLeft navigates to the prev carrier");
});

test("book-nav: direction maps Right->next, Left->prev (single-sided link presence)", () => {
  const wn = load("<p>b</p>", { headExtra: BK_NEXT });
  assert.equal(bookKey(wn, wn.document.body, "ArrowRight"), true, "next present: Right acts");
  assert.equal(bookKey(wn, wn.document.body, "ArrowLeft"), false, "no prev link: Left no-ops");
  const wp = load("<p>b</p>", { headExtra: BK_PREV });
  assert.equal(bookKey(wp, wp.document.body, "ArrowLeft"), true, "prev present: Left acts");
  assert.equal(bookKey(wp, wp.document.body, "ArrowRight"), false, "no next link: Right no-ops");
});

test("book-nav: rtl swaps the arrows (Left->next on a rtl document)", () => {
  const w = load("<p>b</p>", { headExtra: BK_NEXT, preEval: (win) => { win.document.documentElement.dir = "rtl"; } });
  assert.equal(bookKey(w, w.document.body, "ArrowLeft"), true, "rtl: Left goes to the next carrier");
  assert.equal(bookKey(w, w.document.body, "ArrowRight"), false, "rtl: Right has no prev target");
});

test("book-nav: honours <body dir=rtl> though the root stays LTR", () => {
  // CANARY for bug D: initBookNav read document.documentElement (LTR here), so a body-level RTL was
  // ignored and Right still meant next. The page-turn direction now follows <body>:
  // body dir=rtl -> Left=next, Right=prev.
  const w = load("<p>b</p>", { headExtra: BK_NEXT, preEval: (win) => { win.document.body.dir = "rtl"; } });
  assert.equal(bookKey(w, w.document.body, "ArrowLeft"), true, "body dir=rtl: Left goes to the next carrier");
  assert.equal(bookKey(w, w.document.body, "ArrowRight"), false, "body dir=rtl: Right has no prev target");
});

test("book-nav: a dir=rtl .wiki-book-index control does NOT flip the turn on an LTR page (body wins)", () => {
  // DESIGN: the page-turn follows <body> reading direction, NOT a .wiki-book-index control's own dir.
  // The book-nav emits two controls (hoisted firstheading + footer) with only one shown per viewport,
  // and the firstheading one is display:contents (its arrows are placed by the <main> grid, not the
  // span), so no single control's own direction tracks the visible arrows across viewports. On an LTR
  // page a control's local dir=rtl must NOT mirror the turn (guards against reading the control).
  const w = load('<span class="wiki-book-index" dir="rtl"></span><p>b</p>', { headExtra: BK_NEXT });
  assert.equal(bookKey(w, w.document.body, "ArrowRight"), true, "LTR body: Right advances despite a rtl control");
  assert.equal(bookKey(w, w.document.body, "ArrowLeft"), false, "LTR body: Left has no prev target");
});

test("book-nav: an incidental RTL run does not flip the page-turn (body wins over focus)", () => {
  // GUARD: a focusable link inside an incidental dir=rtl phrase on an LTR page must NOT mirror the
  // whole-page turn -- direction comes from <body> (LTR here), never the focused element, so a visual
  // ArrowRight still advances, matching the visible Prev/Next buttons.
  const w = load('<p dir="rtl"><a id="lnk" href="/wiki/Foo">x</a></p>', { headExtra: BK_NEXT });
  const lnk = w.document.getElementById("lnk");
  assert.equal(bookKey(w, lnk, "ArrowRight"), true, "incidental RTL: ArrowRight still goes to the next carrier");
  assert.equal(bookKey(w, lnk, "ArrowLeft"), false, "incidental RTL: ArrowLeft has no prev target");
});

test("book-nav: no-op on an un-indexed page (no rel links -> no navigation)", () => {
  const w = load("<p>b</p>");
  assert.equal(bookKey(w, w.document.body, "ArrowRight"), false, "no target: never navigates");
  assert.equal(bookKey(w, w.document.body, "ArrowLeft"), false);
});

test("book-nav: ignored in an editable field or when a modifier is held", () => {
  const w = load('<input id="q"><textarea id="t"></textarea><div id="ce" contenteditable="true">x</div>',
    { headExtra: BK_BOTH });
  const d = w.document;
  assert.equal(bookKey(w, d.getElementById("q"), "ArrowRight"), false, "input focus: no turn");
  assert.equal(bookKey(w, d.getElementById("t"), "ArrowRight"), false, "textarea focus: no turn");
  assert.equal(bookKey(w, d.getElementById("ce"), "ArrowRight"), false, "contenteditable: no turn");
  assert.equal(bookKey(w, d.body, "ArrowRight", { ctrlKey: true }), false, "Ctrl held: browser keeps it");
  assert.equal(bookKey(w, d.body, "ArrowLeft", { altKey: true }), false, "Alt+Arrow is back/forward");
  assert.equal(bookKey(w, d.body, "ArrowRight", { shiftKey: true }), false, "Shift+Arrow selects text");
  assert.equal(bookKey(w, d.body, "ArrowRight", { metaKey: true }), false, "Meta held: browser keeps it");
});

test("book-nav: ignored mid-IME-composition (isComposing / keyCode 229)", () => {
  const w = load("<p>b</p>", { headExtra: BK_BOTH });
  assert.equal(bookKey(w, w.document.body, "ArrowRight", { isComposing: true }), false, "isComposing: no turn");
  assert.equal(bookKey(w, w.document.body, "ArrowRight", { keyCode: 229 }), false, "keyCode 229: no turn");
});

test("book-nav: leaves vertical-scroll keys alone (Up/Down/PageUp/PageDown/Space/Home/End)", () => {
  const w = load("<p>b</p>", { headExtra: BK_BOTH });
  for (const k of ["ArrowUp", "ArrowDown", "PageUp", "PageDown", " ", "Home", "End"]) {
    assert.equal(bookKey(w, w.document.body, k), false, k + " must stay with the browser (scroll)");
  }
});

test("book-nav: yields to a focused tablist/menubar and to an open modal/lightbox/hovercard", () => {
  const wt = load('<ul role="tablist"><li id="tb" tabindex="0">t</li></ul>', { headExtra: BK_BOTH });
  wt.document.getElementById("tb").focus();
  assert.equal(bookKey(wt, wt.document.getElementById("tb"), "ArrowRight"), false, "tablist owns arrows");
  const wm = load('<ul role="menubar"><li id="mb" tabindex="0">m</li></ul>', { headExtra: BK_BOTH });
  wm.document.getElementById("mb").focus();
  assert.equal(bookKey(wm, wm.document.getElementById("mb"), "ArrowLeft"), false, "menubar owns arrows");
  const wd = load("<p>b</p>", { headExtra: BK_BOTH });
  wd.document.body.classList.add("mini-modal-active");
  assert.equal(bookKey(wd, wd.document.body, "ArrowRight"), false, "an open modal/lightbox keeps arrows");
  const wh = load('<div class="hovercard"></div>', { headExtra: BK_BOTH });
  assert.equal(bookKey(wh, wh.document.body, "ArrowRight"), false, "an open hovercard keeps arrows");
});

test("book-nav: yields to a FOCUSED horizontally-scrollable region (wide code/table)", () => {
  // jsdom has no layout, so stage the scroll geometry explicitly on the focused tabindex region.
  const w = load('<span id="vp" class="viewport" tabindex="0">wide</span>'
    + '<span id="plain" tabindex="0">narrow</span>', { headExtra: BK_BOTH });
  const vp = w.document.getElementById("vp");
  Object.defineProperty(vp, "scrollWidth", { value: 800, configurable: true });
  Object.defineProperty(vp, "clientWidth", { value: 200, configurable: true });
  assert.equal(bookKey(w, vp, "ArrowRight"), false, "a focused h-scroll region keeps Left/Right for scroll");
  // a focusable but NON-scrollable region (scrollWidth == clientWidth) still turns the page
  assert.equal(bookKey(w, w.document.getElementById("plain"), "ArrowRight"), true,
    "a focusable non-scrollable [tabindex] still navigates");
});

test("book-nav: yields to a focused native media player (<video>/<audio> own Left/Right seek)", () => {
  const w = load('<video id="v" controls></video><audio id="a" controls></audio>', { headExtra: BK_BOTH });
  assert.equal(bookKey(w, w.document.getElementById("v"), "ArrowRight"), false, "focused <video> keeps Left/Right for seek");
  assert.equal(bookKey(w, w.document.getElementById("a"), "ArrowLeft"), false, "focused <audio> keeps Left/Right for seek");
});

test("book-nav: an empty next-carrier href does not self-navigate (reads getAttribute, not resolved .href)", () => {
  // .href would resolve href="" to the document URL (a self-reload); getAttribute keeps it "" -> bail.
  const w = load("<p>b</p>", { headExtra: '<link rel="mw-book-next" href="">' });
  assert.equal(bookKey(w, w.document.body, "ArrowRight"), false, 'href="" -> no page turn (not a reload)');
});

test("book-nav: a cross-origin next carrier is not navigated (navSafe same-origin -> no Referer/onion leak)", () => {
  const wabs = load("<p>b</p>", { headExtra: '<link rel="mw-book-next" href="https://evil.example/x">' });
  assert.equal(bookKey(wabs, wabs.document.body, "ArrowRight"), false, "absolute cross-origin dest: no navigation");
  const wproto = load("<p>b</p>", { headExtra: '<link rel="mw-book-next" href="//evil.example/x">' });
  assert.equal(bookKey(wproto, wproto.document.body, "ArrowRight"), false, "protocol-relative dest: no navigation");
});
