#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""Shared chromium launch hardening + page settling for the webcheck browser gates.

Every gate drives a headless chromium inside a RAM-constrained sandbox qube (and,
for the heavy deploy lanes, the OVH host). Default chromium maps renderer shared
buffers into /dev/shm, a small RAM-backed tmpfs in such a qube; two concurrent
per-site lanes exhaust it and the renderer dies with "Page crashed". --disable-dev-shm-usage
routes those buffers to a regular temp file on disk instead -- the canonical fix.
--disable-gpu drops the unused GPU process in headless.

CHROMIUM-ONLY: never pass these to firefox/webkit, which reject unknown switches.

Centralised so the memory-safe flags are the DEFAULT at every chromium launch
site, not a switch each gate has to remember -- a forgotten flag is a confident
wrong "Page crashed" that masks a clean a11y result.
"""

# Order-stable; de-duplicated against caller-supplied extras.
CHROMIUM_SAFE_ARGS = ('--disable-dev-shm-usage', '--disable-gpu')


def chromium_launch_args(extra=()):
    """Chromium launch args with the memory-safe defaults always applied.

    `extra` holds any gate-specific switches; the safe defaults are always
    present and never duplicated.
    """
    args = list(CHROMIUM_SAFE_ARGS)
    for arg in extra:
        if arg not in args:
            args.append(arg)
    return args


# Resolves once the idle callbacks the page queued before it have run (FIFO order), plus the frame
# and the idle callbacks THOSE queued. No `timeout` option on purpose -- an expired timeout runs its
# callback OUT of that order. SCOPE: a callback that keeps re-queueing itself is not followed further.
# The frame comes FIRST: on a still page that produces no frames, headless chromium may never run a
# lone idle callback, and the audit then wedges until its wall-clock budget.
_AWAIT_IDLE_JS = """async () => {
  const idle = () => new Promise((resolve) => requestIdleCallback(() => resolve()));
  const frame = () => new Promise((resolve) => requestAnimationFrame(() => resolve()));
  await frame();
  await idle();
  await frame();
  await idle();
}"""


async def settle_page(page, settle_ms):
    """Let a loaded page finish its deferred setup before it is measured.

    A fixed sleep alone RACES a page that finishes its DOM in requestIdleCallback: on a loaded
    machine the audit sees a half-enhanced page, so one build passes or fails by timing. Unbounded
    here; the caller's per-page wall-clock budget turns a never-idle page into a reported wedge.
    """
    await page.wait_for_timeout(settle_ms)
    await page.evaluate(_AWAIT_IDLE_JS)
