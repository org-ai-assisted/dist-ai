#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: url_to_unixtime must never buffer a remote server's HTTP response body.

url_to_unixtime needs only the Date response header. A hostile time source can
answer with an arbitrarily large (or compressed) body; buffering it exhausts
memory. stream=True defers the TERMINAL body and allow_redirects=False stops a
redirect being FOLLOWED, but requests STILL buffers a 3xx response's own body (it
drains the socket to release the connection) -- verified: a 302 + 150 MB body is
fully buffered under stream=True + allow_redirects=False alone. The actual guard
is a response hook (close_response_body) that closes every response before that
read, so no body is buffered. url_to_unixtime reads data.headers['Date'], never
the body.

The test drives the REAL request entrypoint (request_data_from_remote_server)
with the network boundary replaced by a recorder; it asserts the kwargs handed to
requests.get -- the response close hook (the primary guard), plus stream=True and
allow_redirects=False (defense in depth) -- and drives the recorded hook against a
response whose body read raises, proving the hook closes it unread. That binds the
guarantee to the live call, not a source-text match a comment could satisfy.

Subject resolved via fuzz_sdwdate (SDWDATE_REPO -> checkout, else installed),
the single source the suite uses to import url_to_unixtime.
"""

import unittest
from typing import Any

import fuzz_sdwdate


class _RecordingResponse:
    """Minimal stand-in: explodes if the body is read; records close()."""

    def __init__(self) -> None:
        self.closed = False

    @property
    def content(self):  # pragma: no cover - must never be reached
        raise AssertionError("response body was read instead of streamed")

    def close(self) -> None:
        self.closed = True


class _FakeRequests:
    """Captures the kwargs of the single requests.get the entrypoint makes."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return _RecordingResponse()


class _U2UBase(unittest.TestCase):
    ## Set dynamically in setUpClass (loaded url_to_unixtime module); declare so
    ## mypy sees the attribute. Any: a runtime-loaded module has no static type here.
    u2u: Any = None

    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.u2u = fuzz_sdwdate._load_url_to_unixtime()
        except SystemExit:
            cls.u2u = None

    def setUp(self) -> None:
        if self.u2u is None:
            self.fail(
                "could not import url_to_unixtime -- python3-requests is a "
                "declared test dependency and must be present")


class UrlToUnixtimeRequestStreamsTest(_U2UBase):
    def test_entrypoint_streams_and_disables_redirects(self) -> None:
        self.assertTrue(
            hasattr(self.u2u, "request_data_from_remote_server"),
            "url_to_unixtime must expose request_data_from_remote_server")

        fake = _FakeRequests()
        original = self.u2u.requests
        self.u2u.requests = fake
        try:
            self.u2u.request_data_from_remote_server(
                "127.0.0.1", 9050, "http://example.invalid/")
        finally:
            self.u2u.requests = original

        self.assertEqual(
            len(fake.calls), 1,
            "entrypoint must issue exactly one requests.get")
        _url, kwargs = fake.calls[0]
        self.assertIs(
            kwargs.get("stream"), True,
            "request must set stream=True (defense in depth)")
        self.assertIs(
            kwargs.get("allow_redirects"), False,
            "request must set allow_redirects=False (defense in depth)")
        hook = kwargs.get("hooks", {}).get("response")
        self.assertTrue(
            callable(hook),
            "request must install a 'response' hook -- the actual body-OOM guard; "
            "stream=True + allow_redirects=False still buffer a 3xx response body")
        ## requests.Session.send() POPS allow_redirects, then calls the response hook as
        ## hook(r, **kwargs) with stream/timeout/verify/cert/proxies (never allow_redirects) --
        ## drive it the same way: a hook that cannot absorb those kwargs passes a bare hook(probe)
        ## yet crashes every real request. dispatch_hook REPLACES r with any non-None return, so
        ## the hook must return None or the same response object.
        probe = _RecordingResponse()
        ret = hook(probe, stream=True, timeout=None, verify=True, cert=None, proxies={})
        self.assertTrue(
            ret is None or ret is probe,
            "hook must return None or the response (dispatch_hook replaces r with a non-None return)")
        self.assertTrue(
            probe.closed,
            "the response hook must close the response so its body is never read")


if __name__ == "__main__":
    unittest.main()
