#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: url_to_unixtime must never buffer a remote server's HTTP response
body.

url_to_unixtime needs only the Date response header. A hostile time source can
answer with an arbitrarily large (optionally compressed/decoded) body; buffering
it exhausts memory. The fix (org-ai-assisted/sdwdate PR #19) issues the request
with stream=True and a 'response' hook that closes every response (terminal and
redirect) before any caller reads its body, so only the already-parsed headers
are retained.

The core test drives the REAL request entrypoint
(request_data_from_remote_server) with the network boundary replaced by a
recorder, and asserts the arguments it actually hands requests.get: streaming
on, and the close hook installed. That binds the guarantee to the live call, so
a request that silently reverted to stream=False / hooks={} fails -- unlike a
source-text match, which a comment could satisfy. A direct hook unit test
confirms the hook truly closes the body.

Subject resolved via fuzz_sdwdate (SDWDATE_REPO -> checkout, else installed),
the single source the suite uses to import url_to_unixtime.
"""

import unittest

import fuzz_sdwdate


class _RecordingResponse:
    """Minimal stand-in: records close() and explodes if the body is read."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    @property
    def content(self):  # pragma: no cover - must never be reached
        raise AssertionError("response body was read instead of closed")


class _FakeRequests:
    """Captures the kwargs of the single requests.get the entrypoint makes."""

    def __init__(self) -> None:
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return _RecordingResponse()


class _U2UBase(unittest.TestCase):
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
    def test_entrypoint_streams_and_installs_close_hook(self) -> None:
        self.assertTrue(
            hasattr(self.u2u, "request_data_from_remote_server"),
            "url_to_unixtime must expose request_data_from_remote_server")
        self.assertTrue(
            hasattr(self.u2u, "close_response_body"),
            "url_to_unixtime must expose the close_response_body hook")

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
            "request must set stream=True so the body is not auto-downloaded")
        hooks = kwargs.get("hooks") or {}
        self.assertIs(
            hooks.get("response"), self.u2u.close_response_body,
            "request must install close_response_body as the response hook")


class UrlToUnixtimeCloseHookTest(_U2UBase):
    def test_hook_closes_response(self) -> None:
        response = _RecordingResponse()
        self.u2u.close_response_body(response)
        self.assertTrue(
            response.closed,
            "close_response_body must close the response body")

    def test_hook_returns_response(self) -> None:
        ## requests replaces the response with a non-None hook return value;
        ## returning the same response keeps the retained headers usable.
        response = _RecordingResponse()
        self.assertIs(self.u2u.close_response_body(response), response)


if __name__ == "__main__":
    unittest.main()
