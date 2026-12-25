#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

"""
Regression: url_to_unixtime must never auto-download a remote server's HTTP
response body.

url_to_unixtime needs only the Date response header. A hostile time source can
answer with an arbitrarily large body; auto-downloading it exhausts memory. The
request is issued with stream=True so requests does not pull the body -- only the
already-parsed headers are retained (url_to_unixtime reads data.headers['Date']
and never the body).

The test drives the REAL request entrypoint (request_data_from_remote_server)
with the network boundary replaced by a recorder, and asserts the kwargs it
actually hands requests.get: streaming on. That binds the guarantee to the live
call, so a request that silently reverted to stream=False fails -- unlike a
source-text match, which a comment could satisfy.

Subject resolved via fuzz_sdwdate (SDWDATE_REPO -> checkout, else installed),
the single source the suite uses to import url_to_unixtime.
"""

import unittest
from typing import Any

import fuzz_sdwdate


class _RecordingResponse:
    """Minimal stand-in: explodes if the response body is read."""

    @property
    def content(self):  # pragma: no cover - must never be reached
        raise AssertionError("response body was read instead of streamed")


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
    def test_entrypoint_streams_the_response(self) -> None:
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
            "request must set stream=True so the body is not auto-downloaded")


if __name__ == "__main__":
    unittest.main()
