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

Two layers:
  * static -- the request is wired with stream=True + the close hook, and the
    hook function exists;
  * functional -- the real close_response_body hook closes the response it is
    handed and returns it (requests keeps the returned response).

Subject resolved via fuzz_sdwdate (SDWDATE_REPO -> checkout, else installed),
the single source the suite uses to import url_to_unixtime.
"""

import os
import unittest

import fuzz_sdwdate

U2U_REL = "usr/bin/url_to_unixtime"


def _read_source() -> str:
    repo = os.environ.get("SDWDATE_REPO", "").strip()
    path = os.path.join(repo if repo else "/", U2U_REL)
    if not os.path.exists(path):
        raise AssertionError(
            "%s not found -- install sdwdate or set SDWDATE_REPO" % path)
    with open(path, "r", encoding="ascii") as handle:
        return handle.read()


class _RecordingResponse:
    """Minimal stand-in: records close() and explodes if the body is read."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    @property
    def content(self):  # pragma: no cover - must never be reached
        raise AssertionError("response body was read instead of closed")


class UrlToUnixtimeBodyLimitStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = _read_source()

    def test_request_streams(self) -> None:
        self.assertIn(
            "stream=True", self.text,
            "request_data_from_remote_server must pass stream=True so the "
            "body is not auto-downloaded")

    def test_request_wires_close_hook(self) -> None:
        self.assertIn(
            "hooks=", self.text,
            "request must install a response hook")
        self.assertIn(
            "close_response_body", self.text,
            "the response hook must be close_response_body")

    def test_close_hook_defined(self) -> None:
        self.assertIn(
            "def close_response_body", self.text,
            "close_response_body hook function must exist")


class UrlToUnixtimeBodyLimitFunctionalTest(unittest.TestCase):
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
        if not hasattr(self.u2u, "close_response_body"):
            self.fail("url_to_unixtime lacks the close_response_body hook")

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
