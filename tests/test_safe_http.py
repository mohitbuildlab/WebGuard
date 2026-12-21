import unittest
from unittest.mock import Mock, patch

import requests

from webguard.safe_http import safe_get, SafeHTTPError


def fake_response(status_code=200, headers=None, chunks=None):
    response = requests.Response()
    response.status_code = status_code
    response.headers.update(headers or {})
    response.url = "http://127.0.0.1:3000/"
    response.iter_content = Mock(
        return_value=iter(chunks or [])
    )
    response.close = Mock()
    return response


class SafeHTTPTests(unittest.TestCase):

    @patch("webguard.safe_http.MAX_RESPONSE_BYTES", 5)
    def test_response_body_is_limited(self):
        session = Mock()
        response = fake_response(
            chunks=[b"123456", b"789"]
        )
        session.get.return_value = response

        result = safe_get(
            session,
            "http://127.0.0.1:3000/"
        )

        self.assertEqual(result.content, b"12345")
        session.get.assert_called_once()
        self.assertTrue(
            session.get.call_args.kwargs["stream"]
        )

    def test_same_origin_redirect_is_allowed(self):
        session = Mock()

        redirect = fake_response(
            status_code=302,
            headers={"Location": "/next"}
        )

        final = fake_response(
            status_code=200,
            chunks=[b"OK"]
        )

        session.get.side_effect = [redirect, final]

        result = safe_get(
            session,
            "http://127.0.0.1:3000/"
        )

        self.assertEqual(result.content, b"OK")
        self.assertEqual(session.get.call_count, 2)

        for call in session.get.call_args_list:
            self.assertFalse(
                call.kwargs["allow_redirects"]
            )

    def test_external_redirect_is_blocked(self):
        session = Mock()

        redirect = fake_response(
            status_code=302,
            headers={"Location": "https://example.com/"}
        )

        session.get.return_value = redirect

        with self.assertRaises(SafeHTTPError):
            safe_get(
                session,
                "http://127.0.0.1:3000/"
            )

        self.assertEqual(session.get.call_count, 1)


if __name__ == "__main__":
    unittest.main()
