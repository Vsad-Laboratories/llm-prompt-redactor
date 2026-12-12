import io
import json
import os
import unittest
import urllib.error
import urllib.parse
from unittest import mock

from pii_redactor import PiiRedactorClient, PiiRedactorError, redact_prompt


class FakeResponse:
    def __init__(self, body, status=200):
        self._body = json.dumps(body).encode("utf-8")
        self.status = status

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


def make_opener(handler):
    calls = []

    def opener(request, timeout=None):
        calls.append((request, timeout))
        return FakeResponse(handler(request))

    return opener, calls


def params_of(request):
    return urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)


TEXT_OK = {
    "redacted_text": "[EMAIL_REDACTED]",
    "findings_count": 1,
    "entities_detected": [{"type": "email", "count": 1}],
}


class ClientTests(unittest.TestCase):
    def test_redact_text_builds_request(self):
        opener, calls = make_opener(lambda request: TEXT_OK)
        client = PiiRedactorClient(api_key="test-key", opener=opener)

        result = client.redact_text(
            "mail alice@example.com",
            entities=["email", "credit_card"],
            custom_patterns=["ACCT-\\d+"],
        )

        self.assertEqual(result["redacted_text"], "[EMAIL_REDACTED]")
        request, timeout = calls[0]
        self.assertEqual(timeout, 10.0)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.headers["Authorization"], "Bearer test-key")
        self.assertEqual(request.headers["Accept"], "application/json")
        parsed = urllib.parse.urlparse(request.full_url)
        self.assertEqual(parsed.netloc, "zylalabs.com")
        self.assertEqual(
            parsed.path,
            "/api/16371/pii-and-secret-redaction-api/47257/redact-text",
        )
        params = params_of(request)
        self.assertEqual(params["text"], ["mail alice@example.com"])
        self.assertEqual(params["mode"], ["placeholder"])
        self.assertEqual(params["entities"], ["email,credit_card"])
        self.assertEqual(json.loads(params["custom_patterns"][0]), ["ACCT-\\d+"])

    def test_redact_json_builds_request(self):
        opener, calls = make_opener(
            lambda request: {
                "redacted_payload": {"email": "[REDACTED]"},
                "redacted_fields": ["$.email"],
                "findings_count": 1,
            }
        )
        client = PiiRedactorClient(api_key="k", mode="mask", opener=opener)

        payload = {"email": "alice@example.com"}
        result = client.redact_json(payload, sensitive_keys=["email"])

        self.assertEqual(result["redacted_payload"], {"email": "[REDACTED]"})
        request, _ = calls[0]
        self.assertIn("/47258/redact-json", request.full_url)
        params = params_of(request)
        self.assertEqual(params["payload"], [json.dumps(payload)])
        self.assertEqual(params["sensitive_keys"], ["email"])
        self.assertEqual(params["mode"], ["mask"])

    def test_scan_secrets_builds_request(self):
        opener, calls = make_opener(
            lambda request: {
                "safe": False,
                "risk_level": "critical",
                "findings_count": 1,
                "matches": [{"type": "aws_access_key", "line": 2, "preview": "AK***LE"}],
            }
        )
        client = PiiRedactorClient(api_key="k", opener=opener)

        result = client.scan_secrets("line 1\nAKIAIOSFODNN7EXAMPLE", entropy_threshold=4.5)

        self.assertEqual(result["risk_level"], "critical")
        request, _ = calls[0]
        self.assertIn("/47259/scan-secrets", request.full_url)
        params = params_of(request)
        self.assertEqual(params["content"], ["line 1\nAKIAIOSFODNN7EXAMPLE"])
        self.assertEqual(params["entropy_threshold"], ["4.5"])

    def test_unwraps_data_envelope(self):
        opener, _ = make_opener(lambda request: {"data": TEXT_OK})
        client = PiiRedactorClient(api_key="k", opener=opener)

        result = client.redact_text("x")

        self.assertEqual(result["redacted_text"], "[EMAIL_REDACTED]")

    def test_fail_open_defaults_to_original_input(self):
        def opener(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url,
                429,
                "Too Many Requests",
                {},
                io.BytesIO(b'{"detail": "Rate limit exceeded"}'),
            )

        client = PiiRedactorClient(api_key="k", opener=opener)
        result = client.redact_text("card 4111-1111-1111-1111")

        self.assertEqual(result["redacted_text"], "card 4111-1111-1111-1111")
        self.assertTrue(result["degraded"])
        self.assertIn("HTTP 429", result["error"])
        self.assertIn("Rate limit exceeded", result["error"])

    def test_fail_closed_raises(self):
        def opener(request, timeout=None):
            raise urllib.error.HTTPError(
                request.full_url,
                503,
                "Unavailable",
                {},
                io.BytesIO(b'{"detail": "unavailable"}'),
            )

        client = PiiRedactorClient(api_key="k", fail_open=False, opener=opener)

        with self.assertRaises(PiiRedactorError) as caught:
            client.redact_json({"email": "alice@example.com"})

        self.assertEqual(caught.exception.status, 503)
        self.assertIn("HTTP 503", str(caught.exception))

    def test_network_error_is_fail_open_by_default(self):
        def opener(request, timeout=None):
            raise urllib.error.URLError("connection refused")

        client = PiiRedactorClient(api_key="k", opener=opener)
        result = client.scan_secrets("secret")

        self.assertTrue(result["degraded"])
        self.assertFalse(result["safe"])
        self.assertEqual(result["risk_level"], "unknown")
        self.assertIn("connection refused", result["error"])

    def test_decorator_redacts_string_and_json_arguments(self):
        def handler(request):
            if "redact-json" in request.full_url:
                return {
                    "redacted_payload": {"email": "[EMAIL_REDACTED]"},
                    "redacted_fields": ["$.email"],
                    "findings_count": 1,
                }
            return TEXT_OK

        opener, calls = make_opener(handler)
        client = PiiRedactorClient(api_key="k", opener=opener)

        @redact_prompt(client)
        def build(prompt, metadata):
            return prompt, metadata

        prompt, metadata = build("mail alice@example.com", {"email": "alice@example.com"})

        self.assertEqual(prompt, "[EMAIL_REDACTED]")
        self.assertEqual(metadata, {"email": "[EMAIL_REDACTED]"})
        self.assertEqual(len(calls), 2)
        self.assertEqual(build.__name__, "build")

    def test_api_key_from_environment(self):
        with mock.patch.dict(os.environ, {"ZYLA_API_KEY": "env-key"}):
            client = PiiRedactorClient(opener=lambda request, timeout=None: FakeResponse(TEXT_OK))

        self.assertEqual(client.api_key, "env-key")

    def test_rejects_missing_key_and_bad_mode(self):
        with mock.patch.dict(os.environ, {"ZYLA_API_KEY": ""}):
            with self.assertRaises(ValueError):
                PiiRedactorClient()

        with self.assertRaises(ValueError):
            PiiRedactorClient(api_key="k", mode="nope")

    def test_custom_base_url_is_normalized(self):
        opener, calls = make_opener(lambda request: TEXT_OK)
        client = PiiRedactorClient(api_key="k", base_url="https://example.test/", opener=opener)

        client.redact_text("x")

        self.assertTrue(calls[0][0].full_url.startswith("https://example.test/api/16371/"))


if __name__ == "__main__":
    unittest.main()
