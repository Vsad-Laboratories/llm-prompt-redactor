"""Zero-dependency client for the Zyla API Hub PII and Secret Redaction API.

Listing 16371. Standard library only: urllib, json, os.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Sequence

__all__ = ["PiiRedactorClient", "PiiRedactorError", "VALID_MODES"]

API_BASE = "/api/16371/pii-and-secret-redaction-api"
ENDPOINTS = {
    "text": (47257, "redact-text"),
    "json": (47258, "redact-json"),
    "secrets": (47259, "scan-secrets"),
}
VALID_MODES = ("placeholder", "mask", "hash")
USER_AGENT = "llm-prompt-redactor/0.1.0"


class PiiRedactorError(Exception):
    """Raised when the Zyla API cannot be reached or returns an error."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class PiiRedactorClient:
    """Client for redacting text, JSON payloads, and scanning for secrets.

    Parameters
    ----------
    api_key:
        Zyla API key. Falls back to the ``ZYLA_API_KEY`` environment variable.
    mode:
        ``placeholder``, ``mask``, or ``hash``.
    fail_open:
        When ``True`` (default), API failures return the input unchanged with
        ``degraded: True`` instead of raising. Set ``False`` to raise
        :class:`PiiRedactorError`.
    opener:
        Optional callable with the ``urllib.request.urlopen`` signature,
        injectable for tests.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        mode: str = "placeholder",
        base_url: str = "https://zylalabs.com",
        timeout: float = 10.0,
        fail_open: bool = True,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        resolved_key = api_key or os.environ.get("ZYLA_API_KEY")
        if not resolved_key or not resolved_key.strip():
            raise ValueError("api_key is required (pass api_key=... or set ZYLA_API_KEY)")
        if mode not in VALID_MODES:
            raise ValueError("mode must be one of: placeholder, mask, hash")

        self.api_key = resolved_key
        self.mode = mode
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.fail_open = fail_open
        self._opener = opener or urllib.request.urlopen

    def redact_text(
        self,
        text: str,
        *,
        entities: Sequence[str] | None = None,
        custom_patterns: Sequence[str] | None = None,
        mode: str | None = None,
    ) -> dict[str, Any]:
        """Scrub emails, phones, cards, SSNs, IBANs, IPs and credentials in text."""
        if not isinstance(text, str):
            raise TypeError("text must be a string")

        params: dict[str, str] = {
            "text": text,
            "mode": self._mode(mode),
        }
        if entities:
            params["entities"] = ",".join(entities)
        if custom_patterns:
            params["custom_patterns"] = json.dumps(list(custom_patterns))

        try:
            return self._request("text", params)
        except PiiRedactorError as error:
            if not self.fail_open:
                raise
            return {
                "redacted_text": text,
                "findings_count": 0,
                "entities_detected": [],
                "degraded": True,
                "error": str(error),
            }

    def redact_json(
        self,
        payload: Any,
        *,
        sensitive_keys: Sequence[str] | None = None,
        mode: str | None = None,
    ) -> dict[str, Any]:
        """Recursively scrub nested JSON objects and arrays."""
        params: dict[str, str] = {
            "payload": json.dumps(payload),
            "mode": self._mode(mode),
        }
        if sensitive_keys:
            params["sensitive_keys"] = ",".join(sensitive_keys)

        try:
            return self._request("json", params)
        except PiiRedactorError as error:
            if not self.fail_open:
                raise
            return {
                "redacted_payload": payload,
                "redacted_fields": [],
                "findings_count": 0,
                "degraded": True,
                "error": str(error),
            }

    def scan_secrets(
        self,
        content: str,
        *,
        entropy_threshold: float | None = None,
    ) -> dict[str, Any]:
        """Detect leaked credentials without echoing the raw secret."""
        if not isinstance(content, str):
            raise TypeError("content must be a string")

        params: dict[str, str] = {"content": content}
        if entropy_threshold is not None:
            params["entropy_threshold"] = str(entropy_threshold)

        try:
            return self._request("secrets", params)
        except PiiRedactorError as error:
            if not self.fail_open:
                raise
            return {
                "safe": False,
                "risk_level": "unknown",
                "findings_count": 0,
                "matches": [],
                "degraded": True,
                "error": str(error),
            }

    def _mode(self, override: str | None) -> str:
        selected = override or self.mode
        if selected not in VALID_MODES:
            raise ValueError("mode must be one of: placeholder, mask, hash")
        return selected

    def _request(self, endpoint: str, params: Mapping[str, str]) -> dict[str, Any]:
        endpoint_id, slug = ENDPOINTS[endpoint]
        query = urllib.parse.urlencode(params)
        url = f"{self.base_url}{API_BASE}/{endpoint_id}/{slug}?{query}"

        request = urllib.request.Request(
            url,
            data=b"",
            method="POST",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )

        try:
            with self._opener(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            detail = ""
            try:
                body = json.loads(error.read().decode("utf-8"))
                candidate = body.get("detail") or body.get("message") or body.get("title")
                if isinstance(candidate, str):
                    detail = candidate
            except Exception:
                pass
            finally:
                error.close()
            suffix = f": {detail}" if detail else ""
            raise PiiRedactorError(
                f"Zyla API returned HTTP {error.code}{suffix}", error.code
            ) from error
        except urllib.error.URLError as error:
            raise PiiRedactorError(
                f"Network error calling Zyla API: {error.reason}"
            ) from error

        body = json.loads(raw.decode("utf-8"))
        if isinstance(body, dict) and "data" in body:
            return body["data"]
        return body
