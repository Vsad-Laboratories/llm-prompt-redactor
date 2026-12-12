"""Live check against the real Zyla marketplace. Requires ZYLA_API_KEY."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pii_redactor import PiiRedactorClient  # noqa: E402


def main() -> int:
    api_key = os.environ.get("ZYLA_API_KEY")
    if not api_key:
        print("Set ZYLA_API_KEY to a Zyla marketplace key.", file=sys.stderr)
        return 1

    client = PiiRedactorClient(api_key=api_key, fail_open=False)

    text = client.redact_text(
        "user alice@example.com card 4111-1111-1111-1111 "
        "key sk-live-abcdefghijklmnopqrstuvwx"
    )
    print("redact_text:", text)

    redacted = text.get("redacted_text", "")
    for value in ("alice@example.com", "4111-1111-1111-1111", "sk-live-abcdefghijklmnopqrstuvwx"):
        if value in redacted:
            raise SystemExit(f"live redact_text left {value} in the output")

    payload = client.redact_json(
        {
            "user": {"email": "bob@example.com"},
            "payment": {"card": "4111-1111-1111-1111"},
        }
    )
    print("redact_json:", payload)

    if payload.get("findings_count", 0) < 1:
        raise SystemExit("live redact_json found nothing")

    scan = client.scan_secrets("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    print("scan_secrets:", scan)

    if scan.get("safe") is not False:
        raise SystemExit("live scan_secrets missed a known AWS example key")

    print("live check passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
