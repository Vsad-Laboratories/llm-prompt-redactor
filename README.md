# llm-prompt-redactor

[![test](https://github.com/Vsad-Laboratories/llm-prompt-redactor/actions/workflows/test.yml/badge.svg)](https://github.com/Vsad-Laboratories/llm-prompt-redactor/actions/workflows/test.yml)

> Deterministic, stateless API that scrubs emails, phones, Luhn-valid cards, SSNs, IBANs, IPs and leaked API keys from logs, prompts, webhooks and JSON before they reach Datadog, Sentry, CloudWatch or an LLM. Single-digit millisecond detection, zero data retention, RFC 7807 errors.

Zero-dependency Python client and `@redact_prompt` decorator for the
[PII and Secret Redaction API](https://zylalabs.com) on Zyla API Hub. Standard
library only: `urllib`, `json`, `os`. Python 3.9+.

- `PiiRedactorClient.redact_text()` — scrub a prompt, log line or ticket.
- `PiiRedactorClient.redact_json()` — recursively scrub nested payloads.
- `PiiRedactorClient.scan_secrets()` — detect leaked credentials with masked
  previews only.
- `@redact_prompt` — redact every string and JSON argument before your function
  reaches OpenAI, Anthropic or LangChain.
- `fail_open` (default `True`) — keep the application running when the scrub API
  is rate limited or unreachable.

## Before → After

```json
{
  "user": { "email": "alice@example.com" },
  "payment": { "card": "4111-1111-1111-1111" },
  "log": "OPENAI_API_KEY=sk-live-abcdefghijklmnopqrstuvwx"
}
```

```json
{
  "redacted_payload": {
    "user": { "email": "[EMAIL_REDACTED]" },
    "payment": { "card": "[CREDIT_CARD_REDACTED]" },
    "log": "OPENAI_API_KEY=[OPENAI_KEY_REDACTED]"
  },
  "redacted_fields": ["$.user.email", "$.payment.card", "$.log"],
  "findings_count": 3
}
```

Cards must pass the Luhn checksum, SSNs and IBANs are structure-checked, and
secrets are matched by provider prefix or entropy.

## Install

The package is not on PyPI yet; install it from GitHub:

```sh
pip install git+https://github.com/Vsad-Laboratories/llm-prompt-redactor.git
```

Local clone alternative:

```sh
git clone https://github.com/Vsad-Laboratories/llm-prompt-redactor.git
cd llm-prompt-redactor
python -m pip install .
```

No runtime dependencies. `openai` and `langchain` are only needed in your own
application, not in this package.

## Quickstart

```python
import os

from pii_redactor import PiiRedactorClient

scrubber = PiiRedactorClient(
    api_key=os.environ["ZYLA_API_KEY"],
    mode="placeholder",  # placeholder | mask | hash
    fail_open=True,
)

text = scrubber.redact_text("card 4111-1111-1111-1111")
print(text["redacted_text"])  # card [CREDIT_CARD_REDACTED]

payload = scrubber.redact_json({
    "email": "alice@example.com",
    "password": "hunter2",
})
print(payload["redacted_payload"])
# {'email': '[EMAIL_REDACTED]', 'password': '[REDACTED]'}

scan = scrubber.scan_secrets("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
print(scan["safe"])                  # False
print(scan["matches"][0]["preview"]) # AK***LE
```

## Redact prompts before OpenAI

```python
import os

from openai import OpenAI

from pii_redactor import PiiRedactorClient, redact_prompt

scrubber = PiiRedactorClient(api_key=os.environ["ZYLA_API_KEY"])
llm = OpenAI()

@redact_prompt(scrubber)
def ask(prompt: str, *, system: str = "You are a helpful assistant.") -> str:
    response = llm.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
    )
    return response.choices[0].message.content

ask("My email is alice@example.com and my card is 4111-1111-1111-1111")
# The model receives [EMAIL_REDACTED] and [CREDIT_CARD_REDACTED].
```

The decorator redacts every `str` argument with `redact_text()` and every
`dict`/`list` argument with `redact_json()`. It preserves the function name,
docstring and return value.

It also works without parentheses, reading `ZYLA_API_KEY` from the environment:

```python
@redact_prompt
def ask(prompt: str) -> str:
    ...
```

Or configure it inline:

```python
@redact_prompt(api_key=os.environ["ZYLA_API_KEY"], mode="mask")
def ask(prompt: str) -> str:
    ...
```

## LangChain and FastAPI

Redact a template before it is formatted:

```python
from langchain_core.prompts import ChatPromptTemplate

template = "Customer note: {note}. Reply to {email}."
safe_template = scrubber.redact_text(template)["redacted_text"]
prompt = ChatPromptTemplate.from_template(safe_template)
```

Redact a request field in FastAPI:

```python
from fastapi import FastAPI

app = FastAPI()

@app.post("/chat")
def chat(prompt: str) -> dict:
    safe = scrubber.redact_text(prompt)["redacted_text"]
    return {"prompt": safe}
```

## Fail-open behavior

The default keeps traffic flowing when the scrub API is down or rate limited:

- `redact_text` / `redact_json` return the original input with `degraded: True`
  and an `error` message.
- `scan_secrets` returns `safe: False`, `risk_level: "unknown"`, and
  `degraded: True`. It never reports unknown content as safe.

This is an availability trade-off: during an outage, unscrubbed prompts can reach
the model. Set `fail_open=False` on compliance-critical paths to raise
`PiiRedactorError` instead.

## Data handling and limits

- The SDK has no telemetry and stores nothing. Payloads are sent to Zyla API Hub,
  which forwards them to the stateless Worker.
- Marketplace parameters travel in the request URL. Treat those URLs as sensitive,
  keep prompts small, and do not route regulated data through proxies whose
  logging policy you have not reviewed. The Worker itself does not log payloads.
- Zyla enforces the URL and payload limits, so chunk long prompts and documents.
- Detection is deterministic; `hash` mode is stable for the same input, so
  repeated prompts remain correlatable without exposing the value.

## Tests and live check

Unit tests use `unittest` and a fake HTTP opener; no network is touched:

```sh
python -m unittest discover -s tests -t . -v
```

GitHub Actions runs the suite on Python 3.9, 3.11 and 3.13. To verify the real
marketplace transport with your own key:

```sh
ZYLA_API_KEY=your-key python scripts/live_check.py
```

## Get a free trial API key

Create a key and start scrubbing in minutes:

**→ [https://zylalabs.com](https://zylalabs.com)** — PII and Secret Redaction API,
listing `16371`.

[View the listing](https://zylalabs.com/api-marketplace/security+%26+cybersecurity/pii+and+secret+redaction+api/16371)

## License

MIT © 2026 Vsad Labs
