"""Decorator that redacts string and JSON arguments before a function runs."""

from __future__ import annotations

import functools
from typing import Any, Callable, TypeVar

from .client import PiiRedactorClient

F = TypeVar("F", bound=Callable[..., Any])


def _resolve_client(
    client: PiiRedactorClient | None,
    api_key: str | None,
    mode: str,
    fail_open: bool,
) -> PiiRedactorClient:
    if client is not None:
        return client
    return PiiRedactorClient(api_key=api_key, mode=mode, fail_open=fail_open)


def _scrub(client: PiiRedactorClient, value: Any) -> Any:
    if isinstance(value, str):
        return client.redact_text(value)["redacted_text"]
    if isinstance(value, (dict, list)):
        return client.redact_json(value)["redacted_payload"]
    return value


def _decorate(function: F, client: PiiRedactorClient) -> F:
    @functools.wraps(function)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        safe_args = tuple(_scrub(client, value) for value in args)
        safe_kwargs = {key: _scrub(client, value) for key, value in kwargs.items()}
        return function(*safe_args, **safe_kwargs)

    return wrapper  # type: ignore[return-value]


def redact_prompt(
    client: PiiRedactorClient | F | None = None,
    *,
    api_key: str | None = None,
    mode: str = "placeholder",
    fail_open: bool = True,
) -> Any:
    """Redact string and JSON arguments before calling the wrapped function.

    Works as ``@redact_prompt``, ``@redact_prompt(client)``, or
    ``@redact_prompt(api_key="...", mode="mask")``. With no client, a key is
    read from ``ZYLA_API_KEY``.
    """
    if client is not None and not isinstance(client, PiiRedactorClient):
        function = client
        if not callable(function):
            raise TypeError("redact_prompt expects a PiiRedactorClient or a function")
        return _decorate(function, _resolve_client(None, api_key, mode, fail_open))

    def decorator(function: F) -> F:
        return _decorate(
            function,
            _resolve_client(client, api_key, mode, fail_open),
        )

    return decorator
