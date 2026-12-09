"""The one Cloudflare API client of km (F-178 D9).

The ``cloudflare_worker`` publisher and the ``cloudflare`` producer both
call Cloudflare's v4 API for one account, with an account-owned API token.
This module holds what they share:

- :data:`API_BASE`, the API's base URL;
- :func:`check_config`, the check of the ``account_id`` and ``api_token``
  keys of a destination or a producer entry;
- :func:`is_segment` and :func:`segment`, for a value that goes in a URL
  path as one segment;
- :class:`Client`, whose :meth:`Client.call` sends one request and returns
  the reply's ``result``, or raises :class:`RuntimeError` with an error
  text that never holds the token or a secret the caller names:
  :class:`ReplyError` when Cloudflare replied with no success, a plain
  RuntimeError when no reply came.
"""

from __future__ import annotations

import json as _json
from collections.abc import Collection, Mapping
from typing import Any
from urllib.parse import quote

import httpx

from km.errors import describe_error
from km.http_auth import header_token

API_BASE = "https://api.cloudflare.com/client/v4"
_KNOWN_KEYS = frozenset({"account_id", "api_token"})
TOKEN_REF = '`api_token: { $ref: "manifests/<slug>.yaml#/secrets/<secret>" }`'


def is_segment(value: Any) -> bool:
    """True when ``value`` can be one URL path segment: a non-empty
    string other than ``.`` or ``..`` (:func:`segment` encodes the rest)."""
    return isinstance(value, str) and value not in ("", ".", "..")


def segment(value: str) -> str:
    """``value`` percent-encoded as one URL path segment, so ``/``, ``?``
    and ``#`` stay inside it."""
    return quote(value, safe="")


def check_config(config: Mapping[str, Any], who: str) -> None:
    """Raise :class:`ValueError` unless ``config`` has only the keys
    ``account_id`` (a path segment) and ``api_token`` (a non-empty string).
    ``who`` starts each message, such as ``cloudflare_worker publisher``.
    No message holds the token."""
    unknown = sorted(str(k) for k in set(config) - _KNOWN_KEYS)
    if unknown:
        raise ValueError(
            f"{who}: config.{', config.'.join(unknown)}: unknown key "
            f"(known: {', '.join(sorted(_KNOWN_KEYS))})"
        )
    if not is_segment(config.get("account_id")):
        raise ValueError(
            f"{who}: config.account_id is required (non-empty string, not `.` or `..`)"
        )
    token = config.get("api_token")
    if not isinstance(token, str) or not token:
        raise ValueError(
            f"{who}: config.api_token is required (a non-empty string, usually {TOKEN_REF})"
        )


def _redact(text: str, secrets: Collection[Any]) -> str:
    """``text`` with every non-empty string of ``secrets`` replaced, each
    as written and JSON-escaped, longest form first."""
    forms = {
        form
        for secret in secrets
        if isinstance(secret, str) and secret
        for form in (
            secret,
            _json.dumps(secret)[1:-1],
            _json.dumps(secret, ensure_ascii=False)[1:-1],
        )
    }
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, "<redacted>")
    return text


class ReplyError(RuntimeError):
    """Cloudflare replied, and the reply is not a success: an HTTP error,
    ``success`` not true, or a body that is not JSON. A RuntimeError of
    :meth:`Client.call` that is not one means no reply came."""


class Client:
    """Calls Cloudflare's API on ``/accounts/<account_id>`` (or from the
    API root, for a call such as ``/zones``) with ``api_token`` as the
    bearer. ``who`` and ``token_key`` name the caller
    and the token in the token check's error, such as
    ``cloudflare_worker publisher: config.api_token``. The HTTP connection
    opens at the first call."""

    def __init__(
        self,
        account_id: str,
        api_token: str,
        who: str,
        *,
        token_key: str = "config.api_token",
    ) -> None:
        self._account_id = account_id
        self._api_token = api_token
        self._token_name = f"{who}: {token_key}"
        self._client: httpx.Client | None = None

    def check_token(self) -> str:
        """The API token; RuntimeError naming the key, never the token,
        unless it is visible ASCII (the only text an HTTP header carries
        unchanged)."""
        return header_token(self._api_token, self._token_name)

    def _http(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                base_url=API_BASE,
                headers={"Authorization": f"Bearer {self.check_token()}"},
                timeout=30.0,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def call(
        self,
        method: str,
        path: str,
        *,
        label: str,
        json: Mapping[str, Any] | None = None,
        params: Mapping[str, str] | None = None,
        root: bool = False,
        secrets: Collection[Any] = (),
    ) -> Any:
        """``result`` of one request on ``/accounts/<account_id><path>``,
        or on ``<path>`` from the API's base URL when ``root`` is true, with
        ``params`` as the query. :class:`ReplyError` naming ``method``,
        ``label``, the HTTP status and Cloudflare's error messages when the
        reply is not a success; a plain RuntimeError when no reply came.
        The message never holds the token or any of ``secrets``, even when
        Cloudflare or the transport echoes them."""
        url = path if root else f"/accounts/{segment(self._account_id)}{path}"
        hidden = (self._api_token, *secrets)
        try:
            resp = self._http().request(method, url, json=json, params=params)
        except UnicodeError:
            # The exception's text holds the text it failed to encode.
            raise RuntimeError(f"{method} {label}: the request cannot be encoded") from None
        except httpx.HTTPError as err:
            raise RuntimeError(_redact(f"{method} {label}: {describe_error(err)}", hidden)) from err
        try:
            body = resp.json()
        except ValueError:
            body = None
        ok = isinstance(body, Mapping) and body.get("success") is True
        if resp.is_success and ok:
            return body.get("result")
        errors = body.get("errors") if isinstance(body, Mapping) else None
        messages = [
            e["message"]
            for e in (errors if isinstance(errors, list) else [])
            if isinstance(e, Mapping) and isinstance(e.get("message"), str)
        ]
        detail = "; ".join(messages) or "no error message"
        raise ReplyError(_redact(f"{method} {label}: HTTP {resp.status_code}: {detail}", hidden))


__all__ = [
    "API_BASE",
    "TOKEN_REF",
    "Client",
    "ReplyError",
    "check_config",
    "is_segment",
    "segment",
]
