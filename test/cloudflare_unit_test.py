"""Unit tests for km/cloudflare.py, the shared Cloudflare API client (F-178 D9)."""

from __future__ import annotations

import json
import re

import httpx
import pytest
from pytest_httpx import HTTPXMock

from km import cloudflare

TOKEN = "cf-token-123"
URL = "https://api.cloudflare.com/client/v4/accounts/a%2Fb/tokens/t%3F1"


def _client(token: str = TOKEN) -> cloudflare.Client:
    return cloudflare.Client("a/b", token, "test caller")


def _call(client: cloudflare.Client, **kw) -> object:
    return client.call("POST", f"/tokens/{cloudflare.segment('t?1')}", label="lbl", **kw)


# --- configuration and path segments ---


@pytest.mark.parametrize(
    ("config", "key"),
    [
        ({"account_id": "acc", "api_token": "tok", "zone": "z"}, "config.zone: unknown key"),
        ({"api_token": "tok"}, "config.account_id is required"),
        ({"account_id": "..", "api_token": "tok"}, "config.account_id is required"),
        ({"account_id": "acc", "api_token": ""}, "config.api_token is required"),
        ({"account_id": "acc"}, "config.api_token is required"),
    ],
)
def test_check_config_rejects(config: dict, key: str) -> None:
    with pytest.raises(ValueError, match=re.escape(f"who: {key}")):
        cloudflare.check_config(config, "who")


def test_check_config_accepts() -> None:
    cloudflare.check_config({"account_id": "acc", "api_token": "tok"}, "who")


def test_segment_keeps_one_segment() -> None:
    assert cloudflare.segment("a/b?c#d") == "a%2Fb%3Fc%23d"
    assert [cloudflare.is_segment(v) for v in ("x", "", ".", "..", 3)] == [
        True,
        False,
        False,
        False,
        False,
    ]


# --- call ---


def test_call_returns_result(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST", url=URL, json={"success": True, "errors": [], "result": {"id": "n"}}
    )
    client = _client()
    assert _call(client, json={"name": "x"}) == {"id": "n"}
    (req,) = httpx_mock.get_requests()
    assert req.headers["Authorization"] == f"Bearer {TOKEN}"
    assert json.loads(req.content) == {"name": "x"}
    client.close()


def test_call_sends_params_as_the_query(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{URL}?name=roost.cc&account.id=a%2Fb",
        json={"success": True, "result": []},
    )
    client = _client()
    assert _call(client, params={"name": "roost.cc", "account.id": "a/b"}) == []
    client.close()


def test_call_from_the_api_root(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url="https://api.cloudflare.com/client/v4/zones?name=roost.cc",
        json={"success": True, "result": [{"id": "z"}]},
    )
    client = _client()
    result = client.call("GET", "/zones", label="lbl", params={"name": "roost.cc"}, root=True)
    assert result == [{"id": "z"}]
    client.close()


def test_call_http_error_names_cloudflare_messages(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="POST",
        url=URL,
        status_code=403,
        json={"success": False, "errors": [{"message": "no"}, {"message": "denied"}]},
    )
    with pytest.raises(RuntimeError) as ei:
        _call(_client())
    assert str(ei.value) == "POST lbl: HTTP 403: no; denied"


def test_call_success_false_is_an_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="POST", url=URL, json={"success": False, "errors": []})
    with pytest.raises(RuntimeError, match=r"^POST lbl: HTTP 200: no error message$"):
        _call(_client())


def test_call_reply_not_json(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="POST", url=URL, status_code=502, text="<html>bad</html>")
    with pytest.raises(RuntimeError, match=r"^POST lbl: HTTP 502: no error message$"):
        _call(_client())


def test_call_transport_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(httpx.ConnectError("connection refused"))
    with pytest.raises(RuntimeError, match=r"^POST lbl: .*connection refused"):
        _call(_client())


@pytest.mark.parametrize(
    "reply",
    [
        {"status_code": 403, "json": {"success": False, "errors": [{"message": "no"}]}},
        {"json": {"success": False, "errors": []}},
        {"status_code": 502, "text": "<html>bad</html>"},
    ],
    ids=["http-error", "success-false", "not-json"],
)
def test_call_a_reply_that_is_not_a_success_is_a_reply_error(
    httpx_mock: HTTPXMock, reply: dict
) -> None:
    httpx_mock.add_response(method="POST", url=URL, **reply)
    with pytest.raises(cloudflare.ReplyError, match=r"^POST lbl: HTTP \d+: "):
        _call(_client())


def test_call_no_reply_is_not_a_reply_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(httpx.ConnectError("connection refused"))
    with pytest.raises(RuntimeError) as ei:
        _call(_client())
    assert not isinstance(ei.value, cloudflare.ReplyError)


def test_call_bad_token_names_the_key_not_the_token(httpx_mock: HTTPXMock) -> None:
    with pytest.raises(RuntimeError, match="test caller: config.api_token holds a char") as ei:
        _call(_client("tok\n"))
    assert "tok" not in str(ei.value).replace("api_token", "")
    assert httpx_mock.get_requests() == []


# --- redaction ---


SECRET = 'new "val"é'


@pytest.mark.parametrize(
    "echo",
    [
        TOKEN,
        SECRET,
        json.dumps(SECRET)[1:-1],
        json.dumps(SECRET, ensure_ascii=False)[1:-1],
    ],
)
def test_call_redacts_token_and_named_secrets(httpx_mock: HTTPXMock, echo: str) -> None:
    httpx_mock.add_response(
        method="POST",
        url=URL,
        status_code=400,
        json={"success": False, "errors": [{"message": f"bad value {echo} here"}]},
    )
    with pytest.raises(RuntimeError) as ei:
        _call(_client(), secrets=(SECRET, None))
    assert str(ei.value) == "POST lbl: HTTP 400: bad value <redacted> here"


def test_call_redacts_in_transport_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(httpx.ConnectError(f"failed for {TOKEN} and {SECRET}"))
    with pytest.raises(RuntimeError) as ei:
        _call(_client(), secrets=(SECRET,))
    text = str(ei.value)
    assert TOKEN not in text and SECRET not in text
    assert text.count("<redacted>") == 2
