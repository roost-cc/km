"""Unit tests for km.producers.cloudflare (F-178 D6 to D8), with
Cloudflare's API stubbed by pytest-httpx."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

import httpx
import pytest
from pytest_httpx import HTTPXMock

from km import cloudflare
from km.producers.cloudflare import (
    Cloudflare,
    TokenDeclaration,
    TokenPolicy,
    parse_declaration,
    token_body,
)
from km.producers.contract import (
    ManifestEntry,
    ProduceContext,
    ProducerContractError,
    Secret,
)

ADMIN = "cf-admin-token-AAA"
OLD = "cf-old-token-OOO"
NEW = "cf-new-token-NNN"
TOKENS = (ADMIN, OLD, NEW)
BASE = "https://api.cloudflare.com/client/v4/accounts/acc"
CONFIG = {"account_id": "acc", "api_token": ADMIN}

OLD_TOKEN = {
    "id": "old-id",
    "name": "paraph workers",
    "status": "active",
    "issued_on": "2026-01-01T00:00:00Z",
    "expires_on": "2027-01-01T00:00:00Z",
    "not_before": "2026-01-01T00:00:00Z",
    "policies": [
        {
            "id": "policy-id",
            "effect": "allow",
            "permission_groups": [
                {"id": "pg-1", "name": "Workers Scripts Write", "meta": {"key": "k"}},
                {"id": "pg-2", "name": "Account Settings Read"},
            ],
            "resources": {"com.cloudflare.api.account.acc": "*"},
        }
    ],
    "condition": {"request_ip": {"in": ["192.0.2.0/24"]}},
}


@pytest.fixture(autouse=True)
def output(capsys: pytest.CaptureFixture[str]):
    """Every case: captured stdout and stderr hold no token."""
    yield
    out, err = capsys.readouterr()
    for token in TOKENS:
        assert token not in out + err


def _entries(*names: str) -> list[ManifestEntry]:
    return [
        ManifestEntry(name=n, format=None, group_name="token", manifest_path=Path("/m.yaml"))
        for n in names
    ]


def _ctx(*, current: str | None = OLD, revoke_old: bool = False) -> ProduceContext:
    return ProduceContext(
        manifest={},
        current_secrets={} if current is None else {"api_token": current},
        revoke_old=revoke_old,
    )


def _ok(result: object) -> dict:
    return {"success": True, "errors": [], "messages": [], "result": result}


def _fail(*messages: str) -> dict:
    return {"success": False, "errors": [{"code": 1000, "message": m} for m in messages]}


def _verify(httpx_mock: HTTPXMock, **kw) -> None:
    kw.setdefault("json", _ok({"id": "old-id", "status": "active"}))
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/tokens/verify",
        match_headers={"Authorization": f"Bearer {OLD}"},
        **kw,
    )


def _read(httpx_mock: HTTPXMock, **kw) -> None:
    kw.setdefault("json", _ok(OLD_TOKEN))
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/tokens/old-id",
        match_headers={"Authorization": f"Bearer {ADMIN}"},
        **kw,
    )


def _create(httpx_mock: HTTPXMock, **kw) -> None:
    kw.setdefault("json", _ok({"id": "new-id", "name": "paraph workers", "value": NEW}))
    httpx_mock.add_response(
        method="POST",
        url=f"{BASE}/tokens",
        match_headers={"Authorization": f"Bearer {ADMIN}"},
        **kw,
    )


def _delete(httpx_mock: HTTPXMock, **kw) -> None:
    kw.setdefault("json", _ok({"id": "old-id"}))
    httpx_mock.add_response(
        method="DELETE",
        url=f"{BASE}/tokens/old-id",
        match_headers={"Authorization": f"Bearer {ADMIN}"},
        **kw,
    )


def _refused(ctx: ProduceContext | None = None, entries=None) -> str:
    """The message of the ProducerContractError that produce raises; it
    holds no token."""
    with pytest.raises(ProducerContractError) as ei:
        Cloudflare(CONFIG).produce(
            _entries("api_token") if entries is None else entries, ctx or _ctx()
        )
    text = str(ei.value)
    for token in TOKENS:
        assert token not in text
    return text


# --- a rotation ---


def test_rotation_copies_the_token_and_returns_the_new_value(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock)
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx())
    assert out == [Secret(name="api_token", value=NEW)]
    create = httpx_mock.get_request(method="POST")
    assert json.loads(create.content) == {
        "name": "paraph workers",
        "policies": [
            {
                "effect": "allow",
                "permission_groups": [{"id": "pg-1"}, {"id": "pg-2"}],
                "resources": {"com.cloudflare.api.account.acc": "*"},
            }
        ],
        "condition": {"request_ip": {"in": ["192.0.2.0/24"]}},
    }
    assert [r.method for r in httpx_mock.get_requests()] == ["GET", "GET", "POST"]


def test_a_token_without_a_condition_is_created_without_one(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock)
    _read(httpx_mock, json=_ok({k: v for k, v in OLD_TOKEN.items() if k != "condition"}))
    _create(httpx_mock)
    Cloudflare(CONFIG).produce(_entries("api_token"), _ctx())
    assert "condition" not in json.loads(httpx_mock.get_request(method="POST").content)


def test_progress_lines_name_the_calls_and_the_token_ids(
    httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock)
    _delete(httpx_mock)
    Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(revoke_old=True))
    err = capsys.readouterr().err
    assert err == (
        "cloudflare: GET /tokens/verify -> ok\n"
        "cloudflare: GET /tokens/old-id -> ok\n"
        "cloudflare: POST /tokens -> ok\n"
        "cloudflare: created token new-id to replace old-id\n"
        "cloudflare: DELETE /tokens/old-id -> ok\n"
    )


# --- --revoke-old ---


def test_no_delete_without_revoke_old(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock)
    Cloudflare(CONFIG).produce(_entries("api_token"), _ctx())
    assert httpx_mock.get_request(method="DELETE") is None


def test_revoke_old_deletes_the_old_token_after_the_create(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock)
    _delete(httpx_mock)
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(revoke_old=True))
    assert out == [Secret(name="api_token", value=NEW)]
    assert [r.method for r in httpx_mock.get_requests()] == ["GET", "GET", "POST", "DELETE"]


# Failures after which km has not seen what Cloudflare holds: an error
# reply, a 5xx, a reply that is not JSON, and a timeout.
_UNSEEN = ["error-reply", "5xx", "not-json", "timeout"]


def _stub(add, httpx_mock: HTTPXMock, failure: str, echo: tuple[str, ...]) -> None:
    """``add`` (a stub helper) failing as ``failure`` names; an error
    reply and a timeout echo each token of ``echo``."""
    echoed = " or ".join(echo)
    if failure == "timeout":
        httpx_mock.add_exception(
            httpx.ReadTimeout(f"timed out for {echoed}"),
            method={_create: "POST", _delete: "DELETE"}[add],
            url=f"{BASE}/tokens" + ("/old-id" if add is _delete else ""),
        )
    else:
        add(
            httpx_mock,
            **{
                "error-reply": {"status_code": 403, "json": _fail(f"no access for {echoed}")},
                "5xx": {"status_code": 502, "text": "Bad Gateway"},
                "not-json": {"status_code": 200, "text": "<html>"},
            }[failure],
        )


@pytest.mark.parametrize("failure", list(_UNSEEN))
def test_a_failed_delete_says_the_old_token_may_be_valid_and_still_returns_the_new_value(
    httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str], failure: str
) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock)
    _stub(_delete, httpx_mock, failure, TOKENS)
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(revoke_old=True))
    assert out == [Secret(name="api_token", value=NEW)]
    err = capsys.readouterr().err
    assert "error: cloudflare producer: RuntimeError: DELETE /tokens/old-id: " in err
    assert err.endswith(
        "; the old token old-id may still be valid: look for it in the Cloudflare dashboard, "
        "and delete it if it is there\n"
    )
    assert "still valid:" not in err


# --- refusals ---


def test_a_failed_verify_names_the_call_and_the_fallback(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock, status_code=401, json=_fail(f"Invalid API Token {OLD}"))
    text = _refused()
    assert text.startswith(
        "cloudflare producer: RuntimeError: GET /tokens/verify: HTTP 401: Invalid API Token <redacted>"
    )
    assert "`producer:` to `interactive`" in text
    assert len(httpx_mock.get_requests()) == 1


def test_a_token_that_is_not_active_is_refused(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock, json=_ok({"id": "old-id", "status": "disabled"}))
    text = _refused()
    assert text.startswith("cloudflare producer: token old-id is 'disabled', not 'active'")
    assert "`producer:` to `interactive`" in text
    assert len(httpx_mock.get_requests()) == 1


@pytest.mark.parametrize("result", [None, {"status": "active"}, {"id": "..", "status": "active"}])
def test_a_verify_reply_without_a_token_id_is_refused(httpx_mock: HTTPXMock, result) -> None:
    _verify(httpx_mock, json=_ok(result))
    assert _refused() == "cloudflare producer: GET /tokens/verify: the reply has no token id"
    assert len(httpx_mock.get_requests()) == 1


def test_a_failed_read_names_the_call(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock)
    _read(httpx_mock, status_code=403, json=_fail("Unauthorized to access requested resource"))
    assert _refused() == (
        "cloudflare producer: RuntimeError: GET /tokens/old-id: HTTP 403: "
        "Unauthorized to access requested resource"
    )
    assert httpx_mock.get_request(method="POST") is None


def test_a_read_reply_that_is_not_a_token_is_refused(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock)
    _read(httpx_mock, json=_ok({"id": "old-id", "name": "n", "policies": [{"effect": "allow"}]}))
    assert "has no name, or a policy without" in _refused()
    assert httpx_mock.get_request(method="POST") is None


_SINCE = re.compile(r"created at (\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC) or later")


def _only_new(text: str, start: dt.datetime) -> str:
    """The advice on a token that the create may have made, as ``text``
    must hold it. Its time is the minute of the call: from ``start``, the
    test's time before the call, to now."""
    found = _SINCE.search(text)
    assert found, text
    at = dt.datetime.strptime(found[1], "%Y-%m-%d %H:%M UTC").replace(tzinfo=dt.UTC)
    assert start.replace(second=0, microsecond=0) <= at <= dt.datetime.now(dt.UTC)
    return (
        f"delete only a token named 'paraph workers' that was created at {found[1]} or later, "
        "which this attempt may have made; keep every older token named 'paraph workers', "
        "token old-id included: a consumer may still use them"
    )


@pytest.mark.parametrize("failure", list(_UNSEEN))
def test_a_failed_create_names_the_call_and_says_to_look_before_a_retry(
    httpx_mock: HTTPXMock, failure: str
) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _stub(_create, httpx_mock, failure, (ADMIN, OLD))
    start = dt.datetime.now(dt.UTC)
    text = _refused(_ctx(revoke_old=True))
    assert text.startswith("cloudflare producer: RuntimeError: POST /tokens: ")
    assert text.endswith(
        "; Cloudflare may have created the new token: before a retry, look in the "
        f"Cloudflare dashboard, and {_only_new(text, start)}"
    )
    assert httpx_mock.get_request(method="DELETE") is None


@pytest.mark.parametrize(
    "create",
    [
        {"status_code": 400, "json": _fail("rejected")},
        {"status_code": 502, "text": "Bad Gateway"},
        {"json": _ok(None)},
    ],
    ids=["rejected", "5xx", "no-value-or-id"],
)
def test_a_failed_create_after_an_earlier_rotation_does_not_say_to_delete_the_older_token(
    httpx_mock: HTTPXMock, create: dict
) -> None:
    """An earlier rotation without --revoke-old kept the token it
    replaced, under the same name (D3). So a token of that name that is
    not the current one may be live: the advice allows a delete only of a
    token created at the call or later, and says to keep every older one."""
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock, **create)
    start = dt.datetime.now(dt.UTC)
    text = _refused()
    assert text.endswith(_only_new(text, start))
    assert "the one that is not" not in text
    assert "two tokens" not in text


def test_a_create_reply_without_a_value_names_the_new_token(httpx_mock: HTTPXMock) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock, json=_ok({"id": "new-id"}))
    assert "delete the new token new-id" in _refused(_ctx(revoke_old=True))
    assert httpx_mock.get_request(method="DELETE") is None


def test_a_create_reply_without_an_id_still_returns_the_new_value(
    httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock, json=_ok({"value": NEW}))
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx())
    assert out == [Secret(name="api_token", value=NEW)]
    assert "created token named 'paraph workers' to replace old-id" in capsys.readouterr().err


def test_a_create_reply_without_a_value_or_an_id_names_the_token_by_name(
    httpx_mock: HTTPXMock,
) -> None:
    _verify(httpx_mock)
    _read(httpx_mock)
    _create(httpx_mock, json=_ok(None))
    start = dt.datetime.now(dt.UTC)
    text = _refused()
    assert text == (
        "cloudflare producer: POST /tokens: the reply has no token value; in the Cloudflare "
        f"dashboard, {_only_new(text, start)}"
    )


@pytest.mark.parametrize("names", [(), ("api_token", "other")])
def test_a_group_of_other_than_one_secret_is_refused(names: tuple[str, ...]) -> None:
    assert "exactly one secret" in _refused(entries=_entries(*names))


@pytest.mark.parametrize("current", [None, ""])
def test_no_current_value_is_refused(current: str | None) -> None:
    text = _refused(_ctx(current=current))
    assert text.startswith("cloudflare producer: secrets.api_token has no current token")
    assert "Cloudflare dashboard" in text


def test_a_current_token_km_cannot_send_names_its_key(httpx_mock: HTTPXMock) -> None:
    with pytest.raises(RuntimeError) as ei:
        Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(current=OLD + "\n"))
    assert str(ei.value) == (
        "cloudflare producer: secrets.api_token holds a character that is not visible ASCII"
    )
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({**CONFIG, "zone": "z"}, "cloudflare producer: config.zone: unknown key"),
        ({"api_token": ADMIN}, "cloudflare producer: config.account_id is required"),
        ({"account_id": "acc"}, "cloudflare producer: config.api_token is required"),
    ],
)
def test_a_bad_configuration_fails_the_construction(config: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message) as ei:
        Cloudflare(config)
    assert ADMIN not in str(ei.value)


# ---------- the token declaration (F-207 D1) ----------

ACCOUNT_POLICY = {
    "kind": "account",
    "permissions": ["Cloudflare Tunnel Read", "Cloudflare Tunnel Write", "Email Sending Write"],
}
ZONE_POLICY = {
    "kind": "zone",
    "permissions": ["DNS Read", "DNS Write", "Cache Settings Read"],
    "zones": ["roost.cc"],
}
DECLARATION = {"name": "Roost IoC Token", "policies": [ACCOUNT_POLICY, ZONE_POLICY]}


def test_a_declaration_parses_to_its_dataclasses() -> None:
    assert parse_declaration({"producer": "cloudflare", "token": DECLARATION}) == (
        TokenDeclaration(
            name="Roost IoC Token",
            policies=(
                TokenPolicy(
                    kind="account",
                    permissions=(
                        "Cloudflare Tunnel Read",
                        "Cloudflare Tunnel Write",
                        "Email Sending Write",
                    ),
                ),
                TokenPolicy(
                    kind="zone",
                    permissions=("DNS Read", "DNS Write", "Cache Settings Read"),
                    zones=("roost.cc",),
                ),
            ),
        ),
        [],
    )
    assert Cloudflare.group_problems({"token": DECLARATION}) == []


def _policy(i: int, **kw) -> dict:
    """``DECLARATION`` with policy ``i`` changed by ``kw`` (a None value
    drops the key)."""
    policies = [dict(p) for p in DECLARATION["policies"]]
    policies[i].update(kw)
    policies[i] = {k: v for k, v in policies[i].items() if v is not None}
    return {**DECLARATION, "policies": policies}


@pytest.mark.parametrize(
    ("token", "problems"),
    [
        (None, ["token: required (the token's name and policies)"]),
        ("Roost IoC Token", ["token: must be a mapping"]),
        (
            {**DECLARATION, "expires_on": "2027-01-01", "condition": {}},
            [
                "token: unknown key(s) expires_on, condition; known keys: name, policies",
            ],
        ),
        ({"policies": DECLARATION["policies"]}, ["token.name: required (a non-empty string)"]),
        ({**DECLARATION, "name": ""}, ["token.name: required (a non-empty string)"]),
        ({**DECLARATION, "name": 7}, ["token.name: required (a non-empty string)"]),
        ({**DECLARATION, "name": "n" * 121}, ["token.name: at most 120 characters (got 121)"]),
        ({"name": "t"}, ["token.policies: must be a non-empty list"]),
        ({"name": "t", "policies": []}, ["token.policies: must be a non-empty list"]),
        ({"name": "t", "policies": ["DNS Write"]}, ["token.policies[0]: must be a mapping"]),
        (
            _policy(0, effect="deny"),
            [
                "token.policies[0]: unknown key(s) effect; known keys: kind, permissions, zones",
            ],
        ),
        (_policy(0, kind=None), ["token.policies[0].kind: must be one of account, zone"]),
        (_policy(0, kind="user"), ["token.policies[0].kind: must be one of account, zone"]),
        (_policy(0, permissions=None), ["token.policies[0].permissions: must be a non-empty list"]),
        (_policy(0, permissions=[]), ["token.policies[0].permissions: must be a non-empty list"]),
        (
            _policy(0, permissions=["DNS Write", ""]),
            ["token.policies[0].permissions[1]: must be a non-empty string"],
        ),
        (
            _policy(1, permissions=["DNS Write", "DNS Read", "DNS Write"]),
            ["token.policies[1].permissions[2]: 'DNS Write' is repeated"],
        ),
        (_policy(1, zones=None), ["token.policies[1].zones: required for kind 'zone'"]),
        (_policy(1, zones=[]), ["token.policies[1].zones: must be a non-empty list"]),
        (
            _policy(1, zones=["roost.cc", "roost.cc"]),
            ["token.policies[1].zones[1]: 'roost.cc' is repeated"],
        ),
        (
            _policy(0, zones=["roost.cc"]),
            [
                "token.policies[0].zones: not allowed for kind 'account' "
                "(its resource is the account)"
            ],
        ),
        (
            {"name": "", "policies": [{"kind": "zone", "permissions": []}]},
            [
                "token.name: required (a non-empty string)",
                "token.policies[0].permissions: must be a non-empty list",
                "token.policies[0].zones: required for kind 'zone'",
            ],
        ),
    ],
)
def test_each_declaration_problem_names_its_key_path(token, problems: list[str]) -> None:
    group = {"producer": "cloudflare"} if token is None else {"token": token}
    assert parse_declaration(group) == (None, problems)
    assert Cloudflare.group_problems(group) == problems


# --- token_body (F-207 D2) ---

ACCOUNT_SCOPE = "com.cloudflare.api.account"
ZONE_SCOPE = "com.cloudflare.api.account.zone"
PERMISSION_GROUPS = [
    {"id": "pg-tr", "name": "Cloudflare Tunnel Read", "scopes": [ACCOUNT_SCOPE]},
    {"id": "pg-tw", "name": "Cloudflare Tunnel Write", "scopes": [ACCOUNT_SCOPE]},
    {"id": "pg-es", "name": "Email Sending Write", "scopes": [ACCOUNT_SCOPE]},
    {
        "id": "pg-atw",
        "name": "Account API Tokens Write",
        "scopes": [ACCOUNT_SCOPE],
        "is_selectable": False,
    },
    {"id": "pg-dr", "name": "DNS Read", "scopes": [ZONE_SCOPE]},
    {"id": "pg-dw", "name": "DNS Write", "scopes": [ZONE_SCOPE]},
    {"id": "pg-cr", "name": "Cache Settings Read", "scopes": [ZONE_SCOPE]},
    {"id": "pg-ws", "name": "Workers Scripts Write", "scopes": [ACCOUNT_SCOPE]},
]


def _groups(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/tokens/permission_groups",
        match_headers={"Authorization": f"Bearer {ADMIN}"},
        json=_ok(PERMISSION_GROUPS),
    )


def _zone(httpx_mock: HTTPXMock, name: str, result: list) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"https://api.cloudflare.com/client/v4/zones?name={name}&account.id=acc",
        match_headers={"Authorization": f"Bearer {ADMIN}"},
        json=_ok(result),
    )


def _build(token: dict) -> dict:
    declaration, problems = parse_declaration({"token": token})
    assert problems == []
    client = cloudflare.Client("acc", ADMIN, "cloudflare producer")
    try:
        return token_body(declaration, client, "acc", [OLD])
    finally:
        client.close()


def test_token_body_of_an_account_policy(httpx_mock: HTTPXMock) -> None:
    _groups(httpx_mock)
    token = {
        "name": "paraph workers",
        "policies": [{"kind": "account", "permissions": ["Workers Scripts Write"]}],
    }
    assert _build(token) == {
        "name": "paraph workers",
        "policies": [
            {
                "effect": "allow",
                "permission_groups": [{"id": "pg-ws"}],
                "resources": {f"{ACCOUNT_SCOPE}.acc": "*"},
            }
        ],
    }
    assert len(httpx_mock.get_requests()) == 1


def test_token_body_of_a_zone_policy_with_two_zones(httpx_mock: HTTPXMock) -> None:
    _groups(httpx_mock)
    _zone(httpx_mock, "roost.cc", [{"id": "z-roost", "name": "roost.cc"}])
    _zone(httpx_mock, "paraph.cc", [{"id": "z-paraph", "name": "paraph.cc"}])
    token = {
        "name": "dns",
        "policies": [
            {
                "kind": "zone",
                "permissions": ["DNS Read", "DNS Write"],
                "zones": ["roost.cc", "paraph.cc"],
            }
        ],
    }
    assert _build(token) == {
        "name": "dns",
        "policies": [
            {
                "effect": "allow",
                "permission_groups": [{"id": "pg-dr"}, {"id": "pg-dw"}],
                "resources": {f"{ZONE_SCOPE}.z-roost": "*", f"{ZONE_SCOPE}.z-paraph": "*"},
            }
        ],
    }
    assert len(httpx_mock.get_requests()) == 3


def test_token_body_of_d1s_example_reads_each_zone_once(httpx_mock: HTTPXMock) -> None:
    _groups(httpx_mock)
    _zone(httpx_mock, "roost.cc", [{"id": "z-roost", "name": "roost.cc"}])
    token = {**DECLARATION, "policies": [*DECLARATION["policies"], ZONE_POLICY]}
    body = _build(token)
    assert body["name"] == "Roost IoC Token"
    assert [p["permission_groups"] for p in body["policies"]] == [
        [{"id": "pg-tr"}, {"id": "pg-tw"}, {"id": "pg-es"}],
        [{"id": "pg-dr"}, {"id": "pg-dw"}, {"id": "pg-cr"}],
        [{"id": "pg-dr"}, {"id": "pg-dw"}, {"id": "pg-cr"}],
    ]
    assert [p["resources"] for p in body["policies"]] == [
        {f"{ACCOUNT_SCOPE}.acc": "*"},
        {f"{ZONE_SCOPE}.z-roost": "*"},
        {f"{ZONE_SCOPE}.z-roost": "*"},
    ]
    assert {p["effect"] for p in body["policies"]} == {"allow"}
    urls = [str(r.url) for r in httpx_mock.get_requests()]
    assert urls.count(f"{BASE}/tokens/permission_groups") == 1
    assert len(urls) == 2


def test_token_body_unknown_permission_lists_names_that_share_its_first_word(
    httpx_mock: HTTPXMock,
) -> None:
    _groups(httpx_mock)
    token = {
        "name": "t",
        "policies": [{"kind": "account", "permissions": ["Cloudflare Tunnel Edit"]}],
    }
    with pytest.raises(ProducerContractError) as ei:
        _build(token)
    assert str(ei.value) == (
        "cloudflare producer: permission 'Cloudflare Tunnel Edit' is not a permission of kind "
        "'account'; names of kind 'account': Cloudflare Tunnel Read, Cloudflare Tunnel Write"
    )


def test_token_body_unknown_permission_lists_every_selectable_name_of_its_kind(
    httpx_mock: HTTPXMock,
) -> None:
    _groups(httpx_mock)
    token = {"name": "t", "policies": [{"kind": "account", "permissions": ["Tunnels: Edit"]}]}
    with pytest.raises(ProducerContractError) as ei:
        _build(token)
    assert str(ei.value) == (
        "cloudflare producer: permission 'Tunnels: Edit' is not a permission of kind "
        "'account'; names of kind 'account': Cloudflare Tunnel Read, Cloudflare Tunnel Write, "
        "Email Sending Write, Workers Scripts Write"
    )


def test_token_body_permission_of_the_other_kind_says_so(httpx_mock: HTTPXMock) -> None:
    _groups(httpx_mock)
    token = {"name": "t", "policies": [{"kind": "account", "permissions": ["DNS Write"]}]}
    with pytest.raises(ProducerContractError) as ei:
        _build(token)
    assert str(ei.value).startswith(
        "cloudflare producer: permission 'DNS Write' is not a permission of kind 'account' "
        "('DNS Write' is a permission of kind 'zone'); names of kind 'account': "
    )


@pytest.mark.parametrize("found", [[], [{"id": "z1"}, {"id": "z2"}]])
def test_token_body_zone_count_not_one(httpx_mock: HTTPXMock, found: list) -> None:
    _groups(httpx_mock)
    _zone(httpx_mock, "roost.cc", found)
    with pytest.raises(ProducerContractError) as ei:
        _build({"name": "t", "policies": [ZONE_POLICY]})
    assert str(ei.value) == (
        f"cloudflare producer: zone 'roost.cc': GET /zones found {len(found)} zones of that "
        "name in account acc; expected exactly 1"
    )


def test_token_body_failed_call_names_it(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/tokens/permission_groups",
        status_code=403,
        json=_fail(f"denied for {ADMIN} and {OLD}"),
    )
    with pytest.raises(ProducerContractError) as ei:
        _build({"name": "t", "policies": [ACCOUNT_POLICY]})
    assert str(ei.value) == (
        "cloudflare producer: RuntimeError: GET /tokens/permission_groups: HTTP 403: "
        "denied for <redacted> and <redacted>"
    )
