"""Unit tests for km.producers.cloudflare (F-178 D6 to D8, F-207 D1 to
D3), with Cloudflare's API stubbed by pytest-httpx."""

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
    group_entries,
)

ADMIN = "cf-admin-token-AAA"
OLD = "cf-old-token-OOO"
NEW = "cf-new-token-NNN"
TOKENS = (ADMIN, OLD, NEW)
BASE = "https://api.cloudflare.com/client/v4/accounts/acc"
CONFIG = {"account_id": "acc", "api_token": ADMIN}

# The paraph.cc Worker token's declaration (F-207 A3), and the body that
# PERMISSION_GROUPS builds from it.
WORKERS = {
    "name": "paraph workers",
    "policies": [{"kind": "account", "permissions": ["Workers Scripts Write"]}],
}
WORKERS_BODY = {
    "name": "paraph workers",
    "policies": [
        {
            "effect": "allow",
            "permission_groups": [{"id": "pg-ws"}],
            "resources": {"com.cloudflare.api.account.acc": "*"},
        }
    ],
}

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


def _ctx(
    *, current: str | None = OLD, revoke_old: bool = False, token: object = WORKERS
) -> ProduceContext:
    return ProduceContext(
        manifest={},
        current_secrets={} if current is None else {"api_token": current},
        group={"producer": "cloudflare", "token": token},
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


def _calls(httpx_mock: HTTPXMock) -> list[str]:
    """Each request as ``<method> <path and query>``, in order."""
    prefix = "https://api.cloudflare.com/client/v4"
    return [f"{r.method} {str(r.url).removeprefix(prefix)}" for r in httpx_mock.get_requests()]


GROUPS_CALL = "GET /accounts/acc/tokens/permission_groups"
VERIFY_CALL = "GET /accounts/acc/tokens/verify"
CREATE_CALL = "POST /accounts/acc/tokens"
DELETE_CALL = "DELETE /accounts/acc/tokens/old-id"


@pytest.mark.parametrize("revoke_old", [False, True])
@pytest.mark.parametrize("current", [None, ""])
def test_a_first_token_is_created_from_the_declaration_with_no_verify(
    httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str], current, revoke_old: bool
) -> None:
    _groups(httpx_mock)
    _create(httpx_mock)
    out = Cloudflare(CONFIG).produce(
        _entries("api_token"), _ctx(current=current, revoke_old=revoke_old)
    )
    assert out == [Secret(name="api_token", value=NEW)]
    assert json.loads(httpx_mock.get_request(method="POST").content) == WORKERS_BODY
    assert _calls(httpx_mock) == [GROUPS_CALL, CREATE_CALL]
    assert capsys.readouterr().err == (
        "cloudflare: GET /tokens/permission_groups -> ok\n"
        "cloudflare: POST /tokens -> ok\n"
        "cloudflare: created token new-id\n"
    )


@pytest.mark.parametrize("revoke_old", [False, True])
def test_an_active_token_is_replaced_from_the_declaration_and_never_read(
    httpx_mock: HTTPXMock, revoke_old: bool
) -> None:
    _groups(httpx_mock)
    _verify(httpx_mock)
    _create(httpx_mock)
    if revoke_old:
        _delete(httpx_mock)
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(revoke_old=revoke_old))
    assert out == [Secret(name="api_token", value=NEW)]
    assert json.loads(httpx_mock.get_request(method="POST").content) == WORKERS_BODY
    assert _calls(httpx_mock) == [
        GROUPS_CALL,
        VERIFY_CALL,
        CREATE_CALL,
        *([DELETE_CALL] if revoke_old else []),
    ]


def test_a_rotation_resolves_permission_and_zone_names(httpx_mock: HTTPXMock) -> None:
    _groups(httpx_mock)
    _zone(httpx_mock, "roost.cc", [{"id": "z-roost", "name": "roost.cc"}])
    _verify(httpx_mock)
    _create(httpx_mock)
    Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(token=DECLARATION))
    assert json.loads(httpx_mock.get_request(method="POST").content) == {
        "name": "Roost IoC Token",
        "policies": [
            {
                "effect": "allow",
                "permission_groups": [{"id": "pg-tr"}, {"id": "pg-tw"}, {"id": "pg-es"}],
                "resources": {f"{ACCOUNT_SCOPE}.acc": "*"},
            },
            {
                "effect": "allow",
                "permission_groups": [{"id": "pg-dr"}, {"id": "pg-dw"}, {"id": "pg-cr"}],
                "resources": {f"{ZONE_SCOPE}.z-roost": "*"},
            },
        ],
    }


def test_progress_lines_name_the_calls_and_the_token_ids(
    httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    _groups(httpx_mock)
    _verify(httpx_mock)
    _create(httpx_mock)
    _delete(httpx_mock)
    Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(revoke_old=True))
    err = capsys.readouterr().err
    assert err == (
        "cloudflare: GET /tokens/permission_groups -> ok\n"
        "cloudflare: GET /tokens/verify -> ok\n"
        "cloudflare: POST /tokens -> ok\n"
        "cloudflare: created token new-id to replace old-id\n"
        "cloudflare: DELETE /tokens/old-id -> ok\n"
    )


# --- a current token that verify does not accept (F-207 A4) ---


@pytest.mark.parametrize("revoke_old", [False, True])
@pytest.mark.parametrize(
    ("verify", "why"),
    [
        (
            {"status_code": 401, "json": _fail(f"Invalid API Token {OLD}")},
            "ReplyError: GET /tokens/verify: HTTP 401: Invalid API Token <redacted>",
        ),
        (
            {"status_code": 502, "text": "Bad Gateway"},
            "ReplyError: GET /tokens/verify: HTTP 502: no error message",
        ),
        (
            {"json": _ok({"id": "old-id", "status": "expired"})},
            "GET /tokens/verify: status 'expired'",
        ),
        ({"json": _ok(None)}, "GET /tokens/verify: status None"),
    ],
    ids=["401", "5xx", "expired", "no-status"],
)
def test_a_token_verify_does_not_accept_is_replaced_with_a_warning_and_never_deleted(
    httpx_mock: HTTPXMock,
    capsys: pytest.CaptureFixture[str],
    verify: dict,
    why: str,
    revoke_old: bool,
) -> None:
    _groups(httpx_mock)
    _verify(httpx_mock, **verify)
    _create(httpx_mock)
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(revoke_old=revoke_old))
    assert out == [Secret(name="api_token", value=NEW)]
    assert _calls(httpx_mock) == [GROUPS_CALL, VERIFY_CALL, CREATE_CALL]
    err = capsys.readouterr().err
    assert (
        "warn: cloudflare producer: the current token (secrets.api_token) is not an active "
        f"token of account acc ({why}), so km does not delete it: if it still exists, delete "
        "it in the Cloudflare dashboard\n"
    ) in err
    assert err.endswith("cloudflare: created token new-id\n")


# --- refusals before POST /tokens ---


def test_a_transport_error_on_verify_stops_before_the_create(httpx_mock: HTTPXMock) -> None:
    _groups(httpx_mock)
    httpx_mock.add_exception(
        httpx.ConnectError(f"refused for {OLD} and {ADMIN}"), url=f"{BASE}/tokens/verify"
    )
    assert _refused(_ctx(revoke_old=True)) == (
        "cloudflare producer: RuntimeError: GET /tokens/verify: ConnectError: "
        "refused for <redacted> and <redacted>"
    )
    assert _calls(httpx_mock) == [GROUPS_CALL, VERIFY_CALL]


@pytest.mark.parametrize(
    ("token", "message"),
    [
        (
            {"name": "t", "policies": [{"kind": "account", "permissions": ["Tunnels: Edit"]}]},
            "cloudflare producer: permission 'Tunnels: Edit' is not a permission of kind "
            "'account'; ",
        ),
        (
            {"name": "t", "policies": [{"kind": "account", "permissions": ["DNS Write"]}]},
            "cloudflare producer: permission 'DNS Write' is not a permission of kind 'account' "
            "('DNS Write' is a permission of kind 'zone'); ",
        ),
        (
            {"name": "t", "policies": [ZONE_POLICY]},
            "cloudflare producer: zone 'roost.cc': GET /zones found 0 zones of that name",
        ),
    ],
    ids=["unknown-permission", "other-kind", "no-zone"],
)
def test_a_name_that_does_not_resolve_stops_before_any_token_call(
    httpx_mock: HTTPXMock, token: dict, message: str
) -> None:
    _groups(httpx_mock)
    if token["policies"][0]["kind"] == "zone":
        _zone(httpx_mock, "roost.cc", [])
    assert _refused(_ctx(token=token, revoke_old=True)).startswith(message)
    assert [c for c in _calls(httpx_mock) if "/tokens" in c] == [GROUPS_CALL]


@pytest.mark.parametrize("current", [OLD, None])
def test_a_malformed_declaration_makes_no_call(httpx_mock: HTTPXMock, current) -> None:
    token = {"name": "", "policies": [{"kind": "zone", "permissions": ["DNS Write"]}]}
    assert _refused(_ctx(current=current, token=token)) == (
        "cloudflare producer: the rotation group's token declaration: "
        "token.name: required (a non-empty string); "
        "token.policies[0].zones: required for kind 'zone'"
    )
    assert httpx_mock.get_requests() == []


def test_a_group_without_a_declaration_makes_no_call(httpx_mock: HTTPXMock) -> None:
    ctx = ProduceContext(manifest={}, current_secrets={"api_token": OLD})
    assert _refused(ctx) == (
        "cloudflare producer: the rotation group's token declaration: "
        "token: required (the token's name and policies)"
    )
    assert httpx_mock.get_requests() == []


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
    _groups(httpx_mock)
    _verify(httpx_mock)
    _create(httpx_mock)
    _stub(_delete, httpx_mock, failure, TOKENS)
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx(revoke_old=True))
    assert out == [Secret(name="api_token", value=NEW)]
    err = capsys.readouterr().err
    error = "RuntimeError" if failure == "timeout" else "ReplyError"
    assert f"error: cloudflare producer: {error}: DELETE /tokens/old-id: " in err
    assert err.endswith(
        "; the old token old-id may still be valid: look for it in the Cloudflare dashboard, "
        "and delete it if it is there\n"
    )
    assert "still valid:" not in err


@pytest.mark.parametrize("result", [{"status": "active"}, {"id": "..", "status": "active"}])
def test_an_active_verify_reply_without_a_token_id_is_refused(
    httpx_mock: HTTPXMock, result
) -> None:
    _groups(httpx_mock)
    _verify(httpx_mock, json=_ok(result))
    assert _refused() == "cloudflare producer: GET /tokens/verify: the reply has no token id"
    assert httpx_mock.get_request(method="POST") is None


_SINCE = re.compile(r"created at (\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC) or later")


def _only_new(text: str, start: dt.datetime, *, old: bool = True) -> str:
    """The advice on a token that the create may have made, as ``text``
    must hold it. Its time is the minute of the call: from ``start``, the
    test's time before the call, to now. ``old``: the rotation has an old
    token, which the advice names."""
    found = _SINCE.search(text)
    assert found, text
    at = dt.datetime.strptime(found[1], "%Y-%m-%d %H:%M UTC").replace(tzinfo=dt.UTC)
    assert start.replace(second=0, microsecond=0) <= at <= dt.datetime.now(dt.UTC)
    return (
        f"delete only a token named 'paraph workers' that was created at {found[1]} or later, "
        "which this attempt may have made; keep every older token named 'paraph workers'"
        f"{', token old-id included' if old else ''}: a consumer may still use them"
    )


@pytest.mark.parametrize("current", [OLD, None], ids=["replace", "first"])
@pytest.mark.parametrize("failure", list(_UNSEEN))
def test_a_failed_create_names_the_call_and_says_to_look_before_a_retry(
    httpx_mock: HTTPXMock, failure: str, current
) -> None:
    _groups(httpx_mock)
    if current:
        _verify(httpx_mock)
    # With no current token, km knows only the admin token to redact.
    _stub(_create, httpx_mock, failure, (ADMIN, OLD) if current else (ADMIN,))
    start = dt.datetime.now(dt.UTC)
    text = _refused(_ctx(current=current, revoke_old=True))
    error = "RuntimeError" if failure == "timeout" else "ReplyError"
    assert text.startswith(f"cloudflare producer: {error}: POST /tokens: ")
    assert text.endswith(
        "; Cloudflare may have created the new token: before a retry, look in the "
        f"Cloudflare dashboard, and {_only_new(text, start, old=bool(current))}"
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
    replaced, under the same name. So a token of that name that is not
    the current one may be live: the advice allows a delete only of a
    token created at the call or later, and says to keep every older one."""
    _groups(httpx_mock)
    _verify(httpx_mock)
    _create(httpx_mock, **create)
    start = dt.datetime.now(dt.UTC)
    text = _refused()
    assert text.endswith(_only_new(text, start))
    assert "the one that is not" not in text
    assert "two tokens" not in text


def test_a_create_reply_without_a_value_names_the_new_token(httpx_mock: HTTPXMock) -> None:
    _groups(httpx_mock)
    _verify(httpx_mock)
    _create(httpx_mock, json=_ok({"id": "new-id"}))
    assert "delete the new token new-id" in _refused(_ctx(revoke_old=True))
    assert httpx_mock.get_request(method="DELETE") is None


def test_a_create_reply_without_an_id_still_returns_the_new_value(
    httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    _groups(httpx_mock)
    _verify(httpx_mock)
    _create(httpx_mock, json=_ok({"value": NEW}))
    out = Cloudflare(CONFIG).produce(_entries("api_token"), _ctx())
    assert out == [Secret(name="api_token", value=NEW)]
    assert "created token named 'paraph workers' to replace old-id" in capsys.readouterr().err


def test_a_create_reply_without_a_value_or_an_id_names_the_token_by_name(
    httpx_mock: HTTPXMock,
) -> None:
    _groups(httpx_mock)
    _verify(httpx_mock)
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
    assert Cloudflare.group_problems({"token": DECLARATION, "secrets": ["api_token"]}) == []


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
    group = {"producer": "cloudflare", "secrets": ["api_token"]}
    if token is not None:
        group["token"] = token
    assert parse_declaration(group) == (None, problems)
    assert Cloudflare.group_problems(group) == problems


@pytest.mark.parametrize(
    ("secrets", "token", "problems"),
    [
        (["api_token"], DECLARATION, []),
        ([{"name": "api_token"}], DECLARATION, []),
        ([], DECLARATION, ["secrets: must declare exactly one secret (the token); got 0"]),
        (
            ["api_token", "other"],
            DECLARATION,
            ["secrets: must declare exactly one secret (the token); got 2"],
        ),
        (["api_token"], {"name": "t"}, ["token.policies: must be a non-empty list"]),
        (
            ["api_token", {"name": "other"}],
            None,
            [
                "secrets: must declare exactly one secret (the token); got 2",
                "token: required (the token's name and policies)",
            ],
        ),
    ],
)
@pytest.mark.parametrize("run", ["produce", "check"])
def test_group_problems_reports_every_refusal_of_produce_and_check(
    httpx_mock: HTTPXMock, secrets: list, token: object, problems: list[str], run: str
) -> None:
    """F-207 A8: `km validate --schema-only` reports, through
    `group_problems`, every group that `produce` and `check` refuse before
    any call, and no other group."""
    group: dict = {"producer": "cloudflare", "secrets": secrets}
    if token is not None:
        group["token"] = token
    assert Cloudflare.group_problems(group) == problems
    if not problems:
        return
    ctx = ProduceContext(manifest={}, current_secrets={"api_token": OLD}, group=group)
    entries = group_entries(group, group_name="token", manifest_path=Path("/m.yaml"))
    with pytest.raises(ProducerContractError) as ei:
        getattr(Cloudflare(CONFIG), run)(entries, ctx)
    assert problems[0] in str(ei.value)
    assert httpx_mock.get_requests() == []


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


def test_token_body_blank_permission_lists_every_selectable_name_of_its_kind(
    httpx_mock: HTTPXMock,
) -> None:
    _groups(httpx_mock)
    token = {"name": "t", "policies": [{"kind": "account", "permissions": [" "]}]}
    with pytest.raises(ProducerContractError) as ei:
        _build(token)
    assert str(ei.value) == (
        "cloudflare producer: permission ' ' is not a permission of kind "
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
        "cloudflare producer: ReplyError: GET /tokens/permission_groups: HTTP 403: "
        "denied for <redacted> and <redacted>"
    )


# --- check (F-207 D4) ---

# A declaration with two zones, and the token Cloudflare holds for it:
# its policies, permission groups and zones in another order, with the
# keys Cloudflare adds (ids, names, status).
CHECKED = {
    "name": "Roost IoC Token",
    "policies": [
        ACCOUNT_POLICY,
        {
            "kind": "zone",
            "permissions": ["DNS Read", "DNS Write"],
            "zones": ["roost.cc", "paraph.cc"],
        },
    ],
}
ACCOUNT_HELD = {
    "id": "pol-1",
    "effect": "allow",
    "permission_groups": [
        {"id": "pg-es", "name": "Email Sending Write"},
        {"id": "pg-tw", "name": "Cloudflare Tunnel Write"},
        {"id": "pg-tr", "name": "Cloudflare Tunnel Read"},
    ],
    "resources": {f"{ACCOUNT_SCOPE}.acc": "*"},
}
ZONE_HELD = {
    "id": "pol-2",
    "effect": "allow",
    "permission_groups": [
        {"id": "pg-dw", "name": "DNS Write"},
        {"id": "pg-dr", "name": "DNS Read"},
    ],
    "resources": {f"{ZONE_SCOPE}.z-paraph": "*", f"{ZONE_SCOPE}.z-roost": "*"},
}
HELD = {
    "id": "old-id",
    "name": "Roost IoC Token",
    "status": "active",
    "issued_on": "2026-12-08T00:00:00Z",
    "policies": [ZONE_HELD, ACCOUNT_HELD],
}

ZONE_CALLS = [
    "GET /zones?name=roost.cc&account.id=acc",
    "GET /zones?name=paraph.cc&account.id=acc",
]
READ_CALL = "GET /accounts/acc/tokens/old-id"
ACCOUNT_SHOWN = (
    "allow Cloudflare Tunnel Read, Cloudflare Tunnel Write, Email Sending Write on account acc"
)
ZONE_SHOWN = "allow DNS Read, DNS Write on zone paraph.cc, zone roost.cc"


def _resolvable(httpx_mock: HTTPXMock) -> None:
    """The calls that build CHECKED's body."""
    _groups(httpx_mock)
    _zone(httpx_mock, "roost.cc", [{"id": "z-roost", "name": "roost.cc"}])
    _zone(httpx_mock, "paraph.cc", [{"id": "z-paraph", "name": "paraph.cc"}])


def _read(httpx_mock: HTTPXMock, **kw) -> None:
    kw.setdefault("json", _ok(HELD))
    httpx_mock.add_response(
        method="GET",
        url=f"{BASE}/tokens/old-id",
        match_headers={"Authorization": f"Bearer {ADMIN}"},
        **kw,
    )


def _check(ctx: ProduceContext | None = None) -> list[str]:
    """The lines of ``check``; none holds a token."""
    lines = Cloudflare(CONFIG).check(_entries("api_token"), ctx or _ctx(token=CHECKED))
    for token in TOKENS:
        assert all(token not in line for line in lines)
    return lines


def _check_fails(ctx: ProduceContext | None = None) -> str:
    """The message of the ProducerContractError that ``check`` raises; it
    holds no token."""
    with pytest.raises(ProducerContractError) as ei:
        _check(ctx)
    text = str(ei.value)
    for token in TOKENS:
        assert token not in text
    return text


def test_check_of_a_token_equal_to_its_declaration_in_another_order_has_no_problem(
    httpx_mock: HTTPXMock,
) -> None:
    _resolvable(httpx_mock)
    _verify(httpx_mock)
    _read(httpx_mock)
    assert _check() == []
    assert _calls(httpx_mock) == [GROUPS_CALL, *ZONE_CALLS, VERIFY_CALL, READ_CALL]


def test_check_reads_the_permission_groups_once(httpx_mock: HTTPXMock) -> None:
    _resolvable(httpx_mock)
    _verify(httpx_mock)
    _read(httpx_mock)
    _check()
    assert _calls(httpx_mock).count(GROUPS_CALL) == 1


@pytest.mark.parametrize(
    ("held", "lines"),
    [
        (
            {**HELD, "name": "Old IoC Token"},
            ["name: the token is named 'Old IoC Token'; the declaration says 'Roost IoC Token'"],
        ),
        (
            {**HELD, "policies": [ZONE_HELD]},
            [f"declared policy the token lacks: {ACCOUNT_SHOWN}"],
        ),
        (
            {
                **HELD,
                "policies": [
                    *HELD["policies"],
                    {
                        "effect": "allow",
                        "permission_groups": [{"id": "pg-dw"}],
                        "resources": {f"{ZONE_SCOPE}.z-other": "*"},
                    },
                ],
            },
            ["token policy not declared: allow DNS Write on zone z-other"],
        ),
        (
            {**HELD, "policies": [*HELD["policies"], ACCOUNT_HELD]},
            [f"token policy not declared: {ACCOUNT_SHOWN}"],
        ),
        (
            {
                **HELD,
                "policies": [
                    ACCOUNT_HELD,
                    {**ZONE_HELD, "permission_groups": [{"id": "pg-dr", "name": "DNS Read"}]},
                ],
            },
            [
                f"declared policy the token lacks: {ZONE_SHOWN}",
                "token policy not declared: allow DNS Read on zone paraph.cc, zone roost.cc",
            ],
        ),
        (
            {
                **HELD,
                "policies": [
                    ACCOUNT_HELD,
                    {**ZONE_HELD, "resources": {f"{ZONE_SCOPE}.z-roost": "*"}},
                ],
            },
            [
                f"declared policy the token lacks: {ZONE_SHOWN}",
                "token policy not declared: allow DNS Read, DNS Write on zone roost.cc",
            ],
        ),
        (
            {**HELD, "policies": [ACCOUNT_HELD, {**ZONE_HELD, "effect": "deny"}]},
            [
                f"declared policy the token lacks: {ZONE_SHOWN}",
                "token policy not declared: deny DNS Read, DNS Write on zone paraph.cc, "
                "zone roost.cc",
            ],
        ),
        (
            {**HELD, "condition": {"request_ip": {"in": ["192.0.2.0/24"]}}},
            [
                "condition: the token has one, and the declaration has none: "
                '{"request_ip": {"in": ["192.0.2.0/24"]}}'
            ],
        ),
    ],
    ids=[
        "name",
        "lacks-a-policy",
        "undeclared-zone",
        "a-repeated-policy",
        "lacks-a-permission",
        "lacks-a-zone",
        "deny",
        "condition",
    ],
)
def test_check_reports_each_difference_on_one_line(
    httpx_mock: HTTPXMock, held: dict, lines: list[str]
) -> None:
    _resolvable(httpx_mock)
    _verify(httpx_mock)
    _read(httpx_mock, json=_ok(held))
    assert _check() == lines


@pytest.mark.parametrize("current", [None, ""])
def test_check_of_an_empty_secret_is_no_token(httpx_mock: HTTPXMock, current) -> None:
    _resolvable(httpx_mock)
    assert _check(_ctx(current=current, token=CHECKED)) == ["no token"]
    assert _calls(httpx_mock) == [GROUPS_CALL, *ZONE_CALLS]


@pytest.mark.parametrize(
    ("verify", "why"),
    [
        (
            {"status_code": 401, "json": _fail(f"Invalid API Token {OLD}")},
            "ReplyError: GET /tokens/verify: HTTP 401: Invalid API Token <redacted>",
        ),
        (
            {"json": _ok({"id": "old-id", "status": "expired"})},
            "GET /tokens/verify: status 'expired'",
        ),
    ],
    ids=["401", "expired"],
)
def test_check_of_a_token_verify_does_not_accept_is_one_line_and_no_further_call(
    httpx_mock: HTTPXMock, verify: dict, why: str
) -> None:
    _resolvable(httpx_mock)
    _verify(httpx_mock, **verify)
    assert _check() == [f"the current token is not an active account token of acc ({why})"]
    assert _calls(httpx_mock) == [GROUPS_CALL, *ZONE_CALLS, VERIFY_CALL]


def test_check_raises_on_a_transport_error_of_verify(httpx_mock: HTTPXMock) -> None:
    _resolvable(httpx_mock)
    httpx_mock.add_exception(
        httpx.ConnectError(f"refused for {OLD} and {ADMIN}"), url=f"{BASE}/tokens/verify"
    )
    assert _check_fails() == (
        "cloudflare producer: RuntimeError: GET /tokens/verify: ConnectError: "
        "refused for <redacted> and <redacted>"
    )


@pytest.mark.parametrize(
    ("read", "message"),
    [
        (
            {"status_code": 403, "json": _fail(f"no access for {ADMIN} or {OLD}")},
            "cloudflare producer: ReplyError: GET /tokens/old-id: HTTP 403: "
            "no access for <redacted> or <redacted>",
        ),
        ({"json": _ok(None)}, "cloudflare producer: GET /tokens/<id>: the reply is not a token"),
    ],
    ids=["403", "not-a-token"],
)
def test_check_raises_on_a_failed_token_read(
    httpx_mock: HTTPXMock, read: dict, message: str
) -> None:
    _resolvable(httpx_mock)
    _verify(httpx_mock)
    _read(httpx_mock, **read)
    assert _check_fails() == message


def test_check_raises_on_a_timeout_of_the_token_read(httpx_mock: HTTPXMock) -> None:
    _resolvable(httpx_mock)
    _verify(httpx_mock)
    httpx_mock.add_exception(
        httpx.ReadTimeout(f"timed out for {ADMIN}"), url=f"{BASE}/tokens/old-id"
    )
    assert _check_fails() == (
        "cloudflare producer: RuntimeError: GET /tokens/old-id: ReadTimeout: "
        "timed out for <redacted>"
    )


def test_check_of_a_malformed_declaration_makes_no_call(httpx_mock: HTTPXMock) -> None:
    assert _check_fails(_ctx(token={"name": "t"})) == (
        "cloudflare producer: the rotation group's token declaration: "
        "token.policies: must be a non-empty list"
    )
    assert httpx_mock.get_requests() == []
