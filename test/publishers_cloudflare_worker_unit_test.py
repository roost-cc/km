"""Unit tests for the cloudflare_worker publisher (S-1752), against a mocked API."""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest
import yaml
from pytest_httpx import HTTPXMock

from km.cli import main
from km.config import Directories, LoadedConfig
from km.publishers import ManifestRef
from km.publishers.cloudflare_worker import CloudflareWorkerPublisher
from km.targets import TargetValues

TOKEN = "cf-token-123"
URL = "https://api.cloudflare.com/client/v4/accounts/acc/workers/scripts/paraph-tsa/secrets"
SECTION = {
    "prod": {
        "signing_key": "paraph-tsa/TSA_SIGNING_KEY",
        "jwt_keys": "paraph-tsa/JWT_KEYS",
    }
}
SECRETS = {"signing_key": "KEY-VALUE", "jwt_keys": "JWT-VALUE", "ca_key": "CA-KEY-VALUE"}


def _publisher(tmp_path: Path, token: str | None = TOKEN) -> CloudflareWorkerPublisher:
    manifests = tmp_path / "manifests"
    manifests.mkdir(exist_ok=True)
    if token is not None:
        (manifests / "cloudflare-workers.yaml").write_text(f"secrets:\n  api_token: '{token}'\n")
    pub = CloudflareWorkerPublisher(
        {"account_id": "acc", "api_token": "cloudflare-workers:api_token"}
    )
    pub.bind_config(
        LoadedConfig(path=tmp_path / "config.yaml", project_dir=tmp_path, directories=Directories())
    )
    return pub


def _ok(result: object = None) -> dict:
    return {"success": True, "errors": [], "messages": [], "result": result}


def _publish(pub: CloudflareWorkerPublisher, tmp_path: Path, **kw):
    args = {
        "manifest_path": tmp_path / "manifests" / "tsa.yaml",
        "env": "prod",
        "secrets": SECRETS,
        "section": SECTION,
        "dry_run": False,
    }
    args.update(kw)
    return pub.publish(**args)


# --- constructor ---


@pytest.mark.parametrize(
    ("config", "key"),
    [
        ({"account_id": "acc", "api_token": "a:b", "zone": "z"}, "config.zone"),
        ({"api_token": "a:b"}, "config.account_id"),
        ({"account_id": "", "api_token": "a:b"}, "config.account_id"),
        ({"account_id": "acc", "api_token": "no-colon"}, "config.api_token"),
        ({"account_id": "acc", "api_token": "../outside:token"}, "config.api_token"),
        ({"account_id": "acc"}, "config.api_token"),
    ],
)
def test_constructor_rejects(config: dict, key: str) -> None:
    with pytest.raises(ValueError, match=key):
        CloudflareWorkerPublisher(config)


# --- validate ---


def _validate(section: object, secrets: dict | None = None) -> list[str]:
    pub = CloudflareWorkerPublisher.schema_instance()
    return pub.validate(manifest_path=Path("m/tsa.yaml"), section=section, secrets=secrets)


def test_validate_good_section() -> None:
    assert _validate(SECTION, SECRETS) == []
    assert _validate({"_meta": 1, **SECTION}, {}) == []


@pytest.mark.parametrize(
    ("section", "fragment"),
    [
        (["prod"], "must be a mapping"),
        ({"prod": ["x"]}, "['prod'] must be a mapping"),
        ({"": {"signing_key": "w/V"}}, "non-empty env name"),
        ({"prod": {"": "w/V"}}, "non-empty local secret name"),
        ({"prod": {"signing_key": "TSA_SIGNING_KEY"}}, "<worker>/<VARIABLE>"),
        ({"prod": {"signing_key": "a/b/c"}}, "<worker>/<VARIABLE>"),
        ({"prod": {"signing_key": "/V"}}, "<worker>/<VARIABLE>"),
        ({"prod": {"signing_key": "w/"}}, "<worker>/<VARIABLE>"),
        ({"prod": {"signing_key": 3}}, "<worker>/<VARIABLE>"),
        ({"prod": {"signing_key": "w/V", "jwt_keys": "w/V"}}, "also the address of"),
        ({"prod": {"unknown": "w/V"}}, "names no secret in `secrets:`"),
    ],
)
def test_validate_errors(section: object, fragment: str) -> None:
    errors = _validate(section, SECRETS)
    assert len(errors) == 1, errors
    assert fragment in errors[0]
    assert errors[0].startswith("m/tsa.yaml: publishers.cloudflare_worker")


def test_validate_skips_secret_check_without_secrets() -> None:
    assert _validate({"prod": {"unknown": "w/V"}}, {}) == []


# --- publish ---


def test_publish_sends_one_put_per_mapped_secret(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="PUT", url=URL, json=_ok({"name": "x"}), is_reusable=True)
    result = _publish(_publisher(tmp_path), tmp_path)
    assert (result.written, result.skipped, result.failed) == (2, 0, 0)
    reqs = httpx_mock.get_requests()
    assert [json.loads(r.content) for r in reqs] == [
        {"name": "TSA_SIGNING_KEY", "text": "KEY-VALUE", "type": "secret_text"},
        {"name": "JWT_KEYS", "text": "JWT-VALUE", "type": "secret_text"},
    ]
    assert all(r.headers["Authorization"] == f"Bearer {TOKEN}" for r in reqs)
    assert all(r.method == "PUT" and str(r.url) == URL for r in reqs)
    # ca_key is in secrets but no env body maps it: never sent.
    assert not any(b"CA-KEY-VALUE" in r.content for r in reqs)


def test_publish_only_selected(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="PUT", url=URL, json=_ok())
    result = _publish(_publisher(tmp_path), tmp_path, names={"jwt_keys"})
    assert result.written == 1
    (req,) = httpx_mock.get_requests()
    assert json.loads(req.content)["name"] == "JWT_KEYS"


def test_publish_other_env_sends_nothing(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    result = _publish(_publisher(tmp_path), tmp_path, env="dev")
    assert (result.written, result.skipped, result.failed) == (0, 0, 0)
    assert httpx_mock.get_requests() == []


def test_publish_empty_secret_is_skipped(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="PUT", url=URL, json=_ok())
    result = _publish(_publisher(tmp_path), tmp_path, secrets={**SECRETS, "signing_key": ""})
    assert (result.written, result.skipped) == (1, 1)


def test_dry_run_makes_no_request(
    tmp_path: Path, httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    result = _publish(_publisher(tmp_path), tmp_path, dry_run=True)
    assert result.written == 2
    assert httpx_mock.get_requests() == []
    err = capsys.readouterr().err
    assert "  [dry-run] env=prod secrets['signing_key'] -> paraph-tsa/TSA_SIGNING_KEY" in err
    assert "  [dry-run] env=prod secrets['jwt_keys'] -> paraph-tsa/JWT_KEYS" in err
    assert "KEY-VALUE" not in err and "JWT-VALUE" not in err and TOKEN not in err


def test_failed_write(
    tmp_path: Path, httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    httpx_mock.add_response(
        method="PUT",
        url=URL,
        status_code=400,
        json={"success": False, "errors": [{"code": 10007, "message": "script not found"}]},
        is_reusable=True,
    )
    result = _publish(_publisher(tmp_path), tmp_path, names={"signing_key"})
    assert (result.written, result.failed) == (0, 1)
    err = capsys.readouterr().err
    assert "ERROR cloudflare_worker paraph-tsa/TSA_SIGNING_KEY (env=prod)" in err
    assert "script not found" in err
    assert "KEY-VALUE" not in err and TOKEN not in err


def test_success_false_with_200_is_a_failed_write(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="PUT", url=URL, json={"success": False, "errors": [{"message": "nope"}]}
    )
    result = _publish(_publisher(tmp_path), tmp_path, names={"signing_key"})
    assert result.failed == 1


def test_non_json_error_page_is_a_failed_write(
    tmp_path: Path, httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    httpx_mock.add_response(method="PUT", url=URL, status_code=502, text="<html>bad gateway")
    result = _publish(_publisher(tmp_path), tmp_path, names={"signing_key"})
    assert result.failed == 1
    assert "PUT paraph-tsa: HTTP 502: no error message" in capsys.readouterr().err


def test_transport_error_is_a_failed_write(
    tmp_path: Path, httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str]
) -> None:
    httpx_mock.add_exception(httpx.ConnectError("connection refused"), method="PUT", url=URL)
    result = _publish(_publisher(tmp_path), tmp_path, names={"signing_key"})
    assert result.failed == 1
    err = capsys.readouterr().err
    assert "PUT paraph-tsa: ConnectError: connection refused" in err
    assert "KEY-VALUE" not in err and TOKEN not in err


@pytest.mark.parametrize(
    ("account_id", "worker", "raw_path"),
    [
        ("acc", "paraph-tsa", "/accounts/acc/workers/scripts/paraph-tsa/secrets"),
        ("acc", "worker?x=y", "/accounts/acc/workers/scripts/worker%3Fx%3Dy/secrets"),
        ("acc", "a#b", "/accounts/acc/workers/scripts/a%23b/secrets"),
        ("acc", "a b", "/accounts/acc/workers/scripts/a%20b/secrets"),
        ("acc", "a%2Fb", "/accounts/acc/workers/scripts/a%252Fb/secrets"),
        ("acc", "...", "/accounts/acc/workers/scripts/.../secrets"),
        ("a/c?x", "w", "/accounts/a%2Fc%3Fx/workers/scripts/w/secrets"),
    ],
)
@pytest.mark.parametrize("method", ["PUT", "GET"])
def test_call_preserves_path_segments_and_redacts_echoed_secrets(
    tmp_path: Path, httpx_mock: HTTPXMock, account_id: str, worker: str, raw_path: str, method: str
) -> None:
    """Path cases: the account ID and the Worker name each stay one
    path segment, for the PUT of publish and the GET of collect."""
    httpx_mock.add_response(json=_ok([]))
    pub = _publisher(tmp_path)
    pub._account_id = account_id
    section = {"prod": {"signing_key": f"{worker}/V"}}
    if method == "PUT":
        assert _publish(pub, tmp_path, section=section).written == 1
    else:
        ref = ManifestRef(path=tmp_path / "m.yaml", secrets=SECRETS, section=section)
        pub.collect(env="prod", manifests=[ref])
    (req,) = httpx_mock.get_requests()
    assert req.method == method
    assert req.url.raw_path.decode() == "/client/v4" + raw_path


@pytest.mark.parametrize("worker", [".", ".."])
def test_dot_worker_is_not_an_address(worker: str) -> None:
    assert "<worker>/<VARIABLE>" in _validate({"prod": {"signing_key": f"{worker}/V"}})[0]


@pytest.mark.parametrize("account_id", [".", ".."])
def test_dot_account_id_is_rejected(account_id: str) -> None:
    with pytest.raises(ValueError, match="config.account_id"):
        CloudflareWorkerPublisher({"account_id": account_id, "api_token": "a:b"})


def _echo(request: httpx.Request) -> str:
    """An error text that echoes the request's value and token."""
    value = json.loads(request.content)["text"] if request.content else ""
    return f"rejected {value} and {request.headers['Authorization']}"


def _echo_error(request: httpx.Request) -> httpx.Response:
    return httpx.Response(400, json={"success": False, "errors": [{"message": _echo(request)}]})


def _echo_exception(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError(_echo(request))


@pytest.mark.parametrize(
    ("response", "detail"),
    [
        ({"json": {"success": False, "errors": 5}}, "no error message"),
        ({"json": {"success": False, "errors": "boom"}}, "no error message"),
        ({"json": {"success": False, "errors": {"message": "x"}}}, "no error message"),
        ({"json": {"success": False, "errors": [5, None, "x"]}}, "no error message"),
        ({"json": {"success": False, "errors": [{"message": 5}, {"code": 1}]}}, "no error message"),
        ({"json": ["not", "a", "mapping"]}, "no error message"),
        ({"text": "<html>bad gateway"}, "no error message"),
        ({"callback": _echo_error}, "rejected <redacted> and Bearer <redacted>"),
        ({"callback": _echo_exception}, "ConnectError: rejected <redacted> and Bearer <redacted>"),
    ],
)
def test_api_failure_shapes_and_redaction(
    tmp_path: Path, httpx_mock: HTTPXMock, capsys: pytest.CaptureFixture[str], response, detail
) -> None:
    """Every failed PUT counts once, the next PUT still runs, and stderr
    holds neither the value sent nor the token; a failed GET raises a
    RuntimeError that holds no token either."""
    if "callback" in response:
        httpx_mock.add_callback(response["callback"], is_reusable=True)
    else:
        httpx_mock.add_response(status_code=400, is_reusable=True, **response)
    pub = _publisher(tmp_path)
    result = _publish(pub, tmp_path)
    assert (result.written, result.failed) == (0, 2)
    assert [r.method for r in httpx_mock.get_requests()] == ["PUT", "PUT"]
    err = capsys.readouterr().err
    assert detail in err
    assert "KEY-VALUE" not in err and "JWT-VALUE" not in err and TOKEN not in err
    # A GET sends no value, so only the token is echoed.
    get_detail = detail.replace("rejected <redacted>", "rejected ")
    with pytest.raises(RuntimeError, match=re.escape(get_detail)) as ei:
        _collect(pub, tmp_path)
    assert TOKEN not in str(ei.value)


def _write_token(tmp_path: Path, token: str) -> None:
    (tmp_path / "manifests" / "cloudflare-workers.yaml").write_text(
        yaml.safe_dump({"secrets": {"api_token": token}})
    )


def _echo_body(request: httpx.Request) -> httpx.Response:
    """An error whose message echoes the raw request body (JSON-escaped)."""
    message = f"bad body {request.content.decode()}"
    return httpx.Response(400, json={"success": False, "errors": [{"message": message}]})


@pytest.mark.parametrize(
    "token",
    [f"{TOKEN}\n", "cf-\ntoken", f"{TOKEN} ", f"{TOKEN}é", f"{TOKEN} ", f"{TOKEN}\t"],
)
@pytest.mark.parametrize("call", ["dry_run", "publish", "collect"])
def test_token_that_cannot_be_sent_is_rejected(
    tmp_path: Path, httpx_mock: HTTPXMock, token: str, call: str
) -> None:
    """Token cases: a token that is not all visible ASCII fails publish
    (also the dry run) and collect before any request, with an error
    that names the reference and holds no token."""
    pub = _publisher(tmp_path)
    _write_token(tmp_path, token)
    with pytest.raises(RuntimeError, match="`cloudflare-workers:api_token` holds a char") as ei:
        if call == "collect":
            _collect(pub, tmp_path)
        else:
            _publish(pub, tmp_path, dry_run=call == "dry_run")
    assert "cf-" not in repr(ei.value) and "token\n" not in repr(ei.value)
    assert httpx_mock.get_requests() == []


PEM = '-----BEGIN KEY-----\nAAAA"BBBB\\CCCC\n-----END KEY-----\n'


@pytest.mark.parametrize(
    ("value", "callback", "detail"),
    [
        # Values km cannot encode: no request, one failed write each.
        ("BAD\ud800VALUE", None, "PUT paraph-tsa: the request cannot be encoded"),
        # A multi-line value that the API echoes JSON-escaped.
        (PEM, _echo_body, 'bad body {"name":"TSA_SIGNING_KEY","text":"<redacted>"'),
        # A value that contains the token: no part of either prints.
        (f"PRE{TOKEN}POST", _echo_error, "rejected <redacted> and Bearer <redacted>"),
        (f"PRE{TOKEN}POST", _echo_body, '"text":"<redacted>"'),
    ],
)
def test_token_or_value_never_printed(
    tmp_path: Path,
    httpx_mock: HTTPXMock,
    capsys: pytest.CaptureFixture[str],
    value: str,
    callback,
    detail: str,
) -> None:
    """Value cases: a value km cannot send, or an echo of it in any
    form, prints neither the value nor the token; the write counts as
    failed and the next write still runs."""
    if callback is not None:
        httpx_mock.add_callback(callback, method="PUT")
    httpx_mock.add_response(method="PUT", json=_ok())
    result = _publish(_publisher(tmp_path), tmp_path, secrets={**SECRETS, "signing_key": value})
    assert (result.written, result.failed) == (1, 1)
    bodies = [json.loads(r.content) for r in httpx_mock.get_requests()]
    assert bodies[-1]["name"] == "JWT_KEYS"
    err = capsys.readouterr().err
    assert detail in err, err
    for leak in (TOKEN, "PRE", "POST", "AAAA", "BEGIN", "BAD", "VALUE"):
        assert leak not in err, (leak, err)


@pytest.mark.parametrize("later", ["other-token", None])
def test_redaction_uses_the_token_sent(
    tmp_path: Path, httpx_mock: HTTPXMock, later: str | None
) -> None:
    """Stale-token cases: a token manifest that changes or goes away
    after the client is made changes neither the redaction nor the
    reported status and Cloudflare message."""
    httpx_mock.add_response(method="GET", json=_listed())
    httpx_mock.add_callback(_echo_error, method="PUT")
    pub = _publisher(tmp_path)
    _collect(pub, tmp_path)  # makes the client with TOKEN
    if later is None:
        (tmp_path / "manifests" / "cloudflare-workers.yaml").unlink()
    else:
        _write_token(tmp_path, later)
    with pytest.raises(RuntimeError) as ei:
        pub._call("PUT", "paraph-tsa", {"name": "V", "text": "VAL", "type": "secret_text"})
    assert str(ei.value) == "PUT paraph-tsa: HTTP 400: rejected <redacted> and Bearer <redacted>"


@pytest.mark.parametrize("dry_run", [False, True])
def test_unresolvable_token(tmp_path: Path, httpx_mock: HTTPXMock, dry_run: bool) -> None:
    pub = _publisher(tmp_path, token=None)
    with pytest.raises(RuntimeError, match="cloudflare-workers:api_token"):
        _publish(pub, tmp_path, dry_run=dry_run)
    assert httpx_mock.get_requests() == []


def test_empty_token(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    pub = _publisher(tmp_path, token="")
    with pytest.raises(RuntimeError, match="`cloudflare-workers:api_token` is empty"):
        _publish(pub, tmp_path, dry_run=True)
    assert httpx_mock.get_requests() == []


def test_target_value_for_token_wins(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="PUT", url=URL, json=_ok())
    pub = _publisher(tmp_path)
    pub.target_values = TargetValues(
        name="t",
        path=tmp_path / "targets" / "t.yaml",
        manifests={"cloudflare-workers": {"api_token": "target-token"}},
    )
    _publish(pub, tmp_path, names={"signing_key"})
    (req,) = httpx_mock.get_requests()
    assert req.headers["Authorization"] == "Bearer target-token"


# --- collect ---


def _collect(pub: CloudflareWorkerPublisher, tmp_path: Path, env: str = "prod"):
    ref = ManifestRef(path=tmp_path / "manifests" / "tsa.yaml", secrets=SECRETS, section=SECTION)
    return pub.collect(env=env, manifests=[ref]).entries


def _listed(*names: str) -> dict:
    return _ok([{"name": n, "type": "secret_text"} for n in names])


def test_collect_clean(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="GET", url=URL, json=_listed("TSA_SIGNING_KEY", "JWT_KEYS"))
    entries = _collect(_publisher(tmp_path), tmp_path)
    assert {(e.state, e.store_address) for e in entries} == {
        ("same", "paraph-tsa/TSA_SIGNING_KEY"),
        ("same", "paraph-tsa/JWT_KEYS"),
    }
    (req,) = httpx_mock.get_requests()
    assert req.headers["Authorization"] == f"Bearer {TOKEN}"


def test_collect_missing(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="GET", url=URL, json=_listed("JWT_KEYS"))
    entries = _collect(_publisher(tmp_path), tmp_path)
    missing = [e for e in entries if e.state == "manifest_only"]
    assert [(e.local_name, e.store_address) for e in missing] == [
        ("signing_key", "paraph-tsa/TSA_SIGNING_KEY")
    ]


def test_collect_unknown(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET", url=URL, json=_listed("TSA_SIGNING_KEY", "JWT_KEYS", "STRAY")
    )
    entries = _collect(_publisher(tmp_path), tmp_path)
    stray = [e for e in entries if e.state == "store_only"]
    assert [(e.store_address, e.value) for e in stray] == [("paraph-tsa/STRAY", "")]


def test_collect_env_without_mappings_makes_no_request(
    tmp_path: Path, httpx_mock: HTTPXMock
) -> None:
    assert _collect(_publisher(tmp_path), tmp_path, env="dev") == []
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize(
    "result",
    [
        None,
        {},
        False,
        0,
        "garbage",
        {"name": "TSA_SIGNING_KEY"},
        [{"name": None}],
        [{"name": 5}],
        [{"name": ""}],
        [{"type": "secret_text"}],
        ["TSA_SIGNING_KEY"],
        [{"name": "TSA_SIGNING_KEY"}, None],
    ],
)
def test_collect_rejects_invalid_result_and_cross_manifest_address_collision(
    tmp_path: Path, httpx_mock: HTTPXMock, result: object
) -> None:
    """Result cases: a successful GET whose result is not a list of
    named secrets is a collect error, never an empty or partial list."""
    httpx_mock.add_response(method="GET", url=URL, json=_ok(result))
    with pytest.raises(RuntimeError, match="GET paraph-tsa: result is not a list of named secrets"):
        _collect(_publisher(tmp_path), tmp_path)


@pytest.mark.parametrize(
    ("one", "two", "collides"),
    [
        ({"prod": {"a": "w/SHARED"}}, {"prod": {"b": "w/SHARED"}}, True),
        ({"prod": {"a": "w/SHARED"}}, {"prod": {"a": "w/SHARED"}}, True),
        ({"prod": {"a": "w/SHARED", "b": "w/SHARED"}}, {}, True),
        ({"prod": {"a": "w/SHARED"}}, {"prod": {"b": "other/SHARED"}}, False),
        ({"prod": {"a": "w/SHARED"}}, {"dev": {"b": "w/SHARED"}}, False),
    ],
)
def test_collect_rejects_duplicate_addresses_across_manifests_and_bad_result(
    tmp_path: Path, httpx_mock: HTTPXMock, one: dict, two: dict, collides: bool
) -> None:
    """Collision case: two mappings of one Worker address in one env
    fail collect before any request; no mapping is dropped."""
    secrets = {"a": "A", "b": "B"}
    refs = [
        ManifestRef(path=tmp_path / "one.yaml", secrets=secrets, section=one),
        ManifestRef(path=tmp_path / "two.yaml", secrets=secrets, section=two),
    ]
    pub = _publisher(tmp_path)
    if collides:
        with pytest.raises(RuntimeError, match=r"address w/SHARED \(env=prod\) is mapped by"):
            pub.collect(env="prod", manifests=refs)
        assert httpx_mock.get_requests() == []
        return
    httpx_mock.add_response(method="GET", json=_listed("SHARED"), is_reusable=True)
    entries = pub.collect(env="prod", manifests=refs).entries
    mapped = sorted((e.manifest_path.name, e.local_name) for e in entries if e.manifest_path)
    want = [("one.yaml", "a")] + ([("two.yaml", "b")] if "prod" in two else [])
    assert mapped == want


def _manifest(secrets: dict, section: dict) -> str:
    doc = {
        "secrets": secrets,
        "publishers": {"cloudflare_worker": section},
        "rotation": {
            "runbook": "r.md",
            "groups": {"g": {"max_age_days": 0, "producer": "static", "secrets": list(secrets)}},
        },
    }
    return yaml.safe_dump(doc)


def _km(tmp_path: Path, manifests: dict[str, str], *argv: str) -> int:
    """``km <argv>`` on a project with target ``t``: ``manifests`` (slug →
    text) and one cloudflare_worker destination for prod and dev."""
    (tmp_path / "manifests").mkdir(exist_ok=True)
    (tmp_path / "config.yaml").write_text(
        f"environments: [prod, dev]\ntargets:\n  t:\n    manifests: [{', '.join(manifests)}]\n"
        "    destinations:\n      - publisher: cloudflare_worker\n        envs: [prod, dev]\n"
        "        account_id: acc\n        api_token: cloudflare-workers:api_token\n"
    )
    (tmp_path / "manifests" / "cloudflare-workers.yaml").write_text(
        f"secrets:\n  api_token: {TOKEN}\n"
    )
    for slug, text in manifests.items():
        (tmp_path / "manifests" / f"{slug}.yaml").write_text(text)
    try:
        return main(["--config", str(tmp_path / "config.yaml"), *argv])
    except SystemExit as e:
        return int(e.code or 0)


@pytest.mark.parametrize("execute", [True, False])
@pytest.mark.parametrize(
    ("one", "two", "collides"),
    [
        ({"prod": {"a": "w/SHARED"}}, {"prod": {"b": "w/SHARED"}}, True),
        ({"prod": {"a": "w/SHARED"}}, {"prod": {"a": "w/SHARED"}}, True),
        ({"prod": {"a": "w/SHARED", "b": "w/SHARED"}}, {"prod": {"c": "w/C"}}, True),
        ({"prod": {"a": "w/SHARED"}}, {"prod": {"b": "other/SHARED"}}, False),
        ({"prod": {"a": "w/SHARED"}}, {"dev": {"b": "w/SHARED"}}, False),
    ],
)
def test_publish_rejects_a_second_value_for_one_address(
    tmp_path: Path,
    httpx_mock: HTTPXMock,
    capsys: pytest.CaptureFixture[str],
    one: dict,
    two: dict,
    collides: bool,
    execute: bool,
) -> None:
    """``km publish`` writes no address that two selected mappings name
    in one env (across manifests and inside one), counts each refused
    mapping as failed and exits 1, also in a dry run; other addresses
    are still written."""
    httpx_mock.add_response(method="PUT", json=_ok(), is_reusable=True, is_optional=True)
    secrets = {"a": "A", "b": "B", "c": "C"}
    manifests = {"one": _manifest(secrets, one), "two": _manifest(secrets, two)}
    rc = _km(tmp_path, manifests, "publish", "t", "--all", *(["--execute"] if execute else []))
    err = capsys.readouterr().err
    sent = [
        (r.url.path.rsplit("/", 2)[-2], json.loads(r.content)["name"])
        for r in httpx_mock.get_requests()
    ]
    if collides:
        assert rc == 1
        assert "ERROR cloudflare_worker w/SHARED (env=prod): address w/SHARED (env=prod)" in err
        assert ("w", "SHARED") not in sent
        assert ", failed: 2" in err
        assert sent == ([("w", "C")] if execute and "c" in two["prod"] else [])
    else:
        assert rc == 0, err
        assert len(sent) == (2 if execute else 0)
        assert "failed: 0" in err


def test_collect_accepts_empty_list(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(method="GET", url=URL, json=_ok([]))
    entries = _collect(_publisher(tmp_path), tmp_path)
    assert {e.state for e in entries} == {"manifest_only"}


def test_collect_failed_list(tmp_path: Path, httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        method="GET",
        url=URL,
        status_code=404,
        json={"success": False, "errors": [{"code": 10007, "message": "workers.api.error"}]},
    )
    with pytest.raises(RuntimeError, match="GET paraph-tsa: HTTP 404: workers.api.error"):
        _collect(_publisher(tmp_path), tmp_path)
