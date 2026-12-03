"""header_token: km checks a token before it puts it in an HTTP header (F-176)."""

from __future__ import annotations

from pathlib import Path

import pytest
from _fake_infisical import CREDENTIALS, bind, credentials_manifest
from pytest_httpx import HTTPXMock

from km.http_auth import header_token
from km.infisical import InfisicalAdmin, InfisicalClient
from km.publishers.infisical import InfisicalPublisher

H = "http://infisical.test"
TOKEN = "hunter2secret"
# Each holds a character an HTTP header cannot carry unchanged.
_BAD_TOKENS = {
    "trailing newline": f"{TOKEN}\n",
    "CR LF": f"{TOKEN}\r\n",
    "inner newline": "hunter2\nsecret",
    "space": f"{TOKEN} ",
    "tab": f"{TOKEN}\t",
    "non-ASCII": f"{TOKEN}é",
    "NUL": f"{TOKEN}\x00",
}


def test_header_token_gives_a_visible_ascii_token_unchanged():
    assert header_token("a-Z_0.9~!", "t") == "a-Z_0.9~!"


@pytest.mark.parametrize("token", _BAD_TOKENS.values(), ids=_BAD_TOKENS.keys())
def test_header_token_names_a_token_it_cannot_send_and_never_quotes_it(token):
    with pytest.raises(RuntimeError) as info:
        header_token(token, "the test token")
    assert str(info.value) == "the test token holds a character that is not visible ASCII"


def _login_token(httpx_mock: HTTPXMock, token: str) -> None:
    httpx_mock.add_response(
        url=f"{H}/api/v3/auth/login", method="POST", json={"accessToken": token}
    )
    with InfisicalAdmin(host=H) as anon:
        anon.login("a@example.com", "pw", "org-1")


def _organisation_token(httpx_mock: HTTPXMock, token: str) -> None:
    httpx_mock.add_response(
        url=f"{H}/api/v3/auth/login", method="POST", json={"accessToken": "jwt"}
    )
    httpx_mock.add_response(
        url=f"{H}/api/v3/auth/select-organization",
        method="POST",
        json={"token": token, "isMfaEnabled": False},
    )
    with InfisicalAdmin(host=H) as anon:
        anon.login("a@example.com", "pw", "org-1")


# Every place km/infisical.py puts a token in an Authorization header, given
# the token. cloudflare_worker has its own test, and producers/sendgrid.py is
# under the feature's Deferred.
_SITES = {
    "InfisicalClient": lambda _mock, token: InfisicalClient(
        host=H, token=token, project_id="p", environment="dev"
    ),
    "InfisicalAdmin": lambda _mock, token: InfisicalAdmin(host=H, token=token),
    "InfisicalAdmin.login: login token": _login_token,
    "InfisicalAdmin.login: organisation token": _organisation_token,
}


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("token", _BAD_TOKENS.values(), ids=_BAD_TOKENS.keys())
def test_a_token_that_cannot_be_sent_fails_before_the_request_without_the_token(
    httpx_mock: HTTPXMock, site: str, token: str
):
    with pytest.raises(RuntimeError, match="holds a character that is not visible ASCII") as info:
        _SITES[site](httpx_mock, token)
    assert TOKEN not in str(info.value) and "hunter2" not in str(info.value)
    sent = httpx_mock.get_requests()
    assert all(not r.headers.get("authorization", "").endswith(token) for r in sent)


def test_infisical_publish_with_a_token_ending_in_a_newline_prints_no_token(
    httpx_mock: HTTPXMock, capsys, tmp_path: Path
):
    credentials_manifest(tmp_path, {"project_id": "p", "token": f"{TOKEN}\n"})
    pub = InfisicalPublisher({"host": H, "credentials": CREDENTIALS})
    bind(pub, tmp_path)
    result = pub.publish(
        manifest_path=Path("manifests/x.yaml"),
        env="dev",
        secrets={"k": "v"},
        section={"dev": {"k": "/folder"}},
        dry_run=False,
    )
    err = capsys.readouterr().err
    assert result.failed == 1
    assert "RuntimeError: the Infisical token holds a character that is not visible ASCII" in err
    assert TOKEN not in err
    assert httpx_mock.get_requests() == []
