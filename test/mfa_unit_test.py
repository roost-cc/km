"""Unit tests for `km mfa`."""

from __future__ import annotations

import argparse
import base64
from pathlib import Path

import pytest

from km import otp
from km.commands import _mfa
from km.config import Directories, LoadedConfig
from km.project import Project

SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = LoadedConfig(
        path=tmp_path / "config.yaml",
        project_dir=tmp_path,
        directories=Directories(),
    )
    monkeypatch.setattr(_mfa, "resolve_config_path", lambda explicit: str(cfg.path))
    monkeypatch.setattr(_mfa, "load_config", lambda path: cfg)
    monkeypatch.setattr(_mfa, "resolve_project", lambda: Project(dir=tmp_path))
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    return manifests


def _args(slug: str = "aws-sso", no_copy: bool = False) -> argparse.Namespace:
    return argparse.Namespace(config=None, slug=slug, no_copy=no_copy)


def _login(body: str) -> str:
    """A manifest whose inline ``login:`` is ``body`` (flow-style yaml).
    A valid login gives ``url``, so most bodies here start with ``url: u``."""
    return f"service: x\nlogin: {body}\n"


class _Recorder:
    def __init__(self, result: bool = True) -> None:
        self.result = result
        self.calls: list = []

    def __call__(self, value):
        self.calls.append(value)
        return self.result


def _run(args, *, times=(10.0,), copy=None, sleep=None):
    it = iter(times)
    return _mfa.run(
        args,
        now=lambda: next(it),
        sleep=sleep or _Recorder(),
        copy=copy or _Recorder(),
    )


def test_happy_path_prints_only_code_and_copies(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(_login(f"{{url: u, id: me, mfa: {SECRET}}}"))
    copy = _Recorder()
    # T=55 shares the RFC 6238 T=59 window, with 5s left (no wait).
    assert _run(_args(), times=(55.0,), copy=copy) == 0
    out, err = capsys.readouterr()
    assert out == "287082\n"
    assert copy.calls == ["287082"]
    assert err == "aws-sso: 5s left, copied to clipboard\n"
    assert SECRET not in out + err


def test_happy_path_status_line(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(_login(f"{{url: u, mfa: {SECRET}}}"))
    assert _run(_args(), times=(10.0,)) == 0
    out, err = capsys.readouterr()
    assert out == otp.totp(SECRET, at=10.0) + "\n"
    assert err == "aws-sso: 20s left, copied to clipboard\n"


def test_a_login_ref_reads_the_referenced_login(project: Path, capsys) -> None:
    (project / "aws-root.yaml").write_text(_login(f"{{url: u, id: me, mfa: {SECRET}}}"))
    (project / "aws-api.yaml").write_text(_login("{$ref: 'aws-root.yaml#/login'}"))
    assert _run(_args("aws-api"), times=(10.0,)) == 0
    out, err = capsys.readouterr()
    assert out == otp.totp(SECRET, at=10.0) + "\n"
    assert err == "aws-api: 20s left, copied to clipboard\n"


def test_mfa_read_through_a_ref(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(
        f"service: x\nlogin: {{url: u, mfa: {{$ref: '#/secrets/totp'}}}}\nsecrets:\n  totp: {SECRET}\n"
    )
    assert _run(_args(), times=(10.0,)) == 0
    out, err = capsys.readouterr()
    assert out == otp.totp(SECRET, at=10.0) + "\n"
    assert SECRET not in err


def test_no_copy_skips_clipboard(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(_login(f"{{url: u, mfa: {SECRET}}}"))
    copy = _Recorder()
    assert _run(_args(no_copy=True), copy=copy) == 0
    out, err = capsys.readouterr()
    assert out == otp.totp(SECRET, at=10.0) + "\n"
    assert copy.calls == []
    assert err == "aws-sso: 20s left, copy skipped (--no-copy)\n"


def test_failed_copy_still_exits_zero(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(_login(f"{{url: u, mfa: {SECRET}}}"))
    assert _run(_args(), copy=_Recorder(result=False)) == 0
    out, err = capsys.readouterr()
    assert out == otp.totp(SECRET, at=10.0) + "\n"
    assert "not copied" in err


def _populate(project: Path) -> None:
    (project / "b.yaml").write_text(_login(f"{{url: u, mfa: {SECRET}}}"))
    (project / "a.yaml").write_text(_login(f"{{url: u, mfa: '{SECRET.lower()}'}}"))
    (project / "via.yaml").write_text(_login("{$ref: 'b.yaml#/login'}"))
    (project / "old.yaml").write_text(_login("{from: b}"))
    (project / "nomfa.yaml").write_text(_login("{url: u, id: x}"))
    (project / "empty.yaml").write_text(_login("{url: u, mfa: ''}"))
    (project / "nologin.yaml").write_text(f"service: x\nnotes: {{mfa: {SECRET}}}\n")
    (project / "badlogin.yaml").write_text(_login(f"{{url: u, mfa: {SECRET}, extra: y}}"))
    (project / "list.yaml").write_text("- 1\n")
    (project / "broken.yaml").write_text("login: [\n")


@pytest.mark.parametrize("slug", ["nope", "nomfa", "empty", "nologin"])
def test_unknown_or_mfa_less_slug_lists_mfa_logins(project: Path, capsys, slug: str) -> None:
    _populate(project)
    assert _run(_args(slug)) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err == f"error: no login {slug!r}; logins with mfa: a, b, via\n"
    assert SECRET not in err and SECRET.lower() not in err


def test_unknown_slug_with_none(project: Path, capsys) -> None:
    assert _run(_args("nope")) == 1
    assert "logins with mfa: none" in capsys.readouterr().err


def test_missing_manifests_dir_lists_none(project: Path, capsys) -> None:
    project.rmdir()
    assert _run(_args()) == 1
    assert capsys.readouterr().err == "error: no login 'aws-sso'; logins with mfa: none\n"


def _populate_escapes(project: Path) -> None:
    for rel in ("aws-sso", ".hidden", "sub/aws-sso", "sub/.hidden"):
        path = project / f"{rel}.yaml"
        path.parent.mkdir(exist_ok=True)
        path.write_text(_login(f"{{url: u, mfa: {SECRET}}}"))


@pytest.mark.parametrize(
    "name",
    [
        "../aws-sso",
        ".hidden",
        "sub/../aws-sso",
        "sub/.hidden",
        "sub//aws-sso",
        "/sub/aws-sso",
        "sub/aws-sso/",
        "sub\\aws-sso",
    ],
)
def test_slug_cannot_escape(project: Path, capsys, name: str) -> None:
    _populate_escapes(project)
    assert _run(_args(name)) == 1
    assert "no login" in capsys.readouterr().err


def test_a_nested_manifest_is_a_login_by_its_path(project: Path, capsys) -> None:
    _populate_escapes(project)
    assert _run(_args("sub/aws-sso"), times=(10.0,)) == 0
    assert capsys.readouterr().err == "sub/aws-sso: 20s left, copied to clipboard\n"


@pytest.mark.parametrize(
    ("body", "fragment"),
    [
        ("- a\n- b\n", "not a YAML mapping"),
        ("login: [\n", "ParserError: line 2, column 1"),
        ("login: {mfa: !!int '!!not-base32!!'}\n", "YAMLLoadError"),
        ("login: {mfa: !!bool '!!not-base32!!'}\n", "YAMLLoadError"),
        (_login("{url: u, mfa: 123456}"), "`login.mfa` must be a string"),
        (_login("{url: u, mfa: x, hint: y}"), "unknown key(s) hint"),
        ("account: {mfa: x}\n", "`account:` was renamed to `login:`"),
        (_login("{from: b}"), '`login.from` was replaced by `login: {$ref: "'),
        (
            _login("{url: u, mfa: x, id_secret: k}"),
            '`login.id_secret` was replaced by `login.id: {$ref: "',
        ),
        (
            _login("{url: u, mfa: x, password_secret: k}"),
            '`login.password_secret` was replaced by `login.password: {$ref: "',
        ),
        (
            _login("{url: u, mfa: {$ref: '#/secrets/k'}}") + "secrets: {k: 42}\n",
            "`login.mfa` must be a string (read through `$ref: #/secrets/k`)",
        ),
        (_login("{url: u, mfa: '!!not-base32!!'}"), "not valid base32"),
        (
            _login("{url: u, mfa: x, passkey: {rp_id: '!!not-base32!!'}}"),
            "`login.passkey` is missing credential_id, user_handle, private_key",
        ),
    ],
)
def test_bad_manifest_exits_one(project: Path, capsys, body: str, fragment: str) -> None:
    (project / "aws-sso.yaml").write_text(body)
    copy = _Recorder()
    assert _run(_args(), copy=copy) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err.startswith("error: ")
    assert fragment in err
    assert "!!not-base32!!" not in err
    assert copy.calls == []


def test_waits_for_next_window_near_expiry(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(_login(f"{{url: u, mfa: {SECRET}}}"))
    sleep = _Recorder()
    assert _run(_args(), times=(27.0, 30.0), sleep=sleep) == 0
    out, err = capsys.readouterr()
    assert sleep.calls == [3]
    assert out == otp.totp(SECRET, at=30.0) + "\n"
    assert out != otp.totp(SECRET, at=27.0) + "\n"
    assert "waiting 3s for the next code" in err
    assert "aws-sso: 30s left" in err


def test_no_wait_with_time_left(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(_login(f"{{url: u, mfa: {SECRET}}}"))
    sleep = _Recorder()
    assert _run(_args(), times=(10.0,), sleep=sleep) == 0
    assert sleep.calls == []
    assert "waiting" not in capsys.readouterr().err
