"""Unit tests for `km key` (`km/commands/_key.py`): the device, the keyboard
and the clock are replaced; python-fido2's `Ctap2` client is the browser."""

from __future__ import annotations

import argparse
import contextlib
import functools
import hashlib
import io
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import _ctap_pair as pair
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import CTAPHID

from km import cli
from km.commands import _key
from km.config import Directories, LoadedConfig
from km.project import Project
from km.security_key import Passkey

ERR = CtapError.ERR
SITE = "example.com"
CLIENT_DATA_HASH = hashlib.sha256(b"client data").digest()
_JOIN = 10


@pytest.fixture
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> LoadedConfig:
    cfg = LoadedConfig(
        path=tmp_path / "config.yaml",
        project_dir=tmp_path,
        directories=Directories(),
        key_timeout_seconds=10,
    )
    monkeypatch.setattr(_key, "resolve_config_path", lambda explicit: str(cfg.path))
    monkeypatch.setattr(_key, "load_config", lambda path: cfg)
    monkeypatch.setattr(_key, "resolve_project", lambda: Project(dir=tmp_path))
    (tmp_path / "manifests").mkdir()
    return cfg


def _manifest(cfg: LoadedConfig, body: str, slug: str = "site") -> Path:
    path = cfg.project_dir / "manifests" / f"{slug}.yaml"
    path.write_text(body)
    return path


def _with_passkey(passkey: Passkey) -> str:
    lines = "".join(
        f"    {k}: |\n" + "".join(f"      {line}\n" for line in v.splitlines())
        if k == "private_key"
        else f"    {k}: {v}\n"
        for k, v in passkey.to_login().items()
    )
    return f"# the site's login\nservice: site\nlogin:\n  url: https://{SITE}/\n  passkey:\n{lines}"


def _passkey(rp_id: str = SITE) -> Passkey:
    return Passkey(rp_id, b"credential-1", b"user-1", ec.generate_private_key(ec.SECP256R1()))


def _args(slug: str = "site", timeout: int | None = None) -> argparse.Namespace:
    return argparse.Namespace(config=None, slug=slug, timeout=timeout)


class _Keys:
    """The operator's keyboard: ``ready`` gives each of ``keys`` in turn,
    then None."""

    def __init__(self, *keys: str) -> None:
        self._keys = list(keys)
        self.questions = 0

    def __enter__(self) -> _Keys:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    @contextlib.contextmanager
    def approval(self) -> Iterator[None]:
        self.questions += 1
        yield

    def ready(self) -> str | None:
        return self._keys.pop(0) if self._keys else None


class _Run:
    """`km key` (or ``run``, called with ``open_device`` and ``keys``)
    running in a thread on an in-memory device."""

    def __init__(
        self, args: argparse.Namespace | None, keys: _Keys, run: Callable[..., int] | None = None
    ) -> None:
        self.pipe = pair.Pipe()
        self.status: list[int] = []
        device = contextlib.nullcontext(pair.DeviceTransport(self.pipe))
        if run is None:
            run = functools.partial(_key.run, args)
        self._thread = threading.Thread(
            target=lambda: self.status.append(run(open_device=lambda: device, keys=lambda: keys))
        )

    def __enter__(self) -> _Run:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._thread.join(_JOIN)
        assert not self._thread.is_alive()


def _register(client, **kwargs):
    return client.make_credential(
        CLIENT_DATA_HASH,
        {"id": SITE, "name": "Example"},
        {"id": b"user-2", "name": "u"},
        [{"type": "public-key", "alg": ES256.ALGORITHM}],
        **kwargs,
    )


def test_register_stores_the_passkey_and_keeps_the_rest_of_the_manifest(
    config: LoadedConfig, capsys
) -> None:
    path = _manifest(config, f"# the site's login\nservice: site\nlogin:\n  url: https://{SITE}/\n")
    keys = _Keys(" ")
    with _Run(_args(), keys) as run:
        attestation = _register(pair.ctap2(run.pipe))
    assert run.status == [0]
    assert path.read_text().startswith("# the site's login\nservice: site\n")
    stored = Passkey.from_login(yaml.safe_load(path.read_text())["login"]["passkey"])
    assert attestation.auth_data.credential_data.credential_id == stored.credential_id
    err = capsys.readouterr().err
    assert err == (
        "site: security key ready; waiting 10s for a request\n"
        f"{SITE}: register a new passkey; approve? [space/y]\n"
        f"site: stored a new passkey for {SITE}\n"
    )
    assert yaml.safe_load(path.read_text())["login"]["passkey"]["private_key"] not in err


def test_register_replaces_the_stored_passkey_and_says_for_which_site(
    config: LoadedConfig, capsys
) -> None:
    old = _passkey("old.example")
    path = _manifest(config, _with_passkey(old))
    with _Run(_args(), _Keys("y")) as run:
        _register(pair.ctap2(run.pipe))
    assert run.status == [0]
    new = yaml.safe_load(path.read_text())["login"]["passkey"]
    assert new["rp_id"] == SITE and new != old.to_login()
    err = capsys.readouterr().err
    assert (
        f"{SITE}: register a new passkey, replacing the stored passkey for old.example; "
        "approve? [space/y]\n"
    ) in err
    assert err.endswith(
        f"site: stored a new passkey for {SITE}, replacing the stored passkey for old.example\n"
    )


def test_a_ref_login_refuses_a_register_before_asking(config: LoadedConfig, capsys) -> None:
    _manifest(config, f"service: other\nlogin:\n  url: https://{SITE}/\n", "other")
    path = _manifest(config, "service: site\nlogin: {$ref: 'other.yaml#/login'}\n")
    keys = _Keys(" ")
    with _Run(_args(), keys) as run, pytest.raises(CtapError) as err:
        _register(pair.ctap2(run.pipe))
    assert err.value.code == ERR.OPERATION_DENIED
    assert run.status == [1] and keys.questions == 0
    assert "passkey" not in path.read_text()
    last = capsys.readouterr().err.splitlines()[-1]
    assert last.startswith("site: refused before asking: RefError: cannot write ")
    assert "km never writes through one" in last


_INLINE_LOGIN = f"service: site\nlogin:\n  url: https://{SITE}/\n"


@pytest.mark.parametrize(
    ("body", "other"),
    [
        (_INLINE_LOGIN, None),
        (_with_passkey(_passkey()), None),
        ("service: site\nlogin: {$ref: 'other.yaml#/login'}\n", _INLINE_LOGIN),
        ("service: site\nlogin: {$ref: 'other.yaml#/login'}\n", _with_passkey(_passkey())),
    ],
    ids=["no passkey", "stored passkey", "ref login", "ref login with stored passkey"],
)
def test_a_touch_check_leaves_the_manifest_unchanged(
    config: LoadedConfig, capsys, body: str, other: str | None
) -> None:
    files = [_manifest(config, body)]
    if other is not None:
        files.append(_manifest(config, other, "other"))
    before = [f.read_text() for f in files]
    keys = _Keys()
    with _Run(_args(), keys) as run:
        pair.ctap2(run.pipe).make_credential(
            hashlib.sha256(b"").digest(),
            {"id": ".dummy"},
            {"id": b"\x01", "name": "dummy"},
            [{"type": "public-key", "alg": ES256.ALGORITHM}],
        )
    assert run.status == [1] and keys.questions == 0
    assert [f.read_text() for f in files] == before
    assert capsys.readouterr().err == (
        "site: security key ready; waiting 10s for a request\n"
        "site: the browser sent a touch check (site .dummy), not a request to register or "
        "sign in: the site's request needs what km key does not offer, such as user "
        "verification or a discoverable passkey; nothing stored\n"
    )


def test_sign_answers_with_the_stored_passkey(config: LoadedConfig, capsys) -> None:
    stored = _passkey()
    path = _manifest(config, _with_passkey(stored))
    before = path.read_text()
    with _Run(_args(), _Keys(" ")) as run:
        assertion = pair.ctap2(run.pipe).get_assertion(SITE, CLIENT_DATA_HASH)
    assert run.status == [0]
    assertion.verify(CLIENT_DATA_HASH, ES256.from_cryptography_key(stored.private_key.public_key()))
    assert path.read_text() == before
    err = capsys.readouterr().err
    assert f"{SITE}: sign in with the stored passkey; approve? [space/y]\n" in err
    assert err.endswith(f"site: signed in to {SITE}\n")


def _exchange(config: LoadedConfig, lines: list[str], **kwargs) -> Callable[..., int]:
    return functools.partial(
        _key.exchange,
        config,
        config.project_dir / "manifests",
        "site",
        None,
        say=lines.append,
        **kwargs,
    )


def test_exchange_says_each_line_through_say(config: LoadedConfig, capsys) -> None:
    _manifest(config, _with_passkey(_passkey()))
    lines: list[str] = []
    with _Run(None, _Keys(" "), _exchange(config, lines)) as run:
        pair.ctap2(run.pipe).get_assertion(SITE, CLIENT_DATA_HASH)
    assert run.status == [0]
    assert lines == [
        "site: security key ready; waiting 10s for a request",
        f"{SITE}: sign in with the stored passkey; approve? [space/y]",
        f"site: signed in to {SITE}",
    ]
    assert capsys.readouterr().err == ""


def test_exchange_without_register_refuses_a_register_before_asking(
    config: LoadedConfig, capsys
) -> None:
    path = _manifest(config, _INLINE_LOGIN)
    lines: list[str] = []
    keys = _Keys(" ")
    with (
        _Run(None, keys, _exchange(config, lines, register=False)) as run,
        pytest.raises(CtapError) as err,
    ):
        _register(pair.ctap2(run.pipe))
    assert err.value.code == ERR.OPERATION_DENIED
    assert run.status == [1] and keys.questions == 0
    assert lines[-1] == "site: refused before asking: the rotation menu does not register a passkey"
    assert path.read_text() == _INLINE_LOGIN


def test_a_probe_does_not_end_the_run(config: LoadedConfig, capsys) -> None:
    _manifest(config, _with_passkey(_passkey()))
    keys = _Keys(" ")
    with _Run(_args(), keys) as run:
        client = pair.ctap2(run.pipe)
        client.get_assertion(SITE, CLIENT_DATA_HASH, options={"up": False})
        assert run.status == []
        client.get_assertion(SITE, CLIENT_DATA_HASH)
    assert run.status == [0] and keys.questions == 1


@pytest.mark.parametrize("key", ["n", "\x03", "\x04", "\x1b[A"])
def test_any_other_key_denies(config: LoadedConfig, capsys, key: str) -> None:
    _manifest(config, _with_passkey(_passkey()))
    with _Run(_args(), _Keys(key)) as run, pytest.raises(CtapError) as err:
        pair.ctap2(run.pipe).get_assertion(SITE, CLIENT_DATA_HASH)
    assert err.value.code == ERR.OPERATION_DENIED
    assert run.status == [1]
    err_text = capsys.readouterr().err
    assert err_text.endswith("approve? [space/y]\nsite: denied\n")


def test_no_answer_within_the_timeout_gets_user_action_timeout(
    config: LoadedConfig, capsys
) -> None:
    _manifest(config, _with_passkey(_passkey()))
    with _Run(_args(timeout=1), _Keys()) as run, pytest.raises(CtapError) as err:
        pair.ctap2(run.pipe).get_assertion(SITE, CLIENT_DATA_HASH)
    assert err.value.code == ERR.USER_ACTION_TIMEOUT
    assert run.status == [1]
    assert capsys.readouterr().err.endswith(
        "approve? [space/y]\nsite: timed out waiting for approval\n"
    )


def test_a_browser_cancel_ends_the_wait(config: LoadedConfig, capsys) -> None:
    _manifest(config, _with_passkey(_passkey()))
    cancel = threading.Event()
    with _Run(_args(), _Keys()) as run, pytest.raises(CtapError) as err:
        pair.ctap2(run.pipe).get_assertion(
            SITE, CLIENT_DATA_HASH, event=cancel, on_keepalive=lambda status: cancel.set()
        )
    assert err.value.code == ERR.KEEPALIVE_CANCEL
    assert run.status == [1]
    assert capsys.readouterr().err.endswith(
        "approve? [space/y]\nsite: the browser cancelled the request\n"
    )


@pytest.mark.parametrize("cmd", [Ctap2.CMD.MAKE_CREDENTIAL, Ctap2.CMD.GET_ASSERTION])
@pytest.mark.parametrize(
    ("body", "code"),
    [(cbor.encode({}), ERR.MISSING_PARAMETER), (b"\xff", ERR.INVALID_CBOR)],
    ids=["missing parameters", "invalid CBOR"],
)
def test_malformed_one_shot_request_exits_after_ctap_error(
    config: LoadedConfig, capsys, cmd: int, body: bytes, code: int
) -> None:
    _manifest(config, _with_passkey(_passkey()))
    keys = _Keys()
    with _Run(_args(), keys) as run:
        response = pair.client(run.pipe).call(CTAPHID.CBOR, bytes([cmd]) + body)
    assert response == bytes([code])
    assert run.status == [1] and keys.questions == 0
    assert capsys.readouterr().err.endswith(
        f"site: the browser's request is malformed ({ERR(code).name})\n"
    )


class _Clock:
    """A clock that moves only while the device waits for a packet: by the
    wait, and at least 1 ms, as a real read takes some time."""

    def __init__(self) -> None:
        self.now = 1000.0

    def read_packet(self, timeout: float) -> None:
        self.now += max(timeout, 0.001)
        return None

    def write_packet(self, packet: bytes) -> None:
        raise AssertionError("nothing to answer")


@pytest.mark.parametrize(("config_seconds", "flag", "used"), [(10, None, 10), (100, 3, 3)])
def test_no_request_within_the_timeout_exits_one(
    config: LoadedConfig, capsys, config_seconds: int, flag: int | None, used: int
) -> None:
    config.key_timeout_seconds = config_seconds
    _manifest(config, f"service: site\nlogin:\n  url: https://{SITE}/\n")
    clock = _Clock()
    status = _key.run(
        _args(timeout=flag),
        open_device=lambda: contextlib.nullcontext(clock),
        keys=_Keys,
        now=lambda: clock.now,
    )
    assert status == 1
    assert clock.now == pytest.approx(1000.0 + used, abs=0.01)
    assert capsys.readouterr().err == (
        f"site: security key ready; waiting {used}s for a request\n"
        f"site: no request within {used}s\n"
    )


def test_a_missing_timeout_names_the_config_key(config: LoadedConfig, capsys) -> None:
    config.key_timeout_seconds = None
    _manifest(config, f"service: site\nlogin:\n  url: https://{SITE}/\n")
    assert _key.run(_args(), open_device=pytest.fail, keys=_Keys) == 1
    assert capsys.readouterr().err == (
        "error: config.yaml: key.timeout_seconds is required by km key "
        "(a positive number of seconds)\n"
    )


def test_an_unknown_slug_lists_the_logins(config: LoadedConfig, capsys) -> None:
    _manifest(config, f"service: a\nlogin:\n  url: https://{SITE}/\n", "a")
    _manifest(config, "service: b\n", "b")
    assert _key.run(_args("nope"), open_device=pytest.fail, keys=_Keys) == 1
    assert capsys.readouterr().err == "error: no login 'nope'; logins: a\n"


def test_without_a_terminal_it_fails(
    config: LoadedConfig, capsys, monkeypatch: pytest.MonkeyPatch
) -> None:
    _manifest(config, f"service: site\nlogin:\n  url: https://{SITE}/\n")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert _key.run(_args(), open_device=pytest.fail) == 1
    assert capsys.readouterr().err == "error: km key needs an interactive terminal\n"


def test_a_bad_private_key_names_the_manifest_and_the_key(config: LoadedConfig, capsys) -> None:
    login = _passkey().to_login()
    path = _manifest(
        config,
        f"service: site\nlogin:\n  url: u\n  passkey:\n    rp_id: {SITE}\n"
        f"    credential_id: {login['credential_id']}\n    user_handle: {login['user_handle']}\n"
        "    private_key: HUNTER2\n",
    )
    assert _key.run(_args(), open_device=pytest.fail, keys=_Keys) == 1
    err = capsys.readouterr().err
    assert err == f"error: {path}: `login.passkey.private_key` is not a PEM P-256 private key\n"


def test_a_malformed_passkey_is_reported_like_any_login_error(config: LoadedConfig, capsys) -> None:
    path = _manifest(config, "service: site\nlogin: {url: u, passkey: HUNTER2}\n")
    assert _key.run(_args(), open_device=pytest.fail, keys=_Keys) == 1
    err = capsys.readouterr().err
    assert err.startswith(f"error: {path}: ValueError: `login.passkey` must be a mapping")
    assert "HUNTER2" not in err


def test_a_device_km_cannot_open_names_the_readme_section(
    config: LoadedConfig, capsys, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hidtools.uhid

    def refuse(path, flags):
        raise PermissionError(13, "Permission denied", path)

    monkeypatch.setattr(hidtools.uhid.os, "open", refuse)
    _manifest(config, f"service: site\nlogin:\n  url: https://{SITE}/\n")
    assert _key.run(_args(), keys=_Keys) == 1
    assert capsys.readouterr().err == (
        "error: DeviceError: cannot open /dev/uhid (PermissionError: [Errno 13] Permission "
        "denied: '/dev/uhid'); see the \"Security key\" section of km's README\n"
    )


@pytest.mark.parametrize(
    "missing",
    [("hidtools", "hidtools.uhid", "hidtools.util"), ("hidtools.uhid",), ("hidtools.util",)],
    ids=["not installed", "hidtools.uhid", "hidtools.util"],
)
def test_key_without_hidtools_names_security_key_setup(
    config: LoadedConfig, capsys, monkeypatch: pytest.MonkeyPatch, missing: tuple[str, ...]
) -> None:
    for name in missing:
        monkeypatch.setitem(sys.modules, name, None)  # its import fails
    monkeypatch.delitem(sys.modules, "km.uhid_device", raising=False)
    _manifest(config, f"service: site\nlogin:\n  url: https://{SITE}/\n")
    assert _key.run(_args(), keys=_Keys) == 1
    err = capsys.readouterr().err
    assert err.startswith("error: DeviceError: cannot import hid-tools (ModuleNotFoundError: ")
    assert err.endswith('); see the "Security key" section of km\'s README\n')


def test_help_shows_the_timeout_option(capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(["key", "--help"])
    out = capsys.readouterr().out
    assert "--timeout SECONDS" in out


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "x"])
def test_timeout_must_be_a_positive_integer(capsys, value: str) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["key", "site", "--timeout", value])
    assert exit_info.value.code == 2
    assert f"not a positive integer: '{value}'" in capsys.readouterr().err
