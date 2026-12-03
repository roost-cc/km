"""Unit tests for km.manifest_io."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import pytest
import yaml

from km.manifest_io import (
    effective_login,
    load_manifest,
    login_errors,
    parse_secret_ref,
    read_secret_ref,
    write_secrets,
)
from km.targets import TargetValues

SAMPLE_MANIFEST = """# top-level comment
service: acme
secrets:
  api_key: OLD_KEY  # inline comment
  api_secret: OLD_SECRET
infisical:
  dev:
    api_key: /acme/api_key
    api_secret: /acme/api_secret
rotation:
  runbook: runbooks/r.md
  groups:
    acme-creds:
      max_age_days: 90
      last_rotated: null
      producer: interactive
      secrets:
        - name: api_key
        - name: api_secret
"""


def test_write_secrets_updates_values_and_last_rotated(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    write_secrets(
        manifest,
        "acme-creds",
        {"api_key": "NEW_KEY", "api_secret": "NEW_SECRET"},
    )

    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["api_key"] == "NEW_KEY"
    assert data["secrets"]["api_secret"] == "NEW_SECRET"
    assert data["rotation"]["groups"]["acme-creds"]["last_rotated"] == dt.date.today().isoformat()


def test_write_secrets_preserves_top_level_comment(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    write_secrets(manifest, "acme-creds", {"api_key": "NEW"})
    text = manifest.read_text()
    assert "# top-level comment" in text


def test_write_secrets_preserves_inline_comment(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    write_secrets(manifest, "acme-creds", {"api_key": "NEW"})
    text = manifest.read_text()
    assert "# inline comment" in text


def test_write_secrets_creates_secrets_block_if_absent(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(
        "service: acme\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 90\n"
        "      last_rotated: null\n"
        "      producer: ed25519\n"
        "      secrets:\n"
        "        - name: api_key\n"
    )
    write_secrets(manifest, "g", {"api_key": "VALUE"})
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"] == {"api_key": "VALUE"}


def test_write_secrets_atomic_no_tmp_left_behind(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    write_secrets(manifest, "acme-creds", {"api_key": "NEW"})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["acme.yaml"]


def test_write_secrets_cleans_up_tmp_on_dump_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    import km.refs as mio

    real_round_trip = mio._round_trip_yaml

    def boom_yaml() -> object:
        rt = real_round_trip()

        def dump(*_a, **_k):
            raise RuntimeError("disk full")

        rt.dump = dump  # type: ignore[assignment]
        return rt

    monkeypatch.setattr(mio, "_round_trip_yaml", boom_yaml)

    with pytest.raises(RuntimeError, match="disk full"):
        write_secrets(manifest, "acme-creds", {"api_key": "NEW"})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["acme.yaml"]
    # Original manifest is untouched.
    assert "OLD_KEY" in manifest.read_text()


def test_write_secrets_rejects_missing_rotation_block(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\nsecrets:\n  api_key: OLD\n")
    with pytest.raises(ValueError, match="missing `rotation:` block"):
        write_secrets(manifest, "g", {"api_key": "NEW"})


def test_write_secrets_rejects_unknown_group(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    with pytest.raises(ValueError, match="rotation.groups\\['nope'\\] is missing"):
        write_secrets(manifest, "nope", {"api_key": "NEW"})


# ---------- login: and notes: (F-56 D2) ----------


def _manifests(tmp_path: Path, **files: str) -> Path:
    """A manifests dir holding ``<slug>.yaml`` for each keyword (``_`` → ``-``)."""
    d = tmp_path / "manifests"
    d.mkdir(exist_ok=True)
    for slug, body in files.items():
        (d / f"{slug.replace('_', '-')}.yaml").write_text(body)
    return d


def _parsed(body: str) -> dict:
    return yaml.safe_load(body)


def test_load_manifest_takes_no_accounts_dir(tmp_path: Path) -> None:
    d = _manifests(tmp_path, x="service: x\n")
    with pytest.raises(TypeError):
        load_manifest(d / "x.yaml", accounts_dir=tmp_path)  # type: ignore[call-arg]


def test_load_manifest_leaves_login_and_notes_unexpanded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `$` may legitimately be part of a login field or a note.
    monkeypatch.delenv("FOO", raising=False)
    d = _manifests(
        tmp_path,
        x="service: x\nlogin:\n  id: 'has $FOO inside'\nnotes:\n  hint: '${FOO}'\n",
    )
    data = load_manifest(d / "x.yaml")
    assert data is not None
    assert data["login"] == {"id": "has $FOO inside"}
    assert data["notes"] == {"hint": "${FOO}"}


def test_no_login_is_none_and_valid(tmp_path: Path) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed("service: x\nsecrets:\n  password: pw\n")
    assert login_errors(parsed, d) == []
    assert effective_login(parsed, d) is None


def test_inline_login_plus_own_password(tmp_path: Path) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed(
        "login:\n  url: https://x/\n  id: me\n  mfa: ABC\nsecrets:\n  password: pw\n  other: o\n"
    )
    assert effective_login(parsed, d) == {
        "url": "https://x/",
        "id": "me",
        "mfa": "ABC",
        "password": "pw",
    }


@pytest.mark.parametrize("login", ["{url: https://x/}", "{id: me}", "{mfa: ABC}"])
def test_inline_login_any_subset(tmp_path: Path, login: str) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed(f"login: {login}\n")
    assert login_errors(parsed, d) == []
    assert effective_login(parsed, d) == parsed["login"]


@pytest.mark.parametrize("password", ["123", "~", "[a]", "{a: b}"])
def test_non_string_password_is_left_out(tmp_path: Path, password: str) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed(f"login: {{id: me}}\nsecrets:\n  password: {password}\n")
    assert effective_login(parsed, d) == {"id": "me"}


def test_from_reads_the_referenced_login_and_its_password(tmp_path: Path) -> None:
    d = _manifests(
        tmp_path,
        apple_user="login:\n  url: https://appleid/\n  id: me\nsecrets:\n  password: theirs\n",
    )
    parsed = _parsed("login:\n  from: apple-user\nsecrets:\n  password: mine\n")
    assert login_errors(parsed, d) == []
    assert effective_login(parsed, d) == {
        "url": "https://appleid/",
        "id": "me",
        "password": "theirs",
    }


def test_from_referenced_without_password_has_none(tmp_path: Path) -> None:
    d = _manifests(tmp_path, apple_user="login: {id: me}\n")
    parsed = _parsed("login: {from: apple-user}\nsecrets:\n  password: mine\n")
    assert effective_login(parsed, d) == {"id": "me"}


def test_from_reads_the_referenced_manifest_unexpanded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BAR", raising=False)
    d = _manifests(
        tmp_path,
        apple_user="service: $BAR\nlogin: {id: '$BAR'}\nsecrets:\n  password: 'x$BAR'\n",
    )
    assert effective_login(_parsed("login: {from: apple-user}\n"), d) == {
        "id": "$BAR",
        "password": "x$BAR",
    }


def test_notes_may_be_empty_and_hold_anything(tmp_path: Path) -> None:
    d = _manifests(tmp_path)
    assert login_errors(_parsed("notes: {}\n"), d) == []
    parsed = _parsed("login: {id: me}\nnotes:\n  backup_codes: [1, 2]\n  sso: {a: b}\n")
    assert login_errors(parsed, d) == []
    # km reads nothing from notes:
    assert effective_login(parsed, d) == {"id": "me"}


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("account: {id: me}\n", "`account:` was renamed to `login:`"),
        ("notes: [a]\n", "`notes:` must be a mapping"),
        ("notes: text\n", "`notes:` must be a mapping"),
        ("login: me\n", "`login:` must be a mapping"),
        ("login: ~\n", "`login:` must be a mapping"),
        ("login: {}\n", "`login: {}` is empty"),
        ("login: {id: me, password: pw}\n", "unknown key(s) password"),
        ("login: {login_url: https://x/}\n", "unknown key(s) login_url"),
        ("login: {id: 42}\n", "`login.id` must be a string"),
        ("login: {mfa: ~}\n", "`login.mfa` must be a string"),
        ("login: {url: [a]}\n", "`login.url` must be a string"),
        ("login: {from: apple-user, id: me}\n", "`login.from` stands alone (also has: id)"),
        ("login: {from: nope}\n", "`login.from` names no manifest"),
        ("login: {from: 42}\n", "`login.from` names no manifest"),
        ("login: {from: ../apple-user}\n", "`login.from` names no manifest"),
        ("login: {from: nested}\n", "manifest it names has `login.from` itself"),
        ("login: {from: plain}\n", "manifest it names has no `login:` mapping"),
        ("login: {from: malformed}\n", "manifest it names has a malformed `login:`"),
        ("login: {id_secret: nope}\n", "`login.id_secret` names no secret in `secrets:`"),
        (
            "login: {password_secret: nope}\nsecrets: {k: v}\n",
            "`login.password_secret` names no secret in `secrets:`",
        ),
        ("login: {id_secret: k}\nsecrets: [k]\n", "`login.id_secret` names no secret"),
        (
            "login: {id: me, id_secret: k}\nsecrets: {k: v}\n",
            "`login.id` and `login.id_secret` are both set",
        ),
        (
            "login: {password_secret: k}\nsecrets: {k: v, password: pw}\n",
            "`login.password_secret` and `secrets.password` are both set",
        ),
        ("login: {id_secret: 42}\nsecrets: {42: v}\n", "`login.id_secret` must be a string"),
        ("login: {password_secret: [k]}\n", "`login.password_secret` must be a string"),
        (
            "login: {from: apple-user, id_secret: k}\n",
            "`login.from` stands alone (also has: id_secret)",
        ),
        ("login: {from: dangling}\n", "manifest it names has a malformed `login:`"),
    ],
)
def test_login_rejections(tmp_path: Path, body: str, message: str) -> None:
    d = _manifests(
        tmp_path,
        apple_user="login: {id: me}\n",
        nested="login: {from: apple-user}\n",
        plain="service: plain\n",
        malformed="login: {id: me, hint: x}\n",
        dangling="login: {id_secret: k}\nsecrets: {other: v}\n",
    )
    parsed = _parsed(body)
    errors = login_errors(parsed, d)
    assert any(message in e for e in errors), errors
    with pytest.raises(ValueError, match=re.escape(message)):
        effective_login(parsed, d)


def test_from_never_names_the_manifest_template(tmp_path: Path) -> None:
    # `_template.yaml` sits in manifests/ but is not a manifest, so no
    # login may come from it.
    d = _manifests(tmp_path)
    (d / "_template.yaml").write_text("login: {id: me}\n")
    parsed = _parsed("login: {from: _template}\n")
    assert login_errors(parsed, d) == ["`login.from` names no manifest"]


def test_rejections_never_name_values(tmp_path: Path) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed("login: {id: hunter2, password: hunter2, mfa: 42}\naccount: {x: hunter2}\n")
    errors = login_errors(parsed, d)
    assert errors
    assert not any("hunter2" in e for e in errors)


@pytest.mark.parametrize(
    ("target", "body"),
    [
        ("missing", None),
        ("plain", "service: plain\n"),
        ("nested", "login: {from: other}\n"),
        ("malformed", "login: {id_secret: absent}\nsecrets: {}\n"),
    ],
)
def test_from_rejections_never_name_values(tmp_path: Path, target: str, body: str | None) -> None:
    d = _manifests(tmp_path)
    slug = f"hunter2-{target}"
    if body is not None:
        (d / f"{slug}.yaml").write_text(body)
    parsed = _parsed(f"login: {{from: {slug}}}\n")
    errors = login_errors(parsed, d)
    assert len(errors) == 1 and "hunter2" not in errors[0], errors
    with pytest.raises(ValueError) as raised:
        effective_login(parsed, d)
    assert "hunter2" not in str(raised.value)


# ---------- id_secret and password_secret (S-1692) ----------


def test_inline_login_reads_named_secrets(tmp_path: Path) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed(
        "login:\n  url: http://localhost:9001\n  id_secret: access_key_id\n"
        "  password_secret: secret_access_key\n"
        "secrets:\n  access_key_id: AKID\n  secret_access_key: SK\n"
    )
    assert login_errors(parsed, d) == []
    assert effective_login(parsed, d) == {
        "url": "http://localhost:9001",
        "id": "AKID",
        "password": "SK",
    }


@pytest.mark.parametrize("value", ["123", "~", "[a]", "{a: b}"])
def test_non_string_named_secret_is_left_out(tmp_path: Path, value: str) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed(
        f"login: {{url: u, id_secret: k, password_secret: k}}\nsecrets:\n  k: {value}\n"
    )
    assert effective_login(parsed, d) == {"url": "u"}


def test_from_resolves_named_secrets_in_the_referenced_manifest(tmp_path: Path) -> None:
    d = _manifests(
        tmp_path,
        s3="login: {id_secret: k, password_secret: s}\nsecrets: {k: theirs-k, s: theirs-s}\n",
    )
    parsed = _parsed("login: {from: s3}\nsecrets: {k: mine-k, s: mine-s, password: mine}\n")
    assert login_errors(parsed, d) == []
    assert effective_login(parsed, d) == {"id": "theirs-k", "password": "theirs-s"}


def test_named_secret_rejections_never_name_values(tmp_path: Path) -> None:
    d = _manifests(tmp_path)
    parsed = _parsed(
        "login: {id: hunter2, id_secret: k, password_secret: hunter2}\n"
        "secrets: {k: hunter2, password: hunter2}\n"
    )
    errors = login_errors(parsed, d)
    assert len(errors) == 3, errors
    assert not any("hunter2" in e for e in errors)


@pytest.mark.parametrize(
    "changed",
    [
        {"login": {"id_secret": "k", "password_secret": "s"}, "secrets": {"s": "new-s"}},
        {"login": {"id_secret": "k", "password_secret": "s"}, "secrets": {"k": "new-k"}},
        {"login": {"id_secret": "k"}, "secrets": {}},
        None,
    ],
    ids=["id-secret-gone", "password-secret-gone", "login-changed", "unreadable"],
)
def test_from_target_changes_after_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed: dict | None
) -> None:
    # A `from` target that changes after the check must not reach
    # `effective_login`: it reads the target once and resolves that state.
    import km.manifest_io as mio

    d = _manifests(
        tmp_path,
        s3="login: {id_secret: k, password_secret: s}\nsecrets: {k: old-k, s: old-s}\n",
    )
    original = mio.read_raw
    reads = []

    def read_then_change(path: Path) -> dict | None:
        reads.append(path)
        return original(path) if len(reads) == 1 else changed

    monkeypatch.setattr(mio, "read_raw", read_then_change)
    login = effective_login(_parsed("login: {from: s3}\n"), d)
    assert login == {"id": "old-k", "password": "old-s"}
    assert len(reads) == 1


_NAMED_LOGIN_MANIFEST = (
    "service: s3\n"
    "login: {login}\n"
    "secrets: {{k: K, s: S, other: O}}\n"
    "rotation:\n  groups:\n    g: {{producer: p}}\n"
)


@pytest.mark.parametrize(
    ("login", "remove", "refused"),
    [
        ("{id_secret: k, password_secret: s}", ("k",), "`login.id_secret`"),
        ("{id_secret: k, password_secret: s}", ("s",), "`login.password_secret`"),
        (
            "{id_secret: k, password_secret: s}",
            ("k", "s"),
            "`login.id_secret` and `login.password_secret`",
        ),
        ("{id_secret: k, password_secret: s}", ("other",), None),
        ("{id: me}", ("k", "s"), None),
        ("{from: elsewhere}", ("k", "s"), None),
    ],
)
def test_write_secrets_keeps_named_login_secrets(
    tmp_path: Path, login: str, remove: tuple[str, ...], refused: str | None
) -> None:
    manifest = tmp_path / "s3.yaml"
    text = _NAMED_LOGIN_MANIFEST.format(login=login)
    manifest.write_text(text)
    if refused is None:
        write_secrets(manifest, "g", {}, remove=remove)
        assert set(yaml.safe_load(manifest.read_text())["secrets"]).isdisjoint(remove)
        return
    with pytest.raises(ValueError, match=f"cannot remove the secret named by {re.escape(refused)}"):
        write_secrets(manifest, "g", {}, remove=remove)
    assert manifest.read_text() == text


def _write_after_both_read(manifest: Path, name: str, barrier) -> None:
    """Child process: write ``name`` with ``write_secrets``, waiting after
    the read until the other child has read too (or the barrier times
    out, which it does when the other child waits on the lock)."""
    import threading

    import km.manifest_io as mio
    import km.refs

    real_round_trip = km.refs._round_trip_yaml

    def waiting_yaml():
        rt = real_round_trip()
        real_load = rt.load

        def load(stream):
            data = real_load(stream)
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            return data

        rt.load = load
        return rt

    km.refs._round_trip_yaml = waiting_yaml
    mio.write_secrets(manifest, "acme-creds", {name: f"NEW_{name}"})


def test_concurrent_write_secrets_preserves_both_updates(tmp_path: Path) -> None:
    import multiprocessing

    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    ctx = multiprocessing.get_context("fork")
    barrier = ctx.Barrier(2, timeout=2)
    procs = [
        ctx.Process(target=_write_after_both_read, args=(manifest, name, barrier))
        for name in ("api_key", "api_secret")
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=30)
    assert [p.exitcode for p in procs] == [0, 0]
    secrets = yaml.safe_load(manifest.read_text())["secrets"]
    assert secrets == {"api_key": "NEW_api_key", "api_secret": "NEW_api_secret"}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["acme.yaml"]


def test_write_secrets_keeps_replace_error_when_cleanup_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    def replace(*_a, **_k):
        raise OSError("replace failed")

    def unlink(*_a, **_k):
        raise OSError("cleanup failed")

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(OSError, match="replace failed") as ei:
        write_secrets(manifest, "acme-creds", {"api_key": "NEW"})
    monkeypatch.undo()
    assert any("cleanup failed" in note for note in getattr(ei.value, "__notes__", []))
    assert "OLD_KEY" in manifest.read_text()


# --- parse_secret_ref / read_secret_ref (S-1752) ---


def test_parse_secret_ref_good() -> None:
    assert parse_secret_ref("cloudflare-workers:api_token") == ("cloudflare-workers", "api_token")


@pytest.mark.parametrize("raw", ["noseparator", ":secret", "slug:", "a:b:c", 42, None])
def test_parse_secret_ref_rejects(raw: object) -> None:
    with pytest.raises(ValueError, match="<manifest slug>:<secret>"):
        parse_secret_ref(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "../outside:token",
        "a/../b:token",
        "a//b:token",
        "a\\b:token",
        ".hidden:token",
        "a/.hidden:token",
        ".:token",
        "_template:token",
        "a/_template:token",
    ],
)
def test_parse_secret_ref_rejects_invalid_slug(raw: str) -> None:
    """A slug that names no manifest (km.manifest.is_slug) fails at parse
    time, so a publisher constructor raises before any write."""
    with pytest.raises(ValueError, match="<manifest slug>:<secret>"):
        parse_secret_ref(raw)


def _token_manifest(tmp_path: Path, value: str = "TOKEN-IN-MANIFEST") -> Path:
    d = tmp_path / "manifests"
    d.mkdir(exist_ok=True)
    (d / "cf.yaml").write_text(f"secrets:\n  api_token: {value}\n  empty: ''\n")
    return d


def _target(tmp_path: Path, values: dict[str, dict[str, str]]) -> TargetValues:
    return TargetValues(name="t", path=tmp_path / "targets" / "t.yaml", manifests=values)


def test_read_secret_ref_from_manifest(tmp_path: Path) -> None:
    d = _token_manifest(tmp_path)
    assert read_secret_ref(d, ("cf", "api_token"), None) == "TOKEN-IN-MANIFEST"
    assert read_secret_ref(d, ("cf", "api_token"), _target(tmp_path, {})) == "TOKEN-IN-MANIFEST"


def test_read_secret_ref_target_value_wins(tmp_path: Path) -> None:
    d = _token_manifest(tmp_path)
    target = _target(tmp_path, {"cf": {"api_token": "TOKEN-IN-TARGET"}})
    assert read_secret_ref(d, ("cf", "api_token"), target) == "TOKEN-IN-TARGET"


@pytest.mark.parametrize(
    ("body", "overlay", "message"),
    [
        # A per-target value alone does not declare the secret.
        ("secrets:\n  other: present\n", {"api_token": "OVERLAY-TOKEN"}, "names no secret"),
        ("secrets:\n  api_token: [one, two]\n", None, "is not a string"),
        ("secrets:\n  api_token: {a: b}\n", None, "is not a string"),
        ("secrets:\n  api_token: true\n", None, "is not a string"),
        ("secrets:\n  api_token: declared\n", {"api_token": ["one", "two"]}, "is not a string"),
        ("secrets:\n  api_token: declared\n", {"api_token": ""}, "is empty"),
    ],
)
def test_token_reference_requires_declared_scalar(
    tmp_path: Path, body: str, overlay: dict | None, message: str
) -> None:
    d = tmp_path / "manifests"
    d.mkdir()
    (d / "cf.yaml").write_text(body)
    target = None if overlay is None else _target(tmp_path, {"cf": overlay})
    with pytest.raises(ValueError, match=message) as ei:
        read_secret_ref(d, ("cf", "api_token"), target)
    assert "OVERLAY-TOKEN" not in str(ei.value) and "one" not in str(ei.value)


@pytest.mark.parametrize(("body", "want"), [("12345", "12345"), ("'abc'", "abc")])
def test_read_secret_ref_scalar_values(tmp_path: Path, body: str, want: str) -> None:
    d = tmp_path / "manifests"
    d.mkdir()
    (d / "cf.yaml").write_text(f"secrets:\n  api_token: {body}\n")
    assert read_secret_ref(d, ("cf", "api_token"), None) == want


@pytest.mark.parametrize(
    ("ref", "message"),
    [
        (("absent", "api_token"), "`absent:api_token` names no manifest"),
        (("cf", "nope"), "`cf:nope` names no secret of manifest `cf`"),
        (("cf", "empty"), "`cf:empty` is empty"),
        (("../cf", "api_token"), "names no manifest"),
    ],
)
def test_read_secret_ref_errors(tmp_path: Path, ref: tuple[str, str], message: str) -> None:
    d = _token_manifest(tmp_path)
    with pytest.raises(ValueError, match=re.escape(message)) as ei:
        read_secret_ref(d, ref, None)
    assert "TOKEN-IN-MANIFEST" not in str(ei.value)
