"""Unit tests for `km rotate` (single-manifest dispatch + batch sweep)."""

from __future__ import annotations

import argparse
import datetime as dt
import os
from pathlib import Path

import pytest
import yaml
from _answers import Answers
from _malformed_yaml import PYYAML_FAILURES, SECRET, text_and_ending
from pytest_httpx import HTTPXMock

from km import cli, refs
from km.commands import _rotate
from km.commands._rotate import _due_groups
from km.config import Directories, LoadedConfig
from km.manifest_io import load_manifest
from km.producers import interactive as interactive_producer


def _cfg(tmp_path: Path) -> LoadedConfig:
    return LoadedConfig(
        path=tmp_path / "config.yaml",
        project_dir=tmp_path,
        directories=Directories(),
    )


def _make_args(**kw) -> argparse.Namespace:
    defaults: dict = {
        "config": None,
        "slug": None,
        "project": None,
        "env": None,
        "force": None,
        "dry_run": False,
        "revoke_old": False,
        "yes": False,
        "from_file": None,
    }
    defaults.update(kw)
    return argparse.Namespace(**defaults)


def _make_project(tmp_path: Path) -> Path:
    """Create a project directory containing a minimal `config.yaml`."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "config.yaml").write_text("schema: 2\n")
    (proj / refs.MARKER).touch()
    (proj / "manifests").mkdir()
    return proj


def _config_path(proj: Path) -> Path:
    return proj / "config.yaml"


# --- _due_groups ---


def test_due_groups_yields_never_rotated() -> None:
    parsed = {
        "rotation": {
            "groups": {
                "g": {
                    "max_age_days": 30,
                    "last_rotated": None,
                    "producer": "ed25519",
                    "secrets": [{"name": "x"}],
                }
            }
        }
    }
    assert [name for name, _ in _due_groups(parsed)] == ["g"]


def test_due_groups_yields_when_overdue() -> None:
    long_ago = (dt.date.today() - dt.timedelta(days=100)).isoformat()
    parsed = {
        "rotation": {
            "groups": {
                "g": {
                    "max_age_days": 30,
                    "last_rotated": long_ago,
                    "producer": "ed25519",
                    "secrets": [{"name": "x"}],
                }
            }
        }
    }
    assert [name for name, _ in _due_groups(parsed)] == ["g"]


def test_due_groups_skips_when_fresh() -> None:
    yesterday = (dt.date.today() - dt.timedelta(days=1)).isoformat()
    parsed = {
        "rotation": {
            "groups": {
                "g": {
                    "max_age_days": 90,
                    "last_rotated": yesterday,
                    "producer": "ed25519",
                    "secrets": [{"name": "x"}],
                }
            }
        }
    }
    assert list(_due_groups(parsed)) == []


def test_due_groups_skips_when_max_age_zero() -> None:
    parsed = {
        "rotation": {
            "groups": {
                "g": {
                    "max_age_days": 0,
                    "last_rotated": None,
                    "producer": "static",
                    "secrets": [{"name": "x"}],
                }
            }
        }
    }
    assert list(_due_groups(parsed)) == []


def test_due_groups_force_overrides_cadence() -> None:
    yesterday = (dt.date.today() - dt.timedelta(days=1)).isoformat()
    parsed = {
        "rotation": {
            "groups": {
                "g": {
                    "max_age_days": 90,
                    "last_rotated": yesterday,
                    "producer": "ed25519",
                    "secrets": [{"name": "x"}],
                }
            }
        }
    }
    assert [name for name, _ in _due_groups(parsed, force="g")] == ["g"]


def test_due_groups_force_filters_to_named_group() -> None:
    parsed = {
        "rotation": {
            "groups": {
                "a": {
                    "max_age_days": 90,
                    "last_rotated": None,
                    "producer": "ed25519",
                    "secrets": [{"name": "x"}],
                },
                "b": {
                    "max_age_days": 90,
                    "last_rotated": None,
                    "producer": "ed25519",
                    "secrets": [{"name": "y"}],
                },
            }
        }
    }
    assert [name for name, _ in _due_groups(parsed, force="a")] == ["a"]


# --- _collect_results ---


def test_collect_results_happy_path(tmp_path: Path) -> None:
    from km.producers.contract import Secret

    out = _rotate._collect_results(
        [Secret(name="a", value="1"), Secret(name="b", value="2")],
        {"a", "b"},
        manifest_path=tmp_path / "m.yaml",
        gname="g",
    )
    assert out == {"a": "1", "b": "2"}


def test_collect_results_accepts_glob_pattern(tmp_path: Path) -> None:
    """Producers may declare allowed names via globs (e.g. ``account_*``)
    so a synthetic name returned by produce() is accepted."""
    from km.producers.contract import Secret

    out = _rotate._collect_results(
        [
            Secret(name="account_private_key", value="PRIV"),
            Secret(name="account_public_key", value="PUB"),
        ],
        {"account_*"},
        manifest_path=tmp_path / "m.yaml",
        gname="g",
    )
    assert out == {"account_private_key": "PRIV", "account_public_key": "PUB"}


def test_collect_results_rejects_non_secret(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = _rotate._collect_results(
        ["bad"],  # not a Secret
        {"a"},
        manifest_path=tmp_path / "m.yaml",
        gname="g",
    )
    assert out is None
    assert "non-Secret" in capsys.readouterr().err


def test_collect_results_rejects_unknown_name(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from km.producers.contract import Secret

    out = _rotate._collect_results(
        [Secret(name="rogue", value="x")],
        {"a"},
        manifest_path=tmp_path / "m.yaml",
        gname="g",
    )
    assert out is None
    assert "not declared" in capsys.readouterr().err


# --- the slug positional ---


def test_an_unknown_slug_is_a_usage_error_listing_the_slugs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    proj = _make_project(tmp_path)
    (proj / "manifests" / "google.yaml").write_text("service: google\n")
    (proj / "manifests" / "jwt.yaml").write_text("service: jwt\n")
    for slug in ("nope", "manifests/google.yaml"):
        with pytest.raises(SystemExit) as e:
            _rotate.run(_make_args(slug=slug, config=str(_config_path(proj))))
        assert e.value.code == 2
        assert f"no manifest {slug!r} (have: google, jwt)" in capsys.readouterr().err


def test_a_nested_manifest_rotates_by_its_path_slug(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """F-177 D14: `km rotate infisical/local` rotates
    manifests/infisical/local.yaml, and the batch walk reaches it; the
    file stem alone names no manifest."""
    proj = _make_project(tmp_path)
    (proj / "manifests" / "infisical").mkdir()
    manifest = proj / "manifests" / "infisical" / "local.yaml"
    manifest.write_text(
        "service: infisical\nsecrets:\n  auth_secret: OLD\nrotation:\n  runbook: r.md\n"
        "  groups:\n    g:\n      max_age_days: 90\n      last_rotated: null\n"
        "      producer: uuid\n      secrets:\n        - name: auth_secret\n"
    )

    def secret() -> str:
        return yaml.safe_load(manifest.read_text())["secrets"]["auth_secret"]

    with pytest.raises(SystemExit) as e:
        _rotate.run(_make_args(slug="local", config=str(_config_path(proj))))
    assert e.value.code == 2
    assert "no manifest 'local' (have: infisical/local)" in capsys.readouterr().err

    assert _rotate.run(_make_args(config=str(_config_path(proj)))) == 0
    batch = secret()
    assert batch not in ("OLD", "")

    rc = _rotate.run(_make_args(slug="infisical/local", config=str(_config_path(proj)), force="g"))
    assert rc == 0
    assert secret() not in ("OLD", "", batch)


def test_the_slug_resolves_from_anywhere_through_the_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = _make_project(tmp_path)
    (proj / "manifests" / "s.yaml").write_text(
        "service: s\nsecrets:\n  k: OLD\nrotation:\n  runbook: r.md\n  groups:\n"
        "    g:\n      max_age_days: 90\n      producer: static\n      secrets:\n"
        "        - name: k\n"
    )
    monkeypatch.chdir(tmp_path)
    rc = _rotate.run(_make_args(slug="s", config=str(_config_path(proj)), force="g"))
    assert rc == 0


# --- _run_single ---


def test_run_single_login_without_rotation_exits_2(tmp_path: Path) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "aws-root.yaml"
    manifest.write_text("service: aws\nlogin:\n  url: u\n  id: root\n  mfa: SECRET\n")
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj))))
    assert rc == 2


def test_run_single_static_producer_passthrough(tmp_path: Path) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "static.yaml"
    manifest.write_text(
        "service: thing\n"
        "secrets:\n"
        "  api_key: KEEP_ME\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 90\n"
        "      last_rotated: null\n"
        "      producer: static\n"
        "      secrets:\n"
        "        - name: api_key\n"
    )
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj)), force="g"))
    assert rc == 0
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["api_key"] == "KEEP_ME"
    assert data["rotation"]["groups"]["g"]["last_rotated"] == dt.date.today().isoformat()


def test_run_single_interactive_producer_writes_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "acme.yaml"
    manifest.write_text(
        "service: acme\n"
        "login:\n"
        "  command: [acme-login]\n"
        "  id: ops@acme.example\n"
        "secrets:\n"
        "  api_key: OLD\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    acme:\n"
        "      max_age_days: 365\n"
        "      last_rotated: null\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: api_key\n"
    )

    inputs = iter(["NEW_KEY"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))

    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj))))
    assert rc == 0
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["api_key"] == "NEW_KEY"


# --- S-961: multi-line values and --from-file ---

_LABEL = "PRIVATE KEY"  # a PEM label inline in the text trips the gitleaks hook
_PEM = f"-----BEGIN {_LABEL}-----\nab$c\n-----END {_LABEL}-----\n"

_APPLE = (
    "service: apple\n"
    "secrets:\n"
    "  key_id: OLD_KID\n"
    "  key: OLD\n"
    "  client_secret: OLD_CS\n"
    "  team_id: TEAM\n"
    "rotation:\n"
    "  runbook: r.md\n"
    "  groups:\n"
    "    apple:\n"
    "      max_age_days: 180\n"
    "      last_rotated: null\n"
    "      producer: interactive\n"
    "      secrets:\n"
    "        - key_id\n"
    "        - name: key\n"
    "          multiline: true\n"
    "        - client_secret\n"
    "    team:\n"
    "      max_age_days: 0\n"
    "      producer: static\n"
    "      secrets:\n"
    "        - team_id\n"
)


_APPLE_LOGIN = "login:\n  url: https://example.com/login\n" + _APPLE


def _apple(tmp_path: Path) -> tuple[Path, Path]:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "apple.yaml"
    manifest.write_text(_APPLE)
    return proj, manifest


def test_build_entries_sets_multiline_only_for_true() -> None:
    from km.producers.contract import group_entries

    group = {"secrets": ["a", {"name": "b", "multiline": True}, {"name": "c", "multiline": False}, {"name": "d"}]}
    entries = group_entries(group, group_name="g", manifest_path=Path("m.yaml"))
    assert [(e.name, e.multiline) for e in entries] == [("a", False), ("b", True), ("c", False), ("d", False)]


def _km(proj: Path, *argv: str) -> int:
    """`km -C <proj> rotate apple <argv>`, through the CLI's parser."""
    return cli.main(["-C", str(proj), "rotate", "apple", *argv])


def _answers(monkeypatch: pytest.MonkeyPatch, answers: list[str]) -> list[str]:
    """Patch `input` with :class:`Answers` of ``answers``. Returns the list that gets each prompt."""
    stub = Answers(answers)
    monkeypatch.setattr("builtins.input", stub)
    return stub.prompts


def _loaded(manifest: Path) -> dict:
    loaded = load_manifest(refs.Loader(manifest.parent), manifest)
    assert loaded is not None
    return loaded


def test_run_single_multiline_entry_writes_a_literal_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj, manifest = _apple(tmp_path)
    _answers(monkeypatch, ["KID", *_PEM.splitlines(), ".", "CS"])

    assert _km(proj) == 0
    text = manifest.read_text()
    assert "  key: |\n" in text
    data = yaml.safe_load(text)
    assert data["secrets"]["key"] == _PEM
    assert data["secrets"]["key_id"] == "KID"
    assert data["secrets"]["client_secret"] == "CS"


def test_run_single_two_from_files_a_prompt_and_the_login_menu(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """S-961, R1-8: two distinct --from-file options, the login menu, then the one prompt left."""
    proj, manifest = _apple(tmp_path)
    manifest.write_text(_APPLE_LOGIN)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM.rstrip("\n"))
    cs = tmp_path / "client_secret.txt"
    cs.write_text("  CS\n")
    menus = _record_menu(monkeypatch)
    prompts = _answers(monkeypatch, ["KID"])

    assert _km(proj, "--from-file", f"key={p8}", "--from-file", f"client_secret={cs}") == 0
    assert [login["url"] for login in menus] == ["https://example.com/login"]
    assert prompts == ["  Enter new key_id: "]
    secrets = _loaded(manifest)["secrets"]
    assert (secrets["key_id"], secrets["key"], secrets["client_secret"]) == ("KID", _PEM, "CS")


@pytest.mark.parametrize(
    "content",
    ["ab\x1bc\nd\n", "a\x85b\nc\n", "a\x00b\nc\n", "a\x7fb\nc\n", "a\rb\nc\n", "a\nb\n\n"],
    ids=["esc", "nel", "nul", "del", "lone-cr", "two-final-newlines"],
)
def test_run_single_from_file_keeps_the_manifest_loadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str
) -> None:
    """S-961, R1-1, R1-2: a file whose text a literal block cannot carry is written so that
    it loads back exactly, also over a key that an earlier rotation wrote as a block."""
    proj, manifest = _apple(tmp_path)
    p8 = tmp_path / "AuthKey.p8"
    for value in ("A\nB\n", content):
        p8.write_bytes(value.encode())
        _answers(monkeypatch, ["KID", "CS"])
        assert _km(proj, "--force", "apple", "--from-file", f"key={p8}") == 0
        assert _loaded(manifest)["secrets"]["key"] == value


def test_run_single_multiline_paste_with_an_inner_cr_keeps_the_manifest_loadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj, manifest = _apple(tmp_path)
    _answers(monkeypatch, ["KID", "a\rb", "c", ".", "CS"])

    assert _km(proj) == 0
    assert _loaded(manifest)["secrets"]["key"] == "a\rb\nc\n"


@pytest.mark.parametrize(
    ("answers", "empty_cs"),
    [(["KID"], False), (["KID", "", "  ", "."], False), (["KID", *_PEM.splitlines(), "."], True)],
    ids=["eof-in-paste", "blank-paste", "empty-file"],
)
def test_run_single_abort_after_an_answer_keeps_the_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answers: list[str], empty_cs: bool
) -> None:
    """S-961, R1-8: an abort after an earlier answer writes nothing: no secret, no last_rotated."""
    proj, manifest = _apple(tmp_path)
    empty = tmp_path / "empty"
    empty.write_text(" \n")
    _answers(monkeypatch, answers)

    assert _km(proj, *(["--from-file", f"client_secret={empty}"] if empty_cs else [])) == 1
    assert manifest.read_text() == _APPLE


def _refuse_prompts(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(*_a, **_kw):
        raise AssertionError("km prompted before checking --from-file")

    monkeypatch.setattr("builtins.input", _fail)
    monkeypatch.setattr(interactive_producer, "run_login_menu", _fail)


@pytest.mark.parametrize("dry_run", [False, True], ids=["run", "dry-run"])
@pytest.mark.parametrize(
    ("args", "named"),
    [
        (["key"], "'key'"),
        (["=x"], "'=x'"),
        (["key={p8}", "key={p8}"], "key"),
        (["key={missing}"], "missing.p8"),
        (["key={locked}"], "locked.p8"),
        (["key={hidden}"], "hidden"),
        (["key=~no_such_km_user_s961/AuthKey.p8"], "~no_such_km_user_s961/AuthKey.p8"),
        (["key={long}"], "x" * 300),
        (["key={p8}/"], "{p8}/:"),
        (["key={p8}/."], "{p8}/.:"),
        (["key={p8}//./"], "{p8}//./:"),
        (["key={p8}/.."], "{p8}/..:"),
        (["nope={p8}"], "nope"),
        (["team_id={p8}"], "team_id"),
        (["key_id={p8}", "nope={p8}"], "nope"),
    ],
    ids=[
        "no-equals",
        "no-name",
        "duplicate",
        "missing-file",
        "unreadable-file",
        "unreadable-parent",
        "unknown-user",
        "name-too-long",
        "trailing-slash",
        "trailing-dot",
        "slashes-and-dot",
        "dot-dot",
        "unknown-name",
        "non-interactive-group",
        "second-of-two",
    ],
)
def test_run_single_bad_from_file_exits_2_before_any_prompt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    args: list[str],
    named: str,
    dry_run: bool,
) -> None:
    """S-961, R1-4, R1-8, R2-6: with a login URL, so the menu would run if the check came
    late. The error names the path as given, also a final `/` or `/.` that Path drops."""
    proj, manifest = _apple(tmp_path)
    manifest.write_text(_APPLE_LOGIN)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _refuse_prompts(monkeypatch)
    locked = tmp_path / "locked.p8"
    locked.write_text(_PEM)
    locked.chmod(0)
    hidden = tmp_path / "hidden"
    hidden.mkdir()
    (hidden / "AuthKey.p8").write_text(_PEM)
    hidden.chmod(0)
    paths = {
        "p8": p8,
        "missing": tmp_path / "missing.p8",
        "locked": locked,
        "hidden": hidden / "AuthKey.p8",
        "long": tmp_path / ("x" * 300),
    }
    flags = [f for a in args for f in ("--from-file", a.format(**paths))]

    try:
        # R2-10: a process that keeps its access after the chmod, such as root, cannot
        # show the refusal.
        if any(f"{{{key}}}" in "".join(args) and os.access(paths[key], os.R_OK) for key in ("locked", "hidden")):
            pytest.skip("this process keeps read access after chmod 0, as root does")
        rc = _km(proj, *flags, *(["--dry-run"] if dry_run else []))
    finally:
        hidden.chmod(0o700)
    assert rc == 2
    err = capsys.readouterr().err
    assert "error: --from-file" in err
    assert named.format(**paths) in err
    assert manifest.read_text() == _APPLE_LOGIN


def test_run_single_dry_run_checks_from_file_but_does_not_read_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, manifest = _apple(tmp_path)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _refuse_prompts(monkeypatch)

    def _no_read(*_a, **_kw):
        raise AssertionError("a dry run read the file")

    monkeypatch.setattr(interactive_producer, "_read_file_value", _no_read)

    assert _km(proj, "--dry-run", "--from-file", f"key={p8}") == 0
    assert "[dry-run] would update secrets" in capsys.readouterr().out
    assert manifest.read_text() == _APPLE


def test_run_batch_with_from_file_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    proj, manifest = _apple(tmp_path)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _refuse_prompts(monkeypatch)

    assert cli.main(["-C", str(proj), "rotate", "--from-file", f"key={p8}"]) == 2
    assert "error: --from-file needs a manifest <slug>" in capsys.readouterr().err
    assert manifest.read_text() == _APPLE


@pytest.mark.parametrize(
    ("manifest_text", "flags", "warns"),
    [
        (_APPLE, [], False),
        (_APPLE, ["--force", "apple"], False),
        (_APPLE.replace("last_rotated: null", f"last_rotated: {dt.date.today().isoformat()}"), [], True),
        (_APPLE, ["--force", "team"], True),
    ],
    ids=["due", "forced", "not-due", "other-group-forced"],
)
def test_run_single_from_file_for_a_group_not_rotated_warns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    manifest_text: str,
    flags: list[str],
    warns: bool,
) -> None:
    proj, manifest = _apple(tmp_path)
    manifest.write_text(manifest_text)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _answers(monkeypatch, ["KID", "CS"])

    assert _km(proj, *flags, "--from-file", f"key={p8}") == 0
    assert ("warn: --from-file key: group apple not rotated" in capsys.readouterr().err) == warns


def test_run_single_warns_with_the_date_it_selected_groups_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """S-961, R1-7: a run that starts on Dec 20 and ends on Dec 21 warns about the group it
    skipped on Dec 20, though that group is due on Dec 21."""
    proj, manifest = _apple(tmp_path)
    text = _APPLE.replace("max_age_days: 180", "max_age_days: 1").replace(
        "last_rotated: null", 'last_rotated: "2026-12-20"'
    )
    manifest.write_text(text)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _refuse_prompts(monkeypatch)

    class _Clock(dt.date):
        calls = 0

        @classmethod
        def today(cls) -> dt.date:
            cls.calls += 1
            return dt.date(2026, 12, 20 if cls.calls == 1 else 21)

    monkeypatch.setattr(_rotate.dt, "date", _Clock)

    assert _km(proj, "--from-file", f"key={p8}") == 0
    assert "warn: --from-file key: group apple not rotated" in capsys.readouterr().err
    assert manifest.read_text() == text


@pytest.mark.parametrize("secrets", ["key", "{name: key}", "true", "123", "2001-12-15"])
def test_run_single_from_file_takes_names_only_from_a_secrets_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], secrets: str
) -> None:
    """S-961, R1-6: a `secrets:` that is not a list names no secret, not its characters or keys."""
    proj, manifest = _apple(tmp_path)
    text = _APPLE.replace(
        "      secrets:\n        - key_id\n        - name: key\n          multiline: true\n        - client_secret\n",
        f"      secrets: {secrets}\n",
    )
    manifest.write_text(text)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _refuse_prompts(monkeypatch)

    for name in ("k", "name", "key"):
        assert _km(proj, "--from-file", f"{name}={p8}") == 2
        assert f"error: --from-file {name}: not a secret" in capsys.readouterr().err
    assert manifest.read_text() == text


@pytest.mark.parametrize("producer", ["interactive", "static"])
@pytest.mark.parametrize("secrets", ["true", "123", "2001-12-15", "key"])
def test_run_single_a_malformed_skipped_group_does_not_stop_the_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, producer: str, secrets: str
) -> None:
    """S-961, R1-6: with no --from-file, a group outside the run is not read for names."""
    proj, manifest = _apple(tmp_path)
    manifest.write_text(
        _APPLE.replace(
            "      producer: static\n      secrets:\n        - team_id\n",
            f"      producer: {producer}\n      secrets: {secrets}\n",
        )
    )
    _answers(monkeypatch, ["KID", *_PEM.splitlines(), ".", "CS"])

    assert _km(proj, "--force", "apple") == 0
    loaded = _loaded(manifest)
    assert (loaded["secrets"]["key_id"], loaded["secrets"]["key"]) == ("KID", _PEM)
    assert loaded["rotation"]["groups"]["apple"]["last_rotated"] == dt.date.today().isoformat()


_APPLE_SECRETS = (
    "      secrets:\n        - key_id\n        - name: key\n          multiline: true\n        - client_secret\n"
)


@pytest.mark.parametrize("flags", [[], ["--force", "apple"]], ids=["due", "forced"])
@pytest.mark.parametrize(
    "secrets",
    ["true", "123", "2001-12-15", "key", "{name: key}", "null", "[]", "[123]"],
)
def test_run_single_a_malformed_selected_group_fails_and_keeps_its_date(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], secrets: str, flags: list[str]
) -> None:
    """S-961, R2-5: a selected group whose `secrets:` is not a list of secret entries
    fails before its producer runs, and the manifest, last_rotated included, stays."""
    proj, manifest = _apple(tmp_path)
    text = _APPLE.replace(_APPLE_SECRETS, f"      secrets: {secrets}\n")
    manifest.write_text(text)
    _refuse_prompts(monkeypatch)

    assert _km(proj, *flags) == 1
    captured = capsys.readouterr()
    assert "group 'apple': secrets" in captured.err or "group 'apple': bad secret entry" in captured.err
    assert "rotated: 0, failed: 1" in captured.out
    assert manifest.read_text() == text


def test_run_single_a_malformed_selected_group_beside_a_from_file_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """S-961, R2-5: the group of --from-file rotates; a due uuid group with a malformed
    `secrets:` fails and keeps its date."""
    proj, manifest = _apple(tmp_path)
    manifest.write_text(
        _APPLE.replace(
            "      max_age_days: 0\n      producer: static\n      secrets:\n        - team_id\n",
            "      max_age_days: 1\n      producer: uuid\n      secrets: true\n",
        )
    )
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _answers(monkeypatch, ["KID", "CS"])

    assert _km(proj, "--from-file", f"key={p8}") == 1
    assert "group 'team': secrets must be a list" in capsys.readouterr().err
    loaded = _loaded(manifest)
    assert (loaded["secrets"]["key"], loaded["secrets"]["team_id"]) == (_PEM, "TEAM")
    assert loaded["rotation"]["groups"]["apple"]["last_rotated"] == dt.date.today().isoformat()
    assert "last_rotated" not in loaded["rotation"]["groups"]["team"]


@pytest.mark.parametrize(
    ("change", "owners"),
    [
        (lambda t: t.replace("        - client_secret\n", "        - client_secret\n        - key\n"), "apple, apple"),
        (
            lambda t: t.replace(
                "producer: static\n      secrets:\n", "producer: interactive\n      secrets:\n        - key\n"
            ),
            "apple, team",
        ),
        (
            lambda t: t.replace(
                "producer: static\n      secrets:\n", "producer: uuid\n      secrets:\n        - key\n"
            ),
            "apple, team",
        ),
    ],
    ids=["twice-in-one-group", "second-interactive-group", "uuid-group"],
)
def test_run_single_from_file_name_declared_twice_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], change, owners: str
) -> None:
    """S-961, R2-4: a --from-file name must name one entry, so one whitespace rule and
    one producer apply. A name declared twice, in any group, stops km before any prompt."""
    proj, manifest = _apple(tmp_path)
    text = change(_APPLE.replace("max_age_days: 0", "max_age_days: 1"))
    manifest.write_text(text)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    _refuse_prompts(monkeypatch)

    assert _km(proj, "--from-file", f"key={p8}") == 2
    assert f"error: --from-file key: declared 2 times in the rotation groups of apple.yaml ({owners})" in (
        capsys.readouterr().err
    )
    assert manifest.read_text() == text


@pytest.mark.parametrize(
    "change",
    [
        lambda t: t.replace("last_rotated: null", f"last_rotated: '{dt.date.today().isoformat()}'"),
        lambda t: t.replace("producer: interactive", "producer: uuid"),
        lambda t: t.replace("        - name: key\n          multiline: true\n", ""),
    ],
    ids=["rotated-meanwhile", "producer-changed", "entry-removed"],
)
def test_run_single_checks_and_rotates_one_read_of_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], change
) -> None:
    """S-961, R2-3: another km run changes the manifest after the --from-file check. The
    rotation and the warning use the groups that the check saw: the file's value is
    written, and no warning says that its group was skipped."""
    proj, manifest = _apple(tmp_path)
    p8 = tmp_path / "AuthKey.p8"
    p8.write_text(_PEM)
    real_rotate = _rotate._rotate_one_manifest

    def _meanwhile(*args, **kwargs):
        manifest.write_text(change(manifest.read_text()))
        return real_rotate(*args, **kwargs)

    monkeypatch.setattr(_rotate, "_rotate_one_manifest", _meanwhile)
    _answers(monkeypatch, ["KID", "CS"])

    assert _km(proj, "--from-file", f"key={p8}") == 0
    assert "warn: --from-file" not in capsys.readouterr().err
    loaded = _loaded(manifest)
    assert (loaded["secrets"]["key_id"], loaded["secrets"]["key"], loaded["secrets"]["client_secret"]) == (
        "KID",
        _PEM,
        "CS",
    )


_LOGIN_ONLY = (
    "service: apple\n"
    "login:\n"
    "  url: https://appleid.apple.com/\n"
    "  id: me@example.com\n"
    "  password: {$ref: '#/secrets/password'}\n"
    "notes:\n"
    "  backup_codes: [1, 2]\n"
    "secrets:\n"
    "  password: OLD\n"
    "rotation:\n"
    "  runbook: r.md\n"
    "  groups:\n"
    "    password:\n"
    "      max_age_days: 365\n"
    "      last_rotated: null\n"
    "      producer: interactive\n"
    "      secrets:\n"
    "        - name: password\n"
)


def _record_menu(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    from km.login_menu import MenuExit
    from km.producers import interactive as interactive_producer

    seen: list[dict] = []

    def menu(login, label, **kwargs):
        seen.append(dict(login))
        return MenuExit.DONE

    monkeypatch.setattr(interactive_producer, "run_login_menu", menu)
    return seen


def test_run_single_login_only_manifest_writes_only_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A login-only manifest has no publishers and no target lists it
    # (F-56 D2); rotating it writes the manifest and nothing else.
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "apple-user.yaml"
    manifest.write_text(_LOGIN_ONLY)
    before = {p.relative_to(proj) for p in proj.rglob("*")}
    seen = _record_menu(monkeypatch)
    inputs = iter(["NEW_PW"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))

    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj))))
    assert rc == 0
    assert seen == [{"url": "https://appleid.apple.com/", "id": "me@example.com", "password": "OLD"}]
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["password"] == "NEW_PW"
    assert data["notes"] == {"backup_codes": [1, 2]}
    assert {p.relative_to(proj) for p in proj.rglob("*")} == before
    assert not (proj / "accounts").exists()


@pytest.mark.parametrize("with_passkey", [True, False], ids=["passkey", "no passkey"])
def test_rotate_gives_the_producer_a_sign_in_only_k_for_a_passkey_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, with_passkey: bool
) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    from km.commands import _key
    from km.login_menu import MenuExit
    from km.producers import interactive as interactive_producer
    from km.security_key import Passkey

    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "apple-user.yaml"
    data = yaml.safe_load(_LOGIN_ONLY)
    if with_passkey:
        key = ec.generate_private_key(ec.SECP256R1())
        data["login"]["passkey"] = Passkey("apple.com", b"c", b"u", key).to_login()
    manifest.write_text(yaml.safe_dump(data))
    given: list = []

    def menu(login, label, **kwargs):
        given.append(kwargs["security_key"])
        return MenuExit.DONE

    monkeypatch.setattr(interactive_producer, "run_login_menu", menu)
    monkeypatch.setattr("builtins.input", lambda prompt="": "NEW_PW")
    calls: list = []
    codes = [0, 1]  # a success, then a failure

    def exchange(*args, **kwargs):
        calls.append((args, kwargs))
        return codes.pop(0)

    monkeypatch.setattr(_key, "exchange", exchange)

    assert _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj)))) == 0
    [security_key] = given
    if not with_passkey:
        assert security_key is None
        return
    say = [].append
    assert security_key(say) is True
    assert security_key(say) is False
    for args, kwargs in calls:
        assert args[1:] == ((proj / "manifests").resolve(), "apple-user", None)
        assert kwargs == {"say": say, "register": False}


def test_run_single_login_ref_shows_the_referenced_login(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = _make_project(tmp_path)
    (proj / "manifests" / "apple-user.yaml").write_text(_LOGIN_ONLY)
    manifest = proj / "manifests" / "apple-api.yaml"
    manifest.write_text(
        "service: apple\n"
        "login: {$ref: 'apple-user.yaml#/login'}\n"
        "secrets:\n"
        "  api_key: OLD\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    key:\n"
        "      max_age_days: 365\n"
        "      last_rotated: null\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: api_key\n"
    )
    seen = _record_menu(monkeypatch)
    inputs = iter(["NEW_KEY"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))

    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj))))
    assert rc == 0
    assert seen == [{"url": "https://appleid.apple.com/", "id": "me@example.com", "password": "OLD"}]
    assert yaml.safe_load(manifest.read_text())["secrets"]["api_key"] == "NEW_KEY"


def test_rotate_fails_before_any_prompt_when_the_login_is_in_a_project_it_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """F-180 D2: a login read through `projects:` from a project km cannot
    read is one error, before the interactive producer prompts."""
    other = "https://example.test/other/"
    proj = _make_project(tmp_path)
    _config_path(proj).write_text(f"schema: 2\nprojects:\n  '{other}': $KM_TEST_OTHER\n")
    monkeypatch.delenv("KM_TEST_OTHER", raising=False)
    manifest = proj / "manifests" / "workers.yaml"
    body = (
        f"service: workers\nlogin: {{$ref: '{other}manifests/user.yaml#/login'}}\n"
        + "secrets:\n"
        + _LOGIN_ONLY.split("secrets:\n", 1)[1]
    )
    manifest.write_text(body)
    seen = _record_menu(monkeypatch)

    def no_stdin(prompt: str = "") -> str:
        raise AssertionError("the producer prompted")

    monkeypatch.setattr("builtins.input", no_stdin)
    rc = _rotate.run(_make_args(slug="workers", config=str(_config_path(proj)), force="password"))
    assert rc != 0
    assert seen == []
    err = capsys.readouterr().err
    assert "RefUnavailable: " in err and f"($ref: {other}manifests/user.yaml#/login)" in err
    assert f"`{other}` needs undefined env var(s): $KM_TEST_OTHER; set it" in err
    assert manifest.read_text() == body


@pytest.mark.parametrize(
    ("block", "message"),
    [
        ("account:\n  id: me\n", "`account:` was renamed to `login:`"),
        ("login:\n  from: nope\n", '`login.from` was replaced by `login: {$ref: "'),
    ],
)
def test_run_single_malformed_login_fails_without_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], block: str, message: str
) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "x.yaml"
    body = (
        "service: x\n" + block + "secrets:\n  k: v\nrotation:\n  runbook: r.md\n"
        "  groups:\n    g:\n      max_age_days: 90\n      producer: static\n"
        "      secrets:\n        - name: k\n"
    )
    manifest.write_text(body)
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj)), force="g"))
    assert rc == 1
    assert message in capsys.readouterr().err
    assert manifest.read_text() == body


@pytest.mark.parametrize("shape", PYYAML_FAILURES)
@pytest.mark.parametrize(("slug", "rc"), [("x", 2), (None, 1)], ids=["single", "batch"])
def test_a_manifest_that_does_not_parse_is_reported_without_its_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], shape: str, slug: str | None, rc: int
) -> None:
    """F-176: the error names the YAML error's type and line, never the text it quotes."""
    proj = _make_project(tmp_path)
    text, ending = text_and_ending(shape)
    (proj / "manifests" / "x.yaml").write_text(text)

    assert _rotate.run(_make_args(slug=slug, config=str(_config_path(proj)))) == rc

    err = capsys.readouterr().err
    assert SECRET not in err
    assert "x.yaml: YAML parse error: " in err
    assert ending in err


def test_run_single_ed25519_producer_writes_private_key(tmp_path: Path) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "jwt.yaml"
    manifest.write_text(
        "service: jwt\n"
        "secrets:\n"
        "  account_private_key: null\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    account-private-key:\n"
        "      max_age_days: 90\n"
        "      last_rotated: null\n"
        "      producer: ed25519\n"
        "      secrets:\n"
        "        - name: account_private_key\n"
        "          format: ed25519\n"
    )
    rc = _rotate.run(
        _make_args(
            slug=manifest.stem,
            config=str(_config_path(proj)),
            force="account-private-key",
        )
    )
    assert rc == 0
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["account_private_key"].startswith("-----BEGIN PRIVATE KEY-----")


def test_run_single_dry_run_does_not_write(tmp_path: Path) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "static.yaml"
    manifest.write_text(
        "service: thing\n"
        "secrets:\n"
        "  api_key: ORIGINAL\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 90\n"
        "      last_rotated: null\n"
        "      producer: uuid\n"
        "      secrets:\n"
        "        - name: api_key\n"
        "          format: uuid\n"
    )
    rc = _rotate.run(
        _make_args(
            slug=manifest.stem,
            config=str(_config_path(proj)),
            force="g",
            dry_run=True,
        )
    )
    assert rc == 0
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["api_key"] == "ORIGINAL"


def test_run_single_force_unknown_group_fails_loudly(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "x.yaml"
    manifest.write_text(
        "service: x\n"
        "secrets:\n"
        "  k: v\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    real-group:\n"
        "      max_age_days: 90\n"
        "      last_rotated: null\n"
        "      producer: static\n"
        "      secrets:\n"
        "        - name: k\n"
    )
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj)), force="typo"))
    assert rc == 1
    err = capsys.readouterr().err
    assert "--force value 'typo' matches no rotation group" in err


def test_run_single_unknown_producer_fails(tmp_path: Path) -> None:
    proj = _make_project(tmp_path)
    manifest = proj / "manifests" / "x.yaml"
    manifest.write_text(
        "service: x\n"
        "secrets:\n"
        "  k: v\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 90\n"
        "      last_rotated: null\n"
        "      producer: nope\n"
        "      secrets:\n"
        "        - name: k\n"
    )
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj)), force="g"))
    assert rc == 1


# --- _run_batch ---


def test_run_batch_skips_interactive_groups(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proj = _make_project(tmp_path)
    # Login-only manifest without rotation: silently skipped.
    (proj / "manifests" / "login-only.yaml").write_text("service: aws\nlogin:\n  url: u\n  id: root\n")
    # Interactive: silently skipped in batch.
    (proj / "manifests" / "interactive.yaml").write_text(
        "service: acme\n"
        "secrets:\n"
        "  api_key: OLD\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 365\n"
        "      last_rotated: null\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: api_key\n"
    )
    # uuid: minted.
    (proj / "manifests" / "auto.yaml").write_text(
        "service: thing\n"
        "secrets:\n"
        "  k: null\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      last_rotated: null\n"
        "      producer: uuid\n"
        "      secrets:\n"
        "        - name: k\n"
        "          format: uuid\n"
    )

    def _no_input(prompt=""):
        raise AssertionError("interactive should not run in batch mode")

    monkeypatch.setattr("builtins.input", _no_input)
    monkeypatch.chdir(proj)
    # Batch rotation reads every manifest under manifests/, nested ones
    # too (F-177 D14): a due group anywhere else in the project (a stray
    # yaml at the root) is left alone.
    stray = (
        "service: stray\nsecrets:\n  k: null\nrotation:\n  runbook: r.md\n  groups:\n"
        "    g:\n      max_age_days: 30\n      producer: uuid\n      secrets:\n"
        "        - name: k\n          format: uuid\n"
    )
    (proj / "manifests" / "accounts").mkdir()
    (proj / "manifests" / "accounts" / "nested.yaml").write_text(stray)
    (proj / "stray.yaml").write_text(stray)

    rc = _rotate.run(_make_args(config=str(_config_path(proj))))
    assert rc == 0
    auto = yaml.safe_load((proj / "manifests" / "auto.yaml").read_text())
    assert auto["secrets"]["k"]  # minted
    interactive = yaml.safe_load((proj / "manifests" / "interactive.yaml").read_text())
    assert interactive["secrets"]["api_key"] == "OLD"  # untouched
    nested = yaml.safe_load((proj / "manifests" / "accounts" / "nested.yaml").read_text())
    assert nested["secrets"]["k"]  # minted
    assert (proj / "stray.yaml").read_text() == stray


def test_run_batch_force_bypasses_producer_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # An operator-named group should run in batch mode regardless of
    # producer — `--force` overrides the interactive/static skip.
    proj = _make_project(tmp_path)
    (proj / "manifests" / "interactive.yaml").write_text(
        "service: acme\n"
        "secrets:\n"
        "  api_key: OLD\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    forced-group:\n"
        "      max_age_days: 365\n"
        "      last_rotated: null\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: api_key\n"
    )

    inputs = iter(["NEW_KEY"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(inputs))
    monkeypatch.chdir(proj)

    rc = _rotate.run(_make_args(config=str(_config_path(proj)), force="forced-group"))
    assert rc == 0
    out = yaml.safe_load((proj / "manifests" / "interactive.yaml").read_text())
    assert out["secrets"]["api_key"] == "NEW_KEY"


def test_rotate_calls_no_publisher(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-54 Decision Q2: rotation changes the manifest only. Even a producer
    that removes names (formerly propagated to every publisher) leaves the
    stores alone; `km publish` is the only command that writes to one."""
    from km import loader

    def _explode(*_a, **_kw):
        raise AssertionError("km rotate must not load a publisher")

    monkeypatch.setattr(loader, "load_publisher", _explode)
    monkeypatch.setattr(loader, "publisher_class", _explode)

    proj = _make_project(tmp_path)
    (proj / "producers").mkdir()
    (proj / "producers" / "pruning.py").write_text(
        "from km.producers.contract import Producer, ProduceResult, Secret\n"
        "class Pruning(Producer):\n"
        "    def produce(self, entries, ctx):\n"
        "        return ProduceResult(secrets=(Secret('key_new', 'NEW'),), remove=('key_old',))\n"
    )
    manifest = proj / "manifests" / "keys.yaml"
    manifest.write_text(
        "service: keys\n"
        "secrets:\n"
        "  key_old: OLD\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    keys:\n"
        "      max_age_days: 30\n"
        "      producer: pruning\n"
        "      secrets:\n"
        "        - name: key_new\n"
    )
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj)), force="keys"))
    assert rc == 0
    assert yaml.safe_load(manifest.read_text())["secrets"] == {"key_new": "NEW"}
    assert "km publish <target>" in capsys.readouterr().out


@pytest.mark.parametrize(
    "login",
    [
        "{url: u, id: {$ref: '#/secrets/key_old'}, password: {$ref: '#/secrets/password_old'}}",
        # A same-file alias, and a second file's login that reads back.
        "{$ref: '#/alias'}",
        "{$ref: 'helper.yaml#/login'}",
    ],
)
def test_remove_rejects_indirect_login_secret_reference(tmp_path: Path, capsys, login: str) -> None:
    """S-1692, F-177: a rotation that would remove a secret that the
    effective login reads through a `$ref`, at any hop, fails, and the
    manifest keeps its secrets."""
    proj = _make_project(tmp_path)
    (proj / "manifests" / "helper.yaml").write_text(
        "login: {url: u, password: {$ref: 'keys.yaml#/secrets/password_old'}}\n"
    )
    (proj / "producers").mkdir()
    (proj / "producers" / "login_pruning.py").write_text(
        "from km.producers.contract import Producer, ProduceResult, Secret\n"
        "class LoginPruning(Producer):\n"
        "    def produce(self, entries, ctx):\n"
        "        return ProduceResult(\n"
        "            secrets=(Secret('key_new', 'NEW'),), remove=('key_old', 'password_old')\n"
        "        )\n"
    )
    manifest = proj / "manifests" / "keys.yaml"
    text = (
        "service: keys\n"
        f"login: {login}\n"
        "alias: {url: u, password: {$ref: '#/secrets/password_old'}}\n"
        "secrets:\n"
        "  key_old: ID\n"
        "  password_old: PW\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    keys:\n"
        "      max_age_days: 30\n"
        "      producer: login_pruning\n"
        "      secrets:\n"
        "        - name: key_new\n"
    )
    manifest.write_text(text)
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj)), force="keys"))
    assert rc != 0
    assert manifest.read_text() == text
    assert "cannot remove the secret named by" in capsys.readouterr().err


def test_rotate_stops_before_produce_when_the_producer_entry_cannot_be_read(tmp_path: Path, capsys) -> None:
    """F-178 D10: `load_producer` reads the producer's entry; a `$ref` in
    it into a project km cannot read exits with F-180's D2 error, and the
    producer never runs."""
    proj = _make_project(tmp_path)
    (proj / "producers").mkdir()
    (proj / "producers" / "minting.py").write_text(
        "from pathlib import Path\n"
        "from km.producers.contract import Producer, Secret\n"
        "class Minting(Producer):\n"
        "    def produce(self, entries, ctx):\n"
        f"        Path({str(proj / 'produced')!r}).touch()\n"
        "        return [Secret('token', 'NEW')]\n"
    )
    manifest = proj / "manifests" / "keys.yaml"
    text = (
        "service: keys\n"
        "secrets:\n"
        "  token: OLD\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    keys:\n"
        "      max_age_days: 30\n"
        "      producer: minting\n"
        "      secrets:\n"
        "        - name: token\n"
    )
    manifest.write_text(text)
    _config_path(proj).write_text(
        "schema: 2\nprojects:\n  'https://example.test/other/': ./absent\n"
        "environments: [dev]\ntargets:\n  t:\n    manifests: [keys]\n    destinations:\n"
        "      - producer: minting\n"
        "        api_token: {$ref: 'https://example.test/other/admin.yaml#/secrets/api_token'}\n"
    )
    rc = _rotate.run(_make_args(slug="keys", config=str(_config_path(proj)), force="keys"))
    err = capsys.readouterr().err
    assert rc != 0
    assert not (proj / "produced").exists()
    assert manifest.read_text() == text
    assert (
        "group 'keys': RefUnavailable: target 't' producer 'minting': cannot read "
        "`config.yaml#/targets/t/destinations/0/api_token`"
    ) in err
    assert "put a checkout of that project at" in err


_GROUP = "max_age_days: 30, producer: {producer}, secrets: [{declared}]"


@pytest.mark.parametrize("declared", ["token", "'tok*'"], ids=["name", "glob"])
@pytest.mark.parametrize("producer", ["minting", "cloudflare"])
@pytest.mark.parametrize("slug", ["keys", None], ids=["single", "batch"])
@pytest.mark.parametrize(
    "manifest",
    [
        f"secrets:\n  token: {{$ref: '../holder.yaml#/secrets/token'}}\nrotation:\n  groups:\n    keys: {{{_GROUP}}}\n",
        f"secrets: {{$ref: '../holder.yaml#/secrets'}}\nrotation:\n  groups:\n    keys: {{{_GROUP}}}\n",
        f"secrets: {{$ref: '../holder.yaml#/none'}}\nrotation:\n  groups:\n    keys: {{{_GROUP}}}\n",
        f"secrets:\n  token: OLD\nshared: {{{_GROUP}}}\nrotation:\n  groups:\n    keys: {{$ref: '#/shared'}}\n",
        f"secrets:\n  token: OLD\nshared:\n  keys: {{{_GROUP}}}\nrotation:\n  groups: {{$ref: '#/shared'}}\n",
        f"secrets:\n  token: OLD\nshared:\n  groups:\n    keys: {{{_GROUP}}}\nrotation: {{$ref: '#/shared'}}\n",
        "secrets:\n  token: OLD\n"
        f"rotation:\n  groups:\n    keys: {{{_GROUP}, last_rotated: {{$ref: '../holder.yaml#/date'}}}}\n",
        # PyYAML loads these; the write's ruamel load refuses them.
        f"secrets:\n  token: OLD\nrotation:\n  groups:\n    keys: {{{_GROUP}}}\nnotes: {{a: 1}}\nnotes: {{a: 2}}\n",
        f"secrets:\n  token: X\n  token: OLD\nrotation:\n  groups:\n    keys: {{{_GROUP}}}\n",
        f"secrets:\n  token: OLD\nrotation:\n  groups:\n    keys: {{{_GROUP}}}\n"
        "x: &x {a: 1}\ny: &y {b: 1}\nnotes:\n  <<: *x\n  <<: *y\n",
    ],
    ids=[
        "secret",
        "secrets",
        "empty-secrets",
        "group",
        "groups",
        "rotation",
        "last-rotated",
        "duplicate-key",
        "duplicate-secret",
        "duplicate-merge",
    ],
)
def test_rotate_refuses_before_any_call_when_the_manifest_cannot_be_written(
    tmp_path: Path, capsys, httpx_mock: HTTPXMock, request, manifest, slug, producer, declared
) -> None:
    """F-178: when a `$ref` sits at or above a node that the write sets
    (a secret of the group, a secret that its glob matches, or its
    `last_rotated`), or the write cannot load the manifest (a duplicate
    key), `km rotate` reports it and runs no producer: no Cloudflare call,
    and the manifest stays as it was."""
    proj = _make_project(tmp_path)
    (proj / "producers").mkdir()
    (proj / "producers" / "minting.py").write_text(
        "from pathlib import Path\n"
        "from km.producers.contract import Producer, Secret\n"
        "class Minting(Producer):\n"
        "    def produce(self, entries, ctx):\n"
        f"        Path({str(proj / 'produced')!r}).touch()\n"
        "        return [Secret('token', 'NEW')]\n"
    )
    (proj / "holder.yaml").write_text("secrets:\n  token: OLD\nnone: {}\ndate: '2020-01-01'\n")
    (proj / "manifests" / "admin.yaml").write_text("service: cf\nsecrets:\n  api_token: ADMIN\n")
    path = proj / "manifests" / "keys.yaml"
    text = "service: keys\n" + manifest.replace("{producer}", producer).replace("{declared}", declared)
    path.write_text(text)
    _config_path(proj).write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  t:\n    manifests: [keys]\n"
        "    destinations:\n      - producer: cloudflare\n        account_id: acc\n"
        "        api_token: {$ref: 'manifests/admin.yaml#/secrets/api_token'}\n"
    )
    rc = _rotate.run(_make_args(slug=slug, config=str(_config_path(proj)), force="keys"))
    err = capsys.readouterr().err
    assert rc != 0
    assert httpx_mock.get_requests() == []
    assert not (proj / "produced").exists()
    assert path.read_text() == text
    if "-duplicate-" in f"-{request.node.callspec.id}":
        assert "group 'keys': cannot write the new values: DuplicateKeyError: line" in err
    else:
        assert "group 'keys': cannot write the new values: RefError: cannot write" in err
        assert "km never writes through one" in err


def test_rotate_with_the_cloudflare_producer_writes_the_new_token_with_no_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, httpx_mock: HTTPXMock
) -> None:
    """F-207 D3: `km rotate` of a `producer: cloudflare` group creates the
    token its declaration declares through Cloudflare's API (stubbed), with
    the admin token that its producer entry names, and writes the new
    value."""
    monkeypatch.setattr("builtins.input", lambda *_a: pytest.fail("km prompted"))
    proj = _make_project(tmp_path)
    (proj / "manifests" / "cloudflare-admin.yaml").write_text(
        "service: cloudflare\nsecrets:\n  api_token: ADMIN-TOKEN\n"
    )
    manifest = proj / "manifests" / "cloudflare-workers.yaml"
    manifest.write_text(
        "service: cloudflare\n"
        "secrets:\n"
        "  api_token: OLD-TOKEN\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    token:\n"
        "      max_age_days: 90\n"
        "      producer: cloudflare\n"
        "      token:\n"
        "        name: workers\n"
        "        policies: [{kind: account, permissions: [Workers Scripts Write]}]\n"
        "      secrets:\n"
        "        - name: api_token\n"
    )
    _config_path(proj).write_text(
        "schema: 2\nenvironments: [prod]\ntargets:\n  t:\n    manifests: [cloudflare-workers]\n"
        "    destinations:\n"
        "      - producer: cloudflare\n"
        "        account_id: acc\n"
        "        api_token: {$ref: 'manifests/cloudflare-admin.yaml#/secrets/api_token'}\n"
    )
    base = "https://api.cloudflare.com/client/v4/accounts/acc/tokens"
    ok = {"success": True, "errors": []}
    httpx_mock.add_response(
        method="GET",
        url=f"{base}/permission_groups",
        match_headers={"Authorization": "Bearer ADMIN-TOKEN"},
        json={
            **ok,
            "result": [
                {
                    "id": "pg-ws",
                    "name": "Workers Scripts Write",
                    "scopes": ["com.cloudflare.api.account"],
                }
            ],
        },
    )
    httpx_mock.add_response(
        method="GET",
        url=f"{base}/verify",
        match_headers={"Authorization": "Bearer OLD-TOKEN"},
        json={**ok, "result": {"id": "old-id", "status": "active"}},
    )
    httpx_mock.add_response(
        method="POST",
        url=base,
        match_headers={"Authorization": "Bearer ADMIN-TOKEN"},
        match_json={
            "name": "workers",
            "policies": [
                {
                    "effect": "allow",
                    "permission_groups": [{"id": "pg-ws"}],
                    "resources": {"com.cloudflare.api.account.acc": "*"},
                }
            ],
        },
        json={**ok, "result": {"id": "new-id", "value": "NEW-TOKEN"}},
    )
    rc = _rotate.run(_make_args(slug=manifest.stem, config=str(_config_path(proj))))
    assert rc == 0
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["api_token"] == "NEW-TOKEN"
    assert data["rotation"]["groups"]["token"]["last_rotated"] == dt.date.today().isoformat()


def test_rotate_reads_a_ref_in_secrets_and_notes_as_plain_data(tmp_path: Path) -> None:
    """F-177 D3: the producer gets a `$ref` in `secrets:` or `notes:` as
    the plain data it names; the rotated secret is written as a value."""
    proj = _make_project(tmp_path)
    (proj / "producers").mkdir()
    (proj / "producers" / "copying.py").write_text(
        "from km.producers.contract import Producer, Secret\n"
        "class Copying(Producer):\n"
        "    def produce(self, entries, ctx):\n"
        "        path = ctx.manifest['notes']['copy']\n"
        "        return [Secret('copy', ctx.current_secrets['shared'] + '|' + path)]\n"
    )
    (proj / "shared.yaml").write_text("s: FROM-SHARED\nnotes:\n  copy: /keys/copy\n")
    manifest = proj / "manifests" / "keys.yaml"
    manifest.write_text(
        "service: keys\n"
        "secrets:\n"
        "  shared: {$ref: '../shared.yaml#/s'}\n"
        "  copy: OLD\n"
        "notes: {$ref: '../shared.yaml#/notes'}\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    keys:\n"
        "      max_age_days: 30\n"
        "      producer: copying\n"
        "      secrets:\n"
        "        - name: copy\n"
    )
    rc = _rotate.run(_make_args(slug="keys", config=str(_config_path(proj)), force="keys"))
    assert rc == 0
    written = yaml.safe_load(manifest.read_text())
    assert written["secrets"] == {
        "shared": {"$ref": "../shared.yaml#/s"},
        "copy": "FROM-SHARED|/keys/copy",
    }
    assert written["notes"] == {"$ref": "../shared.yaml#/notes"}
