"""`km init` and `km new` (F-180 D4): a project and manifests from km's templates."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from km import refs
from km.cli import main
from km.commands import _scaffold
from km.commands._validate import _validate_file
from km.config import DEFAULT_DIRECTORIES
from km.config import load as load_config
from km.project import load_project


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty directory after `km init`, as the cwd."""
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0
    return tmp_path


def _manifest(project: Path, slug: str) -> dict:
    return yaml.safe_load((project / "manifests" / f"{slug}.yaml").read_text())


def _validate(project: Path, slug: str) -> list[str]:
    cfg = load_config(project / "config.yaml")
    errors, data = _validate_file(
        project / "manifests" / f"{slug}.yaml", load_project(project), cfg
    )
    assert data is not None
    return errors


def test_render_substitutes_and_writes_a_literal_ref() -> None:
    text = _scaffold.render(2, "login", group='"x"', runbook='"runbooks/x.md"')
    assert '    "x":\n' in text
    assert "password: { $ref: '#/secrets/password' }" in text
    assert "$$" not in text


def test_write_new_refuses_an_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b.yaml"
    _scaffold.write_new(path, "one\n")
    with pytest.raises(FileExistsError):
        _scaffold.write_new(path, "two\n")
    assert path.read_text() == "one\n"


def test_init_writes_config_and_every_directory(project: Path) -> None:
    config = yaml.safe_load((project / "config.yaml").read_text())
    assert config["schema"] == max(refs.SUPPORTED_SCHEMAS)
    assert config["directories"] == DEFAULT_DIRECTORIES
    assert config["environments"] == []
    assert config["targets"] == {}
    for name in DEFAULT_DIRECTORIES.values():
        assert (project / name).is_dir()
    cfg = load_config(project / "config.yaml")
    assert cfg.targets == {} and cfg.unresolved == {}


def test_init_in_a_named_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["init", "creds"]) == 0
    assert (tmp_path / "creds" / "config.yaml").is_file()
    assert (tmp_path / "creds" / "manifests").is_dir()


def test_init_refuses_a_directory_with_a_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "config.yaml").write_text("schema: 2\n")
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 1
    assert "config.yaml exists" in capsys.readouterr().err
    assert (tmp_path / "config.yaml").read_text() == "schema: 2\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.yaml"]


def test_new_login(project: Path) -> None:
    assert main(["new", "login", "x"]) == 0
    m = _manifest(project, "x")
    assert m["login"] == {"password": {"$ref": "#/secrets/password"}}
    assert m["secrets"] == {"password": ""}
    assert list(m["rotation"]["groups"]) == ["x"]
    assert m["rotation"]["groups"]["x"]["producer"] == "interactive"


def test_new_vendor(project: Path) -> None:
    assert main(["new", "vendor", "y"]) == 0
    m = _manifest(project, "y")
    assert "login" not in m and "publishers" not in m
    text = (project / "manifests" / "y.yaml").read_text()
    assert '# login: { $ref: "<login manifest>.yaml#/login" }' in text
    assert m["secrets"]
    assert list(m["rotation"]["groups"]) == ["y"]


def test_new_accepts_a_nested_slug(project: Path) -> None:
    assert main(["new", "login", "a/b"]) == 0
    m = _manifest(project, "a/b")
    assert list(m["rotation"]["groups"]) == ["a/b"]
    assert m["rotation"]["runbook"] == "runbooks/a/b.md"


def test_new_quotes_a_slug_that_yaml_would_read_otherwise(project: Path) -> None:
    assert main(["new", "vendor", "x: #y"]) == 0
    assert list(_manifest(project, "x: #y")["rotation"]["groups"]) == ["x: #y"]


@pytest.mark.parametrize("slug", ["../x", "a//b", ".hidden", "a\\b"])
def test_new_refuses_a_text_that_is_not_a_slug(
    project: Path, slug: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["new", "login", slug]) == 1
    assert "is not a slug" in capsys.readouterr().err
    assert list((project / "manifests").iterdir()) == []


def test_new_refuses_an_existing_file(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = project / "manifests" / "x.yaml"
    path.write_text("kept\n")
    assert main(["new", "vendor", "x"]) == 1
    assert "never overwrites" in capsys.readouterr().err
    assert path.read_text() == "kept\n"


def test_new_uses_the_template_set_of_the_project_schema(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[int] = []
    render = _scaffold.render
    monkeypatch.setattr(
        _scaffold, "render", lambda schema, *a, **k: seen.append(schema) or render(schema, *a, **k)
    )
    assert main(["new", "login", "x"]) == 0
    assert seen == [yaml.safe_load((project / "config.yaml").read_text())["schema"]]


def test_every_template_manifest_passes_validate(project: Path) -> None:
    assert main(["new", "login", "x"]) == 0
    assert main(["new", "vendor", "y"]) == 0
    assert _validate(project, "x") == []
    assert _validate(project, "y") == []
