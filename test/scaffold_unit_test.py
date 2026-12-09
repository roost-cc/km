"""`km init` and `km new` (F-180 D4): a project and manifests from km's templates."""

from __future__ import annotations

import os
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
    _scaffold.write_new(path, "one\n", tmp_path)
    with pytest.raises(FileExistsError):
        _scaffold.write_new(path, "two\n", tmp_path)
    assert path.read_text() == "one\n"
    assert list(path.parent.iterdir()) == [path]


class _ShortWrite:
    """A file whose write writes five characters, then fails."""

    def __init__(self, f) -> None:
        self.f = f

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.f.close()

    def close(self) -> None:
        self.f.close()

    def write(self, text: str) -> None:
        self.f.write(text[:5])
        self.f.flush()
        raise OSError(28, "No space left on device")


def _fail_write(monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    """Make the next write of :func:`_scaffold.write_new` fail at ``where``:
    the text (``write``) or the name (``link``)."""
    if where == "write":
        fdopen = os.fdopen
        monkeypatch.setattr(os, "fdopen", lambda *a, **k: _ShortWrite(fdopen(*a, **k)))
    else:

        def link(*_a, **_k) -> None:
            raise OSError(5, "Input/output error")

        monkeypatch.setattr(os, "link", link)


@pytest.mark.parametrize("where", ["write", "link"])
def test_write_new_failure_leaves_no_final_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    path = tmp_path / "a" / "b.yaml"
    _fail_write(monkeypatch, where)
    with pytest.raises(OSError):
        _scaffold.write_new(path, "complete yaml\n", tmp_path)
    assert list(path.parent.iterdir()) == []
    monkeypatch.undo()
    _scaffold.write_new(path, "complete yaml\n", tmp_path)
    assert path.read_text() == "complete yaml\n"
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.parametrize("after", ["unlink", "stdout", "both"])
def test_write_new_post_publish_failure_has_success_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    after: str,
) -> None:
    """After the link, the file is written: a staging file km cannot
    remove is a warning, and a closed stdout is ignored. A retry is
    refused as for any existing file."""
    path = tmp_path / "x.yaml"
    unlink = os.unlink
    if after in ("unlink", "both"):

        def failing(name, *a, **k) -> None:
            if str(name).endswith(".tmp"):
                raise PermissionError(13, "Permission denied", str(name))
            unlink(name, *a, **k)

        monkeypatch.setattr(os, "unlink", failing)
    if after in ("stdout", "both"):

        def closed(_text: str) -> int:
            raise BrokenPipeError(32, "Broken pipe")

        monkeypatch.setattr(_scaffold.sys.stdout, "write", closed)
    _scaffold.write_new(path, "complete\n")
    monkeypatch.undo()
    assert path.read_text() == "complete\n"
    err = capsys.readouterr().err
    assert ("cannot remove the staging file" in err) == (after != "stdout")
    with pytest.raises(FileExistsError):
        _scaffold.write_new(path, "retry\n")
    assert path.read_text() == "complete\n"


@pytest.mark.parametrize("existing", ["file", "dangling", "loop", "directory"])
def test_init_existing_dangling_config_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], existing: str
) -> None:
    """Any entry named `config.yaml` (also a dangling or looping symlink)
    makes `km init` refuse before it creates a directory."""
    config = tmp_path / "config.yaml"
    if existing == "file":
        config.write_text("schema: 2\n")
    elif existing == "dangling":
        config.symlink_to(tmp_path / "absent.yaml")
    elif existing == "loop":
        config.symlink_to(config)
    else:
        config.mkdir()
    assert main(["init", str(tmp_path)]) == 1
    assert "config.yaml exists" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["config.yaml"]


def test_init_config_arrives_before_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A `config.yaml` made after the first test and before the link is
    kept, and `km init` removes the directories it created."""
    link = os.link

    def config_arrives(src, dst, *a, **k) -> None:
        (tmp_path / "config.yaml").write_text("schema: 2\n")
        link(src, dst, *a, **k)

    monkeypatch.setattr(os, "link", config_arrives)
    assert main(["init", str(tmp_path)]) == 1
    assert "config.yaml exists" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["config.yaml"]
    assert (tmp_path / "config.yaml").read_text() == "schema: 2\n"


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("fail", [*DEFAULT_DIRECTORIES.values(), "config.yaml"])
def test_init_directory_failure_can_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: str, nested: bool
) -> None:
    """A failed `km init` reports one error and leaves the directory as it
    was: no `config.yaml` and no directory it created, also the missing
    parents of a nested `DIR`. So it can run again."""
    root = tmp_path / "a" / "b" if nested else tmp_path
    if fail == "config.yaml":
        _fail_write(monkeypatch, "link")
    else:
        mkdir = Path.mkdir

        def failing(self: Path, *a, **k) -> None:
            if self == root / fail:
                raise PermissionError(13, "Permission denied", str(self))
            mkdir(self, *a, **k)

        monkeypatch.setattr(Path, "mkdir", failing)
    assert main(["init", str(root)]) == 1
    assert list(tmp_path.iterdir()) == []
    monkeypatch.undo()
    assert main(["init", str(root)]) == 0
    assert (root / "config.yaml").is_file()
    for name in DEFAULT_DIRECTORIES.values():
        assert (root / name).is_dir()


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
    assert cfg.key_timeout_seconds == 120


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


@pytest.mark.parametrize(
    ("manifests", "slug"),
    [
        ("../escape", "x"),
        ("{outside}", "x"),
        ("{outside}", "a/b"),
        ("manifests/../../escape", "x"),
    ],
)
def test_new_refuses_manifest_paths_outside_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    manifests: str,
    slug: str,
) -> None:
    project = tmp_path / "project"
    outside = tmp_path / "escape"
    project.mkdir()
    manifests = manifests.format(outside=outside)
    (project / "config.yaml").write_text(f"schema: 2\ndirectories: {{manifests: '{manifests}'}}\n")
    monkeypatch.chdir(project)
    assert main(["new", "login", slug]) == 1
    assert "is outside the project directory" in capsys.readouterr().err
    assert not outside.exists() or list(outside.rglob("*.yaml")) == []


@pytest.mark.parametrize(("link", "slug"), [("manifests", "x"), ("manifests/link", "link/x")])
def test_new_rejects_symlinked_manifest_parent(
    project: Path, capsys: pytest.CaptureFixture[str], link: str, slug: str
) -> None:
    outside = project.parent / f"{project.name}-outside"
    outside.mkdir()
    if link == "manifests":
        (project / "manifests").rmdir()
    (project / link).symlink_to(outside, target_is_directory=True)
    assert main(["new", "login", slug]) == 1
    assert "is outside the project directory" in capsys.readouterr().err
    assert list(outside.iterdir()) == []


def test_new_reports_symlink_loop_without_traceback(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (project / "manifests" / "loop").symlink_to(project / "manifests" / "loop")
    assert main(["new", "login", "loop/x"]) == 1
    assert "Too many levels of symbolic links" in capsys.readouterr().err


def test_new_reports_a_config_symlink_loop_as_a_config_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    loop = tmp_path / "config.yaml"
    loop.symlink_to(loop)
    with pytest.raises(SystemExit) as ei:
        main(["--config", str(loop), "new", "login", "x"])
    assert ei.value.code == 2
    assert (
        f"Failed to read config from {loop}: OSError: [Errno 40] Too many levels of symbolic links"
        in capsys.readouterr().err
    )


def test_init_reports_root_symlink_loop(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    assert main(["init", str(tmp_path / "loop")]) == 1
    err = capsys.readouterr().err
    assert "cannot resolve" in err and "Too many levels of symbolic links" in err


@pytest.mark.parametrize(
    ("swapped", "slug"),
    [("manifests", "x"), ("manifests/a", "a/x"), ("manifests/a", "a/b/x")],
)
def test_new_rejects_parent_swap_after_containment_check(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    swapped: str,
    slug: str,
) -> None:
    """A manifest directory, or a directory of a nested slug, that becomes
    a symlink to outside the project after the containment check stops
    the write with one error line; nothing is written outside."""
    outside = project.parent / f"{project.name}-outside"
    outside.mkdir()
    (project / swapped).mkdir(exist_ok=True)
    render = _scaffold.render

    def swap(*a, **k) -> str:
        (project / swapped).rmdir()
        (project / swapped).symlink_to(outside, target_is_directory=True)
        return render(*a, **k)

    monkeypatch.setattr(_scaffold, "render", swap)
    assert main(["new", "login", slug]) == 1
    assert "cannot write" in capsys.readouterr().err
    assert list(outside.rglob("*")) == []


def test_new_follows_a_symlink_that_stays_in_the_project(project: Path) -> None:
    (project / "shared").mkdir()
    (project / "manifests" / "link").symlink_to(project / "shared", target_is_directory=True)
    assert main(["new", "login", "link/x"]) == 0
    assert (project / "shared" / "x.yaml").is_file()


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
    """A new login keeps `url` and `command` commented out, so it fails
    `km validate` until the operator gives one of them (S-1835)."""
    assert main(["new", "login", "x"]) == 0
    assert main(["new", "vendor", "y"]) == 0
    errors = _validate(project, "x")
    assert len(errors) == 1, errors
    assert "`login:` needs exactly one of `url` and `command`" in errors[0]
    assert _validate(project, "y") == []
