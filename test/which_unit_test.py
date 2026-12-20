"""`km which`: print the directory of the project that km uses (F-230 D9)."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from km import location, refs
from km.cli import main
from km.location import find_project


def _project(root: Path, name: str, *, config: str | None = "schema: 2\n") -> Path:
    d = root / name
    d.mkdir(parents=True)
    if config is not None:
        (d / refs.CONFIG_FILENAME).write_text(config)
    (d / refs.MARKER).touch()
    return d.resolve()


def _which(capsys, *argv: str) -> str:
    assert main([*argv, "which"]) == 0
    out, err = capsys.readouterr()
    assert err == ""
    return out


def _which_fails(capsys, *argv: str) -> str:
    with pytest.raises(SystemExit) as e:
        main([*argv, "which"])
    assert e.value.code == 2
    out, err = capsys.readouterr()
    assert out == ""
    return err


def test_config_prints_the_files_directory(tmp_path, capsys):
    proj = _project(tmp_path, "p")
    assert _which(capsys, "--config", str(proj / refs.CONFIG_FILENAME)) == f"{proj}\n"


def test_dir_prints_the_project_it_searches_to(tmp_path, capsys):
    proj = _project(tmp_path, "p")
    (proj / "sub").mkdir()
    assert _which(capsys, "-C", str(proj / "sub")) == f"{proj}\n"


def test_km_project_dir_prints_that_project(tmp_path, monkeypatch, capsys):
    proj = _project(tmp_path, "p")
    monkeypatch.setenv(location.ENV_VAR, str(proj))
    monkeypatch.chdir(_project(tmp_path, "other"))  # the env var wins over the search
    assert _which(capsys) == f"{proj}\n"


def test_cwd_inside_the_project(tmp_path, monkeypatch, capsys):
    proj = _project(tmp_path, "p")
    (proj / "manifests").mkdir()
    monkeypatch.chdir(proj / "manifests")
    assert _which(capsys) == f"{proj}\n"


def test_cwd_beside_the_project_prints_the_real_path_and_asks_nothing(tmp_path, monkeypatch, capsys):
    """A subdirectory listing finds the project, and `km which` still asks no confirmation (D7)."""
    real = _project(tmp_path / "real", "p")
    (tmp_path / "link").symlink_to(tmp_path / "real")
    (tmp_path / "link" / "beside").mkdir()
    monkeypatch.chdir(tmp_path / "link" / "beside")
    monkeypatch.setattr("sys.stdin", io.StringIO(""))  # no terminal, no answer
    assert find_project().searched
    capsys.readouterr()
    assert _which(capsys) == f"{real}\n"


def test_a_relative_dir_prints_an_absolute_path(tmp_path, monkeypatch, capsys):
    proj = _project(tmp_path, "p")
    monkeypatch.chdir(tmp_path)
    out = _which(capsys, "-C", "p")
    assert Path(out.rstrip("\n")).is_absolute() and out == f"{proj}\n"


@pytest.mark.parametrize("config", ["{t}/link/loop", "link/loop", "m/../m/loop", "{t}/m/loop"])
def test_config_symlink_loop_prints_the_real_directory(tmp_path, monkeypatch, capsys, config):
    """A `--config` that loops: `km which` still prints the real path of its directory (R1-9)."""
    proj = _project(tmp_path, "m", config=None)
    (proj / "loop").symlink_to(proj / "loop")
    (tmp_path / "link").symlink_to(proj)
    monkeypatch.chdir(tmp_path)
    assert _which(capsys, "--config", config.format(t=tmp_path)) == f"{proj}\n"


def test_config_in_a_looping_directory_is_not_a_project(tmp_path, monkeypatch, capsys):
    (tmp_path / "d").symlink_to(tmp_path / "d")
    monkeypatch.chdir(tmp_path)
    assert "is not a km project" in _which_fails(capsys, "--config", "d/config.yaml")


@pytest.mark.parametrize("config", [None, "schema: [\n", "schema: 99\n"])
def test_which_does_not_read_config_yaml(tmp_path, monkeypatch, capsys, config):
    proj = _project(tmp_path, "p", config=config)
    monkeypatch.chdir(proj)
    assert _which(capsys) == f"{proj}\n"
    assert _which(capsys, "--config", str(proj / refs.CONFIG_FILENAME)) == f"{proj}\n"


def test_no_project_gives_the_message_of_any_command(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    err = _which_fails(capsys)
    assert err.startswith("no km project found")
    with pytest.raises(SystemExit) as e:
        main(["validate", "local"])
    assert e.value.code == 2
    assert capsys.readouterr().err == err


def test_two_projects_at_one_level_give_the_message_of_any_command(tmp_path, monkeypatch, capsys):
    a, b = _project(tmp_path, "a"), _project(tmp_path, "b")
    (tmp_path / "c").mkdir()
    monkeypatch.chdir(tmp_path / "c")
    err = _which_fails(capsys)
    assert f"several km projects under {tmp_path.resolve()}: {a}, {b}" in err
    with pytest.raises(SystemExit) as e:
        main(["validate", "local"])
    assert e.value.code == 2
    assert capsys.readouterr().err == err


def test_a_name_that_is_not_utf8_prints_its_bytes(tmp_path, capsysbinary):
    """A directory name that is not UTF-8: `km which` prints its bytes and exits 0 (R1-10)."""
    proj = _project(tmp_path, os.fsdecode(b"caf\xe9"))
    assert main(["-C", str(proj), "which"]) == 0
    out, err = capsysbinary.readouterr()
    assert (out, err) == (os.fsencode(proj) + b"\n", b"")


def test_help_lists_which(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    assert "which" in capsys.readouterr().out
