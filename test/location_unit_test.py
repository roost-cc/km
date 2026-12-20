"""How km finds its project: `find_project` and the rules of F-230 D3."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from km import location, refs
from km.cli import main
from km.location import Found, find_project


def _project(root: Path, name: str, *, marked: bool = True) -> Path:
    d = root / name
    (d / "manifests").mkdir(parents=True)
    (d / refs.CONFIG_FILENAME).write_text("schema: 2\n")
    if marked:
        (d / refs.MARKER).touch()
    return d.resolve()


def _fails(capsys) -> str:
    with pytest.raises(SystemExit) as e:
        find_project()
    assert e.value.code == 2
    return capsys.readouterr().err


# --- --config ---


def test_config_in_a_marked_directory(tmp_path):
    proj = _project(tmp_path, "p")
    assert find_project(str(proj / "config.yaml")) == Found(proj, proj / "config.yaml", False)


def test_config_in_an_unmarked_directory_exits_2_without_a_search(tmp_path, monkeypatch, capsys):
    bare = _project(tmp_path, "bare", marked=False)
    _project(tmp_path, "other")  # a search from tmp_path would find it
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as e:
        find_project(str(bare / "config.yaml"))
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert str(bare / "config.yaml") in err
    assert f"{bare} is not a km project" in err
    assert f'"km init {bare}"' in err


@pytest.mark.parametrize("marked", [True, False])
def test_config_that_names_a_directory_says_config_names_a_file(tmp_path, capsys, marked):
    """`--config <dir>` names the directory and the config file in it, never its parent."""
    proj = _project(tmp_path, "p", marked=marked)
    with pytest.raises(SystemExit) as e:
        main(["--config", str(proj), "validate", "local"])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert f"--config {proj}: a directory" in err
    assert str(proj / refs.CONFIG_FILENAME) in err and f"-C {proj}" in err
    assert "is not a km project" not in err and f"km init {tmp_path.resolve()}" not in err


_BROKEN = {
    "missing": (None, "FileNotFoundError"),
    "unparsable": ("schema: [\n", "Failed to parse config"),
    "schema": ("schema: 1\n", "schema: 1 is not supported"),
}


def _broken(root: Path, case: str) -> Path:
    proj = _project(root, "p")
    text, _ = _BROKEN[case]
    if text is None:
        (proj / "config.yaml").unlink()
    else:
        (proj / "config.yaml").write_text(text)
    return proj


@pytest.mark.parametrize("case", sorted(_BROKEN))
def test_a_broken_config_named_by_config_names_the_file_and_the_fault(tmp_path, capsys, case):
    proj = _broken(tmp_path, case)
    with pytest.raises(SystemExit) as e:
        main(["--config", str(proj / "config.yaml"), "validate", "local"])
    assert e.value.code != 0
    err = capsys.readouterr().err
    assert str(proj / "config.yaml") in err and _BROKEN[case][1] in err


@pytest.mark.parametrize("case", sorted(_BROKEN))
def test_a_broken_config_of_a_found_project_names_that_file_and_does_not_go_on(tmp_path, monkeypatch, capsys, case):
    proj = _broken(tmp_path / "a", case)
    _project(tmp_path, "other")  # one level up: the search must not reach it
    monkeypatch.chdir(tmp_path / "a")
    with pytest.raises(SystemExit) as e:
        main(["validate", "local"])
    assert e.value.code != 0
    err = capsys.readouterr().err
    assert str(proj / "config.yaml") in err and _BROKEN[case][1] in err


# --- -C/--dir ---


def test_cli_dir_searches_from_that_directory(tmp_path):
    proj = _project(tmp_path, "p")
    location.set_cli_dir(str(proj / "manifests"))
    assert find_project() == Found(proj, proj / "config.yaml", False)


def test_cli_dir_beats_a_marked_project_dir(tmp_path, monkeypatch):
    envproj = _project(tmp_path, "envproj")
    cliproj = _project(tmp_path, "cliproj")
    monkeypatch.setenv(location.ENV_VAR, str(envproj))
    location.set_cli_dir(str(cliproj))
    assert find_project().dir == cliproj


def test_cli_dir_not_a_directory_is_an_error(tmp_path, capsys):
    location.set_cli_dir(str(tmp_path / "missing"))
    assert "--dir" in _fails(capsys)


# --- KM_PROJECT_DIR ---


def test_marked_project_dir_selects_it_from_outside_any_project(tmp_path, monkeypatch):
    proj = _project(tmp_path / "far", "p")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setenv(location.ENV_VAR, f"  {proj}  ")
    assert find_project() == Found(proj, proj / "config.yaml", False)


@pytest.mark.parametrize("value", ["", "   ", "missing", "file", "bare", "unset"])
def test_project_dir_without_a_marker_is_ignored(tmp_path, monkeypatch, value):
    cwdproj = _project(tmp_path, "cwdproj")
    _project(tmp_path, "bare", marked=False)
    (tmp_path / "file").write_text("")
    if value == "unset":
        monkeypatch.delenv(location.ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(location.ENV_VAR, str(tmp_path / value) if value.strip() else value)
    monkeypatch.chdir(cwdproj / "manifests")
    assert find_project().dir == cwdproj


# --- the search ---


def test_a_directory_with_the_marker_is_the_project_at_any_depth(tmp_path, monkeypatch):
    proj = _project(tmp_path, "p")
    _project(tmp_path, "beside")
    deep = proj / "manifests" / "a" / "b"
    deep.mkdir(parents=True)
    monkeypatch.chdir(deep)
    assert find_project() == Found(proj, proj / "config.yaml", False)


def test_one_marked_subdirectory_is_the_project_and_is_recorded_as_searched(tmp_path, monkeypatch):
    proj = _project(tmp_path, "credentials")
    sibling = tmp_path / "km" / "src"
    sibling.mkdir(parents=True)
    monkeypatch.chdir(sibling)
    assert find_project() == Found(proj, proj / "config.yaml", True)


def test_hidden_and_unmarked_subdirectories_are_not_projects(tmp_path, monkeypatch, capsys):
    _project(tmp_path, ".hidden")
    _project(tmp_path, "bare", marked=False)
    monkeypatch.chdir(tmp_path)
    assert "no km project found" in _fails(capsys)


def test_the_nearest_level_wins(tmp_path, monkeypatch):
    _project(tmp_path, "far")
    near = _project(tmp_path / "mid", "near")
    start = tmp_path / "mid" / "start"
    start.mkdir()
    monkeypatch.chdir(start)
    assert find_project().dir == near


def test_two_marked_subdirectories_exit_2_and_name_both(tmp_path, monkeypatch, capsys):
    a = _project(tmp_path, "a")
    b = _project(tmp_path, "b")
    monkeypatch.chdir(tmp_path)
    err = _fails(capsys)
    assert f"several km projects under {tmp_path.resolve()}: {a}, {b}" in err
    assert location.ENV_VAR in err


def test_a_symlink_beside_a_project_counts_once(tmp_path, monkeypatch):
    proj = _project(tmp_path, "p")
    (tmp_path / "alias").symlink_to(proj)
    monkeypatch.chdir(tmp_path)
    assert find_project() == Found(proj, proj / "config.yaml", True)


def test_a_directory_km_cannot_list_has_no_projects(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "iterdir", lambda self: (_ for _ in ()).throw(PermissionError(13, "denied")))
    assert "no km project found" in _fails(capsys)


# --- KM_CEILING_DIRECTORIES ---


def test_the_search_does_not_move_up_into_a_ceiling(tmp_path, monkeypatch, capsys):
    _project(tmp_path, "p")
    start = tmp_path / "a" / "b"
    start.mkdir(parents=True)
    monkeypatch.setenv(location.CEILING_VAR, os.pathsep.join(["relative", str(tmp_path / "a")]))
    monkeypatch.chdir(start)
    err = _fails(capsys)
    assert f"neither {start.resolve()} nor a directory above it up to {start.resolve()} " in err


def test_a_ceiling_is_compared_as_a_real_path(tmp_path, monkeypatch, capsys):
    _project(tmp_path, "p")
    start = tmp_path / "a" / "b"
    start.mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "a")
    monkeypatch.setenv(location.CEILING_VAR, str(tmp_path / "link"))
    monkeypatch.chdir(start)
    assert "no km project found" in _fails(capsys)


def test_the_start_directory_is_searched_even_when_it_is_a_ceiling(tmp_path, monkeypatch):
    proj = _project(tmp_path, "p")
    monkeypatch.setenv(location.CEILING_VAR, str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert find_project().dir == proj


def test_relative_ceilings_are_ignored(tmp_path, monkeypatch):
    proj = _project(tmp_path, "p")
    start = tmp_path / "a"
    start.mkdir()
    monkeypatch.setenv(location.CEILING_VAR, ".")
    monkeypatch.chdir(start)
    assert find_project().dir == proj


# --- no project found ---


def test_no_project_found_names_start_and_stop_and_the_ways_on(tmp_path, monkeypatch, capsys):
    start = tmp_path / "a"
    start.mkdir()
    monkeypatch.chdir(start)
    err = _fails(capsys)
    assert f"neither {start.resolve()} nor a directory above it up to {tmp_path.resolve()} " in err
    assert location.ENV_VAR in err
    assert "parent directory" in err
    assert '"km init <dir>"' in err


def test_a_config_without_the_marker_is_never_returned(tmp_path, monkeypatch, capsys):
    bare = _project(tmp_path, "bare", marked=False)
    monkeypatch.chdir(bare / "manifests")
    assert "no km project found" in _fails(capsys)


# --- the test suite's ceiling (F-230 D8) ---


def test_the_suite_finds_nothing_from_a_temporary_directory(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    err = _fails(capsys)
    assert f"neither {tmp_path.resolve()} nor a directory above it up to {tmp_path.resolve()} " in err


def test_the_suite_finds_nothing_from_the_checkout(capsys):
    checkout = Path(__file__).resolve().parents[1]
    assert Path.cwd().resolve() == checkout
    err = _fails(capsys)
    assert f"neither {checkout} nor a directory above it up to {checkout} " in err


def test_the_suite_finds_nothing_when_pytest_runs_outside_the_checkout(tmp_path):
    """Run pytest from a directory with a marked subdirectory: the test above still finds nothing."""
    _project(tmp_path, "creds")
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-q",
            f"{__file__}::test_the_suite_finds_nothing_from_the_checkout",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert run.returncode == 0, run.stdout + run.stderr


def test_cli_parses_dir_option():
    from km.cli import build_parser

    args = build_parser().parse_args(["-C", "/x", "validate", "local"])
    assert args.project_dir == "/x"
    args = build_parser().parse_args(["--dir", "/y", "validate", "local"])
    assert args.project_dir == "/y"
