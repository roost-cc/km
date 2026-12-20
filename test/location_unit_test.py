"""How km finds its project: `find_project` and the rules of F-230 D3."""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from km import location, refs
from km.cli import main
from km.location import Found, find_project


def _project(root: Path, name: str, *, marked: bool = True, config: str | None = "schema: 2\n") -> Path:
    """``root/name``, a project directory with ``manifests/``, its config file holding ``config``
    (none for None), and the marker when ``marked``; its real path. The tests of the search and
    of `km which` share it."""
    d = root / name
    (d / "manifests").mkdir(parents=True)
    if config is not None:
        (d / refs.CONFIG_FILENAME).write_text(config)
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
    "not utf-8": (b"schema: 2\n\xff\n", "UnicodeDecodeError"),
    "recursive": ("schema: 2\nx: &a [*a]\n", "refers to the node that holds it"),
    "fifo": ("fifo", "not a regular file"),
}


def _broken(root: Path, case: str) -> Path:
    """A marked project whose config file has the fault ``case``: a FIFO would block a read,
    and recursive YAML has no end."""
    proj = _project(root, "p")
    text, _ = _BROKEN[case]
    config = proj / "config.yaml"
    config.unlink()
    if text == "fifo":
        os.mkfifo(config)
    elif isinstance(text, bytes):
        config.write_bytes(text)
    elif text is not None:
        config.write_text(text)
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


# --- a value that km cannot use: an option fails, KM_PROJECT_DIR falls through (D3) ---


@pytest.mark.parametrize(("option", "name"), [("--config", "--config"), ("-C", "--dir")])
def test_an_empty_option_exits_2_and_never_searches(tmp_path, monkeypatch, capsys, option, name):
    """An empty ``--config`` or ``-C`` is not a missing one: it exits 2, writes nothing, and
    never searches, also from beside a project that a search would find."""
    proj = _project(tmp_path, "p")
    monkeypatch.chdir(tmp_path)
    for command in (["new", "login", "x", "-y"], ["which"]):
        with pytest.raises(SystemExit) as e:
            main([option, "", *command])
        assert e.value.code == 2
        out, err = capsys.readouterr()
        assert out == "" and f"{name}: an empty value" in err, err
    assert list((proj / "manifests").iterdir()) == []


_UNUSABLE = {"unknown user": "~not_a_user_f230/abc", "name too long": "x" * 300}


@pytest.mark.parametrize("value", _UNUSABLE.values(), ids=_UNUSABLE)
@pytest.mark.parametrize(("option", "name"), [("--config", "--config"), ("-C", "--dir")])
def test_an_option_km_cannot_use_exits_2(tmp_path, monkeypatch, capsys, option, name, value):
    """A ``~user`` that names no user, or a name longer than the file system takes: exit 2 with
    a message that names the option, never a traceback."""
    _project(tmp_path, "p")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as e:
        main([option, value, "which"])
    assert e.value.code == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith(name) and "Traceback" not in err, err


@pytest.mark.parametrize("value", _UNUSABLE.values(), ids=_UNUSABLE)
def test_project_dir_km_cannot_use_falls_through_to_the_cwd(tmp_path, monkeypatch, value):
    cwdproj = _project(tmp_path, "cwdproj")
    monkeypatch.setenv(location.ENV_VAR, value)
    monkeypatch.chdir(cwdproj / "manifests")
    assert find_project().dir == cwdproj


# --- the marked directory is the project that km loads (D1, D2, D9) ---


@pytest.mark.parametrize("target_marked", [False, True], ids=["unmarked target", "marked target"])
def test_a_config_link_into_another_directory_is_refused(tmp_path, capsys, target_marked):
    """``A/config.yaml`` is a link to ``B/config.yaml``. ``km which -C A`` prints ``A``, and a
    command that loads the config refuses the link: it never writes to ``B``. ``--config`` through
    the link names the file's real directory ``B``, as ``km which`` prints it."""
    a = _project(tmp_path, "a", config=None)
    b = _project(tmp_path, "b", marked=target_marked)
    (a / refs.CONFIG_FILENAME).symlink_to(b / refs.CONFIG_FILENAME)
    assert main(["-C", str(a), "which"]) == 0
    assert capsys.readouterr().out == f"{a}\n"
    with pytest.raises(SystemExit) as e:
        main(["-C", str(a), "new", "login", "written"])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert f"is a link to `{b / refs.CONFIG_FILENAME}`" in err, err
    assert list((a / "manifests").iterdir()) == list((b / "manifests").iterdir()) == []
    if target_marked:
        assert main(["--config", str(a / refs.CONFIG_FILENAME), "which"]) == 0
        assert capsys.readouterr().out == f"{b}\n"
    else:
        with pytest.raises(SystemExit):
            main(["--config", str(a / refs.CONFIG_FILENAME), "which"])
        assert f"{b} is not a km project" in capsys.readouterr().err


def test_a_projects_entry_does_not_read_through_a_config_link(tmp_path):
    """A ``projects:`` entry names ``A``, whose config file is a link into the unmarked ``B``: a
    ``$ref`` into ``A`` fails and reads nothing of ``B``."""
    a = _project(tmp_path, "a", config=None)
    b = _project(tmp_path, "b", marked=False)
    (a / refs.CONFIG_FILENAME).symlink_to(b / refs.CONFIG_FILENAME)
    (b / "x.yaml").write_text("v: 1\n")
    config = f'schema: 2\nprojects:\n  https://example.com/a/: {a}\ny: {{$ref: "https://example.com/a/x.yaml#/v"}}\n'
    home = _project(tmp_path, "home", config=config)
    loader = refs.Loader.open(home / refs.CONFIG_FILENAME)
    with pytest.raises(refs.RefError) as e:
        loader.file(refs.CONFIG_FILENAME).read("/y")
    assert "is a link to" in e.value.message, e.value.message


def test_the_search_returns_the_path_whose_marker_it_checked(tmp_path, monkeypatch):
    """A link to a marked directory, in ``KM_PROJECT_DIR`` or beside the cwd: km returns the
    real directory, the one whose marker it checked."""
    proj = _project(tmp_path / "real", "p")
    (tmp_path / "alias").symlink_to(proj)
    (tmp_path / "app").mkdir()
    monkeypatch.chdir(tmp_path / "app")
    assert find_project() == Found(proj, proj / refs.CONFIG_FILENAME, True)
    monkeypatch.setenv(location.ENV_VAR, str(tmp_path / "alias"))
    assert find_project() == Found(proj, proj / refs.CONFIG_FILENAME, False)


# --- the commands that read a login take it from the loaded config's project (D6) ---


@pytest.mark.parametrize("command", ["key", "login", "mfa"])
def test_a_login_command_reads_the_project_that_config_names(tmp_path, monkeypatch, capsys, command):
    """The cwd is inside project ``a``, and ``--config`` names project ``b``: ``km key``, ``km
    login`` and ``km mfa`` read the manifest of ``b``, the project of the loaded config, never the
    one of the cwd. Each manifest ``x`` fails to parse, so the error names the file that km read."""
    a = _project(tmp_path, "a")
    b = _project(tmp_path, "b")
    for proj in (a, b):
        (proj / "manifests" / "x.yaml").write_text("login: [\n")
    monkeypatch.chdir(a / "manifests")
    with contextlib.suppress(SystemExit):
        main(["--config", str(b / refs.CONFIG_FILENAME), command, "x"])
    err = capsys.readouterr().err
    assert str(b / "manifests") in err and str(a) not in err, err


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


def test_the_suite_refuses_a_parent_that_a_ceiling_list_cannot_hold(tmp_path):
    """pytest's temporary directories under a path with ``os.pathsep`` in it, beside a marked
    project: the ceiling list cannot hold that parent, so the fixture fails the test rather than
    let the search move up past it."""
    _project(tmp_path, "creds")
    run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-q",
            "--basetemp",
            str(tmp_path / f"fake{os.pathsep}temp"),
            f"{__file__}::test_the_suite_finds_nothing_from_a_temporary_directory",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert run.returncode != 0, run.stdout + run.stderr
    assert f"{location.CEILING_VAR} cannot hold" in run.stdout, run.stdout + run.stderr
    assert "DID NOT RAISE" not in run.stdout, run.stdout


def test_cli_parses_dir_option():
    from km.cli import build_parser

    args = build_parser().parse_args(["-C", "/x", "validate", "local"])
    assert args.project_dir == "/x"
    args = build_parser().parse_args(["--dir", "/y", "validate", "local"])
    assert args.project_dir == "/y"
