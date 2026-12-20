"""The question before a write to a project that the search found, and `-y` (F-230 D7)."""

from __future__ import annotations

import io
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from infisical_rotate_unit_test import rig  # noqa: F401  (a fixture)
from publishers_unit_test import (
    G_MANIFEST,
    G_SECTIONS,
    _FakePublisher,
    _make_project,
    _patch_destinations,
    _write_manifest,
)
from scaffold_unit_test import git_config  # noqa: F401  (an autouse fixture: km init runs git)

from km import location, refs
from km.cli import build_parser, main
from km.commands import _publish
from km.location import Found, confirm_write

QUESTION = "km {command} writes to the project {dir}, which km found by its search. Continue? [y/N] "


class _Stdin:
    """A stdin with or without a terminal. With ``line`` None, a read fails the test; with
    ``error``, a read raises it."""

    def __init__(self, *, tty: bool, line: str | None = None, error: Exception | None = None) -> None:
        self.tty = tty
        self.line = line
        self.error = error
        self.reads = 0

    def isatty(self) -> bool:
        return self.tty

    def readline(self) -> str:
        self.reads += 1
        if self.error is not None:
            raise self.error
        assert self.line is not None, "km read stdin"
        return self.line


def _stdin(monkeypatch, **kw) -> _Stdin:
    stdin = _Stdin(**kw)
    monkeypatch.setattr(sys, "stdin", stdin)
    return stdin


# --- confirm_write ---


def _found(tmp_path: Path, searched: bool = True) -> Found:
    return Found(tmp_path, tmp_path / refs.CONFIG_FILENAME, searched)


@pytest.mark.parametrize("answer", ["y\n", "yes\n", "YES\n", "Y", "  Yes  \n"])
def test_a_yes_answer_continues(tmp_path, monkeypatch, capsys, answer):
    stdin = _stdin(monkeypatch, tty=True, line=answer)
    confirm_write(_found(tmp_path), "rotate", False)
    assert stdin.reads == 1
    assert capsys.readouterr().err == QUESTION.format(command="rotate", dir=tmp_path)


@pytest.mark.parametrize("answer", ["n\n", "\n", "", "yep\n", "no\n"], ids=["n", "empty line", "eof", "yep", "no"])
def test_any_other_answer_aborts_with_exit_1(tmp_path, monkeypatch, capsys, answer):
    _stdin(monkeypatch, tty=True, line=answer)
    with pytest.raises(SystemExit) as e:
        confirm_write(_found(tmp_path), "new", False)
    assert e.value.code == 1
    assert capsys.readouterr().err == QUESTION.format(command="new", dir=tmp_path) + "aborted: nothing written\n"


@pytest.mark.parametrize(
    "error",
    [UnicodeDecodeError("utf-8", b"\xe9", 0, 1, "invalid continuation byte"), OSError(5, "Input/output error")],
    ids=["not utf-8", "eio"],
)
def test_an_answer_that_stdin_cannot_read_aborts_with_exit_1(tmp_path, monkeypatch, capsys, error):
    _stdin(monkeypatch, tty=True, error=error)
    with pytest.raises(SystemExit) as e:
        confirm_write(_found(tmp_path), "new", False)
    assert e.value.code == 1
    assert capsys.readouterr().err == QUESTION.format(command="new", dir=tmp_path) + "aborted: nothing written\n"


@pytest.mark.parametrize("closed", [False, True], ids=["not a terminal", "closed"])
def test_no_terminal_exits_2_and_names_the_ways_on(tmp_path, monkeypatch, capsys, closed):
    if closed:
        monkeypatch.setattr(sys, "stdin", None)  # what Python sets when fd 0 is closed
    else:
        _stdin(monkeypatch, tty=False)
    with pytest.raises(SystemExit) as e:
        confirm_write(_found(tmp_path), "publish", False)
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert f"km publish writes to the project {tmp_path}" in err
    for way in ("-y", "-C <dir>", location.ENV_VAR, "run km inside the project"):
        assert way in err


@pytest.mark.parametrize("tty", [True, False])
def test_yes_does_not_ask(tmp_path, monkeypatch, capsys, tty):
    _stdin(monkeypatch, tty=tty)
    confirm_write(_found(tmp_path), "rotate", True)
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("tty", [True, False])
def test_a_project_the_search_did_not_list_is_not_asked_about(tmp_path, monkeypatch, capsys, tty):
    _stdin(monkeypatch, tty=tty)
    confirm_write(_found(tmp_path, searched=False), "rotate", False)
    assert capsys.readouterr().err == ""


# --- the five commands, run beside the project ---


@pytest.fixture
def creds(tmp_path: Path, monkeypatch) -> Path:
    """``tmp_path/creds``, a project from ``km init``. The cwd is ``tmp_path/app``, an empty
    directory, so the search finds ``creds`` by the listing of ``tmp_path``."""
    proj = tmp_path / "creds"
    assert main(["init", str(proj)]) == 0
    (tmp_path / "app").mkdir()
    monkeypatch.chdir(tmp_path / "app")
    return proj.resolve()


def _status(proj: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(proj), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def _stops_without_a_terminal(monkeypatch, capsys, proj: Path, argv: list[str]) -> str:
    _stdin(monkeypatch, tty=False)
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        main(argv)
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert f"writes to the project {proj}," in err
    return err


def test_new_stops_without_a_terminal(creds, monkeypatch, capsys):
    _stops_without_a_terminal(monkeypatch, capsys, creds, ["new", "login", "x"])
    assert not (creds / "manifests" / "x.yaml").exists()
    assert _status(creds) == ""


def test_new_with_yes_writes_the_manifest(creds, monkeypatch):
    _stdin(monkeypatch, tty=False)
    assert main(["new", "login", "x", "-y"]) == 0
    assert (creds / "manifests" / "x.yaml").is_file()


def test_new_asks_and_a_yes_writes(creds, monkeypatch, capsys):
    _stdin(monkeypatch, tty=True, line="y\n")
    assert main(["new", "login", "x"]) == 0
    assert QUESTION.format(command="new", dir=creds) in capsys.readouterr().err
    assert (creds / "manifests" / "x.yaml").is_file()


def test_new_asks_and_a_no_writes_nothing(creds, monkeypatch, capsys):
    _stdin(monkeypatch, tty=True, line="n\n")
    with pytest.raises(SystemExit) as e:
        main(["new", "login", "x"])
    assert e.value.code == 1
    assert capsys.readouterr().err.endswith("aborted: nothing written\n")
    assert _status(creds) == ""


@pytest.mark.parametrize(
    "argv",
    [
        ["new", "login", "x"],
        ["rotate"],
        ["rotate", "x"],
        ["publish", "t", "dev", "--all", "--execute"],
        ["infisical", "rotate-encryption-key", "t", "--execute"],
        ["infisical", "rotate-auth-secret", "t", "--execute"],
    ],
    ids=" ".join,
)
def test_each_writer_asks_before_it_reads_the_config(creds, monkeypatch, capsys, argv):
    (creds / refs.CONFIG_FILENAME).write_text("schema: [")  # a config that does not parse
    _stops_without_a_terminal(monkeypatch, capsys, creds, argv)


@pytest.mark.parametrize("argv", [["rotate"], ["rotate", "x"]], ids=["batch", "single"])
def test_rotate_stops_without_a_terminal(creds, monkeypatch, capsys, argv):
    _stops_without_a_terminal(monkeypatch, capsys, creds, argv)
    assert _status(creds) == ""


def test_rotate_with_yes_goes_on(creds, monkeypatch, capsys):
    _stdin(monkeypatch, tty=False)
    assert main(["rotate", "-y"]) == 0
    assert "rotated: 0, failed: 0" in capsys.readouterr().out


def test_rotate_dry_run_does_not_ask(creds, monkeypatch, capsys):
    _stdin(monkeypatch, tty=False)
    assert main(["rotate", "--dry-run"]) == 0
    assert "Continue?" not in capsys.readouterr().err


@pytest.fixture
def published(tmp_path: Path, monkeypatch) -> tuple[Path, _FakePublisher]:
    """The project of `publishers_unit_test` at ``tmp_path/proj``, its target ``t`` a fake
    publisher, and the cwd ``tmp_path/app``."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    (tmp_path / "app").mkdir()
    monkeypatch.chdir(tmp_path / "app")
    return proj.resolve(), fake


def test_publish_execute_stops_without_a_terminal(published, monkeypatch, capsys):
    proj, fake = published
    _stops_without_a_terminal(monkeypatch, capsys, proj, ["publish", "t", "dev", "--all", "--execute"])
    assert fake.calls == []


def test_publish_execute_with_yes_writes(published, monkeypatch):
    _proj, fake = published
    _stdin(monkeypatch, tty=False)
    assert main(["publish", "t", "dev", "--all", "--execute", "-y"]) == 0
    assert fake.store == {("dev", "/oauth/g/client_id"): "CID"}


def test_publish_dry_run_does_not_ask(published, monkeypatch, capsys):
    _proj, fake = published
    _stdin(monkeypatch, tty=False)
    assert main(["publish", "t", "dev", "--all"]) == 0
    assert "Continue?" not in capsys.readouterr().err
    assert fake.store == {}


@pytest.fixture
def beside_rig(rig, monkeypatch):  # noqa: F811
    """The `infisical_rotate_unit_test` rig, with the cwd ``app`` beside its project."""
    proj, admin, recorder = rig
    (proj.parent / "app").mkdir()
    monkeypatch.chdir(proj.parent / "app")
    return proj.resolve(), admin, recorder


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_infisical_execute_stops_without_a_terminal(beside_rig, monkeypatch, capsys, command):
    proj, admin, recorder = beside_rig
    before = {p: p.read_bytes() for p in (proj / "manifests").rglob("*") if p.is_file()}
    err = _stops_without_a_terminal(monkeypatch, capsys, proj, ["infisical", command, "t", "--execute"])
    assert f"km infisical {command} writes" in err
    assert (admin.calls, recorder.calls) == ([], [])
    assert {p: p.read_bytes() for p in (proj / "manifests").rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_infisical_execute_with_yes_rotates(beside_rig, monkeypatch, capsys, command):
    _proj, _admin, recorder = beside_rig
    _stdin(monkeypatch, tty=False)
    assert main(["infisical", command, "t", "--execute", "-y"]) == 0, capsys.readouterr().err
    assert any(execute for _slot, execute in recorder.calls)


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_infisical_dry_run_does_not_ask(beside_rig, monkeypatch, capsys, command):
    _stdin(monkeypatch, tty=False)
    assert main(["infisical", command, "t"]) == 0
    assert "Continue?" not in capsys.readouterr().err


# --- no question when the project was not found by a listing ---


def _inside(proj: Path, monkeypatch) -> list[str]:
    monkeypatch.chdir(proj)
    return []


def _dash_c(proj: Path, monkeypatch) -> list[str]:
    return ["-C", str(proj / "manifests")]


def _config(proj: Path, monkeypatch) -> list[str]:
    return ["--config", str(proj / refs.CONFIG_FILENAME)]


def _env(proj: Path, monkeypatch) -> list[str]:
    monkeypatch.setenv(location.ENV_VAR, str(proj))
    return []


NAMED = [_inside, _dash_c, _config, _env]


@pytest.mark.parametrize("name", NAMED, ids=lambda f: f.__name__.lstrip("_"))
def test_new_and_rotate_do_not_ask_when_the_project_is_named(creds, monkeypatch, name: Callable):
    _stdin(monkeypatch, tty=False)
    argv = name(creds, monkeypatch)
    assert main([*argv, "rotate"]) == 0  # before `new`: a template manifest is not complete
    assert main([*argv, "new", "login", "x"]) == 0


@pytest.mark.parametrize("name", NAMED, ids=lambda f: f.__name__.lstrip("_"))
def test_publish_does_not_ask_when_the_project_is_named(published, monkeypatch, name: Callable):
    proj, fake = published
    _stdin(monkeypatch, tty=False)
    assert main([*name(proj, monkeypatch), "publish", "t", "dev", "--all", "--execute"]) == 0
    assert fake.store == {("dev", "/oauth/g/client_id"): "CID"}


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
@pytest.mark.parametrize("name", NAMED, ids=lambda f: f.__name__.lstrip("_"))
def test_infisical_does_not_ask_when_the_project_is_named(beside_rig, monkeypatch, capsys, name, command):
    proj, _admin, _recorder = beside_rig
    _stdin(monkeypatch, tty=False)
    assert main([*name(proj, monkeypatch), "infisical", command, "t", "--execute"]) == 0, capsys.readouterr().err


# --- the options and the help ---

WRITERS = [
    ["rotate"],
    ["new"],
    ["publish"],
    ["infisical", "rotate-encryption-key"],
    ["infisical", "rotate-auth-secret"],
]
READERS = [["key"], ["login"], ["validate"], ["mfa"], ["exec"], ["init"], ["which"]]


def _subparser(path: list[str]):
    parser = build_parser()
    for name in path:
        (sub,) = [a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction"]
        parser = sub.choices[name]
    return parser


@pytest.mark.parametrize("path", WRITERS, ids=" ".join)
def test_each_writer_has_the_one_yes_option(path):
    (action,) = [a for a in _subparser(path)._actions if "-y" in a.option_strings]
    assert action.option_strings == ["-y", "--yes"]
    assert action.help == _subparser(["rotate"])._option_string_actions["--yes"].help


@pytest.mark.parametrize("path", READERS, ids=" ".join)
def test_the_other_commands_take_no_yes(path):
    options = _subparser(path)._option_string_actions
    assert "-y" not in options and "--yes" not in options


@pytest.mark.parametrize("path", WRITERS, ids=" ".join)
def test_help_describes_the_question_yes_and_no_terminal(path, capsys):
    with pytest.raises(SystemExit):
        main([*path, "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "-y, --yes" in out
    assert "found by its search" in out
    assert "no terminal on stdin it writes nothing and exits 2" in out


def test_only_the_five_write_entry_points_call_confirm_write():
    km = Path(__file__).resolve().parent.parent / "km"
    calls = {
        str(p.relative_to(km)): p.read_text().count("confirm_write(")
        for p in km.rglob("*.py")
        if "confirm_write(" in p.read_text()
    }
    assert calls == {
        "location.py": 1,  # the definition
        "commands/_rotate.py": 2,  # _run_single and _run_batch
        "commands/_scaffold.py": 1,
        "commands/_publish.py": 1,
        "commands/_infisical.py": 1,
    }


def test_the_question_ends_without_a_newline_and_is_flushed(tmp_path, monkeypatch):
    err = io.StringIO()
    flushed = []
    err.flush = lambda: flushed.append(err.getvalue())  # type: ignore[method-assign]
    monkeypatch.setattr(sys, "stderr", err)
    _stdin(monkeypatch, tty=True, line="y\n")
    confirm_write(_found(tmp_path), "rotate", False)
    assert flushed == [QUESTION.format(command="rotate", dir=tmp_path)]
