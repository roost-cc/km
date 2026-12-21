"""The question before a write to a project that the search found, and `-y` (F-230 D7)."""

from __future__ import annotations

import io
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from _fake_infisical import FakeAdmin, recorded
from _mappings import write_mapping
from infisical_rotate_unit_test import _config as instance_config
from infisical_rotate_unit_test import instance_project
from publishers_unit_test import G_MANIFEST, _make_project, _write_manifest
from scaffold_unit_test import git_config  # noqa: F401  (an autouse fixture: km init runs git)

from km import location, refs
from km.cli import build_parser, main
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


@pytest.mark.parametrize(
    ("argv", "named"),
    [
        (["rotate", "x", "--from-file", "key"], "'key'"),
        (["rotate", "x", "--from-file", "key={file}", "--from-file", "key={file}"], "key: given more than once"),
        (["rotate", "x", "--from-file", "key={missing}"], "missing.p8"),
        (["rotate", "--from-file", "key={file}"], "--from-file needs a manifest <slug>"),
    ],
    ids=["shape", "duplicate", "missing-file", "batch"],
)
def test_rotate_checks_from_file_before_the_question(creds, monkeypatch, capsys, argv, named):
    """S-961 R1-5 (operator decision A): these checks read no file of the project."""
    (creds / refs.CONFIG_FILENAME).write_text("schema: [")  # a config that does not parse
    key = creds.parent / "AuthKey.p8"
    key.write_text("k\n")
    stdin = _stdin(monkeypatch, tty=True)  # a read of stdin fails the test
    paths = {"file": key, "missing": creds.parent / "missing.p8"}
    assert main([a.format(**paths) for a in argv]) == 2
    err = capsys.readouterr().err
    assert "Continue?" not in err
    assert "error: --from-file " in err
    assert named in err
    assert stdin.reads == 0


def test_rotate_asks_before_it_checks_a_from_file_name(creds, monkeypatch, capsys):
    """S-961 R1-5: the name check needs the manifest, so it comes after the question."""
    key = creds.parent / "AuthKey.p8"
    key.write_text("k\n")
    _stdin(monkeypatch, tty=True, line="n\n")
    with pytest.raises(SystemExit) as e:
        main(["rotate", "x", "--from-file", f"nope={key}"])
    assert e.value.code == 1
    err = capsys.readouterr().err
    assert QUESTION.format(command="rotate", dir=creds) in err
    assert "nope" not in err
    assert _status(creds) == ""


def test_rotate_dry_run_does_not_ask(creds, monkeypatch, capsys):
    _stdin(monkeypatch, tty=False)
    assert main(["rotate", "--dry-run"]) == 0
    assert "Continue?" not in capsys.readouterr().err


_RENDERED = """      - publisher: template_file
        mapping: mappings/template_file.yaml
        envs: [dev]
        root: ./out
"""


@pytest.fixture
def published(tmp_path: Path, monkeypatch) -> Path:
    """The project of `publishers_unit_test` at ``tmp_path/proj``, its target ``t`` one
    ``template_file`` destination that renders the manifest ``g`` into ``out/g.dev.env``, and the
    cwd ``tmp_path/app``."""
    proj = _make_project(
        tmp_path, "environments: [dev, test]\ntargets:\n  t:\n    manifests: [g]\n    destinations:\n" + _RENDERED
    )
    (proj / "templates").mkdir()
    (proj / "templates" / "g.tmpl").write_text("CLIENT_ID=${client_id}\n")
    spec = {"template": "g.tmpl", "output": "g.{env}.env", "envs": {"dev": {"client_id": "client_id"}}}
    _write_manifest(proj, "g.yaml", G_MANIFEST, {"template_file": [spec]})
    (tmp_path / "app").mkdir()
    monkeypatch.chdir(tmp_path / "app")
    return proj.resolve()


def test_publish_execute_stops_without_a_terminal(published, monkeypatch, capsys):
    _stops_without_a_terminal(monkeypatch, capsys, published, ["publish", "t", "dev", "--all", "--execute"])
    assert not (published / "out").exists()


def test_publish_execute_with_yes_writes(published, monkeypatch):
    _stdin(monkeypatch, tty=False)
    assert main(["publish", "t", "dev", "--all", "--execute", "-y"]) == 0
    assert (published / "out" / "g.dev.env").read_text() == "CLIENT_ID=CID\n"


def test_publish_dry_run_does_not_ask(published, monkeypatch, capsys):
    _stdin(monkeypatch, tty=False)
    assert main(["publish", "t", "dev", "--all"]) == 0
    assert "Continue?" not in capsys.readouterr().err
    assert not (published / "out").exists()


@pytest.fixture
def beside_rig(tmp_path: Path, monkeypatch) -> tuple[Path, FakeAdmin]:
    """A project whose target ``t`` has an infisical destination over a fake instance and a
    ``template_file`` destination that renders the instance's keys into ``out/``; the fake instance
    restarts on the rendered keys when km waits for it, as ``apply`` would restart Infisical. The
    cwd is ``app``, beside the project. ``km publish`` runs for real."""
    proj, admin = instance_project(tmp_path, monkeypatch, instance_config() + _RENDERED)
    (proj / "templates").mkdir()
    (proj / "templates" / "keys.tmpl").write_text("ENCRYPTION_KEY=${key}\nAUTH_SECRET=${secret}\n")
    (proj / "templates" / "services.tmpl").write_text("TOKEN=${token}\n")
    keys = {"encryption_key": "key", "auth_secret": "secret"}
    write_mapping(
        proj,
        "infisical/t",
        {
            "template_file": [
                {"template": "keys.tmpl", "output": "keys.{env}.env", "envs": {"dev": keys}},
                {
                    "template": "services.tmpl",
                    "output": "services.{env}.env",
                    "envs": {"dev": {"services_token": "token"}},
                },
            ]
        },
    )

    def restart(_timeout_s: float) -> None:
        rendered = dict(line.split("=", 1) for line in (proj / "out" / "keys.dev.env").read_text().splitlines())
        admin.restart(encryption_key=rendered["ENCRYPTION_KEY"], auth_secret=rendered["AUTH_SECRET"])

    admin.wait_ready = restart  # type: ignore[method-assign]
    (tmp_path / "app").mkdir()
    monkeypatch.chdir(tmp_path / "app")
    return proj.resolve(), admin


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_infisical_execute_stops_without_a_terminal(beside_rig, monkeypatch, capsys, command):
    proj, admin = beside_rig
    before = {p: p.read_bytes() for p in (proj / "manifests").rglob("*") if p.is_file()}
    err = _stops_without_a_terminal(monkeypatch, capsys, proj, ["infisical", command, "t", "--execute"])
    assert f"km infisical {command} writes" in err
    assert admin.calls == []
    assert {p: p.read_bytes() for p in (proj / "manifests").rglob("*") if p.is_file()} == before
    assert not (proj / "out").exists()


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_infisical_execute_with_yes_rotates(beside_rig, monkeypatch, capsys, command):
    proj, _admin = beside_rig
    _stdin(monkeypatch, tty=False)
    assert main(["infisical", command, "t", "--execute", "-y"]) == 0, capsys.readouterr().err
    secrets = recorded(proj / "manifests" / "infisical" / "t.yaml")
    rendered = (proj / "out" / "keys.dev.env").read_text()
    assert f"ENCRYPTION_KEY={secrets['encryption_key']}\nAUTH_SECRET={secrets['auth_secret']}\n" == rendered
    assert (secrets["encryption_key"], secrets["auth_secret"]) != ("key-0", "secret-0")


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_infisical_dry_run_does_not_ask(beside_rig, monkeypatch, capsys, command):
    _stdin(monkeypatch, tty=False)
    assert main(["infisical", command, "t"]) == 0
    assert "Continue?" not in capsys.readouterr().err


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
def test_infisical_publishes_only_to_the_project_it_asked_about(beside_rig, monkeypatch, capsys, command):
    """The user confirms the project beside the cwd. Then, before the first nested ``km publish``
    (also a dry run), a nearer marked project with the same target appears below the cwd. Every
    nested publish still goes to the confirmed project, and none to the new one, which nobody
    confirmed."""
    proj, admin = beside_rig
    nearer = Path.cwd() / "b"
    session = admin.session

    def then_a_nearer_project(token):
        if not nearer.exists():
            shutil.copytree(proj, nearer)
        return session(token)

    admin.session = then_a_nearer_project  # type: ignore[method-assign]
    _stdin(monkeypatch, tty=True, line="y\n")
    assert main(["infisical", command, "t", "--execute"]) == 0, capsys.readouterr().err
    assert nearer.is_dir() and not (nearer / "out").exists()
    secrets = recorded(proj / "manifests" / "infisical" / "t.yaml")
    assert f"AUTH_SECRET={secrets['auth_secret']}\n" in (proj / "out" / "keys.dev.env").read_text()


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
    _stdin(monkeypatch, tty=False)
    assert main([*name(published, monkeypatch), "publish", "t", "dev", "--all", "--execute"]) == 0
    assert (published / "out" / "g.dev.env").read_text() == "CLIENT_ID=CID\n"


@pytest.mark.parametrize("command", ["rotate-encryption-key", "rotate-auth-secret"])
@pytest.mark.parametrize("name", NAMED, ids=lambda f: f.__name__.lstrip("_"))
def test_infisical_does_not_ask_when_the_project_is_named(beside_rig, monkeypatch, capsys, name, command):
    proj, _admin = beside_rig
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


@pytest.mark.parametrize("path", READERS, ids=" ".join)
def test_the_other_commands_do_not_ask(creds, monkeypatch, capsys, path):
    """Beside a project that the search finds, with no terminal on stdin, a command that writes
    nothing to the project never asks: it fails or succeeds on its own terms."""
    _stdin(monkeypatch, tty=False)
    argv = {
        "key": ["key", "x"],
        "login": ["login", "x"],
        "validate": ["validate", "local"],
        "mfa": ["mfa", "x"],
        "exec": ["exec", "--env", "A=a", "x", "--", "true"],
        "init": ["init", str(creds)],
        "which": ["which"],
    }[path[0]]
    try:
        main(argv)
    except SystemExit:
        pass
    assert "found by its search" not in capsys.readouterr().err


def test_the_question_ends_without_a_newline_and_is_flushed(tmp_path, monkeypatch):
    err = io.StringIO()
    flushed = []
    err.flush = lambda: flushed.append(err.getvalue())  # type: ignore[method-assign]
    monkeypatch.setattr(sys, "stderr", err)
    _stdin(monkeypatch, tty=True, line="y\n")
    confirm_write(_found(tmp_path), "rotate", False)
    assert flushed == [QUESTION.format(command="rotate", dir=tmp_path)]
