"""Unit tests for `km exec` (S-1876)."""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest
from _malformed_yaml import PYYAML_FAILURES, SECRET, text_and_ending

from km.cli import build_parser
from km.commands import _exec, _manifests

TOKEN = "tok-s3cret-value"


class _Ran(Exception):
    """Raised by the fake execvpe in place of replacing the process."""

    def __init__(self, file: str, argv: list[str], env: dict[str, str]) -> None:
        super().__init__(file)
        self.file, self.argv, self.env = file, argv, env


def _fake_execvpe(file, argv, env):
    raise _Ran(file, list(argv), dict(env))


@pytest.fixture
def proj(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    (proj / "manifests").mkdir(parents=True)
    (proj / "config.yaml").write_text("schema: 2\n")
    (proj / "manifests" / "cf.yaml").write_text(
        f"secrets:\n  api_token: {TOKEN}\n  account_id: acc-1\n  empty: null\n  blank: ''\n"
    )
    return proj


def _args(proj: Path, *argv: str):
    return build_parser().parse_args(["--config", str(proj / "config.yaml"), "exec", *argv])


def _run(proj: Path, *argv: str):
    return _exec.run(_args(proj, *argv), execvpe=_fake_execvpe)


def test_parser_takes_slug_env_flags_and_command() -> None:
    from km.commands import exec as exec_cmd

    args = build_parser().parse_args(
        ["exec", "cf", "--env", "A=a", "--env", "B=b", "--", "cmd", "-x", "--env", "C=c"]
    )
    assert args.func is exec_cmd.run
    assert (args.slug, args.env, args.command) == (
        "cf",
        ["A=a", "B=b"],
        ["cmd", "-x", "--env", "C=c"],
    )


_COMMAND = ["git", "checkout", "--env", "B=b", "--", "name"]


@pytest.mark.parametrize(
    "argv",
    [
        ["cf", "--env", "A=a", "--", *_COMMAND],
        ["cf", "--env", "A=a", *_COMMAND],
        ["--env", "A=a", "cf", "--", *_COMMAND],
        ["--env", "A=a", "cf", *_COMMAND],
    ],
    ids=["separator", "no-separator", "env-first-separator", "env-first-no-separator"],
)
def test_the_command_s_arguments_pass_unchanged(argv: list[str]) -> None:
    """The command's own `--` and `--env` stay its own, with or without
    km's `--` separator."""
    args = build_parser().parse_args(["exec", *argv])
    assert (args.slug, args.env, args.command) == ("cf", ["A=a"], _COMMAND)


@pytest.mark.parametrize(
    ("words", "command"),
    [
        (["cmd", "-x"], ["cmd", "-x"]),
        (["--", "cmd", "-x"], ["cmd", "-x"]),
        (["--", "--", "cmd"], ["cmd"]),
        (["cmd", "--", "x"], ["cmd", "--", "x"]),
        (["--", ""], [""]),
    ],
    ids=["kept-by-argparse", "leading", "two-leading", "inner", "empty-name"],
)
def test_a_leading_separator_never_reaches_the_command(words, command) -> None:
    """The words that argparse gives the action differ between patch
    releases: 3.12.0-3.12.6 and 3.13.0 keep km's leading `--`, later
    releases remove it. Each shape is given to the action directly."""
    from km.commands import exec as exec_cmd

    ns = argparse.Namespace()
    exec_cmd._Command([], "command")(argparse.ArgumentParser(), ns, words)
    assert ns.command == command


@pytest.mark.parametrize("words", [["--"], ["--", "--"]], ids=["one", "two"])
def test_a_separator_without_a_command_is_a_usage_error(words) -> None:
    from km.commands import exec as exec_cmd

    with pytest.raises(SystemExit) as exc:
        exec_cmd._Command([], "command")(argparse.ArgumentParser(), argparse.Namespace(), words)
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "argv",
    [["exec", "cf", "--", "cmd"], ["exec", "cf", "--env", "A=a", "--"]],
    ids=["no-env", "no-command"],
)
def test_parser_needs_an_env_flag_and_a_command(argv, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(argv)
    assert exc.value.code == 2


def test_runs_the_command_with_each_secret_and_km_s_environment(
    proj: Path, capsys, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KM_EXEC_TEST_KEEP", "kept")
    with pytest.raises(_Ran) as ran:
        _run(
            proj,
            "cf",
            "--env",
            "CF_TOKEN=api_token",
            "--env",
            "CF_ACCOUNT=account_id",
            "--",
            "setup-edge",
            "--zone",
            "x",
        )
    assert ran.value.file == "setup-edge"
    assert ran.value.argv == ["setup-edge", "--zone", "x"]
    assert ran.value.env["CF_TOKEN"] == TOKEN
    assert ran.value.env["CF_ACCOUNT"] == "acc-1"
    assert ran.value.env["KM_EXEC_TEST_KEEP"] == "kept"
    assert not any(TOKEN in a for a in ran.value.argv)
    assert capsys.readouterr() == ("", "")


def test_one_secret_may_set_two_variables(proj: Path) -> None:
    with pytest.raises(_Ran) as ran:
        _run(proj, "cf", "--env", "A=api_token", "--env", "B=api_token", "--", "cmd")
    assert (ran.value.env["A"], ran.value.env["B"]) == (TOKEN, TOKEN)


@pytest.mark.parametrize(
    ("flag", "message"),
    [
        ("NOEQUALS", "--env 'NOEQUALS': expected NAME=<secret>"),
        ("A=", "--env 'A=': expected NAME=<secret>"),
        ("=api_token", "--env '=api_token': '' is not a variable name"),
        ("1A=api_token", "--env '1A=api_token': '1A' is not a variable name"),
    ],
)
def test_a_bad_env_flag_is_a_usage_error(proj: Path, capsys, flag: str, message: str) -> None:
    assert _run(proj, "cf", "--env", flag, "--", "cmd") == 2
    assert capsys.readouterr() == ("", f"error: {message}\n")


def test_a_variable_set_twice_is_a_usage_error(proj: Path, capsys) -> None:
    assert _run(proj, "cf", "--env", "A=api_token", "--env", "A=account_id", "--", "cmd") == 2
    assert capsys.readouterr().err == "error: --env sets 'A' twice\n"


def test_an_unknown_manifest_runs_nothing(proj: Path, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        _run(proj, "nope", "--env", "A=api_token", "--", "cmd")
    assert exc.value.code == 2
    assert "error: no manifest 'nope' (have: cf)" in capsys.readouterr().err


def test_missing_and_empty_secrets_run_nothing_and_are_all_named(proj: Path, capsys) -> None:
    rc = _run(
        proj,
        "cf",
        "--env",
        "A=api_token",
        "--env",
        "B=nope",
        "--env",
        "C=empty",
        "--env",
        "D=blank",
        "--",
        "cmd",
    )
    assert rc == 2
    out, err = capsys.readouterr()
    path = proj / "manifests" / "cf.yaml"
    assert out == ""
    assert err == (
        f"error: {path}: no secret 'nope' in `secrets:` (have: account_id, api_token, blank, empty)\n"
        f"error: {path}: secret 'empty' is empty\n"
        f"error: {path}: secret 'blank' is empty\n"
    )
    assert TOKEN not in err


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("tok\\0value", "holds a NUL byte, which no environment variable can hold"),
        ("tok\\ud800value", "holds a character that the environment cannot encode"),
    ],
    ids=["nul", "lone-surrogate"],
)
def test_a_secret_that_cannot_be_encoded_runs_nothing(
    proj: Path, capsys, value: str, reason: str
) -> None:
    (proj / "manifests" / "odd.yaml").write_text(f'secrets:\n  t: "{value}"\n')
    assert _exec.run(_args(proj, "odd", "--env", "T=t", "--", "true")) == 2
    assert capsys.readouterr() == (
        "",
        f"error: {proj / 'manifests' / 'odd.yaml'}: secret 't' {reason}\n",
    )


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("[x, y]", "list"),
        ("{user: u, pw: hunter2}", "dict"),
        ("{$ref: 'cf.yaml#/secrets'}", "dict"),
        ("2026-12-07", "date"),
    ],
    ids=["list", "mapping", "ref-to-a-mapping", "date"],
)
def test_a_secret_that_is_not_a_scalar_runs_nothing(
    proj: Path, capsys, value: str, kind: str
) -> None:
    (proj / "manifests" / "odd.yaml").write_text(f"secrets:\n  t: {value}\n")
    assert _run(proj, "odd", "--env", "T=t", "--", "cmd") == 2
    assert capsys.readouterr() == (
        "",
        f"error: {proj / 'manifests' / 'odd.yaml'}: secret 't' must be a scalar (got {kind})\n",
    )


def test_an_empty_command_name_runs_nothing(proj: Path, capsys) -> None:
    assert _exec.run(_args(proj, "cf", "--env", "A=api_token", "--", "")) == 2
    assert capsys.readouterr() == ("", "error: the command name is empty\n")


@pytest.mark.parametrize(("present", "code"), [(False, 127), (True, 126)], ids=["absent", "no-x"])
def test_an_exec_error_never_quotes_a_secret(
    proj: Path, tmp_path: Path, capsys, present: bool, code: int
) -> None:
    """The real os.execvpe, with PATH set from a secret; the command is
    absent, or present and not executable."""
    secret_dir = tmp_path / "tok-s3cret-dir"
    secret_dir.mkdir()
    if present:
        (secret_dir / "nosuch").write_text("#!/bin/sh\n")
    (proj / "manifests" / "path.yaml").write_text(f"secrets:\n  p: {secret_dir}\n")
    assert _exec.run(_args(proj, "path", "--env", "PATH=p", "--", "nosuch")) == code
    err = capsys.readouterr().err
    assert err.startswith("error: cannot run 'nosuch': ")
    assert "tok-s3cret" not in err


def test_a_manifest_without_secrets_names_none(proj: Path, capsys) -> None:
    (proj / "manifests" / "bare.yaml").write_text("service: x\n")
    assert _run(proj, "bare", "--env", "A=api_token", "--", "cmd") == 2
    assert "no secret 'api_token' in `secrets:` (have: (none))" in capsys.readouterr().err


@pytest.mark.parametrize("shape", PYYAML_FAILURES)
def test_a_manifest_that_does_not_parse_runs_nothing_and_hides_its_secret(
    proj: Path, capsys, shape: str
) -> None:
    text, ending = text_and_ending(shape)
    (proj / "manifests" / "cf.yaml").write_text(text)
    assert _run(proj, "cf", "--env", "A=password", "--", "cmd") == 2
    err = capsys.readouterr().err
    assert SECRET not in err
    assert "cf.yaml: YAML parse error: " in err
    assert err.endswith(ending)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file of mode 000")
def test_a_manifest_km_cannot_read_runs_nothing(proj: Path, capsys) -> None:
    path = proj / "manifests" / "cf.yaml"
    path.chmod(0)
    try:
        assert _run(proj, "cf", "--env", "A=api_token", "--", "cmd") == 2
    finally:
        path.chmod(0o600)
    err = capsys.readouterr().err
    assert err.startswith(f"error: {path}: PermissionError: ")
    assert TOKEN not in err


@pytest.mark.parametrize("error", [PermissionError, IsADirectoryError, OSError])
def test_load_or_report_reports_every_read_error(
    tmp_path: Path, capsys, monkeypatch: pytest.MonkeyPatch, error: type[OSError]
) -> None:
    """The shared read of `km exec` and `km rotate` (single and batch)."""

    def fail(loader, path):
        raise error("cannot read")

    monkeypatch.setattr(_manifests, "load_manifest", fail)
    path = tmp_path / "m.yaml"
    assert _manifests.load_or_report(None, path) == (False, None)
    assert capsys.readouterr().err.startswith(f"error: {path}: {error.__name__}: ")


def test_a_secret_read_through_a_ref_is_followed(proj: Path) -> None:
    (proj / "manifests" / "other.yaml").write_text(
        'secrets:\n  token: {$ref: "cf.yaml#/secrets/api_token"}\n'
    )
    with pytest.raises(_Ran) as ran:
        _run(proj, "other", "--env", "T=token", "--", "cmd")
    assert ran.value.env["T"] == TOKEN


def test_a_command_that_is_not_found_exits_127(proj: Path, capsys) -> None:
    rc = _exec.run(_args(proj, "cf", "--env", "A=api_token", "--", "km-no-such-command"))
    assert rc == 127
    err = capsys.readouterr().err
    assert err.startswith("error: cannot run 'km-no-such-command': FileNotFoundError: ")
    assert TOKEN not in err


def test_a_command_that_cannot_start_exits_126(proj: Path, tmp_path: Path, capsys) -> None:
    script = tmp_path / "not-executable"
    script.write_text("#!/bin/sh\n")
    rc = _exec.run(_args(proj, "cf", "--env", "A=api_token", "--", str(script)))
    assert rc == 126
    assert capsys.readouterr().err.startswith(f"error: cannot run '{script}': PermissionError: ")


@pytest.mark.parametrize("code", [0, 7])
def test_km_exits_with_the_command_s_exit_code(proj: Path, code: int) -> None:
    """The real os.execvpe: km becomes the command."""
    check = f"import os, sys; sys.exit({code} if os.environ['T'] == {TOKEN!r} else 99)"
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "km",
            "-C",
            str(proj),
            "exec",
            "cf",
            "--env",
            "T=api_token",
            "--",
            sys.executable,
            "-c",
            check,
        ],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
    )
    assert (done.returncode, done.stdout, done.stderr) == (code, "", "")


def _km(proj: Path, *command: str) -> subprocess.CompletedProcess:
    """``python -m km exec cf --env T=api_token -- <command>`` as a real process."""
    return subprocess.run(
        [sys.executable, "-m", "km", "-C", str(proj), "exec", "cf", "--env", "T=api_token"]
        + ["--", *command],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
    )


# Every signal Python sets to ignored at startup.
_PYTHON_IGNORES = [signal.SIGPIPE, signal.SIGXFSZ]


@pytest.mark.skipif(not Path("/proc/self/status").exists(), reason="needs Linux /proc")
@pytest.mark.parametrize("sig", _PYTHON_IGNORES, ids=lambda s: s.name)
def test_the_command_does_not_inherit_ignored_signals(proj: Path, sig: signal.Signals) -> None:
    done = _km(proj, "grep", "SigIgn", "/proc/self/status")
    assert done.returncode == 0, done.stderr
    ignored = int(done.stdout.split()[1], 16)
    assert not ignored & (1 << (sig - 1))


def test_a_pipe_under_km_exec_ends_without_an_error(proj: Path) -> None:
    done = _km(proj, "sh", "-c", "yes | head -n1")
    assert (done.returncode, done.stdout, done.stderr) == (0, "y\n", "")


@pytest.mark.parametrize("sig", _PYTHON_IGNORES, ids=lambda s: s.name)
def test_a_failed_exec_gives_km_its_signals_back(proj: Path, sig: signal.Signals) -> None:
    before = signal.getsignal(sig)
    assert _exec.run(_args(proj, "cf", "--env", "A=api_token", "--", "km-no-such-command")) == 127
    assert signal.getsignal(sig) == before
