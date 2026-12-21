"""Unit tests for km.producers.interactive."""

from __future__ import annotations

import os
import select
import signal
import sys
import termios
import threading
import tty
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from km.login_menu import MenuExit, NotATTY
from km.producers import interactive as interactive_producer
from km.producers.contract import (
    ManifestEntry,
    ProduceContext,
    ProducerContractError,
    Secret,
)
from km.producers.interactive import Interactive


def _entry(name: str, manifest: Path, group: str = "g", *, multiline: bool = False) -> ManifestEntry:
    return ManifestEntry(name=name, format=None, group_name=group, manifest_path=manifest, multiline=multiline)


def _stub_input(answers: list[str]):
    """An ``input`` that returns ``answers`` in turn, then raises EOFError as a closed stdin does."""
    answers_iter = iter(answers)

    def _input(prompt: str = "") -> str:
        try:
            return next(answers_iter)
        except StopIteration:
            raise EOFError from None

    return _input


def _no_input(prompt: str = "") -> str:
    raise AssertionError("no prompt expected")


def _ctx(
    *,
    manifest: Mapping[str, Any] | None = None,
    current_secrets: Mapping[str, str] | None = None,
    login: Mapping[str, Any] | None = None,
    from_files: Mapping[str, Path] | None = None,
) -> ProduceContext:
    return ProduceContext(
        manifest=manifest or {},
        current_secrets=current_secrets or {},
        group={},
        login=login,
        from_files=from_files or {},
    )


def test_paste_back_collects_values(tmp_path: Path, monkeypatch) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")
    entries = [_entry("api_key", manifest), _entry("api_secret", manifest)]
    monkeypatch.setattr("builtins.input", _stub_input(["NEW_KEY", "NEW_SECRET"]))
    out = Interactive({}).produce(entries, _ctx(current_secrets={"api_key": "OLD"}))
    assert out == [
        Secret(name="api_key", value="NEW_KEY"),
        Secret(name="api_secret", value="NEW_SECRET"),
    ]


def test_empty_value_aborts_group(tmp_path: Path, monkeypatch) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")
    entries = [_entry("api_key", manifest)]
    monkeypatch.setattr("builtins.input", _stub_input([""]))
    with pytest.raises(ProducerContractError, match="empty value"):
        Interactive({}).produce(entries, _ctx())


def test_no_entries_returns_empty(tmp_path: Path) -> None:
    out = Interactive({}).produce([], _ctx())
    assert out == []


_LOGIN = {
    "url": "https://example.com/login",
    "id": "ops@acme.example",
    "password": "SECRET",
}


def test_login_menu_skipped_without_url(tmp_path: Path, monkeypatch) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")

    calls: list[dict] = []
    monkeypatch.setattr(
        interactive_producer,
        "run_login_menu",
        lambda login, *a, **kw: calls.append(login),
    )
    monkeypatch.setattr("builtins.input", _stub_input(["NEW"]))

    out = Interactive({}).produce(
        [_entry("api_key", manifest)],
        _ctx(login={"id": "ops@acme.example"}),
    )
    assert out == [Secret(name="api_key", value="NEW")]
    assert calls == []


def test_login_menu_skipped_for_blank_url(tmp_path: Path, monkeypatch) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")

    calls: list[dict] = []
    monkeypatch.setattr(
        interactive_producer,
        "run_login_menu",
        lambda login, *a, **kw: calls.append(login),
    )
    monkeypatch.setattr("builtins.input", _stub_input(["NEW"]))

    out = Interactive({}).produce(
        [_entry("api_key", manifest)],
        _ctx(login={"id": "ops@acme.example", "url": "  "}),
    )
    assert out == [Secret(name="api_key", value="NEW")]
    assert calls == []


def test_login_menu_runs_when_url_present(tmp_path: Path, monkeypatch) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")

    calls: list[tuple] = []

    def _menu(*args, **kwargs):
        calls.append((args, kwargs))
        return MenuExit.DONE

    monkeypatch.setattr(interactive_producer, "run_login_menu", _menu)
    monkeypatch.setattr("builtins.input", _stub_input(["NEW_KEY"]))

    out = Interactive({}).produce([_entry("api_key", manifest)], _ctx(login=_LOGIN))
    assert calls == [
        (
            (_LOGIN, "acme"),
            {
                "open_login": True,
                "exit_label": "continue to new values",
                "security_key": None,
            },
        )
    ]
    assert out == [Secret(name="api_key", value="NEW_KEY")]


@pytest.mark.parametrize("security_key", [Mock(), None], ids=["set", "unset"])
def test_the_menu_gets_the_context_s_security_key(tmp_path: Path, monkeypatch, security_key) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")
    given: list = []

    def _menu(*args, **kwargs):
        given.append(kwargs["security_key"])
        return MenuExit.DONE

    monkeypatch.setattr(interactive_producer, "run_login_menu", _menu)
    monkeypatch.setattr("builtins.input", _stub_input(["NEW_KEY"]))
    ctx = ProduceContext(manifest={}, current_secrets={}, login=_LOGIN, security_key=security_key)
    Interactive({}).produce([_entry("api_key", manifest)], ctx)
    assert given == [security_key]


def test_login_menu_ignores_the_manifest_blocks(tmp_path: Path, monkeypatch) -> None:
    # The menu reads the effective login (ctx.login), never `account:` /
    # `login:` / `login_url` off the raw manifest.
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")
    calls: list[dict] = []
    monkeypatch.setattr(
        interactive_producer,
        "run_login_menu",
        lambda login, *a, **kw: calls.append(login),
    )
    monkeypatch.setattr("builtins.input", _stub_input(["NEW"]))
    raw = {
        "account": {"login_url": "https://example.com/login"},
        "login": {"url": "https://example.com/login"},
    }
    Interactive({}).produce([_entry("api_key", manifest)], _ctx(manifest=raw))
    assert calls == []


def test_login_menu_never_prints_a_value_that_failed_to_copy(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Run the real menu with no clipboard: the old login step printed the
    # value when a copy failed, password included.
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")
    opened: list[str] = []
    keys = iter(["u", "p", "x"])
    real_menu = interactive_producer.run_login_menu

    def _menu(*args, **kwargs):
        return real_menu(
            *args,
            **kwargs,
            read_key=lambda: next(keys),
            terminal_mode=Mock,
            copy=lambda v: False,
            open_url=lambda u: opened.append(u) or True,
            isatty=lambda: True,
        )

    monkeypatch.setattr(interactive_producer, "run_login_menu", _menu)
    monkeypatch.setattr("builtins.input", _stub_input(["NEW_KEY"]))

    out = Interactive({}).produce([_entry("api_key", manifest)], _ctx(login=_LOGIN))
    assert opened == ["https://example.com/login"]
    assert out == [Secret(name="api_key", value="NEW_KEY")]
    captured = capsys.readouterr()
    assert "password not copied" in captured.err
    assert "SECRET" not in captured.out + captured.err


@pytest.mark.parametrize(
    ("menu_outcome", "message"),
    [
        (MenuExit.ABORT, "login aborted"),
        (NotATTY("stdin is not a terminal"), "needs an interactive terminal"),
    ],
)
def test_login_menu_abort_or_no_tty_aborts_group(tmp_path: Path, monkeypatch, menu_outcome, message: str) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\n")

    def _menu(*args, **kwargs):
        if isinstance(menu_outcome, Exception):
            raise menu_outcome
        return menu_outcome

    monkeypatch.setattr(interactive_producer, "run_login_menu", _menu)
    monkeypatch.setattr("builtins.input", _no_input)

    with pytest.raises(ProducerContractError, match=message):
        Interactive({}).produce([_entry("api_key", manifest)], _ctx(login=_LOGIN))


def test_print_runbook_resolves_via_project_dir(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Mirror the real layout: project dir contains config.yaml +
    # runbooks/<rb>.md, manifest under <project>/vendors/.
    project = tmp_path / "roost"
    (project / "vendors").mkdir(parents=True)
    (project / "config.yaml").write_text("schema: 2\n")
    runbooks = project / "runbooks"
    runbooks.mkdir()
    (runbooks / "rotate-vendor-api-key.md").write_text("## Per-cred sections\n\n### twilio\n\nDo the twilio dance.\n")
    manifest = project / "vendors" / "twilio.yaml"
    manifest.write_text("service: twilio\n")

    monkeypatch.setattr("builtins.input", _stub_input(["NEW_KEY"]))

    Interactive({}).produce(
        [_entry("api_key", manifest, group="twilio")],
        _ctx(
            manifest={
                "rotation": {
                    "runbook": "runbooks/rotate-vendor-api-key.md#twilio",
                }
            },
            current_secrets={"api_key": "OLD"},
        ),
    )
    out = capsys.readouterr().out
    assert "Do the twilio dance." in out
    assert "runbook section #twilio" in out


def test_print_runbook_warns_when_missing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest = tmp_path / "x.yaml"
    manifest.write_text("service: x\n")
    interactive_producer._print_runbook(manifest, "runbooks/nope.md")
    assert "warn: runbook not found" in capsys.readouterr().err


def test_extract_anchor_section_basic() -> None:
    md = """## Per-cred sections

### aws-root

Steps for aws-root.
- Click here.

### aws-sso

Different stuff.
"""
    out = interactive_producer._extract_anchor_section(md, "aws-root")
    assert out is not None
    assert "Steps for aws-root." in out
    assert "aws-sso" not in out


def test_extract_anchor_section_case_insensitive() -> None:
    md = "### AWS-Root\n\nbody\n"
    assert "body" in (interactive_producer._extract_anchor_section(md, "aws-root") or "")


def test_extract_anchor_section_missing() -> None:
    assert interactive_producer._extract_anchor_section("### other\n\nbody\n", "missing") is None


# --- S-961: multi-line values and --from-file --------------------------------

_LABEL = "PRIVATE KEY"  # a PEM label inline in the text trips the gitleaks hook
_PEM_LINES = [f"-----BEGIN {_LABEL}-----", "abc", f"-----END {_LABEL}-----"]
_PEM = "\n".join(_PEM_LINES) + "\n"


def _ml(name: str, manifest: Path) -> ManifestEntry:
    return _entry(name, manifest, multiline=True)


def test_multiline_reads_until_dot(tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture[str]) -> None:
    m = tmp_path / "apple.yaml"
    lines = [*_PEM_LINES, "."]
    monkeypatch.setattr("builtins.input", _stub_input(lines))
    assert Interactive({}).produce([_ml("key", m)], _ctx()) == [Secret(name="key", value=_PEM)]
    assert '  Enter new key (end with a line holding only "."):' in capsys.readouterr().out


def test_multiline_drops_outer_blank_lines_and_cr(tmp_path: Path, monkeypatch) -> None:
    m = tmp_path / "apple.yaml"
    lines = ["", "  ", *(line + "\r" for line in _PEM_LINES), "", ".\r"]
    monkeypatch.setattr("builtins.input", _stub_input(lines))
    assert Interactive({}).produce([_ml("key", m)], _ctx()) == [Secret(name="key", value=_PEM)]


def test_multiline_keeps_inner_blank_lines(tmp_path: Path, monkeypatch) -> None:
    """S-961, R2-11: only the outer blank lines go; an inner empty or blank line stays."""
    monkeypatch.setattr("builtins.input", _stub_input(["", " a ", "", "  ", "b", "", "."]))
    assert Interactive({}).produce([_ml("key", tmp_path / "a.yaml")], _ctx()) == [
        Secret(name="key", value=" a \n\n  \nb\n")
    ]


def test_multiline_dot_with_spaces_or_two_dots_is_content(tmp_path: Path, monkeypatch) -> None:
    m = tmp_path / "apple.yaml"
    monkeypatch.setattr("builtins.input", _stub_input([" . ", "..", "."]))
    assert Interactive({}).produce([_ml("key", m)], _ctx()) == [Secret(name="key", value=" . \n..\n")]


@pytest.mark.parametrize("lines", [["."], ["", "  ", "."]], ids=["dot", "blanks"])
def test_multiline_empty_aborts(tmp_path: Path, monkeypatch, lines: list[str]) -> None:
    monkeypatch.setattr("builtins.input", _stub_input(lines))
    with pytest.raises(ProducerContractError, match="empty value for 'key'"):
        Interactive({}).produce([_ml("key", tmp_path / "a.yaml")], _ctx())


def test_multiline_eof_before_dot_aborts(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("builtins.input", _stub_input(_PEM_LINES[:2]))
    with pytest.raises(ProducerContractError, match="stdin closed before 'key'"):
        Interactive({}).produce([_ml("key", tmp_path / "a.yaml")], _ctx())


def _terminal_output(fd: int, until: bytes | None = None) -> bytes:
    """What the terminal at master ``fd`` shows: up to ``until``, or until it is quiet."""
    out = b""
    while (until is None or until not in out) and select.select([fd], [], [], 5 if until else 0.2)[0]:
        out += os.read(fd, 4096)
    return out


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        (b"FAKE_FIRST\nFAKE_SECOND\n.\n", "FAKE_FIRST\nFAKE_SECOND\n"),
        (b"FAKE_FIRST\n\x04", "stdin closed before 'key'"),
        (b"\n.\n", "empty value for 'key'"),
    ],
    ids=["value", "eof", "empty"],
)
def test_multiline_paste_is_not_echoed(monkeypatch, typed: bytes, expected: str) -> None:
    """S-961, R2-2: through a terminal, the pasted lines never show, and the terminal's
    echo comes back after the paste, also when it aborts."""
    master, slave = os.openpty()
    stdin, stdout = open(slave, closefd=False), open(slave, "w", closefd=False)  # noqa: SIM115
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    assert termios.tcgetattr(slave)[tty.LFLAG] & termios.ECHO
    result: list[object] = []

    def paste() -> None:
        try:
            result.append(interactive_producer._read_multiline("key"))
        except ProducerContractError as err:
            result.append(str(err))

    reader = threading.Thread(target=paste)
    try:
        reader.start()
        shown = _terminal_output(master, until=b'only "."):')
        os.write(master, typed)
        reader.join(5)
        shown += _terminal_output(master)
        echo = termios.tcgetattr(slave)[tty.LFLAG] & termios.ECHO
    finally:
        os.close(master)
        os.close(slave)
    assert not reader.is_alive()
    assert result and expected in str(result[0])
    assert b'only "."):' in shown
    assert b"FAKE" not in shown
    assert echo


def test_multiline_puts_the_echo_back_when_interrupted(monkeypatch) -> None:
    """S-961, R2-2: Ctrl-C in the paste also gives the terminal its echo back."""
    master, slave = os.openpty()
    monkeypatch.setattr(sys, "stdin", open(slave, closefd=False))  # noqa: SIM115

    def _interrupt(prompt: str = "") -> str:
        assert not termios.tcgetattr(slave)[tty.LFLAG] & termios.ECHO
        raise KeyboardInterrupt

    monkeypatch.setattr("builtins.input", _interrupt)
    try:
        with pytest.raises(KeyboardInterrupt):
            interactive_producer._read_multiline("key")
        assert termios.tcgetattr(slave)[tty.LFLAG] & termios.ECHO
    finally:
        os.close(master)
        os.close(slave)


def test_mixed_group_consumes_inputs_in_order(tmp_path: Path, monkeypatch) -> None:
    m = tmp_path / "apple.yaml"
    answers = ["  KID  ", *_PEM_LINES, ".", "CS"]
    monkeypatch.setattr("builtins.input", _stub_input(answers))
    out = Interactive({}).produce([_entry("key_id", m), _ml("key", m), _entry("client_secret", m)], _ctx())
    assert out == [
        Secret(name="key_id", value="KID"),
        Secret(name="key", value=_PEM),
        Secret(name="client_secret", value="CS"),
    ]


def test_from_file_multiline_adds_final_newline(tmp_path: Path, monkeypatch, capsys) -> None:
    f = tmp_path / "AuthKey.p8"
    f.write_bytes(_PEM.rstrip("\n").replace("\n", "\r\n").encode())
    monkeypatch.setattr("builtins.input", _no_input)
    out = Interactive({}).produce([_ml("key", tmp_path / "a.yaml")], _ctx(from_files={"key": f}))
    assert out == [Secret(name="key", value=_PEM)]
    printed = capsys.readouterr().out
    assert f"  key: read from {f}" in printed
    assert "abc" not in printed


def test_from_file_multiline_keeps_content_verbatim(tmp_path: Path, monkeypatch) -> None:
    f = tmp_path / "AuthKey.p8"
    f.write_text("\n" + _PEM + "\n")
    monkeypatch.setattr("builtins.input", _no_input)
    out = Interactive({}).produce([_ml("key", tmp_path / "a.yaml")], _ctx(from_files={"key": f}))
    assert out == [Secret(name="key", value="\n" + _PEM + "\n")]


def test_from_file_single_line_is_stripped(tmp_path: Path, monkeypatch) -> None:
    f = tmp_path / "kid"
    f.write_text("  KID\n")
    m = tmp_path / "a.yaml"
    monkeypatch.setattr("builtins.input", _stub_input(["CS"]))
    out = Interactive({}).produce([_entry("key_id", m), _entry("client_secret", m)], _ctx(from_files={"key_id": f}))
    assert out == [Secret(name="key_id", value="KID"), Secret(name="client_secret", value="CS")]


@pytest.mark.parametrize("multiline", [True, False])
def test_from_file_empty_aborts(tmp_path: Path, monkeypatch, multiline: bool) -> None:
    f = tmp_path / "empty"
    f.write_text(" \n\n")
    e = _entry("key", tmp_path / "a.yaml", multiline=multiline)
    monkeypatch.setattr("builtins.input", _no_input)
    with pytest.raises(ProducerContractError, match="empty value for 'key'"):
        Interactive({}).produce([e], _ctx(from_files={"key": f}))


@pytest.mark.parametrize(
    ("content", "multiline_value", "single_line_value"),
    [
        (b"ab\r\ncd", "ab\ncd\n", "ab\ncd"),
        (b"ab\rcd", "ab\rcd\n", "ab\rcd"),
        (b"ab\r", "ab\r\n", "ab"),
        (b"ab\r\r\nc", "ab\r\nc\n", "ab\r\nc"),
    ],
    ids=["crlf", "lone-cr", "final-cr", "cr-before-crlf"],
)
@pytest.mark.parametrize("multiline", [True, False], ids=["multiline", "single-line"])
def test_from_file_turns_only_crlf_into_lf(
    tmp_path: Path, monkeypatch, content: bytes, multiline_value: str, single_line_value: str, multiline: bool
) -> None:
    """S-961, R1-3: each `\\r\\n` becomes `\\n`; any other `\\r` is part of the value."""
    f = tmp_path / "value"
    f.write_bytes(content)
    monkeypatch.setattr("builtins.input", _no_input)
    out = Interactive({}).produce(
        [_entry("key", tmp_path / "a.yaml", multiline=multiline)], _ctx(from_files={"key": f})
    )
    assert out == [Secret(name="key", value=multiline_value if multiline else single_line_value)]


def _fifo(path: Path) -> None:
    path.unlink()
    os.mkfifo(path)


def _directory(path: Path) -> None:
    path.unlink()
    path.mkdir()


def _other_file(path: Path) -> None:
    path.unlink()
    path.write_text("NEW\n")


@pytest.mark.parametrize(
    ("replace", "expected"),
    [(_fifo, "cannot read .*not a regular file"), (_directory, "cannot read .*directory"), (_other_file, None)],
    ids=["fifo", "directory", "regular-file"],
)
def test_from_file_reads_the_file_as_it_is_after_the_login_menu(
    tmp_path: Path, monkeypatch, replace, expected: str | None
) -> None:
    """S-961, R1-3, R2-7: the file is read after the menu. If the menu replaced it with
    something that is not a regular file, such as a FIFO with no writer, the group aborts
    at once. No descriptor stays open."""
    f = tmp_path / "AuthKey.p8"
    f.write_text(_PEM)

    def _menu(*args, **kwargs):
        replace(f)
        return MenuExit.DONE

    def _timeout(signum, frame):
        raise AssertionError("the read waited")

    monkeypatch.setattr(interactive_producer, "run_login_menu", _menu)
    monkeypatch.setattr("builtins.input", _no_input)

    def produce() -> list[Secret]:
        return Interactive({}).produce([_ml("key", tmp_path / "a.yaml")], _ctx(login=_LOGIN, from_files={"key": f}))

    previous = signal.signal(signal.SIGALRM, _timeout)
    signal.alarm(5)
    descriptors = len(os.listdir("/proc/self/fd"))
    try:
        if expected is None:
            assert produce() == [Secret(name="key", value="NEW\n")]
        else:
            with pytest.raises(ProducerContractError, match=expected):
                produce()
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    assert len(os.listdir("/proc/self/fd")) == descriptors
