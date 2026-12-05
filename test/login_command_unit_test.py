"""Unit tests for km.login_command: the child process of a login's ``command``."""

from __future__ import annotations

import subprocess
import sys
import threading

import pytest

from km import login_command

# Long enough for a child to start and exit on a loaded machine.
_WAIT = 10.0


class _Exits:
    """An ``on_exit`` that records each exit code and sets an event."""

    def __init__(self) -> None:
        self.codes: list[int] = []
        self.called = threading.Event()

    def __call__(self, code: int) -> None:
        self.codes.append(code)
        self.called.set()


def _python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def _exit_code(code: str) -> int:
    on_exit = _Exits()
    command = login_command.start(_python(code), on_exit)
    assert command is not None
    assert on_exit.called.wait(_WAIT)
    return on_exit.codes[0]


def test_an_exiting_child_reports_its_exit_code() -> None:
    assert _exit_code("import sys; sys.exit(3)") == 3


def test_the_child_reads_end_of_file_from_stdin() -> None:
    assert _exit_code("import sys; sys.exit(len(sys.stdin.read()))") == 0


def test_the_child_is_a_session_leader_without_a_terminal() -> None:
    assert _exit_code("import os, sys; sys.exit(0 if os.getsid(0) == os.getpid() else 1)") == 0
    # With no controlling terminal, opening /dev/tty fails (ENXIO).
    assert _exit_code("import sys\ntry:\n open('/dev/tty')\nexcept OSError:\n sys.exit(7)") == 7


def test_stop_ends_a_running_child_and_reports_nothing() -> None:
    on_exit = _Exits()
    command = login_command.start(_python("import time; time.sleep(60)"), on_exit)
    assert command is not None
    command.stop()
    assert command._process.returncode is not None
    assert not on_exit.called.wait(0.2)
    assert on_exit.codes == []


def test_stop_after_the_child_exited_does_nothing() -> None:
    on_exit = _Exits()
    command = login_command.start(_python("pass"), on_exit)
    assert command is not None
    assert on_exit.called.wait(_WAIT)
    command.stop()
    assert on_exit.codes == [0]


def test_a_missing_program_warns_once_and_returns_none(capsys) -> None:
    on_exit = _Exits()
    assert login_command.start(["km-no-such-program", "--flag"], on_exit) is None
    err = capsys.readouterr().err
    assert err.startswith("warn: cannot start km-no-such-program: FileNotFoundError: ")
    assert err.count("\n") == 1
    assert on_exit.codes == []


class _StubbornProcess:
    """A fake child that ignores SIGTERM: a timed wait expires, and only
    ``kill`` ends it."""

    def __init__(self) -> None:
        self.signals: list[str] = []
        self._ended = threading.Event()

    def poll(self) -> int | None:
        return -9 if self._ended.is_set() else None

    def wait(self, timeout: float | None = None) -> int:
        if timeout is not None:
            raise subprocess.TimeoutExpired("fake", timeout)
        self._ended.wait()
        return -9

    def terminate(self) -> None:
        self.signals.append("TERM")

    def kill(self) -> None:
        self.signals.append("KILL")
        self._ended.set()


def test_stop_kills_a_child_that_ignores_sigterm() -> None:
    process = _StubbornProcess()
    on_exit = _Exits()
    command = login_command.LoginCommand(process, on_exit)  # type: ignore[arg-type]
    command.stop()
    assert process.signals == ["TERM", "KILL"]
    assert not on_exit.called.wait(0.2)


@pytest.mark.parametrize("argv", [["/"], ["/dev/null"]], ids=["directory", "not-executable"])
def test_a_program_that_cannot_run_warns(capsys, argv: list[str]) -> None:
    assert login_command.start(argv, _Exits()) is None
    assert capsys.readouterr().err.startswith(f"warn: cannot start {argv[0]}: ")
