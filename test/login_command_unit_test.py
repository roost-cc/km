"""Unit tests for km.login_command: the child process of a login's ``command``."""

from __future__ import annotations

import os
import pty
import signal
import subprocess
import sys
import threading
from unittest.mock import Mock

import pytest

from km import login_command, login_menu

# Long enough for a child to start and exit on a loaded machine.
_WAIT = 10.0
_SIZE = (24, 80)


class _Exits:
    """An ``on_exit`` that records each exit code and sets an event."""

    def __init__(self) -> None:
        self.codes: list[int] = []
        self.called = threading.Event()

    def __call__(self, code: int) -> None:
        self.codes.append(code)
        self.called.set()


class _Output:
    """An ``on_output`` that records each chunk."""

    def __init__(self) -> None:
        self.chunks: list[bytes] = []

    def __call__(self, data: bytes) -> None:
        self.chunks.append(data)


def _python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def _start(argv: list[str], on_exit=None, on_output=None, size=_SIZE):
    return login_command.start(
        argv,
        on_exit=on_exit or _Exits(),
        on_output=on_output or _Output(),
        size=size,
    )


def _exit_code(code: str) -> int:
    on_exit = _Exits()
    command = _start(_python(code), on_exit)
    assert command is not None
    assert on_exit.called.wait(_WAIT)
    command.stop()
    return on_exit.codes[0]


def _output(code: str, size=_SIZE) -> bytes:
    """Run ``code`` to its end and return its output, read to end-of-file."""
    on_output = _Output()
    command = _start(_python(code), on_output=on_output, size=size)
    assert command is not None
    command._reader.join(_WAIT)
    assert not command._reader.is_alive()
    command.stop()
    return b"".join(on_output.chunks)


def test_an_exiting_child_reports_its_exit_code() -> None:
    assert _exit_code("import sys; sys.exit(3)") == 3


def test_until_send_the_child_gets_no_keys() -> None:
    code = "import select, sys; sys.exit(1 if select.select([0], [], [], 0.3)[0] else 0)"
    assert _exit_code(code) == 0


def test_the_child_is_a_session_leader_on_the_pty() -> None:
    assert _exit_code("import os, sys; sys.exit(0 if os.getsid(0) == os.getpid() else 1)") == 0
    code = "import os, sys; sys.exit(0 if all(os.isatty(fd) for fd in (0, 1, 2)) else 1)"
    assert _exit_code(code) == 0


def test_a_prompt_through_dev_tty_reads_what_send_writes() -> None:
    on_exit = _Exits()
    command = _start(_python("import sys; sys.exit(len(open('/dev/tty').readline()))"), on_exit)
    assert command is not None
    assert command.send(b"abc\n")
    assert on_exit.called.wait(_WAIT)
    command.stop()
    assert on_exit.codes == [4]


def test_ctrl_c_sent_to_the_pty_interrupts_the_child() -> None:
    on_exit = _Exits()
    command = _start(["sleep", "30"], on_exit)
    assert command is not None
    assert command.send(b"\x03")
    assert on_exit.called.wait(_WAIT)
    command.stop()
    assert on_exit.codes == [-signal.SIGINT]


def test_ctrl_d_sends_eof_to_child() -> None:
    assert _typed(b"\x04", "import os; print('read', os.read(0, 10))") == b"read b''\r\n"


# Prints "ready" once its terminal is set up, then the length of the line
# typed to it, never the line.
_PROMPT = (
    "import sys, termios\n"
    "if sys.argv[1] == 'off':\n"
    "    attrs = termios.tcgetattr(0)\n"
    "    attrs[3] &= ~termios.ECHO\n"
    "    termios.tcsetattr(0, termios.TCSANOW, attrs)\n"
    "print('ready', flush=True)\n"
    "print(len(sys.stdin.readline()))\n"
)


@pytest.mark.parametrize(("echo", "output"), [("on", b"secret\r\n7\r\n"), ("off", b"7\r\n")])
def test_password_prompt_suppresses_echo(echo: str, output: bytes) -> None:
    assert _typed(b"secret\n", _PROMPT, echo) == b"ready\r\n" + output


def _typed(keys: bytes, code: str, *args: str) -> bytes:
    """Run ``code`` with ``args``, ``send`` it ``keys`` once it has printed
    "ready" (or at once when it prints nothing first), and return its
    output, read to end-of-file."""
    ready = threading.Event()
    chunks: list[bytes] = []

    def on_output(data: bytes) -> None:
        chunks.append(data)
        if b"ready" in b"".join(chunks):
            ready.set()

    command = _start([*_python(code), *args], on_output=on_output)
    assert command is not None
    try:
        if "ready" in code:
            assert ready.wait(_WAIT)
        assert command.send(keys)
        command._reader.join(_WAIT)
        assert not command._reader.is_alive()
    finally:
        command.stop()
    return b"".join(chunks)


def test_send_after_the_child_exited_returns_false() -> None:
    on_exit = _Exits()
    command = _start(_python("pass"), on_exit)
    assert command is not None
    assert on_exit.called.wait(_WAIT)
    assert not command.send(b"a")
    command.stop()


def test_send_returns_false_when_the_write_fails() -> None:
    command = _start(_python("import time; time.sleep(60)"))
    assert command is not None
    master = command._master
    command._master = os.open(os.devnull, os.O_RDONLY)  # a write to it fails (EBADF)
    try:
        assert not command.send(b"a")
    finally:
        os.close(command._master)
        command._master = master
        command.stop()


def test_output_reaches_on_output_unchanged() -> None:
    # The pty maps "\n" to "\r\n"; km passes the bytes on as they come.
    assert _output("print('hello')") == b"hello\r\n"
    assert _output("import sys; sys.stderr.write('\\x1b[31mred\\x1b[0m')") == (
        b"\x1b[31mred\x1b[0m"
    )


def test_the_window_size_is_the_given_size() -> None:
    assert _output("import os; print(*os.get_terminal_size(1))", size=(24, 80)) == b"80 24\r\n"
    assert _output("import os; print(*os.get_terminal_size(1))", size=(10, 33)) == b"33 10\r\n"


def test_resize_sets_the_window_size() -> None:
    command = _start(_python("import time; time.sleep(60)"))
    assert command is not None
    command.resize(30, 100)
    # The master and the slave share one window size.
    assert os.get_terminal_size(command._master) == os.terminal_size((100, 30))
    command.stop()


def test_a_grandchild_on_the_slave_neither_delays_the_exit_nor_holds_the_reader() -> None:
    on_exit = _Exits()
    # The child is the pty's session leader: its exit sends SIGHUP to the
    # pty's foreground process group, so the sleep must ignore it.
    command = _start(["sh", "-c", "trap '' HUP; sleep 30 & exit 0"], on_exit)
    assert command is not None
    try:
        assert on_exit.called.wait(_WAIT)
        assert on_exit.codes == [0]
        # The sleep keeps the slave open, so the output has not ended.
        assert command._reader.is_alive()
        command.stop()
        assert not command._reader.is_alive()
    finally:
        # The sleep is in the child's process group, which has the child's id.
        os.killpg(command._process.pid, signal.SIGTERM)


def test_stop_closes_the_master() -> None:
    command = _start(_python("import time; time.sleep(60)"))
    assert command is not None
    master = command._master
    os.fstat(master)
    command.stop()
    with pytest.raises(OSError):
        os.fstat(master)


def test_stop_ends_a_running_child_and_reports_nothing() -> None:
    on_exit = _Exits()
    command = _start(_python("import time; time.sleep(60)"), on_exit)
    assert command is not None
    command.stop()
    assert command._process.returncode is not None
    assert not command._reader.is_alive()
    assert not on_exit.called.wait(0.2)
    assert on_exit.codes == []


def test_stop_after_the_child_exited_does_nothing_to_it() -> None:
    on_exit = _Exits()
    command = _start(_python("pass"), on_exit)
    assert command is not None
    assert on_exit.called.wait(_WAIT)
    command.stop()
    assert on_exit.codes == [0]


def test_a_missing_program_warns_once_and_returns_none(capsys) -> None:
    on_exit = _Exits()
    assert _start(["km-no-such-program", "--flag"], on_exit) is None
    err = capsys.readouterr().err
    assert err.startswith("warn: cannot start km-no-such-program: FileNotFoundError: ")
    assert err.count("\n") == 1
    assert on_exit.codes == []


class _StubbornProcess:
    """A fake child that ignores SIGTERM: a timed wait expires, and only
    ``kill`` ends it."""

    def __init__(self) -> None:
        self.signals: list[str] = []
        self.returncode = None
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
        self.returncode = -9
        self._ended.set()


def test_stop_kills_a_child_that_ignores_sigterm() -> None:
    process = _StubbornProcess()
    on_exit = _Exits()
    master, slave = pty.openpty()
    os.close(slave)
    command = login_command.LoginCommand(  # type: ignore[arg-type]
        process, master, on_exit=on_exit, on_output=_Output()
    )
    command.stop()
    assert process.signals == ["TERM", "KILL"]
    assert not on_exit.called.wait(0.2)


class _FailingProcess:
    """A fake running child whose method named ``failing`` raises OSError.
    A timed wait expires; ``kill`` or ``end`` ends the untimed wait."""

    def __init__(self, failing: str | None = None, *, running: bool = True) -> None:
        self.failing = failing
        self.running = running
        self.returncode = None
        self.killed = False
        self.ended = threading.Event()

    def _call(self, name: str) -> None:
        if name == self.failing:
            raise OSError(f"{name} failed")

    def poll(self) -> int | None:
        self._call("poll")
        return None if self.running else 0

    def terminate(self) -> None:
        self._call("terminate")

    def kill(self) -> None:
        self._call("kill")
        self.killed = True
        self.ended.set()

    def wait(self, timeout: float | None = None) -> int:
        if timeout is not None:
            self._call("wait")
            raise subprocess.TimeoutExpired("fake", timeout)
        self.ended.wait()
        return -9

    def end(self) -> None:
        self.ended.set()


def _closed(fds: tuple[int, ...]) -> bool:
    for fd in fds:
        try:
            os.fstat(fd)
        except OSError:
            continue
        return False
    return True


def _fds(command: login_command.LoginCommand) -> tuple[int, ...]:
    return (command._master, command._stop_read, command._stop_write)


@pytest.mark.parametrize("failing", ["poll", "terminate", "wait", "kill"])
def test_stop_closes_descriptors_after_terminate_failure(failing: str) -> None:
    process = _FailingProcess(failing)
    master, slave = pty.openpty()
    os.close(slave)
    command = login_command.LoginCommand(  # type: ignore[arg-type]
        process, master, on_exit=_Exits(), on_output=_Output()
    )
    try:
        with pytest.raises(OSError, match=f"{failing} failed"):
            command.stop()
        assert _closed(_fds(command))
        # After a failed step, stop still sends SIGKILL; a failed kill is raised.
        assert process.killed is (failing != "kill")
    finally:
        process.end()


_STUBBORN = _python(
    "import signal, time\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
    "print('ready', flush=True)\n"
    "time.sleep(30)"
)


@pytest.mark.parametrize(
    ("step", "error"),
    [("join", KeyboardInterrupt), ("stop pipe", OSError), ("wait", KeyboardInterrupt)],
)
def test_stop_kills_the_child_when_interrupted(monkeypatch, step: str, error) -> None:
    """A child that ignores SIGTERM and SIGHUP still ends when a step of
    ``stop`` fails or a second Ctrl-C interrupts it."""
    monkeypatch.setattr(login_command, "_STOP_TIMEOUT", 0.2)
    ready = threading.Event()
    command = _start(_STUBBORN, on_output=lambda data: ready.set())
    assert command is not None
    process = command._process
    try:
        assert ready.wait(_WAIT)

        def fail(*args, **kwargs):
            raise error(step)

        if step == "join":
            monkeypatch.setattr(command._reader, "join", fail)
        elif step == "stop pipe":
            real_write = os.write
            monkeypatch.setattr(
                login_command.os,
                "write",
                lambda fd, data: fail() if fd == command._stop_write else real_write(fd, data),
            )
        else:
            real_wait = process.wait
            monkeypatch.setattr(
                process, "wait", lambda timeout=None: fail() if timeout else real_wait()
            )
        with pytest.raises(error):
            command.stop()
        assert process.returncode == -signal.SIGKILL
    finally:
        if process.returncode is None:
            process.kill()
            process.wait()
        monkeypatch.undo()
        command._reader.join(_WAIT)
    assert _closed(_fds(command))


def test_stop_closes_descriptors_after_late_reader(monkeypatch) -> None:
    """A reader thread that is still in ``on_output`` when ``stop`` gives up
    on it closes the descriptors itself when it ends."""
    monkeypatch.setattr(login_command, "_STOP_TIMEOUT", 0.1)
    in_output, release = threading.Event(), threading.Event()

    def on_output(data: bytes) -> None:
        in_output.set()
        release.wait()

    process = _FailingProcess(running=False)
    master, slave = pty.openpty()
    command = login_command.LoginCommand(  # type: ignore[arg-type]
        process, master, on_exit=_Exits(), on_output=on_output
    )
    try:
        os.write(slave, b"late")
        assert in_output.wait(_WAIT)
        command.stop()
        fds = _fds(command)
        assert not _closed(fds)  # the reader thread may still read them
        release.set()
        command._reader.join(_WAIT)
        assert _closed(fds)
    finally:
        release.set()
        process.end()
        os.close(slave)


# Each step of ``start`` that can fail before the command runs.
_STARTUP_FAILURES = [
    "pty",
    "window size",
    "terminal setup",
    "pipe",
    "reader thread",
    "watcher thread",
    "nul byte",
    "nul byte in the program",
    "surrogate",
    "size out of range",
]


def _fail_startup(monkeypatch, failure: str) -> tuple[list[subprocess.Popen], list[str], tuple]:
    """Make the step ``failure`` of ``start`` fail. Returns the list that
    records each child ``start`` starts, and the argv and size to start."""
    argv, size = _SLEEPER, _SIZE
    if failure == "nul byte":
        argv = [*_SLEEPER[:-1], "a\0b"]  # Popen raises ValueError
    elif failure == "nul byte in the program":
        argv = [sys.executable + "\0"]
    elif failure == "surrogate":
        argv = [*_SLEEPER[:-1], "\ud800"]  # UnicodeEncodeError
    elif failure == "size out of range":
        size = (70000, 80)  # struct.error: the pty size is 16 bits
    children: list[subprocess.Popen] = []
    real_popen = subprocess.Popen

    def popen(*args, **kwargs):
        children.append(real_popen(*args, **kwargs))
        return children[-1]

    def fail(*args) -> None:
        raise OSError(f"{failure} failed")

    monkeypatch.setattr(login_command.subprocess, "Popen", popen)
    if failure == "pty":
        monkeypatch.setattr(login_command.pty, "openpty", fail)
    elif failure == "window size":
        monkeypatch.setattr(login_command, "_set_window_size", fail)
    elif failure == "terminal setup":
        # The forked child calls it, so Popen raises SubprocessError.
        monkeypatch.setattr(os, "login_tty", fail)
    elif failure == "pipe":
        # Popen makes a pipe too; only the one after it fails.
        real_pipe = os.pipe
        monkeypatch.setattr(os, "pipe", lambda: fail() if children else real_pipe())
    elif failure in ("reader thread", "watcher thread"):
        real_start = threading.Thread.start
        starts: list[threading.Thread] = []
        failing_start = 1 if failure == "reader thread" else 2

        def start(thread: threading.Thread) -> None:
            starts.append(thread)
            if len(starts) == failing_start:
                raise RuntimeError("can't start new thread")
            real_start(thread)

        monkeypatch.setattr(threading.Thread, "start", start)
    elif failure not in _STARTUP_FAILURES:
        raise AssertionError(failure)
    return children, argv, size


_SLEEPER = _python("import time; time.sleep(30)")


@pytest.mark.parametrize("failure", _STARTUP_FAILURES)
def test_startup_failures_warn_once_and_leave_the_menu_open(
    monkeypatch, capsys, failure: str
) -> None:
    monkeypatch.setattr(login_menu, "_at_exit", lambda callback: None)
    children, argv, (rows, columns) = _fail_startup(monkeypatch, failure)
    keys = iter(["u", "x"])
    copies: list[str] = []
    try:
        result = login_menu.run_login_menu(
            {"command": argv, "id": "me@example.com"},
            "aws-sso",
            open_login=True,
            read_key=lambda: next(keys),
            terminal_mode=Mock,
            copy=lambda value: copies.append(value) or True,
            terminal_size=lambda: os.terminal_size((columns, rows)),
            isatty=lambda: True,
            stderr_isatty=lambda: False,
        )
    finally:
        for child in children:
            child.kill()
            child.wait()
    assert result is login_menu.MenuExit.DONE
    assert copies == ["me@example.com"]
    warnings = [line for line in capsys.readouterr().err.splitlines() if "warn:" in line]
    assert len(warnings) == 1
    assert warnings[0].startswith(f"warn: cannot start {argv[0]}: ")


def _open_fds() -> set[int]:
    return {int(fd) for fd in os.listdir("/proc/self/fd")}


@pytest.mark.parametrize("failure", _STARTUP_FAILURES)
def test_start_cleans_up_after_preexec_and_constructor_failures(
    monkeypatch, capsys, failure: str
) -> None:
    before = _open_fds()
    children, argv, size = _fail_startup(monkeypatch, failure)
    try:
        assert _start(argv, size=size) is None
        assert all(child.returncode is not None for child in children)
    finally:
        for child in children:
            if child.returncode is None:
                child.kill()
                child.wait()
    assert _open_fds() <= before
    # The warning names the step's own error, not one from the clean-up.
    own_error = {
        "terminal setup": "SubprocessError: ",
        "reader thread": "RuntimeError: can't start new thread",
        "watcher thread": "RuntimeError: can't start new thread",
        "nul byte": "ValueError: embedded null byte",
        "nul byte in the program": "ValueError: embedded null byte",
        "surrogate": "UnicodeEncodeError: ",
        "size out of range": "error: ",
    }.get(failure, f"OSError: {failure} failed")
    assert own_error in capsys.readouterr().err


def test_an_interrupted_start_closes_the_pty_and_raises(monkeypatch, capsys) -> None:
    def interrupt(*args) -> None:
        raise KeyboardInterrupt

    before = _open_fds()
    monkeypatch.setattr(login_command, "_set_window_size", interrupt)
    with pytest.raises(KeyboardInterrupt):
        _start(_SLEEPER)
    assert _open_fds() <= before
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("argv", [["/"], ["/dev/null"]], ids=["directory", "not-executable"])
def test_a_program_that_cannot_run_warns(capsys, argv: list[str]) -> None:
    assert _start(argv) is None
    assert capsys.readouterr().err.startswith(f"warn: cannot start {argv[0]}: ")
