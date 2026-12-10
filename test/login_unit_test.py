"""Unit tests for the login menu and `km login`."""

from __future__ import annotations

import argparse
import base64
import fcntl
import functools
import io
import json
import os
import select
import signal
import struct
import sys
import termios
import threading
from pathlib import Path
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from km import login_menu, login_screen, otp
from km.commands import _key, _login
from km.config import Directories, LoadedConfig
from km.login_menu import MenuExit, NotATTY, run_login_menu
from km.project import Project
from km.refs import GIT_CRYPT_HEADER
from km.security_key import Passkey

SECRET = base64.b32encode(b"12345678901234567890").decode("ascii")
ACCOUNT = {
    "id": "me@example.com",
    "password": "hunter2",
    "mfa": SECRET,
    "url": "https://example.com/login",
}


class _Recorder:
    def __init__(self, result=True) -> None:
        self.result = result
        self.calls: list = []

    def __call__(self, *args):
        self.calls.append(args[0] if args else None)
        return self.result


class _Clipboard:
    """A fake clipboard that records copies and clears."""

    def __init__(self, *, accepts: bool = True) -> None:
        self.accepts = accepts
        self.text: str | None = None
        self.copies: list[str] = []
        self.clears = 0

    def copy(self, value: str) -> bool:
        if not self.accepts:
            return False
        self.copies.append(value)
        self.text = value
        return True

    def clear(self) -> bool:
        self.clears += 1
        self.text = ""
        return True


def _menu(
    keys,
    account=ACCOUNT,
    *,
    clip=None,
    times=(10.0,),
    open_login=True,
    isatty=True,
    stderr_isatty=False,
    **kw,
):
    clip = clip or _Clipboard()
    key_it = iter(keys)
    time_it = iter(times)
    opened = _Recorder()
    sleep = _Recorder()
    kw.setdefault("terminal_mode", Mock)  # the keys come from ``keys``, not a terminal
    result = run_login_menu(
        account,
        "aws-sso",
        open_login=open_login,
        read_key=lambda: next(key_it),
        copy=clip.copy,
        open_url=opened,
        now=lambda: next(time_it),
        sleep=sleep,
        isatty=lambda: isatty,
        stderr_isatty=lambda: stderr_isatty,
        **kw,
    )
    return result, clip, opened, sleep


def _assert_no_secret(text: str) -> None:
    assert ACCOUNT["password"] not in text
    assert SECRET not in text


# --- the menu --------------------------------------------------------------


def test_menu_lists_keys_and_opens_url(capsys) -> None:
    result, _, opened, _ = _menu(["x"])
    assert result is MenuExit.DONE
    assert opened.calls == ["https://example.com/login"]
    err = capsys.readouterr().err
    assert err == (
        "aws-sso — press a key:\n"
        "  u  copy username\n"
        "  p  copy password\n"
        "  t  copy MFA token\n"
        "  x  exit\n"
    )


def test_u_p_t_copy_on_demand_any_number_of_times(capsys) -> None:
    result, clip, _, _ = _menu(["u", "p", "u", "t", "t", "x"], times=(10.0, 40.0))
    assert result is MenuExit.DONE
    code1 = otp.totp(SECRET, at=10.0)
    code2 = otp.totp(SECRET, at=40.0)
    assert clip.copies == ["me@example.com", "hunter2", "me@example.com", code1, code2]
    err = capsys.readouterr().err
    assert "username copied\npassword copied\nusername copied\n" in err
    assert "MFA token copied (20s left)\nMFA token copied (20s left)\n" in err
    _assert_no_secret(err)
    assert code1 not in err and "me@example.com" not in err


def test_t_waits_for_the_next_window(capsys) -> None:
    # T=57 leaves 3s: wait, then compute the code at T=60.
    _, clip, _, sleep = _menu(["t", "x"], times=(57.0, 60.0))
    assert sleep.calls == [3]
    assert clip.copies == [otp.totp(SECRET, at=60.0)]
    err = capsys.readouterr().err
    assert "waiting 3s for the next code\nMFA token copied (30s left)\n" in err


def test_hidden_keys_are_not_listed_and_do_nothing(capsys) -> None:
    account = {"url": "u", "password": "hunter2"}
    _, clip, _, _ = _menu(["u", "t", "p", "x"], account=account)
    assert clip.copies == ["hunter2"]
    err = capsys.readouterr().err
    assert "copy username" not in err and "copy MFA token" not in err
    assert "  p  copy password\n" in err


def test_unknown_keys_are_ignored(capsys) -> None:
    result, clip, _, _ = _menu(["a", "\n", "\x1b[A", "U", " ", "x"])
    assert result is MenuExit.DONE
    assert clip.copies == []
    err = capsys.readouterr().err
    assert err.endswith("  x  exit\n")


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("x", MenuExit.DONE),
        ("q", MenuExit.DONE),
        ("\x1b", MenuExit.DONE),
        ("\x03", MenuExit.ABORT),
        ("\x04", MenuExit.ABORT),
    ],
)
def test_exit_keys(key: str, expected: MenuExit) -> None:
    result, _, _, _ = _menu([key])
    assert result is expected


def test_keyboard_interrupt_is_abort() -> None:
    def interrupt():
        raise KeyboardInterrupt

    result = run_login_menu(
        ACCOUNT,
        "aws-sso",
        open_login=False,
        read_key=interrupt,
        terminal_mode=Mock,
        isatty=lambda: True,
    )
    assert result is MenuExit.ABORT


def test_exit_label(capsys) -> None:
    _menu(["x"], exit_label="continue to new values")
    assert "  x  continue to new values\n" in capsys.readouterr().err


def test_failed_copy_names_field_never_value(capsys) -> None:
    clip = _Clipboard(accepts=False)
    _menu(["u", "p", "t", "x"], clip=clip)
    err = capsys.readouterr().err
    assert "username not copied (no clipboard available)\n" in err
    assert "password not copied (no clipboard available)\n" in err
    assert "MFA token not copied (no clipboard available)\n" in err
    _assert_no_secret(err)
    assert otp.totp(SECRET, at=10.0) not in err


def test_no_open_skips_browser() -> None:
    _, _, opened, _ = _menu(["x"], open_login=False)
    assert opened.calls == []


def test_not_a_tty_raises_before_opening() -> None:
    opened = _Recorder()
    with pytest.raises(NotATTY):
        run_login_menu(
            ACCOUNT,
            "aws-sso",
            open_login=True,
            open_url=opened,
            isatty=lambda: False,
        )
    assert opened.calls == []


# --- a login's command ------------------------------------------------------

COMMAND_LOGIN = {"command": ["aws", "sso", "login"], "id": "me@example.com", "mfa": SECRET}


class _Command:
    """A fake started command that counts ``stop`` calls and records what
    ``send`` gets and the resizes. ``send`` returns ``accepts``."""

    def __init__(self, *, accepts: bool = True) -> None:
        self.stops = 0
        self.resizes: list[tuple[int, int]] = []
        self.sent: list[bytes] = []
        self.accepts = accepts

    def send(self, data: bytes) -> bool:
        self.sent.append(data)
        return self.accepts

    def resize(self, rows: int, cols: int) -> None:
        self.resizes.append((rows, cols))

    def stop(self) -> None:
        self.stops += 1


class _Starter:
    """A fake ``start_command``: records each argv and the ``on_exit``,
    ``on_output`` and ``size`` it got, and returns ``command`` (a
    :class:`_Command` by default)."""

    def __init__(self, command: _Command | None = None, *, fails: bool = False) -> None:
        self.command = None if fails else command or _Command()
        self.argvs: list[list[str]] = []
        self.on_exit = None
        self.on_output = None
        self.size = None

    def __call__(self, argv, *, on_exit, on_output, size):
        self.argvs.append(argv)
        self.on_exit = on_exit
        self.on_output = on_output
        self.size = size
        return self.command


def test_command_starts_and_the_menu_shows_at_once(capsys) -> None:
    starter = _Starter()
    result, _, opened, _ = _menu(["x"], account=COMMAND_LOGIN, start_command=starter)
    assert result is MenuExit.DONE
    assert starter.argvs == [["aws", "sso", "login"]]
    assert opened.calls == []
    assert capsys.readouterr().err == (
        "aws-sso — press a key:\n  u  copy username\n  t  copy MFA token\n"
        "  i  type to the command\n  x  exit\n"
    )


def test_command_exit_prints_its_code_and_the_menu_stays(capsys) -> None:
    starter = _Starter()

    def keys():
        starter.on_exit(3)  # the child exits while the menu waits for a key
        yield "u"
        yield "x"

    result, clip, _, _ = _menu(keys(), account=COMMAND_LOGIN, start_command=starter)
    assert result is MenuExit.DONE
    assert clip.copies == ["me@example.com"]
    assert capsys.readouterr().err.endswith("aws exited with code 3\nusername copied\n")


def test_command_output_goes_to_stdout_and_its_pty_has_the_terminal_size(capsysbinary) -> None:
    starter = _Starter()

    def keys():
        starter.on_output(b"abc\x1b[0m\r\n")  # the reader thread passes a chunk on
        yield "x"

    _menu(
        keys(),
        account=COMMAND_LOGIN,
        start_command=starter,
        terminal_size=lambda: os.terminal_size((100, 30)),
    )
    assert starter.size == (30, 100)
    out, err = capsysbinary.readouterr()
    assert out == b"abc\x1b[0m\r\n"
    assert b"abc" not in err


@pytest.mark.parametrize(("key", "expected"), [("x", MenuExit.DONE), ("\x03", MenuExit.ABORT)])
def test_menu_exit_stops_the_command_and_still_clears_at_exit(
    exit_hooks: list, key: str, expected: MenuExit
) -> None:
    starter = _Starter()
    result, _, _, _ = _menu([key], account=COMMAND_LOGIN, start_command=starter)
    assert result is expected
    assert starter.command.stops == 1
    assert exit_hooks == [login_menu.clear_clipboard]


def test_keyboard_interrupt_stops_the_command() -> None:
    def interrupt():
        raise KeyboardInterrupt

    starter = _Starter()
    result = run_login_menu(
        COMMAND_LOGIN,
        "aws-sso",
        open_login=True,
        read_key=interrupt,
        terminal_mode=Mock,
        start_command=starter,
        isatty=lambda: True,
        stderr_isatty=lambda: False,
    )
    assert result is MenuExit.ABORT
    assert starter.command.stops == 1


def test_no_open_starts_no_command() -> None:
    starter = _Starter()
    _menu(["x"], account=COMMAND_LOGIN, open_login=False, start_command=starter)
    assert starter.argvs == []


def test_a_command_that_cannot_start_still_shows_the_menu(capsys) -> None:
    starter = _Starter(fails=True)
    result, clip, _, _ = _menu(["u", "i", "x"], account=COMMAND_LOGIN, start_command=starter)
    assert result is MenuExit.DONE
    assert clip.copies == ["me@example.com"]
    err = capsys.readouterr().err
    assert err.startswith("aws-sso — press a key:\n")
    assert "  i  " not in err
    assert "typing" not in err


# --- typing to the command ---------------------------------------------------

TYPING_LOGIN = {**COMMAND_LOGIN, "password": "hunter2"}


def test_typed_keys_go_to_the_command_until_enter(capsys) -> None:
    starter = _Starter()
    result, clip, _, _ = _menu(
        ["i", "a", "\x03", "\x04", "\n", "p", "x"], account=TYPING_LOGIN, start_command=starter
    )
    assert result is MenuExit.DONE
    assert starter.command.sent == [b"a", b"\x03", b"\x04", b"\n"]
    assert clip.copies == ["hunter2"]
    assert capsys.readouterr().err.endswith(
        "typing to aws; Enter ends\ntyping ended\npassword copied\n"
    )


def test_return_ends_the_typing_too() -> None:
    starter = _Starter()
    _, clip, _, _ = _menu(["i", "\r", "u", "x"], account=TYPING_LOGIN, start_command=starter)
    assert starter.command.sent == [b"\r"]
    assert clip.copies == ["me@example.com"]


def test_the_typing_key_does_nothing_after_the_command_exited(capsys) -> None:
    starter = _Starter()

    def keys():
        starter.on_exit(0)
        yield "i"
        yield "u"
        yield "x"

    _, clip, _, _ = _menu(keys(), account=TYPING_LOGIN, start_command=starter)
    assert starter.command.sent == []
    assert clip.copies == ["me@example.com"]
    assert "typing" not in capsys.readouterr().err


def test_the_command_exit_ends_the_typing(capsys) -> None:
    starter = _Starter()

    def keys():
        yield "i"
        starter.on_exit(0)
        yield "u"
        yield "x"

    _, clip, _, _ = _menu(keys(), account=TYPING_LOGIN, start_command=starter)
    assert starter.command.sent == []
    assert clip.copies == ["me@example.com"]
    assert capsys.readouterr().err.endswith(
        "typing to aws; Enter ends\naws exited with code 0; typing ended\nusername copied\n"
    )


def test_a_failed_send_ends_the_typing(capsys) -> None:
    starter = _Starter(_Command(accepts=False))
    _, clip, _, _ = _menu(["i", "a", "u", "x"], account=TYPING_LOGIN, start_command=starter)
    assert starter.command.sent == [b"a"]
    assert clip.copies == ["me@example.com"]
    assert capsys.readouterr().err.endswith(
        "typing to aws; Enter ends\ntyping ended\nusername copied\n"
    )


def test_a_command_that_exits_before_start_returns_gets_no_typing_key(capsys) -> None:
    class _ExitsAtOnce(_Starter):
        def __call__(self, argv, **kw):
            command = super().__call__(argv, **kw)
            self.on_exit(0)  # the watcher thread reports the exit first
            return command

    starter = _ExitsAtOnce()
    _menu(["i", "a", "x"], account=TYPING_LOGIN, start_command=starter)
    assert starter.command.sent == []
    err = capsys.readouterr().err
    assert "  i  " not in err
    assert "typing" not in err


def test_an_exit_after_the_menu_ended_writes_nothing() -> None:
    _, term, starter, _, _ = _region_menu(["x"])
    data = term.data
    starter.on_exit(0)
    assert term.data == data
    assert starter.command.resizes == []


def test_a_url_login_has_no_typing_key(capsys) -> None:
    _, clip, _, _ = _menu(["i", "u", "x"])
    assert clip.copies == ["me@example.com"]
    err = capsys.readouterr().err
    assert "  i  " not in err
    assert "typing" not in err


# --- k: one security key exchange -------------------------------------------


class _SecurityKey:
    """A fake ``security_key``: says ``lines`` through the menu's ``say``,
    then returns the next of ``results``."""

    def __init__(self, *results: bool, lines: tuple[str, ...] = ("site: one line",)) -> None:
        self.results = list(results)
        self.lines = lines
        self.calls = 0

    def __call__(self, say) -> bool:
        self.calls += 1
        for line in self.lines:
            say(line)
        return self.results.pop(0)


PASSKEY_ACCOUNT = {**ACCOUNT, "passkey": {"rp_id": "example.com"}}


def _full_menu(k_line: str) -> str:
    return (
        "aws-sso — press a key:\n"
        "  u  copy username\n"
        "  p  copy password\n"
        "  t  copy MFA token\n"
        f"{k_line}"
        "  x  exit\n"
    )


@pytest.mark.parametrize(
    ("account", "label"),
    [(PASSKEY_ACCOUNT, "use security key"), (ACCOUNT, "register security key")],
    ids=["passkey", "no passkey"],
)
def test_k_line_names_use_or_register_by_the_passkey(capsys, account, label) -> None:
    _menu(["x"], account, security_key=_SecurityKey())
    assert capsys.readouterr().err == _full_menu(f"  k  {label}\n")


def test_without_security_key_there_is_no_k_line_and_k_does_nothing(capsys) -> None:
    _, clip, _, _ = _menu(["k", "u", "x"], PASSKEY_ACCOUNT)
    assert clip.copies == ["me@example.com"]
    assert capsys.readouterr().err == _full_menu("") + "username copied\n"


def test_k_runs_one_exchange_and_shows_the_menu_again(capsys) -> None:
    key = _SecurityKey(True, lines=("site: first", "site: second"))
    result, clip, _, _ = _menu(["k", "u", "x"], PASSKEY_ACCOUNT, security_key=key)
    assert result is MenuExit.DONE
    assert key.calls == 1
    assert clip.copies == ["me@example.com"]
    menu = _full_menu("  k  use security key\n")
    assert capsys.readouterr().err == (
        menu + "site: first\nsite: second\n" + menu + "username copied\n"
    )


def test_after_a_failed_exchange_the_menu_still_answers(capsys) -> None:
    key = _SecurityKey(False, False)
    result, clip, _, _ = _menu(["k", "u", "p", "t", "k", "x"], PASSKEY_ACCOUNT, security_key=key)
    assert result is MenuExit.DONE
    assert key.calls == 2
    assert clip.copies == ["me@example.com", "hunter2", otp.totp(SECRET, at=10.0)]
    assert capsys.readouterr().err.count(_full_menu("  k  use security key\n")) == 3


@pytest.mark.parametrize(
    ("ok", "label"), [(True, "use security key"), (False, "register security key")]
)
def test_a_successful_register_switches_the_k_line_to_use(capsys, ok: bool, label: str) -> None:
    _menu(["k", "x"], ACCOUNT, security_key=_SecurityKey(ok))
    err = capsys.readouterr().err
    first = _full_menu("  k  register security key\n")
    assert err == first + "site: one line\n" + _full_menu(f"  k  {label}\n")


def test_k_while_typing_goes_to_the_command() -> None:
    key = _SecurityKey()
    starter = _Starter()
    _menu(["i", "k", "\n", "x"], account=TYPING_LOGIN, start_command=starter, security_key=key)
    assert starter.command.sent == [b"k", b"\n"]
    assert key.calls == 0


# --- region mode: the command's output above a fixed menu -------------------

COMMAND_MENU = [
    "aws-sso — press a key:",
    "  u  copy username",
    "  t  copy MFA token",
    "  i  type to the command",
    "  x  exit",
]
# The menu once the command has exited: without the typing key.
EXITED_MENU = [line for line in COMMAND_MENU if not line.startswith("  i ")]


def _status_row(text: str, row: int = 20) -> bytes:
    """What the screen writes to put ``text`` on the status row of an 80×20 terminal."""
    return b"\x1b7" + f"\x1b[{row};1H".encode() + b"\x1b[m\x1b[2K" + text.encode() + b"\x1b8"


def _menu_rows(menu: list[str], status: str = "") -> bytes:
    """What the screen writes to draw ``menu`` and ``status`` in the bottom
    rows of an 80×20 terminal."""
    lines = [*menu, status]
    return b"".join(_status_row(line, 21 - len(lines) + i) for i, line in enumerate(lines))


class _Screen:
    """A recording terminal for region mode, of a settable size."""

    def __init__(self, columns: int = 80, lines: int = 20) -> None:
        self.data = b""
        self.size = os.terminal_size((columns, lines))

    def write(self, data: bytes) -> None:
        self.data += data


def _region_menu(keys, account=COMMAND_LOGIN, *, term=None, starter=None, **kw):
    term = term or _Screen()
    starter = starter or _Starter()
    result, clip, opened, sleep = _menu(
        keys,
        account,
        start_command=starter,
        terminal_size=lambda: term.size,
        write_screen=term.write,
        stderr_isatty=True,
        **kw,
    )
    return result, term, starter, clip, sleep


def _exit_redraw(status: str = "") -> bytes:
    """What the screen writes when the command exits: the redraw of a resize
    (``login_screen.Screen.set_menu``) for the menu without the typing key."""
    return (
        b"\x1b7\x1b[r\x1b8"
        + b"\x1bD" * 5
        + b"\x1b[5A"
        + b"\x1b7\x1b[1;15r\x1b8\x1b[J"
        + _menu_rows(EXITED_MENU, status)
    )


def test_region_mode_the_command_exit_takes_the_typing_key_off_the_menu() -> None:
    starter = _Starter()

    def keys():
        starter.on_exit(0)
        yield "i"
        yield "x"

    _, term, _, _, _ = _region_menu(keys(), starter=starter)
    assert term.data.count(_exit_redraw()) == 1
    assert starter.command.resizes == [(15, 80)]  # the pty grows with the region
    assert starter.command.sent == []
    assert term.data.endswith(_status_row("aws exited with code 0") + b"\x1b[r\x1b[16;1H\x1b[J")


def test_region_mode_typed_keys_reach_nothing_but_the_command() -> None:
    # Menu keys, exit keys, Esc and an arrow key are passed on, not acted on.
    keys = ["i", "u", "p", "t", "x", "q", "\x1b", "\x1b[A", "Z", "\n", "x"]
    term = _Screen()
    starter = _Starter()
    result, _, _, clip, sleep = _region_menu(keys, TYPING_LOGIN, term=term, starter=starter)
    assert result is MenuExit.DONE
    assert starter.command.sent == [key.encode() for key in keys[1:10]]
    assert clip.copies == []
    assert sleep.calls == []
    assert _status_row("typing to aws; Enter ends") + _status_row("typing ended") in term.data
    assert b"Z" not in term.data
    assert b"\x1b[A" not in term.data


def test_region_mode_draws_the_menu_in_the_bottom_rows(capsysbinary) -> None:
    def keys():
        starter.on_output(b"\x1b[31mopen this url\r\n")
        yield "x"

    starter = _Starter()
    _, term, _, _, _ = _region_menu(keys(), starter=starter)
    assert term.data.startswith(
        b"\n" * 6 + b"\x1b[1;14r" + _menu_rows(COMMAND_MENU) + b"\x1b[14;1H"
    )
    assert b"\x1b[14;1H\x1b[31mopen this url\r\n\x1b[r" in term.data
    assert starter.size == (14, 80)  # the region's size
    assert capsysbinary.readouterr() == (b"", b"")


def test_region_mode_status_lines_replace_the_status_row(capsysbinary) -> None:
    starter = _Starter()

    def keys():
        yield "u"
        starter.on_exit(3)
        yield "t"
        yield "x"

    _, term, _, clip, _ = _region_menu(keys(), starter=starter, times=(57.0, 60.0))
    assert clip.copies == ["me@example.com", otp.totp(SECRET, at=60.0)]
    after_open = term.data.split(b"\x1b[14;1H", 1)[1]
    assert after_open == (
        _status_row("username copied")
        + _exit_redraw("username copied")
        + _status_row("aws exited with code 3")
        + _status_row("waiting 3s for the next code")
        + _status_row("MFA token copied (30s left)")
        + b"\x1b[r\x1b[16;1H\x1b[J"
    )
    assert capsysbinary.readouterr() == (b"", b"")


def test_region_mode_k_lines_replace_the_status_row_and_the_menu_is_redrawn(
    capsysbinary,
) -> None:
    key = _SecurityKey(True, lines=("site: ready", "site: signed in"))
    _, term, _, _, _ = _region_menu(["k", "x"], security_key=key)
    register = [*COMMAND_MENU[:3], "  k  register security key", *COMMAND_MENU[3:]]
    use = [*COMMAND_MENU[:3], "  k  use security key", *COMMAND_MENU[3:]]
    after_open = term.data.split(_menu_rows(register), 1)[1]
    status = _status_row("site: ready") + _status_row("site: signed in")
    assert after_open.startswith(b"\x1b[13;1H" + status)
    assert _menu_rows(use, "site: signed in") in after_open
    assert capsysbinary.readouterr() == (b"", b"")


def test_region_mode_a_command_exit_during_k_keeps_the_question(capsysbinary) -> None:
    """The command exits while ``k`` waits on its question: the status row
    keeps the question until the exchange ends, then says the exit."""
    term = _Screen()
    starter = _Starter()
    question = "example.com: sign in with the stored passkey; approve? [space/y]"
    status_rows = []

    def security_key(say) -> bool:
        say(question)
        starter.on_exit(0)
        status_rows.append(term.data.rsplit(b"\x1b[2K", 1)[1])
        say("site: signed in to example.com")
        return True

    _region_menu(["k", "x"], term=term, starter=starter, security_key=security_key)
    assert status_rows == [question.encode() + b"\x1b8"]
    tail = term.data.split(_status_row("site: signed in to example.com"), 1)[1]
    assert tail.startswith(_status_row("site: signed in to example.com; aws exited with code 0"))
    assert capsysbinary.readouterr() == (b"", b"")


@pytest.mark.parametrize(
    "result",
    [
        "site: signed in to example.com",
        "site: no request within 120s",
        "error: example.com: cannot store the passkey: disk full",
        "refused before asking: origin mismatch",
    ],
)
def test_region_mode_a_command_exit_during_k_keeps_the_result_line(result: str) -> None:
    """The last status line after the exchange holds its result and the exit."""
    term = _Screen()
    starter = _Starter()

    def security_key(say) -> bool:
        say("example.com: approve? [space/y]")
        starter.on_exit(0)
        say(result)
        return False

    _region_menu(["k", "x"], term=term, starter=starter, security_key=security_key)
    rows = term.data.split(b"\x1b[2K")
    combined = f"{result}; aws exited with code 0".encode()
    assert any(row.startswith(combined + b"\x1b8") for row in rows)
    assert not any(row.startswith(b"aws exited with code 0") for row in rows)


@pytest.mark.parametrize("interrupted", [False, True], ids=["ends", "ctrl-c"])
def test_plain_mode_a_command_exit_during_k_is_said_at_once(capsys, interrupted: bool) -> None:
    """In plain mode no line replaces another, so the exit line comes at
    once, before the exchange ends, and also when Ctrl-C ends the menu."""
    starter = _Starter()

    def security_key(say) -> bool:
        say("example.com: approve? [space/y]")
        starter.on_exit(0)
        say("before the end")
        if interrupted:
            raise KeyboardInterrupt
        return True

    _menu(["k", "x"], COMMAND_LOGIN, start_command=starter, security_key=security_key)
    err = capsys.readouterr().err
    assert "approve? [space/y]\naws exited with code 0\nbefore the end\n" in err


def test_region_mode_errors_and_failed_copies_replace_the_status_row(capsysbinary) -> None:
    account = {"command": ["aws"], "password": "hunter2", "mfa": "not!base32"}
    _, term, _, _, _ = _region_menu(["t", "p", "x"], account, clip=_Clipboard(accepts=False))
    assert (
        _status_row("error: aws-sso: OTPSecretError: mfa secret is not valid base32") in term.data
    )
    assert _status_row("password not copied (no clipboard available)") in term.data
    assert capsysbinary.readouterr() == (b"", b"")


def _interrupt():
    raise KeyboardInterrupt
    yield  # a generator, so the menu's first read raises


def _boom():
    raise RuntimeError("read failed")
    yield


@pytest.mark.parametrize(
    "keys", [["x"], ["q"], ["\x1b"], ["\x03"], ["\x04"], _interrupt()], ids=repr
)
def test_region_mode_every_exit_resets_the_region(keys) -> None:
    before = signal.getsignal(signal.SIGWINCH)
    _, term, starter, _, _ = _region_menu(keys)
    assert term.data.count(b"\x1b[r") == 1
    assert term.data.endswith(b"\x1b[r\x1b[15;1H\x1b[J")
    assert starter.command.stops == 1
    assert signal.getsignal(signal.SIGWINCH) is before


def test_region_mode_an_exception_still_resets_the_region() -> None:
    before = signal.getsignal(signal.SIGWINCH)
    term = _Screen()
    starter = _Starter()
    with pytest.raises(RuntimeError):
        _region_menu(_boom(), term=term, starter=starter)
    assert term.data.endswith(b"\x1b[r\x1b[15;1H\x1b[J")
    assert starter.command.stops == 1
    assert signal.getsignal(signal.SIGWINCH) is before


def test_region_mode_a_failed_screen_open_raises_its_own_error(monkeypatch) -> None:
    def fail() -> None:
        raise OSError("pipe failed")

    monkeypatch.setattr(login_screen.os, "pipe", fail)
    starter = _Starter()
    with pytest.raises(OSError, match="pipe failed"):
        _region_menu(["x"], starter=starter)
    assert starter.argvs == []


def test_region_mode_a_resize_redraws_and_resizes_the_pty() -> None:
    term = _Screen()
    starter = _Starter()

    def keys():
        term.size = os.terminal_size((100, 30))
        os.kill(os.getpid(), signal.SIGWINCH)
        for _ in range(500):
            if starter.command.resizes:
                break
            threading.Event().wait(0.01)
        yield "x"

    _region_menu(keys(), term=term, starter=starter)
    assert starter.command.resizes == [(24, 100)]
    assert b"\x1b7\x1b[1;24r\x1b8\x1b[J" + _status_row(COMMAND_MENU[0], 25) in term.data
    assert term.data.endswith(b"\x1b[r\x1b[25;1H\x1b[J")


def _pty_of_size(columns: int, lines: int) -> tuple[int, int]:
    master, slave = os.openpty()
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", lines, columns, 0, 0))
    return master, slave


@pytest.fixture
def menu_streams(monkeypatch):
    """Point stdin, stdout and stderr at descriptors the test picks:
    ``set(stdin=..., stdout=..., stderr=...)`` takes a descriptor or None
    (no descriptor). ``LINES`` and ``COLUMNS`` hold a wrong size."""
    opened: list[int] = []

    class _NoDescriptor:
        def fileno(self) -> int:
            raise io.UnsupportedOperation("fileno")

    def set_streams(**fds: int | None) -> None:
        for name, fd in fds.items():
            stream = _NoDescriptor() if fd is None else open(fd, "w", closefd=False)  # noqa: SIM115
            monkeypatch.setattr(sys, name, stream)

    def pty(columns: int, lines: int) -> int:
        master, slave = _pty_of_size(columns, lines)
        opened.extend((master, slave))
        return slave

    def pipe() -> int:
        read, write = os.pipe()
        opened.extend((read, write))
        return write

    monkeypatch.setenv("LINES", "50")
    monkeypatch.setenv("COLUMNS", "200")
    yield set_streams, pty, pipe
    for fd in opened:
        os.close(fd)


@pytest.mark.parametrize(
    ("stdin", "stdout", "stderr", "expected"),
    [
        ("pty", "pipe", "menu", (100, 12)),  # km login aws-sso > log
        ("pty", "menu", "menu", (100, 12)),
        ("pipe", "pty", "menu", (100, 12)),  # stdout on another terminal
        ("pty", "menu", "pipe", (100, 12)),  # plain mode: stdout's size
        ("menu", "pipe", "pipe", (100, 12)),
        ("none", "none", "none", (80, 24)),
        ("pipe", "pipe", "pipe", (80, 24)),
    ],
)
def test_menu_terminal_size_asks_stderr_first_and_ignores_lines_and_columns(
    menu_streams, stdin: str, stdout: str, stderr: str, expected: tuple[int, int]
) -> None:
    set_streams, pty, pipe = menu_streams
    fds = {"menu": lambda: pty(100, 12), "pty": lambda: pty(70, 40), "pipe": pipe}
    set_streams(
        **{
            name: None if kind == "none" else fds[kind]()
            for name, kind in (("stdin", stdin), ("stdout", stdout), ("stderr", stderr))
        }
    )
    assert login_menu.menu_terminal_size() == os.terminal_size(expected)


def test_terminal_size_comes_from_the_menu_terminal_when_stdout_is_redirected(
    menu_streams,
) -> None:
    # stderr is on a 100×12 terminal, stdout on a pipe; ``terminal_size``
    # is the default.
    set_streams, pty, pipe = menu_streams
    set_streams(stderr=pty(100, 12), stdout=pipe())
    term = _Screen()
    starter = _Starter()
    _menu(["x"], COMMAND_LOGIN, start_command=starter, write_screen=term.write, stderr_isatty=True)
    assert starter.size == (6, 100)  # 12 rows less the 6 menu rows
    assert term.data.startswith(b"\n" * 6 + b"\x1b[1;6r")
    assert term.data.endswith(b"\x1b[r\x1b[7;1H\x1b[J")


def test_region_mode_a_resize_during_start_reaches_the_pty() -> None:
    term = _Screen()

    class _SlowStart(_Starter):
        def __call__(self, argv, **kw):
            # The resize comes while the command starts; its redraw runs on
            # the screen thread.
            term.size = os.terminal_size((100, 30))
            os.kill(os.getpid(), signal.SIGWINCH)
            threading.Event().wait(0.2)
            return super().__call__(argv, **kw)

    starter = _SlowStart()

    def keys():
        for _ in range(500):
            if starter.command.resizes:
                break
            threading.Event().wait(0.01)
        yield "x"

    _region_menu(keys(), term=term, starter=starter)
    assert starter.size == (14, 80)
    assert starter.command.resizes == [(24, 100)]


@pytest.mark.parametrize(
    ("account", "lines", "stderr_isatty"),
    [(ACCOUNT, 20, True), (COMMAND_LOGIN, 7, True), (COMMAND_LOGIN, 20, False)],
    ids=["url", "too-small", "stderr-not-a-terminal"],
)
def test_plain_mode_writes_no_region(account, lines: int, stderr_isatty: bool, capsys) -> None:
    term = _Screen(lines=lines)
    starter = _Starter()
    _menu(
        ["x"],
        account,
        start_command=starter,
        terminal_size=lambda: term.size,
        write_screen=term.write,
        stderr_isatty=stderr_isatty,
    )
    assert term.data == b""
    assert capsys.readouterr().err.startswith("aws-sso — press a key:\n")


def test_invalid_mfa_reported_on_t_and_menu_stays_up(capsys) -> None:
    account = {"url": "u", "password": "hunter2", "mfa": "not!base32"}
    result, clip, _, _ = _menu(["t", "p", "x"], account=account)
    assert result is MenuExit.DONE
    assert clip.copies == ["hunter2"]
    err = capsys.readouterr().err
    assert "error: aws-sso: OTPSecretError: mfa secret is not valid base32\n" in err
    assert "not!base32" not in err


# --- clearing the clipboard ----------------------------------------------


def test_menu_clears_only_at_process_exit(exit_hooks: list) -> None:
    _, clip, _, _ = _menu(["p", "t", "x"])
    assert clip.clears == 0
    assert exit_hooks == [login_menu.clear_clipboard]


def test_exit_hook_is_registered_once(exit_hooks: list) -> None:
    _menu(["x"])
    _menu(["x"])
    assert exit_hooks == [login_menu.clear_clipboard]


def test_clear_clipboard_at_exit_is_thread_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each registration yields mid-call, so without the lock every thread
    # passes the check before any of them sets the flag.
    registered: list = []

    def register(callback) -> None:
        threading.Event().wait(0.05)
        registered.append(callback)

    monkeypatch.setattr(login_menu, "_at_exit", register)
    threads = [threading.Thread(target=login_menu.clear_clipboard_at_exit) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert not any(thread.is_alive() for thread in threads)
    assert registered == [login_menu.clear_clipboard]


def test_failed_exit_hook_registration_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    registered: list = []
    outcomes = [RuntimeError("register failed"), None]

    def register(callback) -> None:
        outcome = outcomes.pop(0)
        if outcome is not None:
            raise outcome
        registered.append(callback)

    monkeypatch.setattr(login_menu, "_at_exit", register)
    with pytest.raises(RuntimeError):
        login_menu.clear_clipboard_at_exit()
    login_menu.clear_clipboard_at_exit()
    login_menu.clear_clipboard_at_exit()
    assert registered == [login_menu.clear_clipboard]


def test_not_a_tty_registers_no_exit_hook(exit_hooks: list) -> None:
    with pytest.raises(NotATTY):
        _menu(["x"], isatty=False)
    assert exit_hooks == []


def test_clear_clipboard_is_unconditional(capsys) -> None:
    clip = _Clipboard()
    login_menu.clear_clipboard(clip.clear)
    assert clip.clears == 1
    assert capsys.readouterr().err == "clipboard cleared\n"


def test_clear_clipboard_that_fails_says_so(capsys) -> None:
    login_menu.clear_clipboard(lambda: False)
    assert capsys.readouterr().err == "clipboard not cleared (no clipboard available)\n"


def test_clear_clipboard_that_raises_does_not_propagate(capsys) -> None:
    def boom() -> bool:
        raise OSError("gone")

    login_menu.clear_clipboard(boom)
    assert capsys.readouterr().err == "clipboard not cleared (no clipboard available)\n"


# --- read_key --------------------------------------------------------------


@pytest.fixture
def pty_pair():
    master, slave = os.openpty()
    yield master, slave
    os.close(master)
    os.close(slave)


_QUIET = termios.ECHO | termios.ICANON


@pytest.mark.parametrize("end", ["x", "interrupt", "error"])
def test_typing_mode_keeps_km_terminal_quiet_between_reads(pty_pair, end: str) -> None:
    """With a real pty as km's terminal, each next key arrives while km
    handles the one before. ECHO and ICANON stay off while the menu runs,
    ISIG too from ``i`` to Enter, nothing is echoed, and the earlier mode
    comes back on every exit path."""
    master, slave = pty_pair
    before = termios.tcgetattr(slave)
    modes: list[tuple[str, int]] = []
    echoed: list[bytes] = []
    later = [b"\x03", b"\x04", b"\r", b"u", end.encode()]

    def next_key_arrives(what: str) -> None:
        modes.append((what, termios.tcgetattr(slave)[3] & (_QUIET | termios.ISIG)))
        os.write(master, later.pop(0))
        if select.select([master], [], [], 0.05)[0]:
            echoed.append(os.read(master, 100))

    class Command(_Command):
        def send(self, data: bytes) -> bool:
            # ICRNL: the pty reads the Enter key (\r) as \n.
            if data == b"\n" and end == "interrupt":
                raise KeyboardInterrupt
            if data == b"\n" and end == "error":
                raise RuntimeError("send failed")
            next_key_arrives(f"send {data!r}")
            return super().send(data)

    def copy(value: str) -> bool:
        next_key_arrives("copy")
        return True

    def read_key() -> str:
        # A key held for a line (ICANON on) is never readable: fail, not hang.
        assert select.select([slave], [], [], 2)[0], "the next key is not readable"
        return login_menu.read_key(slave)

    os.write(master, b"iS")  # typed before the menu starts, so echoed
    assert os.read(master, 100) == b"iS"
    starter = _Starter(Command())
    run = functools.partial(
        run_login_menu,
        TYPING_LOGIN,
        "aws-sso",
        open_login=True,
        read_key=read_key,
        terminal_mode=functools.partial(login_menu.TerminalMode, slave),
        copy=copy,
        start_command=starter,
        isatty=lambda: True,
        stderr_isatty=lambda: False,
    )
    if end == "error":
        with pytest.raises(RuntimeError):
            run()
    else:
        assert run() is (MenuExit.DONE if end == "x" else MenuExit.ABORT)
    typing = [("send b'S'", 0), ("send b'\\x03'", 0), ("send b'\\x04'", 0)]
    if end == "x":
        assert starter.command.sent == [b"S", b"\x03", b"\x04", b"\n"]
        assert modes == [*typing, ("send b'\\n'", 0), ("copy", termios.ISIG)]
    else:
        assert modes == typing
    assert echoed == []
    assert termios.tcgetattr(slave) == before


def _type_later(master: int, data: bytes) -> None:
    """Send ``data`` once read_key has put the pty in cbreak, as a keypress would."""
    threading.Timer(0.1, os.write, (master, data)).start()


def test_read_key_reads_one_key_without_enter(pty_pair) -> None:
    master, slave = pty_pair
    before = termios.tcgetattr(slave)
    os.write(master, b"p")  # typed ahead, in canonical mode: still read at once
    assert login_menu.read_key(slave) == "p"
    # With ISIG on, the line discipline would turn Ctrl-C into a signal.
    _type_later(master, b"\x03")
    assert login_menu.read_key(slave) == "\x03"
    assert termios.tcgetattr(slave) == before


def test_read_key_returns_escape_sequence_whole(pty_pair) -> None:
    master, slave = pty_pair
    os.write(master, b"\x1b[A")
    assert login_menu.read_key(slave) == "\x1b[A"
    os.write(master, b"\x1b")
    assert login_menu.read_key(slave) == "\x1b"


@pytest.mark.parametrize("key", ["é", "€", "🔑"])
def test_read_key_returns_a_utf8_character_whole(pty_pair, key: str) -> None:
    # A key typed to a login command goes on as ``key.encode()``.
    master, slave = pty_pair
    os.write(master, key.encode() + b"p")
    assert login_menu.read_key(slave) == key
    assert login_menu.read_key(slave) == "p"


def _read_key_within(fd: int, seconds: float = 2.0) -> str:
    """``read_key(fd)``, failing the test when it waits longer than ``seconds``."""
    keys: list[str] = []
    reader = threading.Thread(target=lambda: keys.append(login_menu.read_key(fd)), daemon=True)
    reader.start()
    reader.join(seconds)
    assert keys, "read_key waited for a later key"
    return keys[0]


@pytest.mark.parametrize(
    ("typed", "keys"),
    [
        (b"\xffx", ["�", "x"]),  # not a lead byte
        (b"\x80x", ["�", "x"]),  # a continuation byte with no lead byte
        (b"\xc3x", ["�", "x"]),  # one continuation byte missing
        (b"\xe2\x82x", ["�", "x"]),
        (b"\xf0\x9f\x94x", ["�", "x"]),
        (b"\xc3\xc3\xa9", ["�", "é"]),  # a new character where one should continue
        (b"\xe0\x80x", ["�", "�", "x"]),  # a byte this lead byte cannot take
        (b"\xc3\x1b[A", ["�", "\x1b[A"]),  # an escape sequence after it
        (b"\xc3", ["�"]),  # nothing after it: no wait for a later key
    ],
)
def test_read_key_rejects_malformed_utf8_without_consuming_next_key(
    pty_pair, typed: bytes, keys: list[str]
) -> None:
    master, slave = pty_pair
    before = termios.tcgetattr(slave)
    os.write(master, typed)
    assert [_read_key_within(slave) for _ in keys] == keys
    assert termios.tcgetattr(slave) == before
    os.write(master, b"q")
    assert _read_key_within(slave) == "q"


def test_read_key_ends_a_character_at_end_of_file(pty_pair, monkeypatch) -> None:
    _, slave = pty_pair
    reads = iter([b"\xe2", b"\x82", b""])
    monkeypatch.setattr(login_menu.os, "read", lambda fd, n: next(reads))
    monkeypatch.setattr(login_menu.select, "select", lambda r, w, x, timeout: (r, w, x))
    assert login_menu.read_key(slave) == "�"


def test_read_key_restores_mode_on_a_failed_continuation_read(pty_pair, monkeypatch) -> None:
    master, slave = pty_pair
    before = termios.tcgetattr(slave)
    real_read = os.read

    def read(fd: int, n: int) -> bytes:
        monkeypatch.setattr(login_menu.os, "read", boom)
        return real_read(fd, n)

    def boom(fd: int, n: int) -> bytes:
        raise OSError("read failed")

    os.write(master, b"\xc3\xa9")
    monkeypatch.setattr(login_menu.os, "read", read)
    with pytest.raises(OSError):
        login_menu.read_key(slave)
    assert termios.tcgetattr(slave) == before


def test_read_key_restores_mode_on_exception(pty_pair, monkeypatch) -> None:
    _, slave = pty_pair
    before = termios.tcgetattr(slave)

    def boom(fd, n):
        raise OSError("read failed")

    monkeypatch.setattr(login_menu.os, "read", boom)
    with pytest.raises(OSError):
        login_menu.read_key(slave)
    assert termios.tcgetattr(slave) == before


# --- km login --------------------------------------------------------------


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = LoadedConfig(
        path=tmp_path / "config.yaml",
        project_dir=tmp_path,
        directories=Directories(),
    )
    monkeypatch.setattr(_login, "resolve_config_path", lambda explicit: str(cfg.path))
    monkeypatch.setattr(_login, "load_config", lambda path: cfg)
    monkeypatch.setattr(_login, "resolve_project", lambda: Project(dir=tmp_path))
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    return manifests


def _args(slug="aws-sso", no_open=False) -> argparse.Namespace:
    return argparse.Namespace(config=None, slug=slug, no_open=no_open)


def _manifest(login: str, password: str | None = None) -> str:
    """A manifest with ``login: <login>`` (a flow mapping) and, when
    ``password`` is given, the secret ``password`` that ``login.password``
    names with a ``$ref``."""
    if password is None:
        return f"service: x\nlogin: {login}\n"
    login = login[:-1] + ", password: {$ref: '#/secrets/password'}}"
    return f"service: x\nlogin: {login}\nsecrets:\n  password: {password}\n"


def _login_run(args, keys=("x",), *, isatty=True, clip=None, starter=None):
    clip = clip or _Clipboard()
    opened = _Recorder()
    it = iter(keys)
    rc = _login.run(
        args,
        read_key=lambda: next(it),
        terminal_mode=Mock,
        copy=clip.copy,
        open_url=opened,
        start_command=starter or _Starter(),
        now=lambda: 10.0,
        sleep=_Recorder(),
        isatty=lambda: isatty,
        stderr_isatty=lambda: False,
    )
    return rc, clip, opened


def test_km_login_happy_path(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(
        _manifest(f"{{id: me, mfa: {SECRET}, url: 'https://example.com/'}}", "hunter2")
    )
    rc, clip, opened = _login_run(_args(), keys=("u", "p", "t", "x"))
    assert rc == 0
    assert opened.calls == ["https://example.com/"]
    assert clip.copies == ["me", "hunter2", otp.totp(SECRET, at=10.0)]
    out, err = capsys.readouterr()
    assert out == ""
    assert err.startswith("aws-sso — press a key:\n")
    _assert_no_secret(err)


def test_km_login_ref_uses_the_referenced_login_and_its_password(project: Path) -> None:
    (project / "apple-user.yaml").write_text(
        _manifest("{id: me, url: 'https://appleid.apple.com/'}", "hunter2")
    )
    (project / "apple-api.yaml").write_text(
        "service: x\nlogin: {$ref: 'apple-user.yaml#/login'}\nsecrets:\n  password: not-this-one\n"
    )
    rc, clip, opened = _login_run(_args("apple-api"), keys=("u", "p", "x"))
    assert rc == 0
    assert opened.calls == ["https://appleid.apple.com/"]
    assert clip.copies == ["me", "hunter2"]


def test_km_login_copies_secrets_named_by_refs(project: Path) -> None:
    (project / "s3.yaml").write_text(
        "service: x\nlogin: {url: 'http://localhost:9001', id: {$ref: '#/secrets/access_key_id'}, "
        "password: {$ref: '#/secrets/secret_access_key'}}\n"
        "secrets:\n  access_key_id: AKID\n  secret_access_key: hunter2\n"
    )
    rc, clip, opened = _login_run(_args("s3"), keys=("u", "p", "x"))
    assert rc == 0
    assert opened.calls == ["http://localhost:9001"]
    assert clip.copies == ["AKID", "hunter2"]


def test_km_login_k_runs_km_key_for_the_slug(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    (project / "aws-sso.yaml").write_text(_manifest("{url: u, id: me}"))
    calls = []

    def exchange(*args, **kwargs):
        calls.append((args, kwargs))
        kwargs["say"]("site: one line")
        return 0

    monkeypatch.setattr(_key, "exchange", exchange)
    rc, _, _ = _login_run(_args(), keys=("k", "x"))
    assert rc == 0
    [(args, kwargs)] = calls
    cfg = _login.load_config(None)
    assert args == (cfg, project, "aws-sso", None)
    assert kwargs.keys() == {"say", "register"} and kwargs["register"] is True
    err = capsys.readouterr().err
    assert "site: one line\n" in err
    assert err.endswith("  k  use security key\n  x  exit\n")


def test_km_login_k_without_a_timeout_says_the_error_and_keeps_the_menu(
    project: Path, capsys
) -> None:
    """The real exchange fails (no ``key.timeout_seconds``): the menu says
    the error, keeps ``register security key`` and still copies."""
    (project / "aws-sso.yaml").write_text(_manifest("{url: u, id: me}"))
    rc, clip, _ = _login_run(_args(), keys=("k", "u", "x"))
    assert rc == 0
    assert clip.copies == ["me"]
    menu = "aws-sso — press a key:\n  u  copy username\n  k  register security key\n  x  exit\n"
    assert capsys.readouterr().err == (
        menu + "error: config.yaml: key.timeout_seconds is required by km key "
        "(a positive number of seconds)\n" + menu + "username copied\n"
    )


def _lock(path: Path, outside: Path) -> str:
    path.write_bytes(GIT_CRYPT_HEADER + b"x")
    return "is git-crypt ciphertext"


def _leave_the_project(path: Path, outside: Path) -> str:
    target = outside / "site.yaml"
    target.write_text(path.read_text())
    path.unlink()
    path.symlink_to(target)
    return "is outside the project directory"


@pytest.mark.parametrize("change", [_lock, _leave_the_project], ids=["git-crypt", "symlink"])
def test_k_on_a_locked_manifest_says_the_error_and_keeps_the_menu(
    project: Path, tmp_path_factory: pytest.TempPathFactory, change, capsys
) -> None:
    """The manifest changes while the menu is open so that km cannot read
    it; ``k`` then says an ``error:`` line and the menu still answers."""
    path = project / "aws-sso.yaml"
    path.write_text(_manifest("{url: u, id: me}"))
    outside = tmp_path_factory.mktemp("outside")
    said = []

    def keys():
        yield "u"
        said.append(change(path, outside))
        yield from ("k", "u", "x")

    rc, clip, _ = _login_run(_args(), keys=keys())
    assert rc == 0
    assert clip.copies == ["me", "me"]
    err = capsys.readouterr().err
    [line] = [line for line in err.splitlines() if line.startswith("error: ")]
    assert said[0] in line
    assert err.endswith("  k  register security key\n  x  exit\nusername copied\n")


def test_km_login_without_password_offers_the_id_and_the_totp_only(project: Path, capsys) -> None:
    # F-177 D9: `secrets.password` is not the login's password.
    (project / "aws-sso.yaml").write_text(
        f"service: x\nlogin: {{url: u, id: me, mfa: {SECRET}}}\nsecrets:\n  password: hunter2\n"
    )
    rc, clip, _ = _login_run(_args(), keys=("u", "t", "x"))
    assert rc == 0
    assert clip.copies == ["me", otp.totp(SECRET, at=10.0)]
    err = capsys.readouterr().err
    assert (
        "aws-sso — press a key:\n  u  copy username\n  t  copy MFA token\n"
        "  k  register security key\n  x  exit\n"
    ) in err
    _assert_no_secret(err)


def test_km_login_password_must_be_a_string(project: Path, capsys) -> None:
    # F-177 D5: a value of another type is an error naming the reference.
    path = project / "aws-sso.yaml"
    path.write_text(_manifest("{url: 'https://example.com/'}", "123"))
    rc, _, opened = _login_run(_args())
    assert rc == 1
    assert opened.calls == []
    err = capsys.readouterr().err
    assert "`login.password` must be a string (read through `$ref: #/secrets/password`)" in err
    # The value must not appear; the path may hold `123` (pytest's `pytest-1234` directory).
    assert "123" not in err.replace(str(path.resolve()), "")


def test_km_login_reports_a_malformed_passkey(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text("service: x\nlogin: {url: u, id: me, passkey: hunter2}\n")
    rc, _, opened = _login_run(_args())
    assert rc == 1
    assert opened.calls == []
    err = capsys.readouterr().err
    assert "`login.passkey` must be a mapping of rp_id, credential_id" in err
    assert "hunter2" not in err


@pytest.mark.parametrize("key", ["x", "\x03", "\x04"])
def test_km_login_exits_zero_for_done_and_abort(project: Path, key: str) -> None:
    (project / "aws-sso.yaml").write_text(_manifest("{url: u, id: me}", "hunter2"))
    rc, _, _ = _login_run(_args(), keys=(key,))
    assert rc == 0


def test_km_login_no_open(project: Path) -> None:
    (project / "aws-sso.yaml").write_text(_manifest("{id: me, url: 'https://example.com/'}"))
    rc, _, opened = _login_run(_args(no_open=True))
    assert rc == 0
    assert opened.calls == []


@pytest.mark.parametrize(
    "login",
    [
        "{id: me, command: [aws, sso, login]}",
        "{id: me, command: {$ref: '#/notes/cmd'}}",
        "{id: me, command: [{$ref: '#/notes/cmd/0'}, sso, login]}",
    ],
    ids=["literal", "ref", "ref-inside-the-list"],
)
def test_km_login_starts_the_command(project: Path, login: str) -> None:
    (project / "aws-sso.yaml").write_text(_manifest(login) + "notes:\n  cmd: [aws, sso, login]\n")
    starter = _Starter()
    rc, clip, opened = _login_run(_args(), keys=("u", "x"), starter=starter)
    assert rc == 0
    assert starter.argvs == [["aws", "sso", "login"]]
    assert opened.calls == []
    assert clip.copies == ["me"]
    assert starter.command.stops == 1


def test_km_login_no_open_starts_no_command(project: Path) -> None:
    (project / "aws-sso.yaml").write_text(_manifest("{id: me, command: [aws, sso, login]}"))
    starter = _Starter()
    rc, _, opened = _login_run(_args(no_open=True), starter=starter)
    assert rc == 0
    assert starter.argvs == []
    assert opened.calls == []


@pytest.mark.parametrize(
    "login", ["{id: me, url: u, command: [aws]}", "{id: me}", "{id: me, url: ~, command: ~}"]
)
def test_km_login_needs_exactly_one_of_url_and_command(project: Path, login: str, capsys) -> None:
    path = project / "aws-sso.yaml"
    path.write_text(_manifest(login))
    starter = _Starter()
    rc, _, opened = _login_run(_args(), starter=starter)
    assert rc == 1
    assert starter.argvs == [] and opened.calls == []
    assert capsys.readouterr().err == (
        f"error: {path.resolve()}: ValueError: `login:` needs exactly one of `url` and `command`\n"
    )


def test_km_login_clears_at_exit(project: Path, exit_hooks: list) -> None:
    (project / "aws-sso.yaml").write_text(_manifest("{url: u, id: me}", "hunter2"))
    rc, _, _ = _login_run(_args(), keys=("p", "x"))
    assert rc == 0
    assert exit_hooks == [login_menu.clear_clipboard]


def test_km_login_no_usable_fields(project: Path, capsys) -> None:
    path = project / "aws-sso.yaml"
    path.write_text(_manifest("{url: 'https://example.com/', id: ''}", "''"))
    rc, _, opened = _login_run(_args())
    assert rc == 1
    assert opened.calls == []
    assert capsys.readouterr().err == (
        f"error: {path.resolve()}: no non-empty string `login.id`, `login.password` or "
        "`login.mfa`, and no `login.passkey`\n"
    )


def _passkey_flow() -> str:
    """A valid ``login.passkey`` as a YAML flow mapping."""
    passkey = Passkey("example.com", b"c", b"u", ec.generate_private_key(ec.SECP256R1()))
    return json.dumps(passkey.to_login())


@pytest.mark.parametrize(
    ("login", "no_open"),
    [
        ("{url: 'https://example.com/', passkey: PK}", False),
        ("{url: 'https://example.com/', passkey: PK}", True),
        ("{command: [aws, sso, login], passkey: PK}", True),
    ],
    ids=["url", "url-no-open", "command-no-open"],
)
def test_km_login_shows_k_for_a_passkey_only_login(
    project: Path, login: str, no_open: bool, capsys
) -> None:
    """A login with a passkey and nothing to copy shows the menu with `k`,
    for every way the guard can refuse a login with nothing to copy."""
    (project / "aws-sso.yaml").write_text(_manifest(login.replace("PK", _passkey_flow())))
    rc, _, _ = _login_run(_args(no_open=no_open))
    assert rc == 0
    assert "aws-sso — press a key:\n  k  use security key\n" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("login", "no_open", "isatty", "error"),
    [
        ("{command: [aws, sso, login]}", False, True, None),
        ("{command: [aws, sso, login], id: ''}", False, True, None),
        ("{command: [aws, sso, login]}", True, True, "no non-empty string `login.id`"),
        ("{url: u}", False, True, "no non-empty string `login.id`"),
        ("{command: [aws, sso, login]}", False, False, "km login needs an interactive terminal"),
    ],
    ids=["command-only", "empty-id", "no-open", "url-only", "not-a-tty"],
)
def test_command_only_login_starts_command(
    project: Path, login: str, no_open: bool, isatty: bool, error: str | None, capsys
) -> None:
    """A login with a command and nothing to copy runs the command beside a
    menu of the exit key; with ``--no-open``, or with a url, it has nothing
    to do."""
    (project / "aws-sso.yaml").write_text(_manifest(login))
    starter = _Starter()
    rc, _, _ = _login_run(_args(no_open=no_open), isatty=isatty, starter=starter)
    err = capsys.readouterr().err
    if error is None:
        assert rc == 0
        assert starter.argvs == [["aws", "sso", "login"]]
        assert (
            "aws-sso — press a key:\n  k  register security key\n"
            "  i  type to the command\n  x  exit\n"
        ) in err
    else:
        assert rc == 1
        assert starter.argvs == []
        assert error in err


def test_km_login_named_secrets_not_yet_set(project: Path, capsys) -> None:
    # Before the first rotation the named secrets are null: no usable field.
    (project / "s3.yaml").write_text(
        "service: x\nlogin: {url: 'http://localhost:9001', id: {$ref: '#/secrets/access_key_id'}, "
        "password: {$ref: '#/secrets/secret_access_key'}}\n"
        "secrets:\n  access_key_id: ~\n  secret_access_key: ~\n"
    )
    rc, _, opened = _login_run(_args("s3"))
    assert rc == 1
    assert opened.calls == []
    assert "no non-empty string `login.id`, `login.password` or `login.mfa`" in (
        capsys.readouterr().err
    )


def test_km_login_not_a_tty(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_text(_manifest("{id: me, url: 'https://example.com/'}"))
    rc, _, opened = _login_run(_args(), isatty=False)
    assert rc == 1
    assert opened.calls == []
    assert capsys.readouterr().err == "error: km login needs an interactive terminal\n"


def _populate(project: Path) -> None:
    (project / "a.yaml").write_text(_manifest("{url: u, id: me}"))
    (project / "b.yaml").write_text("service: x\nlogin: {$ref: 'a.yaml#/login'}\n")
    (project / "old.yaml").write_text(_manifest("{from: a}"))
    (project / "c.yaml").write_text(_manifest("{url: 'https://example.com/'}"))
    (project / "jwt.yaml").write_text("service: jwt\nsecrets:\n  key: hunter2\n")
    (project / "notes-only.yaml").write_text("service: x\nnotes: {id: me}\n")
    (project / "bad.yaml").write_text(_manifest("{url: u, id: me, hint: x}"))
    (project / "sequence.yaml").write_text("- item\n")
    (project / "broken.yaml").write_text("x: [\n")
    (project / "empty.yaml").write_text("")


@pytest.mark.parametrize("slug", ["nope", "jwt", "notes-only"])
def test_km_login_unknown_or_login_less_slug_lists_logins(project: Path, slug: str, capsys) -> None:
    _populate(project)
    rc, _, _ = _login_run(_args(slug))
    assert rc == 1
    err = capsys.readouterr().err
    assert err == f"error: no login {slug!r}; logins: a, b, c\n"
    assert "hunter2" not in err


@pytest.mark.parametrize("slug", ["../x", "a\\b", ".hidden"])
def test_km_login_rejects_unsafe_names(project: Path, slug: str, capsys) -> None:
    (project / ".hidden.yaml").write_text(_manifest("{url: u, id: me}"))
    rc, _, _ = _login_run(_args(slug))
    assert rc == 1
    assert capsys.readouterr().err == f"error: no login {slug!r}; logins: none\n"


def test_km_login_missing_manifests_dir(project: Path, capsys) -> None:
    project.rmdir()
    rc, _, _ = _login_run(_args())
    assert rc == 1
    assert capsys.readouterr().err == "error: no login 'aws-sso'; logins: none\n"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("account: {id: me}\n", "`account:` was renamed to `login:`"),
        (_manifest("{url: u, id: me, hint: hunter2}"), "unknown key(s) hint"),
        (_manifest("{from: hunter2}"), '`login.from` was replaced by `login: {$ref: "'),
        (
            _manifest("{url: u, id_secret: hunter2}"),
            '`login.id_secret` was replaced by `login.id: {$ref: "',
        ),
        (
            _manifest("{url: u, password_secret: hunter2}"),
            '`login.password_secret` was replaced by `login.password: {$ref: "',
        ),
        ("login: {$ref: 'nope.yaml#/login'}\n", "cannot load `manifests/nope.yaml`"),
        ("login: {id: !!int hunter2}\n", "YAMLLoadError"),
        ("login: {id: !!bool hunter2}\n", "YAMLLoadError"),
    ],
)
def test_km_login_malformed_login_names_keys_not_values(
    project: Path, body: str, message: str, capsys
) -> None:
    path = project / "aws-sso.yaml"
    path.write_text(body)
    rc, _, opened = _login_run(_args())
    assert rc == 1
    assert opened.calls == []
    err = capsys.readouterr().err
    assert err.startswith(f"error: {path.resolve()}: ")
    assert message in err
    assert "hunter2" not in err


def test_km_login_not_a_mapping(project: Path, capsys) -> None:
    path = project / "aws-sso.yaml"
    path.write_text("- a\n- b\n")
    rc, _, _ = _login_run(_args())
    assert rc == 1
    assert capsys.readouterr().err == f"error: {path.resolve()}: not a YAML mapping\n"


def test_km_login_yaml_parse_error(project: Path, capsys) -> None:
    path = project / "aws-sso.yaml"
    path.write_text("a: [\n")
    rc, _, _ = _login_run(_args())
    assert rc == 1
    assert capsys.readouterr().err == f"error: {path.resolve()}: ParserError: line 2, column 1\n"


@pytest.mark.parametrize(
    "exc",
    [
        FileNotFoundError("injected"),
        PermissionError("injected"),
        IsADirectoryError("injected"),
        OSError("injected"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
    ],
    ids=["missing", "permission", "directory", "os-error", "not-utf8"],
)
def test_km_login_read_failure_is_a_controlled_error(
    project: Path, exc: Exception, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    path = project / "aws-sso.yaml"
    path.write_text(_manifest("{url: u, id: me}", "hunter2"))
    # km reads a file's bytes first, to test for git-crypt ciphertext (F-180 D5).
    real = Path.read_bytes

    def fail(self, *args, **kwargs):
        if self == path.resolve():
            raise exc
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_bytes", fail)
    rc, _, opened = _login_run(_args())
    assert rc == 1
    assert opened.calls == []
    assert capsys.readouterr().err == f"error: {path.resolve()}: cannot read file\n"


def test_km_login_on_a_locked_manifest_is_a_controlled_error(project: Path, capsys) -> None:
    (project / "aws-sso.yaml").write_bytes(GIT_CRYPT_HEADER + b"x")
    rc, _, opened = _login_run(_args())
    assert rc == 1
    assert opened.calls == []
    err = capsys.readouterr().err
    assert err.startswith("error: ") and "is git-crypt ciphertext" in err


def test_cli_registers_login() -> None:
    from km.cli import build_parser

    args = build_parser().parse_args(["login", "aws-sso", "--no-open"])
    assert args.slug == "aws-sso"
    assert args.no_open
