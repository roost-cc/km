"""One-key login menu: copy a login's username, password or MFA code on demand,
or answer one security key request (``k``) with the caller's ``km key`` exchange.

Shared by ``km login`` and the interactive producer. It takes an effective
login (``km.manifest_io.effective_login``) that is already loaded and knows nothing about files, argv or exit
codes. Status lines name a field and never its value: there is no path that
prints a secret, even when the clipboard is unavailable.
"""

from __future__ import annotations

import codecs
import enum
import os
import select
import sys
import termios
import threading
import time
import tty
from atexit import register as _at_exit
from collections.abc import Callable
from copy import deepcopy

from km import browser, clipboard, login_command, login_screen, otp
from km.errors import describe_error

# (key, login field, label) in menu order.
_FIELDS = (
    ("u", "id", "username"),
    ("p", "password", "password"),
    ("t", "mfa", "MFA token"),
)
_DONE_KEYS = ("x", "q", "\x1b")
_ABORT_KEYS = ("\x03", "\x04")  # Ctrl-C and Ctrl-D arrive as bytes with ISIG and ICANON off.
# While a login's command runs, this key passes the next keys to it, up to
# and including one of the Enter keys.
_TYPE_KEY = "i"
# Runs one ``km key`` exchange for the menu's login (``security_key``).
_KEY_KEY = "k"
_ENTER_KEYS = ("\r", "\n")
# How long to wait for the rest of an escape sequence (an arrow key, say)
# before treating a lone ESC as the Esc key.
_ESC_SEQ_TIMEOUT = 0.05


class MenuExit(enum.Enum):
    DONE = "done"  # x, q or Esc
    ABORT = "abort"  # Ctrl-C or Ctrl-D


class NotATTY(Exception):
    """stdin is not a terminal, so the menu cannot read single keypresses."""


def usable_fields(login: dict) -> list[tuple[str, str, str]]:
    """Return the ``(key, field, label)`` entries whose field is a non-empty string."""
    return [
        (key, field, label)
        for key, field, label in _FIELDS
        if isinstance(login.get(field), str) and login[field].strip()
    ]


def read_key(fd: int | None = None) -> str:
    """Read one keypress from ``fd`` (default stdin) without waiting for Enter.

    The terminal is in cbreak mode with ISIG off only while this call reads,
    and its previous mode is restored on every exit path. EOF reads as Ctrl-D.
    An escape sequence comes back whole, so an arrow key is not taken for Esc,
    and so does a UTF-8 character, so a key typed to a login command is not
    cut in two. A malformed UTF-8 character comes back as U+FFFD, and the
    key after it is left for the next call.
    """
    if fd is None:
        fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        termios.tcsetattr(fd, termios.TCSANOW, _key_attrs(saved, signals=False))
        data = _pending.pop(fd, b"") or os.read(fd, 1)
        if data == b"\x1b" and select.select([fd], [], [], _ESC_SEQ_TIMEOUT)[0]:
            data += os.read(fd, 16)
        elif data and data[0] >= 0x80:
            data = _read_character(fd, data)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    if not data:
        return "\x04"
    return data.decode("utf-8", errors="replace")


def _key_attrs(attrs: list, *, signals: bool) -> list:
    """``attrs`` (from ``termios.tcgetattr``) in cbreak mode: no echo, no
    line mode, one byte per read; with ``signals`` False, also no signal
    keys (Ctrl-C reads as a byte). Set with TCSANOW: ``tty.setcbreak``
    uses TCSAFLUSH, which would discard a key typed ahead."""
    attrs = deepcopy(attrs)
    attrs[tty.LFLAG] &= ~(termios.ICANON | termios.ECHO | (0 if signals else termios.ISIG))
    attrs[tty.CC][termios.VMIN] = 1
    attrs[tty.CC][termios.VTIME] = 0
    return attrs


class TerminalMode:
    """Holds km's terminal (default stdin) in cbreak mode while the menu
    runs, so a key that arrives between two ``read_key`` calls is neither
    echoed nor kept for a line. ``typing(True)`` also turns the signal
    keys off, so Ctrl-C and Ctrl-D typed to a login command reach it as
    bytes and never stop km. ``restore`` puts the earlier mode back."""

    def __init__(self, fd: int | None = None) -> None:
        self._fd = sys.stdin.fileno() if fd is None else fd
        self._saved = termios.tcgetattr(self._fd)
        self._typing: bool | None = None
        self.typing(False)

    def typing(self, on: bool) -> None:
        if on != self._typing:
            termios.tcsetattr(self._fd, termios.TCSANOW, _key_attrs(self._saved, signals=not on))
            self._typing = on

    def restore(self) -> None:
        termios.tcsetattr(self._fd, termios.TCSADRAIN, self._saved)


# Per terminal, a byte ``read_key`` read that starts the next key: a byte
# that cannot continue the UTF-8 character before it.
_pending: dict[int, bytes] = {}


def _read_character(fd: int, first: bytes) -> bytes:
    """Read the rest of the UTF-8 character that starts with ``first``.

    Returns ``first`` alone when it cannot start a character. Ends early,
    with the bytes read so far, when no byte comes within
    ``_ESC_SEQ_TIMEOUT``, at end-of-file, or at a byte that cannot continue
    the character, which the next ``read_key`` returns.
    """
    decoder = codecs.getincrementaldecoder("utf-8")()
    data, byte = b"", first
    while True:
        try:
            if decoder.decode(byte):
                return data + byte
        except UnicodeDecodeError:
            if data:
                _pending[fd] = byte
                return data
            return byte
        data += byte
        if not select.select([fd], [], [], _ESC_SEQ_TIMEOUT)[0]:
            return data
        byte = os.read(fd, 1)
        if not byte:
            return data


def menu_terminal_size() -> os.terminal_size:
    """The size of the terminal the menu draws on: stderr's, else stdout's
    or stdin's when stderr is not a terminal, else 80 by 24. Unlike
    ``shutil.get_terminal_size``, it asks stderr first and ignores
    ``LINES`` and ``COLUMNS``, so a resize reads the new size."""
    for stream in (sys.stderr, sys.stdout, sys.stdin):
        try:
            size = os.get_terminal_size(stream.fileno())
        except (OSError, ValueError):  # not a terminal, or no descriptor
            continue
        if size.lines and size.columns:
            return size
    return os.terminal_size((80, 24))


def say_line(line: str) -> None:
    sys.stderr.write(f"{line}\n")
    sys.stderr.flush()


def _write_output(data: bytes) -> None:
    """Copy a chunk of the login command's output to stdout, unchanged."""
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _write_screen(data: bytes) -> None:
    """Send bytes of the region-mode screen to the terminal on stderr."""
    sys.stderr.buffer.write(data)
    sys.stderr.buffer.flush()


def _menu_lines(
    label: str,
    fields: dict[str, tuple[str, str]],
    exit_label: str,
    *,
    command_runs: bool,
    key_label: str | None,
) -> list[str]:
    """The menu's lines: a header, one line per field key, the security key
    entry when ``key_label`` is set, the typing key while a command runs,
    then the exit key."""
    return [
        f"{label} — press a key:",
        *(f"  {key}  copy {name}" for key, (_, name) in fields.items()),
        *([f"  {_KEY_KEY}  {key_label}"] if key_label else []),
        *([f"  {_TYPE_KEY}  type to the command"] if command_runs else []),
        f"  x  {exit_label}",
    ]


def run_login_menu(
    login: dict,
    label: str,
    *,
    open_login: bool,
    exit_label: str = "exit",
    security_key: Callable[[Callable[[str], None]], bool] | None = None,
    read_key: Callable[[], str] = read_key,
    terminal_mode: Callable[[], TerminalMode] = TerminalMode,
    copy: Callable[[str], bool] = clipboard.copy,
    open_url: Callable[[str], bool] = browser.open_url,
    start_command: Callable[..., login_command.LoginCommand | None] = login_command.start,
    terminal_size: Callable[[], os.terminal_size] = menu_terminal_size,
    write_screen: Callable[[bytes], None] = _write_screen,
    now: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    isatty: Callable[[], bool] = lambda: sys.stdin.isatty(),
    stderr_isatty: Callable[[], bool] = lambda: sys.stderr.isatty(),
) -> MenuExit:
    """Open the login's ``url`` or start its ``command``, then copy fields
    on keypress until an exit key. ``open_login`` False does neither.

    The command runs beside the menu (``km.login_command``) and its exit
    code is one status line; the menu stays open and stops it on every exit
    path. While it runs, the typing key passes the next keys to its pty, up
    to and including Enter, and a status line says when the typing starts
    and ends; the command's exit also ends it. In region mode (a command,
    stderr a terminal that ``fits`` the menu with the typing key) the menu
    and the status line hold the bottom rows of the terminal and the
    command's output scrolls above them (``km.login_screen``) on a pty of
    the region's size. Otherwise (plain mode) the output goes to
    stdout and each status line is a line on stderr. km's terminal stays
    in cbreak mode until the menu ends, with the signal keys off while
    the keys go to the command (``TerminalMode``). Raises ``NotATTY``
    before doing anything when stdin is not a terminal. Each key overwrites
    the clipboard, and the clipboard is cleared when the km process exits
    (see ``clear_clipboard_at_exit``), so a rotation's paste-back still has
    what the operator copied from the site.

    With ``security_key`` set, the menu offers ``k``: called with the menu's
    status-line writer, ``security_key`` runs one ``km key`` exchange for
    the login and returns True when it succeeded. Its lines are status
    lines; then the menu is shown again. In region mode, a command exit
    during the exchange waits for its end, and then one status line says
    the exchange's last line and the exit line (``site: …; aws exited with
    code 0``). In plain mode, km says the exit line at once. The ``k``
    line says ``use`` when the login has a ``passkey`` or an exchange
    succeeded, else ``register``.
    """
    if not isatty():
        raise NotATTY("stdin is not a terminal")
    clear_clipboard_at_exit()

    fields = {key: (field, name) for key, field, name in usable_fields(login)}
    run_command = open_login and "command" in login
    has_passkey = "passkey" in login

    def menu_lines(command_runs: bool) -> list[str]:
        key_label = None
        if security_key is not None:
            key_label = "use security key" if has_passkey else "register security key"
        return _menu_lines(
            label, fields, exit_label, command_runs=command_runs, key_label=key_label
        )

    def show_menu() -> None:
        """Plain mode: print the menu, one line on stderr each."""
        for line in menu_lines(command_runs):
            say_line(line)

    region = (
        run_command
        and stderr_isatty()
        and login_screen.fits(menu_lines(command_runs=True), terminal_size())
    )

    command = None
    screen = None
    # The command's state, which the watcher thread (``on_exit``) and the
    # screen thread (a resize) share with the main thread. Reentrant: the
    # menu redraw in ``on_exit`` calls ``resize_command`` on its thread.
    lock = threading.RLock()
    command_runs = False  # the menu offers the typing key
    typing = False  # keys go to the command
    stopping = False  # the menu is ending: the callbacks leave the command alone
    # While ``k`` runs in region mode: the command's exit line, held so it
    # does not replace the approval question on the one status row. After
    # the exchange, one status line says the exchange's last line, then it.
    held: list[str] | None = None

    def end_command() -> bool:
        """Under ``lock``: mark the command ended and take the typing key
        off the menu. Returns True when this ended the typing."""
        nonlocal command_runs, typing
        ended_typing = typing
        command_runs = typing = False
        if screen is not None:
            screen.set_menu(menu_lines(command_runs=False))
        return ended_typing

    def resize_command(rows: int, cols: int) -> None:
        with lock:
            if command is not None and not stopping:
                command.resize(rows, cols)

    result = MenuExit.ABORT
    mode = terminal_mode()
    try:
        if region:
            opening = login_screen.Screen(
                menu_lines(command_runs=True),
                write=write_screen,
                terminal_size=terminal_size,
                on_resize=resize_command,
            )
            # A failed open undoes itself, so ``screen`` is set only after it.
            size = opening.open()
            screen = opening
            say, on_output = screen.status, screen.output
        else:
            full = terminal_size()
            size = (full.lines, full.columns)
            say, on_output = say_line, _write_output
        if run_command:
            argv = login["command"]

            def on_exit(code: int) -> None:
                with lock:
                    if stopping:
                        return
                    line = f"{argv[0]} exited with code {code}"
                    line = f"{line}; typing ended" if end_command() else line
                    if held is None:
                        say(line)
                    else:
                        held.append(line)

            # Under the lock, so an exit or a resize during the start waits
            # for ``command``: a resize then reaches the pty.
            with lock:
                command_runs = True
                command = start_command(argv, on_exit=on_exit, on_output=on_output, size=size)
                if command is None:
                    end_command()
        elif open_login:
            open_url(login["url"])
        if screen is None:
            show_menu()

        while True:
            key = read_key()
            with lock:
                if typing:
                    # The key goes to the command and nowhere else.
                    if command.send(key.encode()) and key not in _ENTER_KEYS:
                        continue
                    typing = False
                    mode.typing(False)
                    say("typing ended")
                    continue
                if key == _TYPE_KEY and command_runs:
                    typing = True
                    mode.typing(True)
                    say(f"typing to {argv[0]}; Enter ends")
                    continue
                # The command's exit (``on_exit``) may have ended the typing.
                mode.typing(False)
            if key in _DONE_KEYS:
                result = MenuExit.DONE
                break
            if key in _ABORT_KEYS:
                break
            if key == _KEY_KEY and security_key is not None:
                if screen is None:
                    has_passkey = security_key(say) or has_passkey
                    show_menu()
                    continue
                said: list[str] = []

                def say_and_keep(line: str, said: list[str] = said) -> None:
                    said.append(line)
                    say(line)

                # Outside the lock: the exchange blocks, and ``on_exit``
                # needs the lock to hold a command's exit.
                with lock:
                    held = []
                has_passkey = security_key(say_and_keep) or has_passkey
                with lock:
                    if held:
                        say("; ".join(said[-1:] + held))
                    held = None
                    screen.set_menu(menu_lines(command_runs))
                continue
            if key not in fields:
                continue
            field, name = fields[key]
            if field == "mfa":
                try:
                    value, seconds_left = otp.fresh_totp(
                        login["mfa"],
                        now=now,
                        sleep=sleep,
                        on_wait=lambda remaining: say(f"waiting {remaining}s for the next code"),
                    )
                except otp.OTPSecretError as e:
                    say(f"error: {label}: {describe_error(e)}")
                    continue
                copied_line = f"{name} copied ({seconds_left}s left)"
            else:
                value = login[field]
                copied_line = f"{name} copied"
            if copy(value):
                say(copied_line)
            else:
                say(f"{name} not copied (no clipboard available)")
    except KeyboardInterrupt:
        result = MenuExit.ABORT
    finally:
        with lock:
            stopping = True
        try:
            if command is not None:
                command.stop()
        finally:
            try:
                if screen is not None:
                    screen.close()
            finally:
                mode.restore()
    return result


_exit_clear_registered = False
_exit_clear_lock = threading.Lock()


def clear_clipboard_at_exit() -> None:
    """Register ``clear_clipboard`` to run once when the km process exits.

    km never reads the clipboard; running a command that shows the menu
    means handing it over until km exits. The check and the registration
    happen under one lock, so concurrent callers register once; a failed
    registration leaves the flag unset and the next call retries.
    """
    global _exit_clear_registered
    with _exit_clear_lock:
        if not _exit_clear_registered:
            _at_exit(clear_clipboard)
            _exit_clear_registered = True


def clear_clipboard(clear: Callable[[], bool] = clipboard.clear) -> None:
    """Clear the clipboard unconditionally. A failure here never raises."""
    try:
        cleared = clear()
    except Exception:  # noqa: BLE001
        cleared = False
    say_line("clipboard cleared" if cleared else "clipboard not cleared (no clipboard available)")
