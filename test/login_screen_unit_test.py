"""Unit tests for the login menu's scroll-region screen."""

from __future__ import annotations

import os
import re
import signal
import threading

import pytest

from km import login_screen
from km.login_screen import Screen

MENU = ["aws-sso — press a key:", "  u  copy username", "  t  copy MFA token", "  x  exit"]


def _row(row: int, text: str) -> bytes:
    return b"\x1b7" + f"\x1b[{row};1H".encode() + b"\x1b[m\x1b[2K" + text.encode() + b"\x1b8"


def _menu_at(first: int, status: str = "") -> bytes:
    return b"".join(_row(first + i, line) for i, line in enumerate([*MENU, status]))


class _Terminal:
    """A recording terminal: ``write`` keeps every byte, ``size`` is settable."""

    def __init__(self, columns: int = 80, lines: int = 20) -> None:
        self.data = b""
        self.size = os.terminal_size((columns, lines))
        self.resizes: list[tuple[int, int]] = []

    def write(self, data: bytes) -> None:
        self.data += data

    def take(self) -> bytes:
        data, self.data = self.data, b""
        return data


@pytest.fixture
def screen():
    term = _Terminal()
    resized = threading.Event()

    def on_resize(rows: int, cols: int) -> None:
        term.resizes.append((rows, cols))
        resized.set()

    scr = Screen(MENU, write=term.write, terminal_size=lambda: term.size, on_resize=on_resize)
    scr.term = term
    scr.resized = resized
    yield scr
    if scr._open:
        scr.close()


@pytest.mark.parametrize(("lines", "expected"), [(8, True), (7, False), (6, False)])
def test_fits_needs_the_menu_rows_plus_three(lines: int, expected: bool) -> None:
    assert login_screen.fits(MENU, os.terminal_size((80, lines))) is expected


def test_open_makes_room_sets_the_region_and_draws_the_menu(screen) -> None:
    assert screen.open() == (15, 80)
    assert screen.term.take() == (b"\n" * 5 + b"\x1b[1;15r" + _menu_at(16) + b"\x1b[15;1H")


def test_status_replaces_the_status_row(screen) -> None:
    screen.open()
    screen.term.take()
    screen.status("password copied")
    screen.status("x")
    assert screen.term.take() == _row(20, "password copied") + _row(20, "x")


def test_output_is_written_unchanged(screen) -> None:
    screen.open()
    screen.term.take()
    screen.output(b"\x1b[31mred")
    assert screen.term.take() == b"\x1b[31mred"


def test_a_long_line_is_cut_at_the_terminal_width(screen) -> None:
    screen.term.size = os.terminal_size((10, 20))
    screen.open()
    screen.term.take()
    screen.status("password not copied")
    assert screen.term.take() == _row(20, "password n")


_TEN_COLUMNS = [
    ("界" * 10, "界" * 5),
    ("abc界界界界", "abc界界界"),
    ("OK\nBAD", "OK BAD"),
    ("\x1b[31mred\r", " [31mred "),
    ("a\x7fb\x85c", "a b c"),
    ("é" * 12, "é" * 10),
    ("zero​width!!", "zero​width!"),
]


@pytest.mark.parametrize(("text", "row"), _TEN_COLUMNS)
def test_status_stays_in_one_row_for_wide_and_control_text(screen, text: str, row: str) -> None:
    screen.term.size = os.terminal_size((10, 20))
    screen.open()
    screen.term.take()
    screen.status(text)
    assert screen.term.take() == _row(20, row)


@pytest.mark.parametrize(("text", "row"), _TEN_COLUMNS)
def test_menu_lines_stay_in_one_row_for_wide_and_control_text(text: str, row: str) -> None:
    term = _Terminal(columns=10)
    scr = Screen([text], write=term.write, terminal_size=lambda: term.size, on_resize=print)
    scr.open()
    try:
        assert _row(19, row) in term.take()
    finally:
        scr.close()


def _resize(last: int) -> bytes:
    """The bytes a resize writes before the menu rows: scroll the output up
    over the full screen (index once per menu row, then back up), set the
    region, and erase the old menu rows below the cursor."""
    return (
        b"\x1b7\x1b[r\x1b8"
        + b"\x1bD" * 5
        + b"\x1b[5A"
        + b"\x1b7"
        + f"\x1b[1;{last}r".encode()
        + b"\x1b8\x1b[J"
    )


@pytest.mark.parametrize(
    ("columns", "lines", "last"), [(80, 30, 25), (60, 12, 7)], ids=["more-rows", "fewer-rows"]
)
def test_resize_sets_the_region_and_redraws(screen, columns: int, lines: int, last: int) -> None:
    screen.open()
    screen.status("username copied")
    screen.term.take()
    screen.term.size = os.terminal_size((columns, lines))
    screen.resize()
    assert screen.term.take() == _resize(last) + _menu_at(last + 1, "username copied")
    assert screen.term.resizes == [(last, columns)]


def _drawn_rows(data: bytes) -> list[int]:
    return [int(row) for row in re.findall(rb"\x1b\[(\d+);1H", data)]


@pytest.mark.parametrize(
    ("lines", "shown"), [(8, 5), (7, 5), (6, 4), (4, 2), (3, 1), (2, 0), (1, 0)]
)
@pytest.mark.parametrize("redraw", ["resize", "set_menu"])
def test_resize_below_minimum_keeps_menu_accessible(
    screen, lines: int, shown: int, redraw: str
) -> None:
    """After a resize to any size, the region is one a terminal takes
    (2 rows or more, or the full screen) and every menu row drawn is on
    the screen, with the status line on the bottom row."""
    screen.open()
    screen.term.take()
    screen.term.size = os.terminal_size((80, lines))
    if redraw == "resize":
        screen.resize()
    else:
        screen.set_menu(MENU)
    screen.status("username copied")
    data = screen.term.take()
    region = re.findall(rb"\x1b\[(?:1;(\d+))?r", data)[-1]
    assert b"\x1b[0A" not in data  # it would move the cursor up one row
    menu_rows = _drawn_rows(data)
    assert all(1 <= row <= lines for row in menu_rows)
    if shown:
        assert 2 <= int(region) == lines - shown
        # The redraw's rows, then the status line's.
        assert len(menu_rows) == shown + 1
        assert menu_rows[shown - 1] == menu_rows[-1] == lines
        assert data.endswith(_row(lines, "username copied"))
    else:
        assert region == b""  # the full screen
        assert menu_rows == []
    # The command's pty is the region's size.
    assert screen.term.resizes[-1] == (lines - shown, 80)


def test_set_menu_redraws_like_a_resize() -> None:
    term = _Terminal()
    resizes: list[tuple[int, int]] = []
    five = [*MENU[:3], "  i  type to the command", MENU[3]]
    scr = Screen(
        five,
        write=term.write,
        terminal_size=lambda: term.size,
        on_resize=lambda rows, cols: resizes.append((rows, cols)),
    )
    assert scr.open() == (14, 80)
    term.take()
    scr.set_menu(MENU)
    assert term.take() == _resize(15) + _menu_at(16)
    assert resizes == [(15, 80)]
    scr.close()
    assert term.take() == b"\x1b[r\x1b[16;1H\x1b[J"


def test_close_resets_the_region_and_erases_the_menu_rows(screen) -> None:
    screen.open()
    screen.term.take()
    screen.close()
    assert screen.term.take() == b"\x1b[r\x1b[16;1H\x1b[J"
    # A late status line (the command's exit) writes nothing.
    screen.status("aws exited with code 0")
    screen.output(b"late")
    screen.resize()
    assert screen.term.take() == b""


def test_close_after_a_resize_erases_from_the_new_first_menu_row(screen) -> None:
    screen.open()
    screen.term.size = os.terminal_size((80, 30))
    screen.resize()
    screen.term.take()
    screen.close()
    assert screen.term.take() == b"\x1b[r\x1b[26;1H\x1b[J"


@pytest.mark.parametrize("error", [KeyboardInterrupt, OSError])
def test_screen_close_resets_the_region_when_a_step_is_interrupted(screen, error) -> None:
    # A second Ctrl-C (or an error) while ``close`` waits for the screen thread.
    def previous(signum, frame) -> None:
        pass

    before = signal.signal(signal.SIGWINCH, previous)
    try:
        screen.open()
        screen.term.take()
        thread = screen._thread
        thread.join = lambda *args: (_ for _ in ()).throw(error("join"))
        with pytest.raises(error):
            screen.close()
        assert screen.term.take() == b"\x1b[r\x1b[16;1H\x1b[J"
        assert signal.getsignal(signal.SIGWINCH) is previous  # the later steps ran
        del thread.join
        thread.join(5)
        assert not thread.is_alive()
    finally:
        signal.signal(signal.SIGWINCH, before)


def _fail(*args) -> None:
    raise OSError("setup failed")


@pytest.mark.parametrize("failure", ["pipe", "handler", "thread", "write"])
def test_screen_open_rolls_back_each_setup_failure(monkeypatch, failure: str) -> None:
    def previous(signum, frame) -> None:
        pass

    before = signal.signal(signal.SIGWINCH, previous)
    fds = set(os.listdir("/proc/self/fd"))
    threads = threading.active_count()
    term = _Terminal()
    write = term.write
    if failure == "pipe":
        monkeypatch.setattr(login_screen.os, "pipe", _fail)
    elif failure == "handler":
        monkeypatch.setattr(login_screen.signal, "signal", _fail)
    elif failure == "thread":
        monkeypatch.setattr(login_screen.threading.Thread, "start", _fail)
    else:
        write = _fail
    scr = Screen(MENU, write=write, terminal_size=lambda: term.size, on_resize=lambda r, c: None)
    try:
        with pytest.raises(OSError, match="setup failed"):
            scr.open()
        monkeypatch.undo()
        assert signal.getsignal(signal.SIGWINCH) is previous
        assert set(os.listdir("/proc/self/fd")) <= fds
        assert threading.active_count() <= threads
        assert not scr._open
    finally:
        signal.signal(signal.SIGWINCH, before)


def test_sigwinch_redraws_and_close_restores_the_handler(screen) -> None:
    def previous(signum, frame) -> None:
        pass

    before = signal.signal(signal.SIGWINCH, previous)
    try:
        screen.open()
        screen.term.size = os.terminal_size((80, 30))
        os.kill(os.getpid(), signal.SIGWINCH)
        assert screen.resized.wait(5)
        assert screen.term.resizes == [(25, 80)]
        screen.close()
        assert signal.getsignal(signal.SIGWINCH) is previous
    finally:
        signal.signal(signal.SIGWINCH, before)
