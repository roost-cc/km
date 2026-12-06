"""The login menu's terminal layout while a login's ``command`` runs.

The menu lines and one status line hold the bottom rows of the terminal.
A scroll region (``DECSTBM``, ``ESC [ top ; bottom r``) covers the rows
above, so the command's output scrolls there and never over the menu.
Every write to the terminal goes through one :class:`Screen` and its one
lock: the command's output (the reader thread), the status lines (the main
thread and the watcher thread) and the redraw after a resize (the screen
thread). This module knows nothing about processes.

Known limits: a program that moves the cursor itself can draw outside the
region; after a resize, rows of the old menu can stay in the output area;
and outside tmux, lines that scroll off the region may not reach the
scrollback.
"""

from __future__ import annotations

import contextlib
import os
import signal
import threading
import unicodedata
from collections.abc import Callable

_SAVE = b"\x1b7"  # save the cursor and its attributes
_RESTORE = b"\x1b8"  # restore them
_ERASE_LINE = b"\x1b[2K"
_ERASE_BELOW = b"\x1b[J"
_RESET_ATTRIBUTES = b"\x1b[m"
_FULL_REGION = b"\x1b[r"
# The fewest rows the output region may have.
_MIN_REGION_ROWS = 3
# The fewest rows a terminal takes as a scroll region.
_MIN_SCROLL_ROWS = 2


def _menu_rows(menu_lines: list[str]) -> int:
    """The bottom rows the screen holds: the menu lines and the status line."""
    return len(menu_lines) + 1


def fits(menu_lines: list[str], size: os.terminal_size) -> bool:
    """Return True when a terminal of ``size`` has room for the menu rows
    and an output region of at least ``_MIN_REGION_ROWS`` rows."""
    return size.lines >= _menu_rows(menu_lines) + _MIN_REGION_ROWS


def _fit(text: str, cols: int) -> str:
    """``text`` cut to ``cols`` terminal columns, each control character (a
    newline, say) written as a space. A wide character (``界``) takes two
    columns, and a combining or format character none."""
    out = []
    for char in text:
        category = unicodedata.category(char)
        if category == "Cc":
            char, width = " ", 1
        elif category in ("Mn", "Me", "Cf"):
            width = 0
        else:
            width = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if width > cols:
            break
        cols -= width
        out.append(char)
    return "".join(out)


def _move(row: int) -> bytes:
    return f"\x1b[{row};1H".encode()


def _region(last: int) -> bytes:
    return f"\x1b[1;{last}r".encode()


class Screen:
    """The menu rows at the bottom of the terminal and an output region above.

    ``write(data)`` sends bytes to the terminal. ``terminal_size()`` gives
    its size. ``on_resize(rows, cols)`` gets the region's size after each
    resize, on the screen thread.
    """

    def __init__(
        self,
        menu_lines: list[str],
        *,
        write: Callable[[bytes], None],
        terminal_size: Callable[[], os.terminal_size],
        on_resize: Callable[[int, int], None],
    ) -> None:
        self._menu_lines = menu_lines
        self._write = write
        self._terminal_size = terminal_size
        self._on_resize = on_resize
        self._lock = threading.Lock()
        self._status = ""
        self._open = False
        self._last = 0  # the region's last row
        self._shown = 0  # the menu rows on the terminal, below the region
        self._cols = 0

    def _layout(self) -> None:
        # A terminal resized too small for the menu rows keeps a region of
        # ``_MIN_SCROLL_ROWS`` and shows the last menu rows that fit below
        # it: the status line first, then the menu's last lines. With no
        # room for one, the region is the full screen, even of one row.
        size = self._terminal_size()
        self._last = min(
            max(size.lines - _menu_rows(self._menu_lines), _MIN_SCROLL_ROWS), size.lines
        )
        self._shown = size.lines - self._last
        self._cols = size.columns

    def _set_region(self) -> bytes:
        return _region(self._last) if self._shown else _FULL_REGION

    def _row(self, row: int, text: str) -> bytes:
        return (
            _SAVE
            + _move(row)
            + _RESET_ATTRIBUTES
            + _ERASE_LINE
            + _fit(text, self._cols).encode()
            + _RESTORE
        )

    def _menu(self) -> bytes:
        lines = [*self._menu_lines, self._status][-self._shown :] if self._shown else []
        return b"".join(self._row(self._last + 1 + i, line) for i, line in enumerate(lines))

    def open(self) -> tuple[int, int]:
        """Make room for the menu rows, set the region above them, draw the
        rows and start following resizes. Returns the region's size (rows,
        columns). When a step fails, the steps before it are undone and its
        error is raised."""
        with contextlib.ExitStack() as undo:
            self._wake_read, self._wake_write = os.pipe()
            undo.callback(os.close, self._wake_read)
            undo.callback(os.close, self._wake_write)
            os.set_blocking(self._wake_write, False)
            previous_handler = signal.signal(signal.SIGWINCH, self._on_sigwinch)
            undo.callback(signal.signal, signal.SIGWINCH, previous_handler)
            self._thread = threading.Thread(target=self._follow_resizes, daemon=True)
            self._thread.start()
            undo.callback(self._stop_following)
            with self._lock:
                self._layout()
                self._write(
                    b"\n" * _menu_rows(self._menu_lines)
                    + self._set_region()
                    + self._menu()
                    + _move(self._last)
                )
                self._open = True
                size = self._last, self._cols
            # ``close`` undoes the steps.
            self._undo = undo.pop_all()
        return size

    def output(self, data: bytes) -> None:
        """Write the command's output, unchanged, in the region."""
        with self._lock:
            if self._open:
                self._write(data)

    def status(self, line: str) -> None:
        """Replace the status line with ``line``."""
        with self._lock:
            self._status = line
            if self._open and self._shown:
                # The status line is the last of the menu rows.
                self._write(self._row(self._last + self._shown, line))

    def resize(self) -> None:
        """Set the region for the terminal's size, redraw the menu rows and
        pass the region's new size to ``on_resize``."""
        self._redraw()

    def set_menu(self, menu_lines: list[str]) -> None:
        """Replace the menu lines, then set the region and redraw the menu
        rows as ``resize`` does."""
        self._redraw(menu_lines)

    def _redraw(self, menu_lines: list[str] | None = None) -> None:
        with self._lock:
            if menu_lines is not None:
                self._menu_lines = menu_lines
            if not self._open:
                return
            self._layout()
            shown = self._shown
            # Setting a region moves the cursor home, so each one is wrapped
            # in save and restore. Over the full screen, ``ESC D`` (index:
            # down one row, scrolling at the bottom, same column) once per
            # menu row and back up scrolls the output just enough to leave
            # the menu rows below the cursor. Then the region is set, and
            # the old menu rows below the cursor are erased.
            self._write(
                _SAVE
                + _FULL_REGION
                + _RESTORE
                + b"\x1bD" * shown
                + (f"\x1b[{shown}A".encode() if shown else b"")  # ESC [ 0 A moves up one
                + _SAVE
                + self._set_region()
                + _RESTORE
                + _ERASE_BELOW
                + self._menu()
            )
            rows, cols = self._last, self._cols
        self._on_resize(rows, cols)

    def close(self) -> None:
        """Stop following resizes, reset the region and erase the menu rows.
        The output stays above, and the cursor is on the first menu row.
        The region is reset also when stopping fails or is interrupted."""
        try:
            self._undo.close()
        finally:
            with self._lock:
                self._open = False
                self._write(_FULL_REGION + _move(self._last + 1) + _ERASE_BELOW)

    def _stop_following(self) -> None:
        os.write(self._wake_write, b"x")
        self._thread.join()

    def _on_sigwinch(self, signum, frame) -> None:
        # Python runs this in the main thread, which may hold the lock in a
        # draw, so it only wakes the screen thread.
        try:
            os.write(self._wake_write, b"w")
        except BlockingIOError:
            pass  # the pipe is full: a wake is pending already

    def _follow_resizes(self) -> None:
        while True:
            data = os.read(self._wake_read, 64)
            if not data or b"x" in data:
                return
            self.resize()
