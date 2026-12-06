"""A login's ``command``: the program ``km login`` starts in place of opening a url.

The child runs in its own session on the slave side of a pseudo-terminal
(pty): the pty is its stdin, stdout and stderr and its controlling
terminal, so it sees a terminal, writes as it would to one, and a prompt
through ``/dev/tty`` reads from the pty too. It never reads km's terminal,
so it cannot take keys from the menu that shares it. km reads the master
side on a reader thread and passes each chunk, unchanged, to
``on_output``. The child gets keys only from ``send``; the pty's line
discipline echoes them and turns Ctrl-C into SIGINT. The child leads its
session, so when it exits, the kernel sends SIGHUP to the pty's foreground
process group: a background program it started dies unless it ignores
SIGHUP or left that group. A separate watcher thread waits for the child
and reports its exit code, also when a grandchild (a browser, say) keeps
the slave open. ``stop`` ends a child that still runs.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import threading
from collections.abc import Callable

from km.errors import describe_error

# How long ``stop`` waits after SIGTERM before it sends SIGKILL, and how
# long it waits for the reader thread to end.
_STOP_TIMEOUT = 2.0
# The most bytes the reader thread passes to ``on_output`` at once.
_READ_SIZE = 4096


def _set_window_size(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class LoginCommand:
    """A started login command on the pty whose master is ``master``.

    ``on_exit(returncode)`` runs on the watcher thread when the child exits,
    unless ``stop`` ended it. ``on_output(data)`` runs on the reader thread
    for each chunk the child writes. ``master`` is closed only after
    ``stop``, once the reader thread has ended.
    """

    def __init__(
        self,
        process: subprocess.Popen,
        master: int,
        *,
        on_exit: Callable[[int], None],
        on_output: Callable[[bytes], None],
    ) -> None:
        self._process = process
        self._master = master
        self._on_exit = on_exit
        self._on_output = on_output
        self._stopped = False
        # The reader thread and ``stop`` each mark their end under this lock;
        # the one that ends second closes the descriptors.
        self._close_lock = threading.Lock()
        self._read_ended = self._stop_ended = False
        self._stop_read: int | None = None
        self._stop_write: int | None = None
        self._reader = threading.Thread(target=self._read, daemon=True)
        try:
            self._stop_read, self._stop_write = os.pipe()
            self._reader.start()
            threading.Thread(target=self._watch, daemon=True).start()
        except BaseException:
            # Leave nothing behind and raise this error: ``stop`` ends the
            # child and the reader thread and closes the descriptors.
            if not self._reader.is_alive():
                self._read_ended = True  # the reader thread never started
            with contextlib.suppress(OSError):
                self.stop()
            raise

    def _watch(self) -> None:
        returncode = self._process.wait()
        if not self._stopped:
            self._on_exit(returncode)

    def _read(self) -> None:
        try:
            self._read_until_end()
        finally:
            with self._close_lock:
                self._read_ended = True
                if self._stop_ended:
                    self._close()

    def _read_until_end(self) -> None:
        # Ends on end-of-file, on OSError (Linux reports EIO when the last
        # slave closes) or when ``stop`` writes to the stop pipe.
        while True:
            ready, _, _ = select.select([self._master, self._stop_read], [], [])
            if self._stop_read in ready:
                return
            try:
                data = os.read(self._master, _READ_SIZE)
            except OSError:
                return
            if not data:
                return
            self._on_output(data)

    def _close(self) -> None:
        for fd in (self._master, self._stop_read, self._stop_write):
            if fd is None:  # the stop pipe was not made
                continue
            # After a failed close, Linux has released the descriptor too.
            with contextlib.suppress(OSError):
                os.close(fd)

    def send(self, data: bytes) -> bool:
        """Write ``data`` to the pty, as keys typed to the child. Returns
        False when the child has exited or the write fails."""
        # ``returncode``, not ``poll()``: while the watcher thread waits,
        # ``poll()`` from another thread reports None.
        if self._process.returncode is not None:
            return False
        try:
            os.write(self._master, data)
        except OSError:
            return False
        return True

    def resize(self, rows: int, cols: int) -> None:
        """Set the pty's window size to ``rows`` by ``cols``."""
        _set_window_size(self._master, rows, cols)

    def stop(self) -> None:
        """Stop the reader thread, then end the child: SIGTERM, then SIGKILL
        after ``_STOP_TIMEOUT`` seconds. A child that has exited already is
        left as it is. The master and the stop pipe are closed only after the
        reader thread has ended, so it never reads a closed descriptor: here
        when the thread ends within ``_STOP_TIMEOUT``, else by the thread
        when it ends. When a step fails or is interrupted (a second
        Ctrl-C), the child still gets SIGKILL, the descriptors are still
        closed, and that error is raised after."""
        self._stopped = True
        try:
            try:
                if self._reader.is_alive():
                    os.write(self._stop_write, b"\0")
                    self._reader.join(_STOP_TIMEOUT)
            finally:
                self._end_child()
        finally:
            with self._close_lock:
                self._stop_ended = True
                if self._read_ended:
                    self._close()

    def _end_child(self) -> None:
        # SIGTERM, then SIGKILL after ``_STOP_TIMEOUT`` or when a step
        # before it fails or is interrupted.
        try:
            if self._process.poll() is None:
                self._process.terminate()
                self._process.wait(timeout=_STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            pass
        finally:
            if self._process.returncode is None:
                self._process.kill()
                self._process.wait()


def start(
    argv: list[str],
    *,
    on_exit: Callable[[int], None],
    on_output: Callable[[bytes], None],
    size: tuple[int, int],
) -> LoginCommand | None:
    """Start ``argv`` as a child process on a new pty of ``size`` (rows,
    columns); see the module docstring.

    Returns None, after one warning line that names the program, when the
    program cannot start (for example, it is not installed or an argument
    holds a NUL byte) or km cannot set up its pty, the child's terminal or
    a thread. Any ``Exception`` before the command runs counts: a fixed
    list of error types missed some. Another error (``KeyboardInterrupt``)
    is raised, after the pty is closed.
    """
    try:
        master, slave = pty.openpty()
    except OSError as err:
        return _cannot_start(argv, err)
    try:
        try:
            # A new pty is 0 rows by 0 columns.
            _set_window_size(master, *size)
            # ``os.login_tty`` makes a new session with the pty as its
            # controlling terminal and puts the pty on 0, 1 and 2. Its setsid
            # would fail after ``start_new_session=True``, so that is not set.
            # When it fails, Popen raises SubprocessError.
            process = subprocess.Popen(  # noqa: S603
                argv,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                preexec_fn=lambda: os.login_tty(slave),
            )
        finally:
            os.close(slave)
    except BaseException as err:
        os.close(master)
        if not isinstance(err, Exception):
            raise
        return _cannot_start(argv, err)
    try:
        # A failed constructor ends the child and closes ``master`` itself.
        return LoginCommand(process, master, on_exit=on_exit, on_output=on_output)
    except Exception as err:  # noqa: BLE001 (no pipe or no thread, say)
        return _cannot_start(argv, err)


def _cannot_start(argv: list[str], err: Exception) -> None:
    sys.stderr.write(f"warn: cannot start {argv[0]}: {describe_error(err)}\n")
    sys.stderr.flush()
