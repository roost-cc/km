"""A login's ``command``: the program ``km login`` starts in place of opening a url.

The child runs in its own session with stdin ``/dev/null``. So it has no
controlling terminal: opening ``/dev/tty`` fails, and it cannot take keys
from the menu that shares km's terminal. Its stdout and stderr are km's.
A watcher thread waits for the child and reports its exit code; ``stop``
ends a child that still runs.
"""

from __future__ import annotations

import subprocess
import sys
import threading
from collections.abc import Callable

from km.errors import describe_error

# How long ``stop`` waits after SIGTERM before it sends SIGKILL.
_STOP_TIMEOUT = 2.0


class LoginCommand:
    """A started login command. ``on_exit(returncode)`` runs on the watcher
    thread when the child exits, unless ``stop`` ended it."""

    def __init__(self, process: subprocess.Popen, on_exit: Callable[[int], None]) -> None:
        self._process = process
        self._on_exit = on_exit
        self._stopped = False
        threading.Thread(target=self._watch, daemon=True).start()

    def _watch(self) -> None:
        returncode = self._process.wait()
        if not self._stopped:
            self._on_exit(returncode)

    def stop(self) -> None:
        """End the child: SIGTERM, then SIGKILL after ``_STOP_TIMEOUT``
        seconds. A child that has exited already is left as it is."""
        self._stopped = True
        if self._process.poll() is not None:
            return
        self._process.terminate()
        try:
            self._process.wait(timeout=_STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()


def start(argv: list[str], on_exit: Callable[[int], None]) -> LoginCommand | None:
    """Start ``argv`` as a child process (see the module docstring).

    Returns None, after one warning line that names the program, when the
    program cannot start (for example, it is not installed).
    """
    try:
        process = subprocess.Popen(  # noqa: S603
            argv, stdin=subprocess.DEVNULL, start_new_session=True
        )
    except OSError as err:
        sys.stderr.write(f"warn: cannot start {argv[0]}: {describe_error(err)}\n")
        sys.stderr.flush()
        return None
    return LoginCommand(process, on_exit)
