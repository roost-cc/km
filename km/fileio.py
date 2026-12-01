"""Directory locks and atomic file writes, shared by every km writer.

:func:`locked` holds a kernel lock (``fcntl.flock``) on each of a set of
directories, so two km processes never interleave their read-modify-write
of a file there. :func:`write_replacing` writes a file through a staging
file beside it and ``os.replace``, so a reader never sees a half-written
file; :func:`stage_beside` is its first half, for a writer that replaces
several files one after another and puts the originals back itself if a
replace fails.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import secrets
import threading
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

_held = threading.local()


@contextlib.contextmanager
def locked(dirs: Iterable[Path]) -> Iterator[None]:
    """Hold an exclusive kernel lock on each directory in ``dirs``.

    A missing directory is created first. The locks are taken in sorted
    order, so two runs never each hold one lock and wait forever for the
    other's. Re-entrant within a
    thread: a directory the thread already holds is not locked again, so
    a writer can run inside another writer's lock on the same directory.
    """
    held: dict[Path, int] = _held.__dict__.setdefault("dirs", {})
    with contextlib.ExitStack() as stack:
        for d in sorted({d.resolve() for d in dirs}):
            d.mkdir(parents=True, exist_ok=True)
            if held.get(d):
                held[d] += 1
                stack.callback(held.__setitem__, d, held[d] - 1)
                continue
            fd = os.open(d, os.O_RDONLY)
            stack.enter_context(_then(lambda fd=fd: os.close(fd), f"closing the lock on {d}"))
            fcntl.flock(fd, fcntl.LOCK_EX)
            held[d] = 1
            stack.callback(held.__setitem__, d, 0)
        yield


_NAME_MAX = 255  # bytes in one path component on Linux file systems


def stage_name(name: str) -> str:
    """The name of a staging file for the file ``name``:
    ``.<name>.<16 hex>.tmp``, one no other call uses. If that is longer
    than a file name may be, ``<name>`` is cut short to fit."""
    suffix = f".{secrets.token_hex(8)}.tmp"
    head = os.fsencode(name)[: _NAME_MAX - 1 - len(suffix)]
    return f".{os.fsdecode(head)}{suffix}"


def stage_beside(path: Path, text: str, *, mode: int | None) -> Path:
    """Create a staging file beside ``path`` holding ``text``; return it.

    Its name comes from :func:`stage_name`. With ``mode`` None the file
    has a plain open's mode (0666 less the umask); otherwise it has
    exactly ``mode``. If writing fails, the staging file is removed and
    the error is raised.
    """
    tmp = path.parent / stage_name(path.name)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666 if mode is None else 0o600)
    closing = f"closing the staging file {tmp}"
    try:
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException as err:
            _note_failure(err, closing, lambda: os.close(fd))
            raise
        with _then(f.close, closing):
            f.write(text)
            if mode is not None:
                # After the write: a write clears the setuid and setgid bits.
                f.flush()
                os.fchmod(f.fileno(), mode)
    except BaseException as err:
        discard(tmp, err)
        raise
    return tmp


def write_replacing(path: Path, text: str, *, mode: int | None) -> None:
    """Write ``text`` to ``path`` atomically: a staging file beside it
    (see :func:`stage_beside` for ``mode``), then ``os.replace``. If the
    replace fails, the staging file is removed and the replace error is
    raised."""
    tmp = stage_beside(path, text, mode=mode)
    try:
        os.replace(tmp, path)
    except BaseException as err:
        discard(tmp, err)
        raise


def discard(tmp: Path, err: BaseException) -> None:
    """Remove ``tmp`` after ``err``. If the removal fails too, its error
    becomes a note on ``err``, which stays the error the caller raises."""
    _note_failure(err, f"removing the staging file {tmp}", lambda: tmp.unlink(missing_ok=True))


def _note_failure(err: BaseException, what: str, cleanup: Callable[[], object]) -> None:
    """Run ``cleanup`` after ``err``. If it fails too, its error becomes a
    note on ``err``, which stays the error the caller raises."""
    try:
        cleanup()
    except OSError as failure:
        err.add_note(f"{what} also failed: {failure}")


@contextlib.contextmanager
def _then(cleanup: Callable[[], object], what: str) -> Iterator[None]:
    """Run ``cleanup`` when the block ends. If the block raised, a failed
    cleanup becomes a note on the block's error (:func:`_note_failure`)."""
    try:
        yield
    except BaseException as err:
        _note_failure(err, what, cleanup)
        raise
    cleanup()
