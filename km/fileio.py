"""Directory locks and atomic file writes, shared by every km writer.

:func:`locked` holds a kernel lock (``fcntl.flock``) on each of a set of
directories, so two km processes never interleave their read-modify-write
of a file there. :func:`write_replacing` writes a file through a staging
file beside it and ``os.replace``, so a reader never sees a half-written
file; :func:`stage_beside` is its first half, for a writer that replaces
several files one after another and, if a replace fails, tries to put
the originals back itself. That rollback can fail too, and then some
files keep the new values.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import secrets
import threading
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from km.errors import describe_error

_held = threading.local()


@contextlib.contextmanager
def locked(dirs: Iterable[Path], *, create: bool = True) -> Iterator[None]:
    """Hold an exclusive kernel lock on each directory in ``dirs``.

    A missing directory is created first, or with ``create`` false is an
    :class:`OSError` (``km init`` creates only what it can remove). The locks are taken in sorted
    order, so two runs never each hold one lock and wait forever for the
    other's. Re-entrant within a thread: a directory the thread already
    holds is not locked again, so a writer can run inside another
    writer's lock on the same directory.
    """
    held: dict[Path, int] = _held.__dict__.setdefault("dirs", {})
    with contextlib.ExitStack() as stack:
        for d in sorted({d.resolve() for d in dirs}):
            if create:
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


def stage_name(name: str, name_max: int | None) -> str:
    """The name of a staging file for the file ``name``:
    ``.<name>.<16 hex>.tmp``, one no other call uses.

    ``name_max`` is the destination's file-name limit in bytes. With
    ``name_max`` None (the limit is unknown), the limit is the length of
    ``name``, which fits there. If the staging name is longer than the
    limit, ``<name>`` is cut short to fit, down to nothing: the shortest
    staging name is 22 bytes, and the random part is never cut. So km
    needs a file-name limit of at least 22 bytes in every directory it
    stages a file in. With a shorter limit, the write fails with
    ``File name too long``, and that is the expected result."""
    suffix = f".{secrets.token_hex(8)}.tmp"
    encoded = os.fsencode(name)
    limit = len(encoded) if name_max is None else name_max
    head = encoded[: max(0, limit - 1 - len(suffix))]
    return f".{os.fsdecode(head)}{suffix}"


def stage_beside(path: Path, text: str, *, mode: int | None, dir_fd: int | None = None) -> Path:
    """Create a staging file beside ``path`` holding ``text``; return it.

    Its name comes from :func:`stage_name`, cut to the file-name limit of
    ``path``'s directory. With ``mode`` None the file has a plain open's
    mode (0666 less the umask); otherwise it has exactly ``mode``. If
    writing fails, the staging file is removed and the error is raised.
    With ``dir_fd`` (an open directory, as for :func:`os.open`), ``path``
    is a file name in that directory, and so is the staging file.
    """
    if dir_fd is None:
        name_max = os.pathconf(path.parent, "PC_NAME_MAX")
    else:
        name_max = os.fpathconf(dir_fd, "PC_NAME_MAX")
    tmp = path.parent / stage_name(path.name, name_max)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(tmp, flags, 0o666 if mode is None else 0o600, dir_fd=dir_fd)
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
        discard(tmp, err, dir_fd=dir_fd)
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


def discard(tmp: Path, err: BaseException, *, dir_fd: int | None = None) -> None:
    """Remove ``tmp`` after ``err``. If the removal fails too, its error
    becomes a note on ``err``, which stays the error the caller raises.
    ``dir_fd`` is as in :func:`stage_beside`."""
    _note_failure(err, f"removing the staging file {tmp}", lambda: _remove(tmp, dir_fd))


def _remove(path: Path, dir_fd: int | None) -> None:
    """Remove the file ``path`` (a name in ``dir_fd``, when given). A
    missing file is not an error."""
    if dir_fd is None:
        path.unlink(missing_ok=True)
        return
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path, dir_fd=dir_fd)


def _note_failure(err: BaseException, what: str, cleanup: Callable[[], object]) -> None:
    """Run ``cleanup`` after ``err``. If it fails too, its error becomes a
    note on ``err``, which stays the error the caller raises."""
    try:
        cleanup()
    except OSError as failure:
        err.add_note(f"{what} also failed: {describe_error(failure)}")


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
