"""How `km` finds its project (F-230 D3).

A project is a directory that holds the marker file ``.km`` (:data:`km.refs.MARKER`,
:func:`km.refs.is_project`). :func:`find_project` is the one function that finds it. The first
rule that applies decides:

1. ``--config <file>``: the file's directory must hold ``.km``; ``km`` does not search. A value
   that is a directory is an error that names ``--config``.
2. ``-C/--dir <dir>``: ``km`` searches from ``<dir>`` and does not read ``KM_PROJECT_DIR``. A
   value that is not a directory is an error that names ``--dir``.
3. ``KM_PROJECT_DIR``: if it names a directory that holds ``.km``, that is the project. Else
   (unset, empty, not a directory, no ``.km``) ``km`` ignores it.
4. ``km`` searches from the cwd.

The search starts at the start directory and moves up one directory at a time. At each directory:
if the directory holds ``.km``, it is the project; else if exactly one subdirectory one level down,
with no hidden name, holds ``.km``, that subdirectory is the project; two or more is an error.
The search does not move up into a directory listed in ``KM_CEILING_DIRECTORIES`` (absolute
paths, separated by ``os.pathsep``, as git reads ``GIT_CEILING_DIRECTORIES``).
"""

from __future__ import annotations

import contextlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from km import refs

ENV_VAR = "KM_PROJECT_DIR"
CEILING_VAR = "KM_CEILING_DIRECTORIES"

_cli_dir: str | None = None


def set_cli_dir(path: str | None) -> None:
    """Record ``-C/--dir`` from the command line (``None`` clears it)."""
    global _cli_dir
    _cli_dir = path or None


@dataclass(frozen=True)
class Found:
    """The project that :func:`find_project` found."""

    dir: Path  # the project directory, a real path
    config: Path  # its config file
    searched: bool  # true only when a subdirectory listing found it (F-230 D7 reads this)


def find_project(config: str | None = None) -> Found:
    """The project of this run, by the rules of F-230 D3 (see the module docstring). ``config``
    is ``--config``. Each failure writes one line to stderr and exits 2."""
    if config:
        try:
            path = refs.resolve(Path(config))
        except OSError:  # a symlink loop: the config load names it; the directory is still real
            path = Path(config).absolute()
            with contextlib.suppress(OSError):  # a loop in the directory: not a project
                path = refs.resolve(path.parent) / path.name
        if path.is_dir():
            _fail(
                f"--config {path}: a directory; --config names the config file "
                f"(for example {path / refs.CONFIG_FILENAME}), and -C {path} searches from it"
            )
        if not refs.is_project(path.parent):
            _fail(
                f"--config {path}: {path.parent} is not a km project: it holds no {refs.MARKER} "
                f'(run "km init {path.parent}" to mark an existing project)'
            )
        return Found(path.parent, path, False)
    if _cli_dir:
        return _search(_checked(Path(_cli_dir).expanduser(), "--dir"))
    env = os.environ.get(ENV_VAR, "").strip()
    if env and refs.is_project(Path(env).expanduser()):
        return _found(refs.resolve(Path(env).expanduser()), False)
    return _search(Path.cwd())


def confirm_write(found: Found, command: str, yes: bool) -> None:
    """Ask before ``km <command>`` writes to a project that a subdirectory listing found (F-230
    D7). It returns at once if the search did not find the project that way, or if ``yes``
    (``-y``). With no terminal on stdin (also a closed stdin) it exits 2; a declined question
    exits 1, also an answer that stdin cannot decode or read."""
    if not found.searched or yes:
        return
    if sys.stdin is None or not sys.stdin.isatty():
        _fail(
            f"km {command} writes to the project {found.dir}, which km found by its search, and stdin "
            f"is not a terminal to ask; nothing written (pass -y, name the project with -C <dir> or "
            f"{ENV_VAR}, or run km inside the project)"
        )
    sys.stderr.write(f"km {command} writes to the project {found.dir}, which km found by its search. Continue? [y/N] ")
    sys.stderr.flush()
    try:
        answer = sys.stdin.readline()
    except (UnicodeDecodeError, OSError):  # a byte that is not text, or a terminal that hung up
        answer = ""
    if answer.strip().lower() in ("y", "yes"):
        return
    sys.stderr.write("aborted: nothing written\n")
    raise SystemExit(1)


def _search(start: Path) -> Found:
    start = refs.resolve(start)
    ceilings = {os.path.realpath(c) for c in os.environ.get(CEILING_VAR, "").split(os.pathsep) if os.path.isabs(c)}
    cur = start
    while True:
        if refs.is_project(cur):
            return _found(cur, False)
        marked = _marked_children(cur)
        if len(marked) == 1:
            return _found(marked[0], True)
        if marked:
            _fail(f"several km projects under {cur}: {', '.join(map(str, marked))} (set {ENV_VAR} to choose one)")
        if cur.parent == cur or os.path.realpath(cur.parent) in ceilings:
            break
        cur = cur.parent
    _fail(
        f"no km project found: neither {start} nor a directory above it up to {cur} holds {refs.MARKER} "
        f"or has a subdirectory that holds it (set {ENV_VAR}, run km at or under the project's parent "
        f'directory, or mark an existing project with "km init <dir>")'
    )


def _marked_children(directory: Path) -> list[Path]:
    """The real paths of the subdirectories of ``directory``, one level down and with no hidden
    name, that hold the marker, sorted. A directory that km cannot list has none."""
    try:
        children = list(directory.iterdir())
    except OSError:
        return []
    found: set[Path] = set()
    for child in children:
        if not child.name.startswith(".") and refs.is_project(child):
            try:
                found.add(refs.resolve(child))
            except OSError:
                continue
    return sorted(found)


def _found(directory: Path, searched: bool) -> Found:
    return Found(directory, directory / refs.CONFIG_FILENAME, searched)


def _fail(message: str) -> NoReturn:
    sys.stderr.write(message + "\n")
    raise SystemExit(2)


def _checked(path: Path, source: str) -> Path:
    if not path.is_dir():
        _fail(f"{source}={path}: not a directory")
    return path
