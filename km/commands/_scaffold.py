"""`km init` and `km new` implementation (F-180 D4).

Both write a file from a template inside km: ``km/templates/<schema>/``
holds one set per schema number. A template is a ``string.Template``, the
template language of the ``template_file`` publisher, so a literal ``$``
(as in ``$ref``) is written ``$$``. Neither command overwrites a file.
The template of ``config.yaml`` is ``project.yaml``: km's ``.gitignore``
ignores every ``config.yaml``, so that no project's config is committed here.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from importlib.resources import files
from pathlib import Path
from string import Template
from typing import TextIO

from km import fileio, refs
from km.config import DEFAULT_DIRECTORIES, resolve_config_path
from km.config import load as load_config
from km.errors import describe_error
from km.manifest import slug_path

TEMPLATES = files("km") / "templates"


def _error(msg: str) -> int:
    sys.stderr.write(f"error: {msg}\n")
    return 1


def _scalar(text: str) -> str:
    """``text`` as a YAML scalar: a JSON string is a YAML double-quoted one,
    so a slug with ``:`` or ``#`` in it stays one value."""
    return json.dumps(text)


def render(schema: int, name: str, /, **values: str) -> str:
    """The template ``name`` of the set for ``schema``, with ``values``
    substituted."""
    text = (TEMPLATES / str(schema) / f"{name}.yaml").read_text(encoding="utf-8")
    return Template(text).substitute(values)


def write_new(path: Path, text: str, root: Path | None = None) -> None:
    """Write ``text`` to ``path``, a file under the directory ``root``
    (default: ``path``'s parent), creating the directories between them.
    km opens each of those directories without following a symlink and
    writes through the last one. So a directory that became a symlink
    after the caller's containment check stops the write with an
    :class:`OSError`, and nothing is written outside ``root``.

    The text goes to a staging file beside ``path`` first, and ``os.link``
    gives it its name, so ``path`` exists only with the whole text. Raises
    :class:`FileExistsError`, and writes nothing, when ``path`` exists.
    After the link, nothing fails the write: a staging file km cannot
    remove is a warning, and a report that cannot be printed is dropped."""
    root = path.parent if root is None else root
    fd = _open_dirs(root, path.parent.relative_to(root).parts)
    try:
        name = Path(path.name)
        tmp = fileio.stage_beside(name, text, mode=None, dir_fd=fd)
        try:
            os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException as err:
            fileio.discard(tmp, err, dir_fd=fd)
            raise
        try:
            os.unlink(tmp, dir_fd=fd)
        except OSError as err:
            _say(
                sys.stderr,
                f"warning: wrote {path}, but cannot remove the staging file "
                f"{path.parent / tmp}: {describe_error(err)}\n",
            )
    finally:
        os.close(fd)
    _say(sys.stdout, f"wrote {path}\n")


def _open_dirs(root: Path, parts: tuple[str, ...]) -> int:
    """An open descriptor of the directory ``root``/``parts``. km creates
    each part that is missing and opens it with ``O_NOFOLLOW``, so a part
    that is a symlink raises :class:`OSError`."""
    flags = os.O_RDONLY | os.O_DIRECTORY
    fd = os.open(root, flags)
    try:
        for part in parts:
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, dir_fd=fd)
            child = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _say(stream: TextIO, text: str) -> None:
    """Write ``text`` to ``stream`` after a file is written; a failed
    write (a closed pipe, for example) is ignored."""
    with contextlib.suppress(OSError):
        stream.write(text)


def init(args: argparse.Namespace) -> int:
    """Create every directory that ``config.yaml`` names in ``args.dir``,
    then write ``config.yaml`` of the newest schema. ``config.yaml`` comes
    last, so a failed ``km init`` can run again. A ``km init`` that does
    not write ``config.yaml`` (it fails, or a ``config.yaml`` exists or
    arrives first) removes each empty directory it created."""
    try:
        root = refs.resolve(Path(args.dir))
    except OSError as err:
        return _error(f"cannot resolve {args.dir}: {describe_error(err)}")
    schema = max(refs.SUPPORTED_SCHEMAS)
    directories = ", ".join(f"{key}: {name}" for key, name in DEFAULT_DIRECTORIES.items())
    directories = f"{{{directories}}}"
    path = root / refs.CONFIG_FILENAME
    exists = f"{path} exists; km init writes a new project only"
    # `lexists`: a symlink named config.yaml is a config, also when it dangles.
    if os.path.lexists(path):
        return _error(exists)
    text = render(schema, "project", schema=str(schema), directories=directories)
    created: list[Path] = []
    try:
        # One level at a time, so `created` holds the missing parents too.
        for d in (*reversed(root.parents), root, *(root / n for n in DEFAULT_DIRECTORIES.values())):
            if not d.is_dir():
                d.mkdir(exist_ok=True)
                created.append(d)
        write_new(path, text)
    except OSError as err:
        for d in reversed(created):
            with contextlib.suppress(OSError):
                d.rmdir()
        if isinstance(err, FileExistsError) and os.path.lexists(path):
            return _error(exists)
        return _error(f"cannot write a project in {root}: {describe_error(err)}")
    return 0


def new(args: argparse.Namespace) -> int:
    """Write manifest ``args.slug`` from the ``args.kind`` template of the
    project's schema."""
    cfg = load_config(resolve_config_path(args.config))
    schema = cfg.loader.file(cfg.path).written()["schema"]
    path = slug_path(cfg.project_dir / cfg.directories.manifests, args.slug)
    if path is None:
        return _error(
            f"`{args.slug}` is not a slug: `/`-separated segments, none empty or "
            "starting with `.`, and no `\\`"
        )
    try:
        # The loader's containment check: a manifest path that leaves the
        # project, also through a symlink, is refused as for a read.
        path = cfg.loader.file(path).path
    except refs.RefError as err:
        return _error(err.message)
    text = render(
        schema,
        args.kind,
        group=_scalar(args.slug),
        runbook=_scalar(f"{cfg.directories.runbooks}/{args.slug}.md"),
    )
    try:
        # Through the project directory, no symlink followed: a directory
        # swapped for a symlink after the check above stops the write.
        write_new(path, text, cfg.loader.root)
    except FileExistsError:
        return _error(f"{path} exists; km new never overwrites a file")
    except OSError as err:
        return _error(f"cannot write {path}: {describe_error(err)}")
    return 0
