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
import json
import sys
from importlib.resources import files
from pathlib import Path
from string import Template

from km import refs
from km.config import DEFAULT_DIRECTORIES, resolve_config_path
from km.config import load as load_config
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


def write_new(path: Path, text: str) -> None:
    """Write ``text`` to ``path``, creating its parent directories. Raises
    :class:`FileExistsError`, and writes nothing, when ``path`` exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as f:
        f.write(text)
    sys.stdout.write(f"wrote {path}\n")


def init(args: argparse.Namespace) -> int:
    """Write ``config.yaml`` of the newest schema in ``args.dir``, then
    create every directory it names."""
    root = Path(args.dir).resolve()
    schema = max(refs.SUPPORTED_SCHEMAS)
    directories = ", ".join(f"{key}: {name}" for key, name in DEFAULT_DIRECTORIES.items())
    directories = f"{{{directories}}}"
    path = root / refs.CONFIG_FILENAME
    try:
        write_new(path, render(schema, "project", schema=str(schema), directories=directories))
    except FileExistsError:
        return _error(f"{path} exists; km init writes a new project only")
    for name in DEFAULT_DIRECTORIES.values():
        (root / name).mkdir(exist_ok=True)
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
    text = render(
        schema,
        args.kind,
        group=_scalar(args.slug),
        runbook=_scalar(f"{cfg.directories.runbooks}/{args.slug}.md"),
    )
    try:
        write_new(path, text)
    except FileExistsError:
        return _error(f"{path} exists; km new never overwrites a file")
    return 0
