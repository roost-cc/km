"""Manifest files and their slugs.

A "manifest" is a yaml file under the project's manifests directory that
describes one credential (or a related group of credentials): its
``secrets:``, how they are produced and rotated (``rotation:``), and its
``login:`` and ``notes:``. Where its secrets go is not in the manifest:
each destination of a target names a mapping file that says it (F-181
D3, :mod:`km.config`). Every command names a manifest by its slug
(F-177 D14, :func:`manifest_files`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

TEMPLATE_FILENAMES = frozenset({"_template.yaml"})

MANIFEST_SUFFIX = ".yaml"


def is_slug(text: Any) -> bool:
    """True when ``text`` can name a manifest (F-177 D14): ``/``-separated
    segments, each non-empty and not starting with ``.`` (so no ``..``),
    no ``\\`` anywhere, and the last segment not the manifest template's
    name. A slug therefore never reaches outside the manifests directory."""
    if not isinstance(text, str) or not text or "\\" in text:
        return False
    segments = text.split("/")
    return (
        all(s and not s.startswith(".") for s in segments)
        and f"{segments[-1]}{MANIFEST_SUFFIX}" not in TEMPLATE_FILENAMES
    )


def manifest_files(manifests_dir: Path) -> dict[str, Path]:
    """Every manifest under ``manifests_dir``, at any depth, by slug, in
    path order. A manifest's slug is its path under ``manifests_dir``
    without ``.yaml`` (``infisical/local.yaml`` → ``infisical/local``);
    a file whose path is not a slug (:func:`is_slug`) is not a manifest.
    This is the one place that maps files to slugs."""
    if not manifests_dir.is_dir():
        return {}
    out: dict[str, Path] = {}
    for f in sorted(manifests_dir.rglob(f"*{MANIFEST_SUFFIX}")):
        slug = f.relative_to(manifests_dir).as_posix().removesuffix(MANIFEST_SUFFIX)
        if f.is_file() and is_slug(slug):
            out[slug] = f
    return out


def slug_path(manifests_dir: Path, slug: Any) -> Path | None:
    """Where the manifest ``slug`` is or would be, or None when ``slug`` is
    not a slug (:func:`is_slug`)."""
    return manifests_dir / f"{slug}{MANIFEST_SUFFIX}" if is_slug(slug) else None


def manifest_path(manifests_dir: Path, slug: Any) -> Path | None:
    """The manifest file for ``slug``, or None when ``slug`` is not a slug
    (:func:`is_slug`) or names no file; the inverse of
    :func:`manifest_files` for one slug."""
    path = slug_path(manifests_dir, slug)
    return path if path is not None and path.is_file() else None
