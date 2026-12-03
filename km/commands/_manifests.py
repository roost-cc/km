"""Manifest discovery and a manifest's secrets, shared by the commands.

A manifest is ``<directories.manifests>/<slug>.yaml``; its slug is its
path under the manifests directory without ``.yaml``, and every command
names a manifest by it (F-177 D14, :func:`km.manifest.manifest_files`).
"""

from __future__ import annotations

import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from km.config import LoadedConfig
from km.manifest import manifest_files
from km.project import Project
from km.publishers import ManifestRef


def project_manifests(project: Project, cfg: LoadedConfig) -> dict[str, Path]:
    """The project's manifests by slug, in path order
    (:func:`km.manifest.manifest_files` of ``directories.manifests``)."""
    return manifest_files(project.dir / cfg.directories.manifests)


def resolve_slug(project: Project, cfg: LoadedConfig, slug: str) -> Path:
    """The manifest file for ``slug``; a usage error (exit 2) listing the
    slugs when none matches."""
    by_slug = project_manifests(project, cfg)
    if slug not in by_slug:
        have = ", ".join(sorted(by_slug)) or "(none)"
        sys.stderr.write(f"error: no manifest {slug!r} (have: {have})\n")
        raise SystemExit(2)
    return by_slug[slug]


def manifest_secrets(parsed: Mapping[str, Any]) -> dict[str, str]:
    """The manifest's ``secrets:`` as strings; null is an empty string."""
    raw = parsed.get("secrets") or {}
    if not isinstance(raw, Mapping):
        return {}
    return {k: ("" if v is None else str(v)) for k, v in raw.items() if isinstance(k, str)}


def manifest_refs(
    publisher_name: str,
    manifests: list[tuple[str, Mapping[str, Any], Mapping[str, str]]],
) -> list[ManifestRef]:
    """One :class:`ManifestRef` per ``(slug, parsed, secrets)`` with a
    section for ``publisher_name``."""
    refs: list[ManifestRef] = []
    for slug, parsed, secrets in manifests:
        block = parsed.get("publishers")
        if not isinstance(block, Mapping):
            continue
        section = block.get(publisher_name)
        if section is None:
            continue
        refs.append(ManifestRef(slug=slug, secrets=secrets, section=section))
    return refs


def located(file: str, where: str, messages: Iterable[str]) -> list[str]:
    """``messages`` of a publisher, each with its location in front:
    ``<file>: <where>: <message>``. A publisher's messages carry none
    (F-181 D4)."""
    return [f"{file}: {where}: {m}" for m in messages]


__all__ = [
    "located",
    "manifest_refs",
    "manifest_secrets",
    "project_manifests",
    "resolve_slug",
]
