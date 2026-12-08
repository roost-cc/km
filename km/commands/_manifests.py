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

import yaml

from km import refs
from km.config import Destination, LoadedConfig
from km.errors import describe_error
from km.manifest import manifest_files
from km.manifest_io import load_manifest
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


# What reading and parsing a manifest raises: a YAML error, a file km
# cannot open (OSError), and a RefError, a UnicodeDecodeError or a
# ``publishers:`` key (ValueError).
READ_ERRORS = (yaml.YAMLError, OSError, ValueError)


def read_error(label: str | Path, err: BaseException) -> str:
    """The text of ``err``, one of :data:`READ_ERRORS`, for the manifest
    ``label``: the file and :func:`km.errors.describe_error` of the
    error, never a value."""
    if isinstance(err, yaml.YAMLError):
        return f"{label}: YAML parse error: {describe_error(err)}"
    return f"{label}: {describe_error(err)}"


def load_or_report(loader: refs.Loader, path: Path) -> tuple[bool, dict | None]:
    """``(True, load_manifest(loader, path))``; on a read or parse error,
    print :func:`read_error` and give ``(False, None)``."""
    try:
        return True, load_manifest(loader, path)
    except READ_ERRORS as e:
        message = read_error(path, e)
    sys.stderr.write(f"error: {message}\n")
    return False, None


def is_scalar(value: Any) -> bool:
    """True when ``value`` may be a secret's value: null, a string, a
    number or a boolean. A list, a mapping or a YAML date is not."""
    return value is None or isinstance(value, (str, int, float, bool))


def secrets_errors(parsed: Mapping[str, Any]) -> list[str]:
    """The problems of the manifest's ``secrets:``: it is not a mapping,
    or a value is not a scalar (:func:`is_scalar`). Each message names
    the secret and never its value; the caller puts the file in front."""
    raw = parsed.get("secrets")
    if raw is None:
        return []
    if not isinstance(raw, Mapping):
        return ["`secrets:` must be a mapping"]
    return [
        f"secrets['{k}']: value must be a scalar (got {type(v).__name__})"
        for k, v in raw.items()
        if not is_scalar(v)
    ]


def manifest_secrets(parsed: Mapping[str, Any]) -> dict[str, str]:
    """The manifest's ``secrets:`` as strings; null is an empty string."""
    raw = parsed.get("secrets") or {}
    if not isinstance(raw, Mapping):
        return {}
    return {k: ("" if v is None else str(v)) for k, v in raw.items() if isinstance(k, str)}


def manifest_refs(
    destination: Destination,
    manifests: Iterable[tuple[str, Mapping[str, str]]],
) -> list[ManifestRef]:
    """One :class:`ManifestRef` per ``(slug, secrets)`` that has a section
    in ``destination``'s mapping file (F-181 D3). This is the one place
    km reads a section."""
    sections = destination.mapping.sections
    return [
        ManifestRef(slug=slug, secrets=secrets, section=sections[slug])
        for slug, secrets in manifests
        if slug in sections
    ]


def located(file: str, where: str, messages: Iterable[str]) -> list[str]:
    """``messages`` of a publisher, each with its location in front:
    ``<file>: <where>: <message>``, for example ``<mapping file>: <slug>:``.
    A publisher's messages carry none (F-181 D4)."""
    return [f"{file}: {where}: {m}" for m in messages]


__all__ = [
    "READ_ERRORS",
    "is_scalar",
    "load_or_report",
    "located",
    "manifest_refs",
    "manifest_secrets",
    "project_manifests",
    "read_error",
    "resolve_slug",
    "secrets_errors",
]
