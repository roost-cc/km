"""Logins: the manifests with a ``login:`` block (F-56 D2).

Shared by ``km mfa``, ``km login`` and ``km key``. A login is named by its
manifest's slug; its fields are the manifest's effective login
(:func:`km.manifest_io.effective_login`). Nothing here prints or
returns a field's value in a message.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import yaml

from km import refs
from km.errors import describe_error
from km.manifest import manifest_files, manifest_path
from km.manifest_io import effective_login


class LoginError(ValueError):
    """A manifest whose login km cannot read. ``message`` is the line km
    prints: the manifest's path, then the problem, which names keys and
    references and never a value."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def manifests_dir(cfg, project) -> Path:
    """The project's resolved manifests directory (it may not exist)."""
    return (project.dir / cfg.directories.manifests).resolve()


def load(loader: refs.Loader, manifests_dir: Path, slug: str) -> dict | None:
    """The effective login of manifest ``slug``, read through ``loader``.

    Returns None when the slug names no manifest or the manifest has no
    ``login:``. Raises :class:`LoginError` when the manifest cannot be
    read (git-crypt ciphertext, or a symlink out of the project too), is
    not a YAML mapping, or its login blocks are malformed or hold a
    ``$ref`` that does not resolve.
    """
    path = manifest_path(manifests_dir, slug)
    if path is None:
        return None
    try:
        # A symlink out of the project, or git-crypt ciphertext.
        file = loader.file(path)
        data = file.written()
    except refs.RefError as err:
        raise LoginError(f"{path}: {describe_error(err)}") from None
    except (OSError, UnicodeDecodeError):
        raise LoginError(f"{path}: cannot read file") from None
    except yaml.YAMLError as err:
        raise LoginError(f"{path}: {describe_error(err)}") from None
    if not isinstance(data, dict):
        raise LoginError(f"{path}: not a YAML mapping")
    try:
        return effective_login(file)
    except ValueError as err:
        raise LoginError(f"{path}: {describe_error(err)}") from None


def has_string(field: str) -> Callable[[dict], bool]:
    """Return a predicate: the login's ``field`` is a non-empty string."""

    def predicate(login: dict) -> bool:
        value = login.get(field)
        return isinstance(value, str) and bool(value.strip())

    return predicate


def login_slugs(
    loader: refs.Loader, manifests_dir: Path, predicate: Callable[[dict], bool] | None = None
) -> list[str]:
    """The sorted slugs of manifests with a ``login:`` whose effective
    login satisfies ``predicate`` (any, when None). Manifests that do
    not load or whose login blocks are malformed are skipped."""
    slugs = []
    for slug in manifest_files(manifests_dir):
        try:
            login = load(loader, manifests_dir, slug)
        except ValueError:
            continue
        if login is not None and (predicate is None or predicate(login)):
            slugs.append(slug)
    return sorted(slugs)


def unknown_message(
    loader: refs.Loader,
    slug: str,
    manifests_dir: Path,
    predicate: Callable[[dict], bool] | None,
    kind: str,
) -> str:
    """Return ``no login '<slug>'; <kind>: a, b`` (or ``none``)."""
    names = login_slugs(loader, manifests_dir, predicate)
    known = ", ".join(names) if names else "none"
    return f"no login {slug!r}; {kind}: {known}"
