"""Manifest yaml IO.

The read side (:func:`load_manifest`) parses a manifest, env-expands
``$VAR`` / ``${VAR}`` references in every string value *except* those
under ``secrets:``, ``login:`` and ``notes:`` (operator-controlled cells
that might legitimately contain a literal ``$``), and returns a plain
dict.

:func:`effective_login` resolves a manifest's ``login:`` (inline, or
``from: <slug>`` naming another manifest's) into the mapping ``km login``,
``km mfa`` and the interactive producer read (F-56 D2);
:func:`login_errors` is its schema check.

The write side (:func:`write_secrets`) round-trips through ruamel so
comments and formatting survive, and only mutates the ``secrets:``
block plus ``rotation.groups[…].last_rotated`` — the rest of the file
(including any unexpanded ``$VAR`` references) is preserved as-is.
"""

from __future__ import annotations

import datetime as dt
import io
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml
from ruamel.yaml import YAML

from km import fileio
from km._envexpand import expand as _expand_env_vars
from km.errors import load_yaml
from km.manifest import TEMPLATE_FILENAMES

if TYPE_CHECKING:
    from km.targets import TargetValues

# Top-level manifest keys whose sub-trees are NOT env-expanded. These
# hold operator-controlled values where a literal ``$`` could be
# part of the secret/credential and reinterpreting it would corrupt
# the value.
_NO_EXPAND_KEYS = frozenset({"secrets", "login", "notes"})

# The keys of an inline ``login:`` that name a secret of the same
# manifest, each mapped to the effective-login field it fills.
LOGIN_SECRET_KEYS = {"id_secret": "id", "password_secret": "password"}

# The keys an inline ``login:`` may hold: what the login verb uses.
LOGIN_KEYS = frozenset({"url", "id", "mfa", *LOGIN_SECRET_KEYS})


_LAST_ROTATED_DEFAULT = object()


def load_manifest(path: Path) -> dict | None:
    """Read + parse a manifest yaml, env-expanding non-secret cells.

    Returns ``None`` for empty files or non-mapping top levels. Yaml
    parse errors propagate as :class:`yaml.YAMLError`. Undefined env
    vars exit with status 2 (consistent with the config loader).
    """
    raw = path.read_text(encoding="utf-8")
    parsed = load_yaml(yaml.safe_load, raw)
    if parsed is None or not isinstance(parsed, dict):
        return None
    return _expand_env_vars(parsed, f"manifest {path}", skip_keys=_NO_EXPAND_KEYS)


def read_raw(path: Path) -> dict | None:
    """The manifest's yaml mapping as written (no env expansion), or None."""
    try:
        data = load_yaml(yaml.safe_load, path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    return data if isinstance(data, dict) else None


def _is_slug(ref: Any) -> bool:
    """True when ``ref`` can name a manifest: a non-empty string with no
    ``/``, ``\\`` or leading ``.``, so it cannot reach outside the
    manifests directory, and not the manifest template's name."""
    return (
        isinstance(ref, str)
        and bool(ref)
        and not any(c in ref for c in "/\\")
        and ref[0] != "."
        and f"{ref}.yaml" not in TEMPLATE_FILENAMES
    )


def slug_path(manifests_dir: Path, ref: Any) -> Path | None:
    """``<manifests_dir>/<ref>.yaml`` when ``ref`` is a slug naming a
    manifest; None otherwise. A name that is not a slug (:func:`_is_slug`),
    such as the manifest template's, never resolves."""
    if not _is_slug(ref):
        return None
    path = manifests_dir / f"{ref}.yaml"
    return path if path.is_file() else None


def parse_secret_ref(raw: Any) -> tuple[str, str]:
    """``(slug, secret)`` from a ``<manifest slug>:<secret>`` reference.

    Raises :class:`ValueError` unless ``raw`` is a string with a slug
    that can name a manifest (:func:`_is_slug`), one ``:`` and a
    non-empty secret name."""
    slug, sep, secret = raw.partition(":") if isinstance(raw, str) else ("", "", "")
    if not sep or not _is_slug(slug) or not secret or ":" in secret:
        raise ValueError(f"expected `<manifest slug>:<secret>` (got {raw!r})")
    return slug, secret


def read_secret_ref(manifests_dir: Path, ref: tuple[str, str], target: TargetValues | None) -> str:
    """The value of the secret ``ref`` names: ``secrets.<secret>`` of
    ``<manifests_dir>/<slug>.yaml`` as written (no env expansion, like
    ``login.from``), with ``target``'s per-target values for that slug
    laid over it. Raises :class:`ValueError` naming the reference, never
    a value, when the manifest is absent, the manifest does not declare
    the secret (a per-target value alone does not declare it), or the
    value is empty or not a string or number."""
    slug, secret = ref
    label = f"`{slug}:{secret}`"
    path = slug_path(manifests_dir, slug)
    data = None if path is None else read_raw(path)
    if data is None:
        raise ValueError(f"{label} names no manifest")
    secrets = data.get("secrets")
    secrets = dict(secrets) if isinstance(secrets, Mapping) else {}
    if secret not in secrets:
        raise ValueError(f"{label} names no secret of manifest `{slug}`")
    if target is not None:
        secrets, _ = target.overlay(slug, secrets)
    value = secrets[secret]
    if value is None or value == "":
        raise ValueError(f"{label} is empty")
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError(f"{label} is not a string or number")
    return str(value)


def _inline_login_errors(login: Mapping, secrets: Any) -> list[str]:
    """Shape errors of an inline ``login:`` (no ``from``); ``secrets`` is
    the same manifest's ``secrets:`` block, which ``id_secret`` and
    ``password_secret`` name into."""
    if not login:
        return [
            "`login: {}` is empty; give it `url`, `id`, `mfa`, `id_secret` or "
            "`password_secret`, or `from: <slug>`"
        ]
    errors: list[str] = []
    unknown = sorted(str(k) for k in login if k not in LOGIN_KEYS)
    if unknown:
        errors.append(
            f"`login:` has unknown key(s) {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(LOGIN_KEYS))}; other fields go in `notes:`)"
        )
    for key in sorted(LOGIN_KEYS & set(login)):
        if not isinstance(login[key], str):
            errors.append(f"`login.{key}` must be a string")
    names = secrets if isinstance(secrets, Mapping) else {}
    for key in sorted(LOGIN_SECRET_KEYS.keys() & set(login)):
        if isinstance(login[key], str) and login[key] not in names:
            errors.append(f"`login.{key}` names no secret in `secrets:`")
    if "id" in login and "id_secret" in login:
        errors.append("`login.id` and `login.id_secret` are both set; give one")
    if "password_secret" in login and "password" in names:
        errors.append("`login.password_secret` and `secrets.password` are both set; give one")
    return errors


def login_errors(parsed: Mapping[str, Any], manifests_dir: Path) -> list[str]:
    """Schema errors of the manifest's ``account:``, ``login:`` and
    ``notes:`` blocks (F-56 D2). An empty list means the shapes are good.

    ``login:`` is either ``{from: <slug>}`` alone, naming a manifest with
    an inline ``login:``, or a mapping of some of ``url``, ``id``,
    ``mfa``, ``id_secret`` and ``password_secret``, each a string. The
    last two name a secret of the same manifest: ``id_secret`` replaces
    ``id``, and ``password_secret`` replaces ``secrets.password``.
    ``notes:`` is a mapping km never reads.
    Messages name keys, never values.
    """
    return _resolve_login(parsed, manifests_dir)[0]


def _resolve_login(
    parsed: Mapping[str, Any], manifests_dir: Path
) -> tuple[list[str], Mapping | None, Mapping]:
    """``(errors, login, source)``: the errors of :func:`login_errors`,
    the inline ``login:`` they checked (``None`` when there is none) and
    the manifest that holds it. A ``from`` target is read once, so
    :func:`effective_login` resolves the same state that was checked."""
    errors: list[str] = []
    if "account" in parsed:
        errors.append("`account:` was renamed to `login:` (other fields go in `notes:`)")
    notes = parsed.get("notes", {})
    if not isinstance(notes, Mapping):
        errors.append("`notes:` must be a mapping")
    if "login" not in parsed:
        return errors, None, parsed
    login = parsed["login"]
    if not isinstance(login, Mapping):
        return [*errors, "`login:` must be a mapping"], None, parsed
    if "from" not in login:
        return [*errors, *_inline_login_errors(login, parsed.get("secrets"))], login, parsed
    if len(login) > 1:
        others = ", ".join(sorted(str(k) for k in login if k != "from"))
        return [*errors, f"`login.from` stands alone (also has: {others})"], None, parsed
    ref = login["from"]
    ref_path = slug_path(manifests_dir, ref)
    if ref_path is None:
        return [*errors, "`login.from` names no manifest"], None, parsed
    referenced = read_raw(ref_path)
    ref_login = None if referenced is None else referenced.get("login")
    if not isinstance(ref_login, Mapping):
        return (
            [*errors, "`login.from`: the manifest it names has no `login:` mapping"],
            None,
            parsed,
        )
    if "from" in ref_login:
        return (
            [*errors, "`login.from`: the manifest it names has `login.from` itself (one hop only)"],
            None,
            parsed,
        )
    if _inline_login_errors(ref_login, referenced.get("secrets")):
        return (
            [*errors, "`login.from`: the manifest it names has a malformed `login:`"],
            None,
            parsed,
        )
    return errors, ref_login, referenced


def effective_login(parsed: Mapping[str, Any], manifests_dir: Path) -> dict | None:
    """The manifest's effective login: its inline ``login:`` (or, with
    ``from``, the named manifest's inline ``login:``) plus ``password``
    from that same manifest's ``secrets.password`` when it is a string.
    ``id_secret`` and ``password_secret`` are not in the result: they
    fill ``id`` and ``password`` from the secret of that same manifest
    that they name, when its value is a string, and nothing otherwise.

    Returns ``None`` when the manifest has no ``login:``. Raises
    :class:`ValueError` (naming keys, never values) when the blocks are
    malformed. ``from`` stands alone: nothing merges over the
    referenced login. The referenced manifest is read as written, with
    no env expansion, like ``login:`` itself.
    """
    errors, login, source = _resolve_login(parsed, manifests_dir)
    if errors:
        raise ValueError("; ".join(errors))
    if login is None:
        return None
    out = {k: v for k, v in login.items() if k not in LOGIN_SECRET_KEYS}
    secrets = source.get("secrets")
    if isinstance(secrets, Mapping) and isinstance(secrets.get("password"), str):
        out["password"] = secrets["password"]
    for key, field in LOGIN_SECRET_KEYS.items():
        if key in login and isinstance(secrets[login[key]], str):
            out[field] = secrets[login[key]]
    return out


def _round_trip_yaml() -> YAML:
    rt = YAML()
    rt.preserve_quotes = True
    rt.indent(mapping=2, sequence=4, offset=2)
    # Avoid the default 80-char wrap — long secrets on a single line are
    # easier to diff than wrapped ones.
    rt.width = 4096
    return rt


def write_secrets(
    manifest_path: Path,
    group_name: str,
    name_to_value: dict[str, str],
    *,
    remove: Iterable[str] = (),
    last_rotated: Any = _LAST_ROTATED_DEFAULT,
) -> None:
    """Update the manifest's ``secrets:`` block and ``last_rotated``.

    - Each key in ``name_to_value`` lands at the top-level ``secrets:``
      mapping (creating the block if absent).
    - Each name in ``remove`` is deleted from the ``secrets:`` mapping
      (silently no-op if absent). A name that the inline ``login:``
      names in ``id_secret`` or ``password_secret`` raises
      :class:`ValueError`, and the manifest is not written.
    - ``rotation.groups[group_name].last_rotated`` is set:
        - to the value supplied via the ``last_rotated`` keyword argument
          if one was provided (any shape — a date object, an iso string,
          a list of {kid, date} mappings, etc.), or
        - to today's date in ISO format if no override was passed.
    - The read, the change and the write hold the lock on the manifest's
      directory (:func:`km.fileio.locked`), so a second km run's call
      reads the first run's write and keeps its other secrets; the write
      is atomic (:func:`km.fileio.write_replacing`). The lock does not
      cover what a caller decided before the call: two runs that both
      set one name each write their value, and the later write stays.
    """
    with fileio.locked([manifest_path.parent]):
        _update_secrets(manifest_path, group_name, name_to_value, remove, last_rotated)


def _update_secrets(
    manifest_path: Path,
    group_name: str,
    name_to_value: dict[str, str],
    remove: Iterable[str],
    last_rotated: Any,
) -> None:
    """:func:`write_secrets`' read, change and write; the caller holds the lock."""
    yaml = _round_trip_yaml()
    data = load_yaml(yaml.load, manifest_path.read_text(encoding="utf-8"))
    if data is None:
        raise ValueError(f"manifest {manifest_path} is empty")
    remove = set(remove)
    login = data.get("login")
    if isinstance(login, Mapping) and "from" not in login:
        named = [
            k for k in LOGIN_SECRET_KEYS if isinstance(login.get(k), str) and login[k] in remove
        ]
        if named:
            keys = " and ".join(f"`login.{k}`" for k in named)
            raise ValueError(f"manifest {manifest_path}: cannot remove the secret named by {keys}")

    secrets = data.get("secrets")
    if secrets is None:
        from ruamel.yaml.comments import CommentedMap

        secrets = CommentedMap()
        data["secrets"] = secrets
    for name, value in name_to_value.items():
        secrets[name] = value
    for name in remove:
        if name in secrets:
            del secrets[name]

    rotation = data.get("rotation")
    if rotation is None:
        raise ValueError(
            f"manifest {manifest_path}: missing `rotation:` block; cannot record last_rotated"
        )
    groups = rotation.get("groups")
    if groups is None or group_name not in groups:
        raise ValueError(
            f"manifest {manifest_path}: rotation.groups[{group_name!r}] "
            "is missing; cannot record last_rotated"
        )
    if last_rotated is _LAST_ROTATED_DEFAULT:
        groups[group_name]["last_rotated"] = dt.date.today().isoformat()
    else:
        groups[group_name]["last_rotated"] = last_rotated

    out = io.StringIO()
    yaml.dump(data, out)
    fileio.write_replacing(manifest_path, out.getvalue(), mode=None)
