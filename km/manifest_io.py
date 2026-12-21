"""Manifest yaml IO.

Every read goes through the project's :class:`km.refs.Loader`. The read
side (:func:`load_manifest`) parses a manifest, env-expands ``$VAR`` /
``${VAR}`` references in every string value *except* those under
``secrets:``, ``login:`` and ``notes:`` (operator-controlled cells that
might legitimately contain a literal ``$``), then follows every ``$ref``
and returns a plain dict. A value read through a ``$ref`` is never
expanded (F-177 D8).

:func:`effective_login` reads a manifest's ``login:`` through the
loader, every ``$ref`` in it followed, into the mapping ``km login``,
``km mfa``, ``km key`` and the interactive producer read (F-56 D2, F-177 D9);
:func:`login_errors` is its schema check.

The write side (:func:`write_secrets`) writes through
:meth:`km.refs.File.write`, so comments and formatting survive, and only
mutates the ``secrets:`` block plus ``rotation.groups[…].last_rotated`` —
the rest of the file (including any unexpanded ``$VAR`` references) is
preserved as-is.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from ruamel.yaml.reader import Reader
from ruamel.yaml.scalarstring import DoubleQuotedScalarString, LiteralScalarString

from km import fileio, refs
from km._envexpand import expand as _expand_env_vars
from km.errors import describe_error

# Top-level manifest keys whose sub-trees are NOT env-expanded. These
# hold operator-controlled values where a literal ``$`` could be
# part of the secret/credential and reinterpreting it would corrupt
# the value.
_NO_EXPAND_KEYS = frozenset({"secrets", "login", "notes"})

# The keys a ``login:`` may hold: what the login verbs use. ``command``
# is a list of strings, ``passkey`` a mapping of :data:`PASSKEY_KEYS`;
# every other key is a string.
LOGIN_KEYS = frozenset({"url", "command", "id", "password", "mfa", "passkey"})

# The keys of ``login.passkey`` (``km key``, :mod:`km.security_key`), in
# the order km writes them; each value is a non-empty string.
PASSKEY_KEYS = ("rp_id", "credential_id", "user_handle", "private_key")

# The retired keys of ``login:``, each with the form that replaces it
# (F-177 D1, D9).
_RETIRED_LOGIN_KEYS = {
    "from": 'login: {$ref: "<file>.yaml#/login"}',
    "id_secret": 'login.id: {$ref: "#/secrets/<name>"}',
    "password_secret": 'login.password: {$ref: "#/secrets/<name>"}',
}


_LAST_ROTATED_DEFAULT = object()


def load_manifest(loader: refs.Loader, path: Path, skip: Iterable[str] = ()) -> dict | None:
    """Read + parse a manifest yaml through ``loader``, env-expanding
    non-secret cells and then following every ``$ref``. The node at each
    pointer of ``skip`` is left out before (:meth:`km.refs.File.written`):
    ``km validate`` passes the ``$ref``s km cannot read (F-180 D7), and a
    command passes none, so it fails on them.

    Returns ``None`` for empty files or non-mapping top levels. Yaml
    parse errors propagate as :class:`yaml.YAMLError`, and a ``$ref`` km
    cannot follow as :class:`km.refs.RefError`. A ``publishers:`` key
    raises :class:`ValueError` naming the mapping files that replace it
    (F-181 D6). Undefined env vars exit with status 2 (consistent with
    the config loader).
    """
    file = loader.file(path)
    parsed = file.written(skip)
    if not isinstance(parsed, dict):
        return None
    moved = publishers_error(file)
    if moved:
        raise ValueError(moved)
    data = file.resolve(_expand_env_vars(parsed, f"manifest {path}", skip_keys=_NO_EXPAND_KEYS))
    return data if isinstance(data, dict) else None


def publishers_error(file: refs.File) -> str | None:
    """The error for a ``publishers:`` key in the manifest ``file`` (F-181
    D6), or None. A manifest that is a whole-file ``$ref`` is checked
    through it. A ``$ref`` that km cannot follow gives None: the caller's
    own read of the file reports it."""
    data = file.written()
    if refs.is_ref(data):
        try:
            data = file.read()
        except refs.RefError:
            return None
    if not isinstance(data, Mapping) or "publishers" not in data:
        return None
    return _publishers_moved(data["publishers"])


def _publishers_moved(block: Any) -> str:
    """The error for a manifest's ``publishers:`` key: it names the
    mapping file of each publisher in the block (F-181 D3). A block that
    is a ``$ref`` names no publisher, so the error names the pattern."""
    plain = isinstance(block, Mapping) and not refs.is_ref(block)
    names = [n for n in block if isinstance(n, str) and n] if plain else []
    files = ", ".join(f"`mappings/{n}.yaml`" for n in names) or "`mappings/<publisher>.yaml`"
    return (
        "`publishers:` is no longer read from a manifest: move each section to "
        f"{files} under the manifest's slug, and name that file with `mapping:` "
        "on the target's destination (F-181 D3)"
    )


def _through(written: Any, key: str | None = None) -> str:
    """`` (read through `$ref: <text>`)`` when the ``login:`` as written,
    or its ``key``, is a ``$ref``; else an empty string. It names the
    reference that brought a value of the wrong type (F-177 D5)."""
    node = written
    if key is not None and not refs.is_ref(node) and isinstance(node, Mapping):
        node = node.get(key)
    if refs.is_ref(node) and isinstance(node[refs.REF], str):
        return f" (read through `$ref: {node[refs.REF]}`)"
    return ""


def login_errors(file: refs.File, skip: Iterable[str] = ()) -> list[str]:
    """Schema errors of the manifest's ``account:``, ``login:`` and
    ``notes:`` blocks (F-56 D2, F-177 D9). An empty list means the shapes
    are good. The nodes at the pointers of ``skip`` are left out, as in
    :func:`load_manifest`.

    ``login:`` is a mapping of some of ``url``, ``command``, ``id``,
    ``password``, ``mfa`` and ``passkey``, read through ``file``'s loader:
    ``login:`` itself and each value may be a ``$ref``. ``command`` is a
    non-empty list of strings (the program and its arguments); ``passkey``
    is a mapping of exactly :data:`PASSKEY_KEYS`, each a non-empty string;
    each other value is a string. Any value may be null for a value not set yet (a secret
    before its first rotation), and a null value counts as absent. A
    login gives exactly one of ``url`` and ``command``. The retired keys
    ``from``, ``id_secret`` and ``password_secret``, and the retired
    ``account:`` block, are errors that name their replacement.
    ``notes:`` is a mapping km never reads. Messages name keys and
    references, never values.
    """
    return _resolve_login(file, skip)[0]


def _resolve_login(file: refs.File, skip: Iterable[str] = ()) -> tuple[list[str], dict | None]:
    """``(errors, login)``: the errors of :func:`login_errors` and the
    ``login:`` they checked, as plain data (``None`` when there is none
    or it cannot be read). ``login:`` is read once, so
    :func:`effective_login` returns the same state that was checked."""
    parsed = file.written(skip)
    errors: list[str] = []
    if "account" in parsed:
        errors.append("`account:` was renamed to `login:` (other fields go in `notes:`)")
    if not isinstance(parsed.get("notes", {}), Mapping):
        errors.append("`notes:` must be a mapping")
    if "login" not in parsed:
        return errors, None
    written = parsed["login"]
    try:
        login, ref_errors = file.read_each("/login", parsed)
    except refs.RefError as err:
        return [*errors, describe_error(err)], None
    # Each `$ref` in `login:` that does not resolve, and the checks below
    # on the rest (a value km cannot read is None there).
    errors.extend(describe_error(err) for err in ref_errors)
    if not isinstance(login, dict):
        return [*errors, "`login:` must be a mapping" + _through(written)], None
    if not login:
        keys = [f"`{k}`" for k in sorted(LOGIN_KEYS)]
        return [
            *errors,
            f"`login: {{}}` is empty; give it {', '.join(keys[:-1])} or {keys[-1]}",
        ], None
    errors.extend(
        f"`login.{key}` was replaced by `{replacement}`"
        for key, replacement in _RETIRED_LOGIN_KEYS.items()
        if key in login
    )
    unknown = sorted(str(k) for k in login if k not in LOGIN_KEYS | _RETIRED_LOGIN_KEYS.keys())
    if unknown:
        errors.append(
            f"`login:` has unknown key(s) {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(LOGIN_KEYS))}; other fields go in `notes:`)"
        )
    for key in sorted((LOGIN_KEYS - {"command", "passkey"}) & set(login)):
        if login[key] is not None and not isinstance(login[key], str):
            errors.append(f"`login.{key}` must be a string" + _through(written, key))
    if login.get("passkey") is not None:
        errors.extend(e + _through(written, "passkey") for e in _passkey_errors(login["passkey"]))
    command = login.get("command")
    if command is not None and not (isinstance(command, list) and command and all(isinstance(a, str) for a in command)):
        errors.append("`login.command` must be a non-empty list of strings" + _through(written, "command"))
    if (login.get("url") is None) == (command is None):
        errors.append("`login:` needs exactly one of `url` and `command`")
    return errors, login


def _passkey_errors(passkey: Any) -> list[str]:
    """The schema errors of a non-null ``login.passkey``, naming keys only."""
    if not isinstance(passkey, Mapping):
        return [f"`login.passkey` must be a mapping of {', '.join(PASSKEY_KEYS)}"]
    errors = []
    missing = [k for k in PASSKEY_KEYS if k not in passkey]
    if missing:
        errors.append(f"`login.passkey` is missing {', '.join(missing)}")
    unknown = sorted(str(k) for k in passkey if k not in PASSKEY_KEYS)
    if unknown:
        errors.append(f"`login.passkey` has unknown key(s) {', '.join(unknown)} (allowed: {', '.join(PASSKEY_KEYS)})")
    errors.extend(
        f"`login.passkey.{k}` must be a non-empty string"
        for k in PASSKEY_KEYS
        if k in passkey and not (isinstance(passkey[k], str) and passkey[k].strip())
    )
    return errors


def effective_login(file: refs.File) -> dict | None:
    """The manifest's effective login: its ``login:`` read through
    ``file``'s loader (:meth:`km.refs.File.read`), every ``$ref`` in it
    followed, without the keys whose value is null. ``password`` comes
    only from the block: a login without it has no password (F-177 D9).

    Returns ``None`` when the manifest has no ``login:``. Raises
    :class:`ValueError` (naming keys and references, never values) when
    the blocks are malformed or a ``$ref`` in ``login:`` does not
    resolve. A value read through a ``$ref`` is as written, with no env
    expansion, like ``login:`` itself.
    """
    errors, login = _resolve_login(file)
    if errors:
        raise ValueError("; ".join(errors))
    if login is None:
        return None
    return {k: v for k, v in login.items() if v is not None}


def _escape_only(value: str) -> bool:
    """Whether ``value`` holds a character that only a double-quoted
    scalar carries exactly: one that YAML does not print (ruamel's reader
    refuses it), or a line break other than ``\\n``, which a block or
    single-quoted scalar reads back as ``\\n`` or a space."""
    return bool(Reader.NON_PRINTABLE.search(value)) or any(ch in value for ch in "\r\x85\u2028\u2029")


def _secret_style(value: Any) -> Any:
    """``value`` with the style that ``write_secrets`` writes it in.

    A string with a newline, such as a PEM key (S-961), is a literal
    block scalar (``|`` or ``|-``), so the manifest keeps it readable. A
    literal block needs ``|+`` for a value that ends in more than one
    ``\\n``, and ``|+`` takes in the blank lines that follow the block in
    the file; such a value is double-quoted, and so is a value with a
    character of :func:`_escape_only`. Each of these styles is explicit,
    so the value does not take the style of the value it replaces. Any
    other value is unchanged."""
    if not isinstance(value, str):
        return value
    if _escape_only(value) or ("\n" in value and (value.endswith("\n\n") or not value.strip("\n"))):
        return DoubleQuotedScalarString(value)
    if "\n" in value:
        return LiteralScalarString(value)
    return value


def write_secrets(
    loader: refs.Loader,
    manifest_path: Path,
    group_name: str,
    name_to_value: dict[str, str],
    *,
    remove: Iterable[str] = (),
    last_rotated: Any = _LAST_ROTATED_DEFAULT,
) -> None:
    """Update the manifest's ``secrets:`` block and ``last_rotated``, in
    one :meth:`km.refs.File.write` of ``loader``'s file object, so a later
    read through ``loader`` sees the new values.

    - Each key in ``name_to_value`` lands at the top-level ``secrets:``
      mapping (creating the block if absent).
    - Each name in ``remove`` is deleted from the ``secrets:`` mapping
      (silently no-op if absent). A secret that the manifest's effective
      login reads through a ``$ref``, at any hop and through any file,
      raises :class:`ValueError` naming that reference, and the manifest
      is not written.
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
      With ``remove``, the lock of each directory that the login reads a
      file in is held too, so a write to such a file waits until the
      guard and the write are done.
    - A ``$ref`` at or above a node it changes refuses the write
      (:class:`km.refs.RefError`, a :class:`ValueError`), and so does a
      plain key there that km's reader would misread, such as ``on``.
    """
    remove = set(remove)
    if last_rotated is _LAST_ROTATED_DEFAULT:
        last_rotated = dt.date.today().isoformat()
    changes: dict[str, Any] = {_secret_pointer(n): _secret_style(v) for n, v in name_to_value.items()}
    changes |= {_secret_pointer(n): refs.DELETE for n in remove}
    changes[_last_rotated_pointer(group_name)] = last_rotated

    file = loader.file(manifest_path)

    def check(data: Any) -> None:
        _check_secrets_write(manifest_path, file, data, group_name, remove)

    # A removal also holds the lock of each directory the login reads a
    # file in, so the guard and the write see one state of those files.
    # A new directory found under the locks means: retake them all, in
    # order, with it.
    dirs = {file.path.parent}
    while True:
        with fileio.locked(dirs):
            found = _login_dirs(file) - dirs if remove else set()
            if not found:
                file.write(changes, check=check)
                return
        dirs |= found


def check_write_secrets(loader: refs.Loader, manifest_path: Path, group_name: str, names: Iterable[str]) -> None:
    """Raise when :func:`write_secrets` would refuse now to set a new
    secret, each secret of ``names`` or the group's ``last_rotated``: a
    :class:`km.refs.RefError` for a ``$ref`` at one of those nodes or on
    its path or for a plain key there that km's reader would misread,
    and the YAML error of a manifest that the write cannot load
    (:meth:`km.refs.File.check_write`). `km rotate` runs it before a
    producer, which may make a change that km cannot undo, such as a new
    Cloudflare token (F-178)."""
    file = loader.file(manifest_path)
    pointers = ["/secrets", *map(_secret_pointer, names), _last_rotated_pointer(group_name)]
    for pointer in pointers:
        file.check_write(pointer)


def _secret_pointer(name: str) -> str:
    return refs.join_pointer(("secrets", name))


def _last_rotated_pointer(group_name: str) -> str:
    return refs.join_pointer(("rotation", "groups", group_name, "last_rotated"))


def _login_dirs(file: refs.File) -> set[Path]:
    """The directory of each project file that a read of ``file``'s
    ``login:`` reads, at any hop. A directory that does not exist, or
    is outside the project, holds nothing the read can use."""
    return {
        path.parent
        for _label, path, _parts in file.reached("/login")
        if path.parent.is_dir() and path.parent.resolve().is_relative_to(file.loader.root)
    }


def _login_secret_refs(file: refs.File, remove: set[str]) -> list[str]:
    """``<file>#<pointer> ($ref: <text>)`` for each ``$ref`` that the
    effective login of ``file`` follows, at any hop and in any file, to a
    secret in ``remove`` of ``file``, to a node inside one, or to a node
    that holds one (``#/secrets``, or the whole file)."""
    named = []
    for label, path, parts in file.reached("/login"):
        if path.resolve() != file.path:
            continue
        overlaps = any(parts[:2] == ("secrets", name)[: len(parts)] for name in remove)
        if overlaps:
            named.append(label)
    return named


def _check_secrets_write(manifest_path: Path, file: refs.File, data: Any, group_name: str, remove: set[str]) -> None:
    """:func:`write_secrets`' refusals, on the manifest as written (an
    empty file is an empty mapping, so it has no `rotation:`). The login
    is read under the write's lock, so it is the one being changed."""
    named = _login_secret_refs(file, remove) if remove and "login" in data else []
    if named:
        raise ValueError(f"manifest {manifest_path}: cannot remove the secret named by {' and '.join(named)}")
    rotation = data.get("rotation")
    if rotation is None:
        raise ValueError(f"manifest {manifest_path}: missing `rotation:` block; cannot record last_rotated")
    groups = rotation.get("groups")
    if groups is None or group_name not in groups:
        raise ValueError(
            f"manifest {manifest_path}: rotation.groups[{group_name!r}] is missing; cannot record last_rotated"
        )
