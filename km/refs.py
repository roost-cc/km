"""References between the files of a credentials project (F-177 D1–D5, D8).

A reference is a mapping with the one key ``$ref``. Its value is an RFC
3986 URI reference whose fragment is an RFC 6901 JSON Pointer:
``{$ref: "cloudflare-user.yaml#/login"}``. A relative reference resolves
against the file it is written in, and ``#/secrets/x`` names a node of
that same file. :func:`parse_ref` is the one place in km that parses a
reference string; ``urllib.parse`` and ``jsonpointer`` do the parsing.

A :class:`Loader` holds a project directory and the :class:`File`
objects it has made. :meth:`File.read` follows a ``$ref`` wherever it
meets one (at the node a pointer names, inside it, and at any step of
the path) and returns plain data. :meth:`File.write` changes the file as
written and never follows a ``$ref``.

An absolute ``https://`` URL names a file of another credentials project
(F-180 D1, D6). The URL is a name: km never opens it. The ``projects:``
map of the referring project's config file maps a URL prefix to a local
checkout, and the hop goes through that project's own loader, which
:meth:`Loader.open` makes from its config file and checks
(:func:`check_schema`). The loaders of one run share a registry keyed by
the project directory, so a project opens once. km never writes to a file
of another project.

Every error is a :class:`RefError`. Its message names files, pointers
and references, never a value: km cannot tell whether a node that a
reference names is a secret. A file of another project that km cannot
read (no checkout, an unset variable, a file it cannot open, git-crypt
ciphertext) is a
:class:`RefUnavailable`, which ``km validate`` reports as a warning
(F-180 D2, D7).
"""

from __future__ import annotations

import contextlib
import copy
import errno
import io
import os
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, NoReturn
from urllib.parse import SplitResult, quote, unquote, urldefrag, urljoin, urlsplit
from urllib.request import url2pathname

import yaml
from jsonpointer import JsonPointer, JsonPointerException
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.scalarstring import (
    DoubleQuotedScalarString,
    FoldedScalarString,
    LiteralScalarString,
    PlainScalarString,
    ScalarString,
    SingleQuotedScalarString,
)

from km import fileio
from km.errors import describe_error, load_yaml

REF = "$ref"

CONFIG_FILENAME = "config.yaml"

MARKER = ".km"
"""The file that marks a project directory (F-230 D1): a regular file,
also through a symlink, with any content."""


def is_project(directory: Path) -> bool:
    """Whether ``directory`` holds :data:`MARKER` as a regular file. km
    never opens the file, so a FIFO there never blocks. A status that km
    cannot read means no marker."""
    try:
        return (directory / MARKER).is_file()
    except OSError:
        return False


# The layouts of ``config.yaml`` and the manifests that this km reads
# (F-177 D11). The schema belongs to km; ``schema:`` names one of these.
SUPPORTED_SCHEMAS = frozenset({2})

# The value that deletes a node in File.write. A mapping key that is
# absent already stays absent.
DELETE = object()

_UNREAD = object()

# The first bytes of a file that git-crypt has encrypted (F-180 D5), from
# git-crypt's source code. km reads this prefix and nothing else of the
# format.
GIT_CRYPT_HEADER = b"\0GITCRYPT\0"


class RefError(ValueError):
    """A reference km cannot follow, or a write that would replace one or
    reach a plain key that km reads as another type."""

    @property
    def message(self) -> str:
        """km's own text: it names files, pointers and references, never a value."""
        return self.args[0]


class RefUnavailable(RefError):
    """A file of another project that km cannot read (F-180 D2, D7): the
    checkout directory or its config file is missing, the checkout holds
    no :data:`MARKER` (F-230 A3), the ``projects:``
    entry names an unset variable, km cannot open the file (it is missing
    or not readable), or the file is git-crypt ciphertext.
    The message names the fix."""


class Problem(NamedTuple):
    """One problem of :meth:`File.problems`: the pointer of the ``$ref``
    (or of the mapping that has a ``$ref`` as a key), the message, and
    whether it is a :class:`RefUnavailable`."""

    pointer: str
    message: str
    unavailable: bool = False


def parse_ref(text: str, base: Path) -> tuple[Path | str, JsonPointer]:
    """The target and the pointer that the reference ``text`` names,
    resolved against ``base``, the absolute path of the file the reference
    is written in. The target is an absolute file path, or, for an
    ``https`` URL, the URL without its fragment: a file of another project
    (:meth:`Loader.ref`). A reference without a fragment names the whole
    file. Raises :class:`RefError` for a malformed URL (also a port that is
    not valid), another scheme, a ``file`` URL with a host, an ``https``
    URL with a query or without a host name, or a fragment that is not a
    JSON Pointer."""
    with _malformed_url(f"`{text}`"):
        url, fragment = urldefrag(urljoin(base.as_uri(), text))
        parts = urlsplit(url)
        https = _https_with_host(parts)
    if https and "?" not in url:
        target: Path | str = url
    elif parts.scheme == "file" and not parts.netloc:
        target = Path(url2pathname(parts.path))
    else:
        raise RefError(f"`{text}` names no file on this computer or of another project")
    try:
        pointer = JsonPointer(unquote(fragment))
    except JsonPointerException as err:
        raise RefError(f"`{text}`: {describe_error(err)}") from None
    return target, pointer


@contextlib.contextmanager
def _malformed_url(name: str) -> Iterator[None]:
    """Raise :class:`RefError` for the ``ValueError`` that ``urllib.parse``
    raises in the block for a malformed URL (an unclosed ``[`` in the
    authority, for example). ``name`` names the input in the message."""
    try:
        yield
    except ValueError as err:
        raise RefError(f"{name} is not a well-formed URL: {describe_error(err)}") from None


def _https_with_host(parts: SplitResult) -> bool:
    """True when ``parts`` is an ``https`` URL with a host name. A port
    that is not a number from 0 to 65535 raises ``ValueError``
    (``SplitResult.port``). The one authority rule of a ``$ref`` and a
    ``projects:`` key; call it inside :func:`_malformed_url`."""
    if parts.scheme != "https":
        return False
    parts.port  # noqa: B018 -- it raises ValueError for a port that is not valid
    return bool(parts.hostname)


def check_schema(data: Mapping, label: str) -> None:
    """Raise :class:`RefError` unless ``data``'s ``schema:`` is one of
    :data:`SUPPORTED_SCHEMAS`, as an integer. ``data`` is a config file as
    written and ``label`` its name; the check runs before anything else of
    the file is read (F-180 D6.1)."""
    supported = ", ".join(str(n) for n in sorted(SUPPORTED_SCHEMAS))
    if "schema" not in data:
        raise RefError(f"schema: is required; km supports: {supported}")
    got = data["schema"]
    if is_ref(got):
        raise RefError(
            f"`{label}#/schema` is a `$ref`; km reads `schema:` before it follows "
            f"any reference, so write the number (km supports: {supported})"
        )
    if not isinstance(got, int) or isinstance(got, bool) or got not in SUPPORTED_SCHEMAS:
        raise RefError(f"schema: {got!r} is not supported; km supports: {supported}")


def _check_projects(raw: Any, label: str) -> dict[str, str]:
    """``projects:`` of a config file as written (F-180 D6.2): a mapping of
    absolute ``https://`` URL prefix, ending in ``/``, to a directory. The
    values stay as written; :meth:`Loader._project` expands them. A
    ``projects:`` that is present must be a mapping, also when it is null."""
    if is_ref(raw):
        raise RefError(
            f"`{label}#/projects` is a `$ref`; km reads `projects:` before it follows "
            "any reference, so write the mapping"
        )
    if not isinstance(raw, Mapping):
        raise RefError("`projects:` must be a mapping of `https://…/` URL prefix → directory")
    for key, value in raw.items():
        with _malformed_url(f"`projects:` key `{key}`"):
            https = isinstance(key, str) and _https_with_host(urlsplit(key))
        if not https or not key.endswith("/") or "?" in key or "#" in key:
            raise RefError(
                f"`projects:` key `{key}` is not an absolute `https://` URL that ends in `/` "
                "and has no query or fragment"
            )
        if not isinstance(value, str) or not value or "\0" in value:
            raise RefError(
                f"`projects:` entry `{key}`: the value must be the directory of a checkout "
                "of that project (a string without a NUL character)"
            )
    return dict(raw)


def join_pointer(parts: Iterable[str]) -> str:
    """The JSON Pointer of ``parts``, each escaped (``a/b`` gives ``/a~1b``)."""
    return JsonPointer.from_parts(parts).path


def split_pointer(pointer: str) -> tuple[str, ...]:
    """The parts of the JSON Pointer ``pointer``, each unescaped: the
    reverse of :func:`join_pointer`."""
    return tuple(JsonPointer(pointer).parts)


def is_ref(value: Any) -> bool:
    """True when ``value`` is a reference: a mapping with a ``$ref`` key."""
    return isinstance(value, Mapping) and REF in value


def _ref_label(value: Mapping) -> str:
    """The text of the ``$ref`` in ``value``, or a stand-in when it is
    not a string (then it may be anything, so it is not printed)."""
    text = value[REF]
    return f"$ref: {text}" if isinstance(text, str) else "a `$ref` that is not a string"


def _drop_ref_keys(node: yaml.Node, parts: tuple[str, ...], seen: set[int] | None = None) -> list:
    """The parts of each mapping under the composed YAML ``node`` that has
    a ``$ref`` mapping as a key. Each such key and its value leave the
    node tree, so the rest of it can be constructed. It works on the
    composed node tree because PyYAML refuses to load a mapping key at
    all."""
    seen = set() if seen is None else seen
    if id(node) in seen:
        return []
    seen.add(id(node))
    out: list = []
    if isinstance(node, yaml.MappingNode):
        kept = []
        for key, value in node.value:
            if isinstance(key, yaml.MappingNode) and any(
                isinstance(k, yaml.ScalarNode) and k.value == REF for k, _ in key.value
            ):
                out.append(parts)
            else:
                kept.append((key, value))
            label = key.value if isinstance(key, yaml.ScalarNode) else "?"
            out.extend(_drop_ref_keys(value, (*parts, label), seen))
        node.value = kept
    elif isinstance(node, yaml.SequenceNode):
        for i, item in enumerate(node.value):
            out.extend(_drop_ref_keys(item, (*parts, str(i)), seen))
    return list(dict.fromkeys(out))


def _child(node: Any, part: str) -> Any:
    """The child ``part`` (a pointer part) of the plain data ``node``, or
    None when it has none."""
    if isinstance(node, dict):
        return next((v for k, v in node.items() if str(k) == part), None)
    if isinstance(node, list) and part.isdigit() and int(part) < len(node):
        return node[int(part)]
    return None


def resolve(path: Path) -> Path:
    """``path`` made absolute, with every symlink followed
    (``Path.resolve``). A symlink loop raises :class:`OSError` (``ELOOP``),
    as the other path errors do: ``Path.resolve`` raises ``RuntimeError``
    for one before Python 3.13. :class:`Loader`, ``km init`` and the
    config load resolve their paths through here, so each one handles a
    loop with its other :class:`OSError` cases."""
    try:
        return Path(path).resolve()
    except RuntimeError:
        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(path)) from None


def _reads_back(text: str, parts: tuple[str, ...], value: str) -> bool:
    """Whether km's reader reads ``value`` at ``parts`` of the YAML
    ``text``. A block scalar takes in the lines after it that are as
    indented as its content, such as an indented comment, and ``|+`` takes
    in the blank lines after it, so whether it reads back depends on the
    file around it."""
    try:
        node = load_yaml(yaml.safe_load, text)
    except yaml.YAMLError:
        return False
    for part in parts:
        node = _child(node, part)
    return node == value


def _dumped(rt: YAML, data: Any) -> str:
    out = io.StringIO()
    rt.dump(data, out)
    return out.getvalue()


def _round_trip_yaml() -> YAML:
    rt = YAML()
    rt.preserve_quotes = True
    rt.indent(mapping=2, sequence=4, offset=2)
    # Avoid the default 80-char wrap — long secrets on a single line are
    # easier to diff than wrapped ones.
    rt.width = 4096
    return rt


def _as_written(value: Any) -> Any:
    """``value`` with each string that km's reader (PyYAML's
    ``SafeLoader``, a YAML 1.1 reader) would not read back as a string,
    such as ``yes``, ``off`` or ``12:30``, single-quoted. The writer
    (ruamel, YAML 1.2) leaves those plain. A string that already has a
    quoted or block style, which every YAML reader reads as a string, is
    unchanged. Mappings and lists are walked, and a mapping's keys are
    quoted the same way."""
    if isinstance(value, ScalarString) and not isinstance(value, PlainScalarString):
        return value
    if isinstance(value, str):
        tag = yaml.SafeLoader("").resolve(yaml.ScalarNode, value, (True, False))
        return SingleQuotedScalarString(value) if tag != "tag:yaml.org,2002:str" else value
    if isinstance(value, Mapping):
        return {_as_written(k): _as_written(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_written(v) for v in value]
    return value


def _set(container: Any, key: Any, value: Any) -> None:
    """Set ``container[key]`` to ``value``. A new mapping key is written as
    :func:`_as_written` writes it; a key already in the mapping keeps its
    place and its quotes."""
    container[key if isinstance(container, list) else _as_written(key)] = value


def _misread_key(container: Any, key: Any) -> Any:
    """The key of ``container`` equal to ``key`` when the file has it plain
    and km's reader would misread it, such as ``on``; None otherwise. A
    key that a merge key (``<<:``) brings counts too. ruamel loads a plain
    key as a ``str``, or as a ``PlainScalarString`` when it has an anchor
    (``&k on:``) or is an alias of one."""
    if not isinstance(container, CommentedMap):
        return None
    for stored in container:
        plain = type(stored) in (str, PlainScalarString)
        if stored == key and plain and _as_written(stored) is not stored:
            return stored
    return None


class Loader:
    """One project's files. A path outside ``root`` is refused.

    ``projects`` is the ``projects:`` map of the project's config file, as
    written (:meth:`open` sets it). ``url`` is set on a loader of another
    project (a foreign loader): the ``projects:`` key that opened it. km
    never writes to a file of a foreign loader. The loaders of one run
    share a registry: project directory → loader."""

    def __init__(self, root: Path, *, url: str | None = None) -> None:
        self.root = Path(root).resolve()
        self.projects: dict[str, str] = {}
        self.url = url
        self._files: dict[Path, File] = {}
        self._registry: dict[Path, Loader] = {self.root: self}

    @classmethod
    def open(cls, config: Path, *, url: str | None = None, registry: dict[Path, Loader] | None = None) -> Loader:
        """The loader of the project whose config file is ``config``. It
        reads ``schema:`` and ``projects:`` as written, before anything
        else, and checks both (F-180 D6.1, D6.2). Raises :class:`RefError`
        for a file that is not a mapping, an unsupported schema or a wrong
        ``projects:``; the file's own load errors propagate as in
        :meth:`File.written`. A ``config`` that is a symlink to a file
        in another directory is a :class:`RefError`: the project is the
        directory that holds the marker, so its config file stays in it
        (F-230 D1, D9)."""
        real = resolve(config)
        if real.parent != resolve(Path(config).parent):
            raise RefError(
                f"`{config}` is a link to `{real}`, a file in another directory; the config file "
                f"of a project is in the directory that holds {MARKER}"
            )
        config = real
        loader = cls(config.parent, url=url)
        file = loader.file(config)
        data = file.written()
        if data is None:
            data = {}
        if not isinstance(data, Mapping):
            raise RefError("top-level must be a mapping")
        check_schema(data, file.label)
        if "projects" in data:
            loader.projects = _check_projects(data["projects"], file.label)
        if registry is not None:
            registry[loader.root] = loader
            loader._registry = registry
        return loader

    @property
    def foreign(self) -> bool:
        """True for a loader of another project, opened through ``projects:``."""
        return self.url is not None

    def file(self, path: str | Path) -> File:
        """The file object for ``path`` (relative to the project directory,
        or absolute). It opens nothing until a read or a write."""
        try:
            full = resolve(self.root / path)
        except ValueError as err:  # a NUL character, for example from `%00`
            raise RefError(f"{str(path)!r} is not a file name: {describe_error(err)}") from None
        except OSError as err:  # a symlink loop
            raise self.unreadable(str(path), err) from None
        if not full.is_relative_to(self.root):
            raise RefError(f"`{path}` is outside the project directory {self.root}")
        if full not in self._files:
            self._files[full] = File(self, full)
        return self._files[full]

    def unreadable(self, label: str, err: OSError) -> RefError:
        """The error for the file ``label`` of this project that km cannot
        resolve or open (``err``): a :class:`RefUnavailable` that names the
        fix for a file of another project (F-180 D2, D7), and a plain
        :class:`RefError` for a file of this project."""
        message = f"cannot load `{label}`: {describe_error(err)}"
        if not self.foreign:
            return RefError(message)
        return RefUnavailable(
            f"{message}; update the checkout of `{self.url}` at {self.root}, or make the file readable"
        )

    def ref(self, text: str, base: Path) -> tuple[File, JsonPointer]:
        """The file and the pointer that the reference ``text``, written in
        the file ``base`` of this project, names (:func:`parse_ref`). An
        ``https`` URL names a file of the project that this project's
        ``projects:`` maps it to. Raises :class:`RefError`."""
        target, pointer = parse_ref(text, base)
        if isinstance(target, Path):
            return self.file(target), pointer
        loader, rest = self._project(target)
        return loader.file(rest), pointer

    def _project(self, url: str) -> tuple[Loader, str]:
        """The loader of the project that ``url`` names a file of, and the
        file's path inside it (F-180 D6.3): the longest ``projects:`` key
        that ``url`` starts with, its directory with ``$VAR`` expanded and
        resolved against this project's directory. Raises
        :class:`RefUnavailable` for an unset variable, a missing checkout, a
        checkout that holds no :data:`MARKER` (F-230 A3), a config file km
        cannot open, and a config file that is ciphertext (F-180 D7)."""
        from km._envexpand import expand, undefined  # it imports this module

        prefix = max((k for k in self.projects if url.startswith(k)), key=len, default=None)
        if prefix is None:
            raise RefError(
                f"`{url}` matches no `projects:` entry of {self.root / CONFIG_FILENAME}; "
                "add one that maps a prefix of the URL to a checkout of that project"
            )
        written = self.projects[prefix]
        names = undefined(written)
        if names:
            raise RefUnavailable(
                f"the `projects:` entry `{prefix}` needs undefined env var(s): "
                + ", ".join(f"${n}" for n in names)
                + "; set it to the directory of a checkout of that project"
            )
        root = self.root / expand(written)
        config = root / CONFIG_FILENAME
        loader = None
        try:
            root = resolve(root)
            config = root / CONFIG_FILENAME
            loader = self._registry.get(root)
            # A checkout that exists and holds no marker is not a project (F-230 A3).
            if loader is None and not (root.is_dir() and not is_project(root)):
                loader = Loader.open(config, url=prefix, registry=self._registry)
        except RefError as err:
            raise type(err)(f"`{config}` of `{prefix}`: {err.message}") from None
        except OSError as err:
            raise RefUnavailable(
                f"cannot load `{config}` of `{prefix}`: {describe_error(err)}; "
                f"put a checkout of that project at {root} that km can read, or change "
                "its `projects:` entry"
            ) from None
        except (UnicodeDecodeError, yaml.YAMLError) as err:
            raise RefError(f"cannot load `{config}` of `{prefix}`: {describe_error(err)}") from None
        if loader is None:
            raise RefUnavailable(
                f"`{root}`, the checkout of `{prefix}`, is not a km project: it holds no `{MARKER}`; "
                f"run `km init {root}` there"
            )
        return loader, unquote(url[len(prefix) :])


class File:
    """One file of a project. Make it with :meth:`Loader.file`."""

    def __init__(self, loader: Loader, path: Path) -> None:
        self.loader = loader
        self.path = path
        # A file of another project is named by its URL (F-180 D1).
        rel = path.relative_to(loader.root).as_posix()
        self.label = rel if loader.url is None else loader.url + quote(rel)
        self._data: Any = _UNREAD
        self._stamp: tuple[int, int, int] | None = None

    def _parsed(self) -> Any:
        """The file's data as written. It is kept while the file on disk
        stays the same (inode, modification time and size), so a read sees
        every completed write, also one through another loader or another
        km run (:func:`km.fileio.write_replacing` makes a new inode)."""
        st = self.path.stat()
        stamp = (st.st_ino, st.st_mtime_ns, st.st_size)
        if self._data is _UNREAD or stamp != self._stamp:
            self._data = load_yaml(yaml.safe_load, self._text())
            self._stamp = stamp
        return self._data

    def _text(self) -> str:
        """The file's text: every read of the file goes through here, so the
        git-crypt test runs before any YAML parse (F-180 D5). A file that
        is ciphertext raises :class:`RefUnavailable` in another project and
        :class:`RefError` in the home project."""
        raw = self.path.read_bytes()
        if raw.startswith(GIT_CRYPT_HEADER):
            if self.loader.foreign:
                raise RefUnavailable(
                    f"`{self.label}` is git-crypt ciphertext; run `git-crypt unlock` in "
                    f"{self.loader.root}, the checkout of `{self.loader.url}`"
                )
            raise RefError(f"`{self.label}` is git-crypt ciphertext; run `git-crypt unlock` in the project's repo")
        return raw.decode("utf-8")

    def read(self, pointer: str = "") -> Any:
        """The plain data (a string, number, list or dict) at ``pointer``,
        with every ``$ref`` on the path and inside the node followed.
        Each hop resolves against its own file. Raises :class:`RefError`
        for a cycle, a file km cannot read, a path that names no node, or
        a malformed ``$ref``."""
        return self._read(pointer)[0]

    def read_each(self, pointer: str, written: Any = _UNREAD) -> tuple[Any, list[RefError]]:
        """``(data, errors)``: :meth:`read`, except that a ``$ref`` inside
        the node that km cannot follow gives None in its place and its
        error in ``errors``. So one broken reference does not hide another
        or the values next to it. A ``$ref`` at ``pointer`` or on its path
        that km cannot follow still raises :class:`RefError`. ``written``,
        when given, is this file's data to use in place of what is on disk
        (for example :meth:`unkeyed`)."""
        return self._read(pointer, None if written is _UNREAD else {self: written}, tolerant=True)

    def _read(
        self, pointer: str, data: Mapping[File, Any] | None = None, *, tolerant: bool = False
    ) -> tuple[Any, list[RefError]]:
        """:meth:`read` (or :meth:`read_each` when ``tolerant``) and the
        errors kept, with the data of each file in ``data`` used in place
        of what is on disk."""
        reader = _Reader(f"{self.label}#{pointer}", tolerant=tolerant, data=data)
        try:
            parts = tuple(JsonPointer(pointer).parts)
        except JsonPointerException as err:
            reader.fail(describe_error(err))
        return reader.plain(reader.locate(self, parts)), reader.errors

    def written(self, skip: Iterable[str] = ()) -> Any:
        """A copy of the file's data as written: no ``$ref`` followed. The
        node at each pointer of ``skip`` is left out (a list item becomes
        None, so the pointers of the other items stay true); ``km validate``
        leaves out each ``$ref`` that km cannot read (F-180 D7). The file's
        own load errors propagate as they are (:class:`OSError`,
        :class:`UnicodeDecodeError`, :class:`yaml.YAMLError`)."""
        data = copy.deepcopy(self._parsed())
        for pointer in skip:
            parts = tuple(JsonPointer(pointer).parts)
            if not parts:
                return None
            node = data
            for part in parts[:-1]:
                node = _child(node, part)
            last = parts[-1]
            if isinstance(node, dict):
                for key in [k for k in node if str(k) == last]:
                    del node[key]
            elif isinstance(node, list) and last.isdigit() and int(last) < len(node):
                node[int(last)] = None
        return data

    def resolve(self, value: Any, pointer: str = "") -> Any:
        """``value`` as plain data, with each ``$ref`` in it replaced by the
        data it names (:meth:`read` at the reference's own pointer).

        ``value`` is the node at ``pointer`` as written (:meth:`written`),
        in which the caller may have changed scalars, for example by
        ``$VAR`` expansion, but not keys or structure. So a caller's change
        reaches only the file's own values, never one read through a
        ``$ref``. Raises :class:`RefError` like :meth:`read`."""

        def walk(node: Any, parts: tuple[str, ...]) -> Any:
            if is_ref(node):
                return self.read(join_pointer(parts))
            if isinstance(node, Mapping):
                return {k: walk(v, (*parts, str(k))) for k, v in node.items()}
            if isinstance(node, list):
                return [walk(v, (*parts, str(i))) for i, v in enumerate(node)]
            return node

        return walk(value, tuple(JsonPointer(pointer).parts))

    def reached(self, pointer: str) -> list[tuple[str, Path, tuple[str, ...]]]:
        """For each ``$ref`` that a :meth:`read` of ``pointer`` follows, at
        any hop: ``(label, path, parts)``, where ``label`` names the node
        and its ``$ref`` text, and ``path`` and ``parts`` name the node the
        reference reads. A reference km cannot follow ends only its own
        branch, so the list holds every reference km can reach. No value
        is returned."""
        reader = _Reader(f"{self.label}#{pointer}", tolerant=True)
        with contextlib.suppress(RefError, JsonPointerException):
            reader.plain(reader.locate(self, tuple(JsonPointer(pointer).parts)))
        return reader.reached

    def check_write(self, pointer: str, written: Any = _UNREAD) -> None:
        """Raise :class:`RefError` when :meth:`write` would refuse to set
        ``pointer`` now: a ``$ref`` is at the node or on its path, or a
        key on it is plain and km's reader would misread it, such as
        ``on`` (F-220 D2). ``written`` is as in :meth:`read_each`. With it,
        km sees no quote style, so only a ``$ref`` is refused. Without
        it, the file is loaded as :meth:`write` loads it (:meth:`_for_write`), so a load
        that the write refuses, such as a duplicate key, raises its YAML
        error here too. A file of another project is refused as in
        :meth:`write`."""
        self._refuse_foreign(pointer)
        data = self._for_write()[1] if written is _UNREAD else written
        self._refuse_refs(data, tuple(JsonPointer(pointer).parts), pointer)

    def _for_write(self) -> tuple[YAML, Any]:
        """The round-trip loader and the file's data as :meth:`write` reads
        it. ruamel refuses some files that PyYAML loads, such as one with
        a duplicate key. An empty file is an empty mapping."""
        rt = _round_trip_yaml()
        data = load_yaml(rt.load, self._text())
        return rt, CommentedMap() if data is None else data

    def unkeyed(self) -> Any:
        """A copy of the file's data as written, without each mapping key
        that is a ``$ref`` and its value. PyYAML cannot load a mapping
        used as a key, so this is the data that the file's other checks
        use; :meth:`problems` reports each such key. Load errors
        propagate as in :meth:`written`."""
        return self._unkeyed()[1]

    def _unkeyed(self) -> tuple[list[tuple[str, ...]], Any]:
        """The parts of each mapping that has a ``$ref`` as a key, and
        :meth:`unkeyed`."""
        root = load_yaml(yaml.compose, self._text())
        keys = _drop_ref_keys(root, ())
        if not keys:
            return keys, self.written()
        return keys, load_yaml(yaml.SafeLoader("").construct_document, root)

    def problems(self, skip: Iterable[str] = (), only: Iterable[str] | None = None) -> list[Problem]:
        """One :class:`Problem` for each ``$ref`` of the file that km
        refuses or cannot read, each message naming the file and the
        pointer; the ``km validate`` check of F-177 D3 and D10. A problem
        has the pointer of its ``$ref``, and ``unavailable`` when it is a
        :class:`RefUnavailable` (F-180 D7). Each ``$ref`` that a
        reference reads through, also in another file, is checked on its
        own (:meth:`read_each`). A ``$ref`` used as a
        mapping key is refused: a ``$ref`` is a value. Nodes at or under a
        pointer in ``skip`` are not checked, and when ``only`` is given,
        nor are the nodes under a top-level key not in ``only``. The file's
        own load errors propagate as in :meth:`written`.

        PyYAML cannot load a mapping used as a key. So the other references
        are checked on :meth:`unkeyed`."""
        keys, data = self._unkeyed()
        skipped = {tuple(JsonPointer(p).parts) for p in skip}
        if only is not None and isinstance(data, Mapping):
            kept = set(only)
            skipped |= {(str(k),) for k in data if k not in kept}
        out = [
            Problem(
                join_pointer(parts),
                f"`{self.label}#{join_pointer(parts)}` has a `$ref` as a key; a `$ref` is a value",
            )
            for parts in keys
            if not any(parts[: len(s)] == s for s in skipped)
        ]

        def walk(node: Any, parts: tuple[str, ...]) -> None:
            if parts in skipped:
                return
            if is_ref(node):
                pointer = join_pointer(parts)
                try:
                    _, errors = self._read(pointer, {self: data}, tolerant=True)
                except RefError as err:
                    errors = [err]
                out.extend(Problem(pointer, describe_error(err), isinstance(err, RefUnavailable)) for err in errors)
            elif isinstance(node, Mapping):
                for k, v in node.items():
                    walk(v, (*parts, str(k)))
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    walk(v, (*parts, str(i)))

        walk(data, ())
        return out

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the lock that :meth:`write` takes, and forget what was read
        before, so each read in the block sees every write another km run
        made. A :meth:`write` in the block takes the same lock again
        (:func:`km.fileio.locked` is re-entrant)."""
        with fileio.locked([self.path.parent]):
            self._data = _UNREAD
            yield

    def write(
        self,
        changes: Mapping[str, Any],
        *,
        check: Callable[[Any], None] | None = None,
    ) -> None:
        """Set the node at each pointer of ``changes`` to its value, or
        delete it for :data:`DELETE`, in one read, change and write under
        the lock of the file's directory (:func:`km.fileio.locked`). The
        write is atomic (:func:`km.fileio.write_replacing`) and keeps
        comments and key order. A missing or empty mapping on the path of
        a set is created.

        ``check``, when given, gets the file's data as written, under the
        lock and before any change; it raises to refuse the write.

        A literal block value (``LiteralScalarString``) that km's reader
        would not read back as the same string from the new text, because
        of the lines that follow it, is written double-quoted instead
        (:func:`_reads_back`).

        A write never follows a ``$ref``: when one is at a changed node or
        on its path, nothing is written and the :class:`RefError` names
        it. A write never changes a key already in the file: when a key
        at a changed node or on its path is plain and km's reader would
        misread it, such as ``on``, nothing is written and the
        :class:`RefError` says to quote it (F-220 D2). A later read of
        this object sees the new values.

        A file of another project (a foreign loader's) is never written,
        whatever path led to it (F-180 D6.5)."""
        self._refuse_foreign(next(iter(changes), ""))
        with fileio.locked([self.path.parent]):
            rt, data = self._for_write()
            planned = [(p, tuple(JsonPointer(p).parts), v) for p, v in changes.items()]
            for pointer, parts, _ in planned:
                self._refuse_refs(data, parts, pointer)
            if check is not None:
                check(data)
            for pointer, parts, value in planned:
                self._change(data, parts, pointer, value)
            text = _dumped(rt, data)
            quote = [
                (pointer, parts, DoubleQuotedScalarString(value))
                for pointer, parts, value in planned
                if isinstance(value, LiteralScalarString) and not _reads_back(text, parts, value)
            ]
            if quote:
                for pointer, parts, value in quote:
                    self._change(data, parts, pointer, value)
                text = _dumped(rt, data)
            fileio.write_replacing(self.path, text, mode=None)
            self._data = _UNREAD

    def _fail(self, pointer: str, problem: str) -> NoReturn:
        raise RefError(f"cannot write `{self.label}#{pointer}`: {problem}")

    def _refuse_foreign(self, pointer: str) -> None:
        if self.loader.foreign:
            self._fail(
                pointer,
                f"`{self.path}` is a file of another project (`{self.loader.url}` at "
                f"{self.loader.root}), and km never writes to one",
            )

    def _refuse_refs(self, data: Any, parts: tuple[str, ...], pointer: str) -> None:
        """Refuse a ``$ref``, or a plain key that km reads as another type,
        at the node at ``parts`` of ``data`` or on its path."""
        container = self._container(data, parts, pointer, create=False)
        if container is not None:
            _, node = self._lookup(container, parts, pointer)
            self._refuse_ref(node, parts, pointer)

    def _refuse_ref(self, node: Any, parts: tuple[str, ...], pointer: str) -> None:
        if is_ref(node):
            self._fail(
                pointer,
                f"`{self.label}#{join_pointer(parts)}` is a reference ({_ref_label(node)}),"
                " and km never writes through one",
            )

    def _lookup(self, container: Any, parts: tuple[str, ...], pointer: str) -> tuple[Any, Any]:
        """``(key, node)`` for the last part of ``parts`` in ``container``,
        the mapping or list that holds it. ``node`` is None for a key the
        mapping does not have; a list index must name an item."""
        part = parts[-1]
        if isinstance(container, Mapping):
            misread = _misread_key(container, part)
            if misread is not None:
                parent = join_pointer(parts[:-1])
                self._fail(
                    pointer,
                    f"the key `{misread}`{f' of `{parent}`' if parent else ''} is plain, and km"
                    f" reads it as another type; quote it (`'{misread}':`) in the file",
                )
            return part, container.get(part)
        if not isinstance(container, list):
            self._fail(pointer, f"`{join_pointer(parts[:-1])}` is not a mapping or list")
        try:
            index = JsonPointer.get_part(container, part)
        except JsonPointerException as err:
            self._fail(pointer, describe_error(err))
        if not isinstance(index, int) or index >= len(container):
            self._fail(pointer, f"`{join_pointer(parts)}` names no item")
        return index, container[index]

    def _container(self, data: Any, parts: tuple[str, ...], pointer: str, *, create: bool) -> Any:
        """The mapping or list that holds the node at ``parts``. Refuses a
        ``$ref``, or a plain key that km reads as another type, on the way.
        A missing or empty node on the way becomes a
        mapping when ``create`` is true, and gives None otherwise."""
        if not parts:
            self._fail(pointer, "a write names a node, not the whole file")
        node = data
        for depth in range(1, len(parts)):
            self._refuse_ref(node, parts[: depth - 1], pointer)
            key, child = self._lookup(node, parts[:depth], pointer)
            if child is None:
                if not create:
                    return None
                child = CommentedMap()
                _set(node, key, child)
            node = child
        self._refuse_ref(node, parts[:-1], pointer)
        return node

    def _block_style_path(self, data: Any, parts: tuple[str, ...], pointer: str) -> None:
        """Give each mapping and list on the path to the node at ``parts``
        the block style: YAML has no block scalar inside a flow
        collection (``{key: …}``), and ruamel would quote it there."""
        node = data
        for depth in range(1, len(parts)):
            if isinstance(node, (CommentedMap, CommentedSeq)):
                node.fa.set_block_style()
            _, node = self._lookup(node, parts[:depth], pointer)
        if isinstance(node, (CommentedMap, CommentedSeq)):
            node.fa.set_block_style()

    def _change(self, data: Any, parts: tuple[str, ...], pointer: str, value: Any) -> None:
        container = self._container(data, parts, pointer, create=value is not DELETE)
        if container is None:
            return
        key, _ = self._lookup(container, parts, pointer)
        if value is not DELETE:
            _set(container, key, _as_written(value))
            if isinstance(value, (LiteralScalarString, FoldedScalarString)):
                self._block_style_path(data, parts, pointer)
        elif isinstance(container, list):
            del container[key]
        else:
            container.pop(key, None)


@dataclass(frozen=True)
class _Node:
    """A node as written, and where it is: its file and its pointer."""

    file: File
    parts: tuple[str, ...]
    value: Any

    def __str__(self) -> str:
        return f"{self.file.label}#{join_pointer(self.parts)}"


class _Reader:
    """One :meth:`File.read`. ``chain`` holds the references being
    followed, outermost first; a reference met again is a cycle.
    ``reached`` gets, for each reference followed, its label and the file
    and parts it names. A ``tolerant`` reader goes on past a child it
    cannot read and keeps its error in ``errors`` (:meth:`File.reached`,
    :meth:`File.read_each`). ``data`` holds the data to use for a file in
    place of what is on disk."""

    def __init__(
        self,
        address: str,
        *,
        tolerant: bool = False,
        data: Mapping[File, Any] | None = None,
    ) -> None:
        self.address = address
        self.tolerant = tolerant
        self.data = data or {}
        self.chain: list[tuple[_Node, str]] = []
        self.reached: list[tuple[str, Path, tuple[str, ...]]] = []
        self.errors: list[RefError] = []

    def fail(self, problem: str, kind: type[RefError] = RefError) -> NoReturn:
        """Raise ``kind`` (:class:`RefError`, or :class:`RefUnavailable`
        for a cause of that class) for ``problem``, naming the chain."""
        via = " → ".join(f"`{node}` ($ref: {text})" for node, text in self.chain)
        raise kind(f"cannot read `{self.address}`" + (f" through {via}" if via else "") + f": {problem}")

    def locate(self, file: File, parts: tuple[str, ...]) -> _Node:
        """The node at ``parts`` of ``file``, with every ``$ref`` on the
        way and at the node followed; the node itself is not a ``$ref``."""
        try:
            data = self.data[file] if file in self.data else file._parsed()
        except RefError as err:  # git-crypt ciphertext (File._text)
            self.fail(err.message, type(err))
        except OSError as err:
            # A file of another project that km cannot open is a D2 warning in
            # `km validate`; a file of this project is an error.
            failure = file.loader.unreadable(file.label, err)
            self.fail(failure.message, type(failure))
        except (UnicodeDecodeError, yaml.YAMLError) as err:
            self.fail(f"cannot load `{file.label}`: {describe_error(err)}")
        node = self.follow(_Node(file, (), data))
        for part in parts:
            node = self.follow(self.step(node, part))
        return node

    def step(self, node: _Node, part: str) -> _Node:
        value = node.value
        if isinstance(value, Mapping):
            if part not in value:
                self.fail(f"`{node}` has no `{part}`")
            return _Node(node.file, (*node.parts, part), value[part])
        if not isinstance(value, list):
            self.fail(f"`{node}` is not a mapping or list")
        try:
            index = JsonPointer.get_part(value, part)
        except JsonPointerException as err:
            self.fail(describe_error(err))
        if not isinstance(index, int) or index >= len(value):
            self.fail(f"`{node}` has no item `{part}`")
        return _Node(node.file, (*node.parts, part), value[index])

    def follow(self, node: _Node) -> _Node:
        """``node``, or, when it is a ``$ref``, the node it names."""
        if not is_ref(node.value):
            return node
        others = sorted(str(k) for k in node.value if k != REF)
        if others:
            self.fail(f"`{node}`: a `$ref` stands alone (also has: {', '.join(others)})")
        text = node.value[REF]
        if not isinstance(text, str):
            self.fail(f"`{node}`: the value of `$ref` is not a string")
        seen = any(n.file is node.file and n.parts == node.parts for n, _ in self.chain)
        self.chain.append((node, text))
        if seen:
            self.fail("the references form a cycle")
        try:
            file, pointer = node.file.loader.ref(text, node.file.path)
            self.reached.append((f"`{node}` ($ref: {text})", file.path, tuple(pointer.parts)))
        except RefError as err:
            self.fail(describe_error(err), type(err))
        return self.locate(file, tuple(pointer.parts))

    def plain(self, node: _Node) -> Any:
        """``node``'s value as new plain data, every ``$ref`` in it followed."""
        value = node.value
        if isinstance(value, Mapping):
            return {k: self._plain_child(node, str(k), v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._plain_child(node, str(i), v) for i, v in enumerate(value)]
        return value

    def _plain_child(self, node: _Node, part: str, value: Any) -> Any:
        """The child ``part`` of ``node`` as plain data. The references
        followed for it leave the chain afterwards: they are not on the
        path of its siblings. A tolerant reader gives None for a child it
        cannot read, and keeps the error."""
        depth = len(self.chain)
        try:
            return self.plain(self.follow(_Node(node.file, (*node.parts, part), value)))
        except RefError as err:
            if not self.tolerant:
                raise
            self.errors.append(err)
            return None
        finally:
            del self.chain[depth:]
