"""Project config loading + path resolution for `km`.

Each project carries its own ``config.yaml`` at the project root. The
file holds:

- ``schema:`` — required: the integer number of the layout of
  ``config.yaml``, every manifest and every mapping file (F-177 D11). km exits on a missing
  or unsupported number; :data:`km.refs.SUPPORTED_SCHEMAS` lists the
  numbers it reads.
- ``projects:`` — optional: a mapping of an absolute ``https://`` URL
  prefix, ending in ``/``, to the directory of a local checkout of another
  credentials project (F-180 D1, D6.2). A ``$ref`` whose URL starts with
  a prefix reads that project's file; km never fetches the URL. ``$VAR``
  in a directory is expanded when a reference uses the entry, so an unset
  variable fails only those references; a relative directory resolves
  against the project directory. :class:`km.refs.Loader` reads and checks
  it with ``schema:``, so it may not be a ``$ref``.
- ``directories:`` — project-relative paths to ``manifests``,
  ``producers``, ``publishers``, ``runbooks`` and ``templates`` (any
  omitted key inherits the conventional name; a present null, for the
  block or one of these five keys, fails the load; the rule does not
  cover another key). ``accounts``, ``files``
  and ``targets`` are retired and fail the load.
- ``environments:`` — the application's deployment environments
  (``dev``, ``test``, …), declared once.
- ``targets:`` — named targets, each a mapping
  ``{manifests: [<slug>…], destinations: [...]}`` (F-56 D3). ``manifests``
  lists the slugs (paths under ``directories.manifests`` without
  ``.yaml``, F-177 D14) the target publishes and validates; each must name a manifest.
  ``destinations`` run in the order listed. Each names a ``publisher:``,
  the ``envs:`` it accepts (a subset of ``environments:``) and its
  ``mapping:``, and carries the publisher's whole configuration as its
  remaining keys; nothing is inherited from anywhere else.

  ``mapping:`` is the project-relative path of a mapping file, by
  convention ``mappings/<publisher>.yaml``: a mapping of manifest slug →
  that publisher's section, which says where the manifest's secrets go
  (F-181 D3). Targets of one application name one file; a destination
  applies only the entries for the slugs of its target's ``manifests:``.
  km reads the file through the project's loader, expands ``$VAR`` in
  those entries, and follows each ``$ref`` in them.

  A ``destinations`` entry may instead name a ``producer:``; it carries
  that producer's configuration (e.g. ``aws_iam``'s ``aws_profile``) and
  is not a destination. Producers read the first such entry across all
  targets. A producer entry is read when its producer loads, not with its
  target (F-178 D10): the load keeps it as written, and
  :meth:`LoadedConfig.producer_config` expands its ``$VAR`` and follows
  its ``$ref``. So an unset variable or a ``$ref`` km cannot read in a
  producer entry written in ``config.yaml`` fails only the producer's
  load, never its target. This holds for the entry's keys other than
  ``producer:``: km reads the ``producer:`` value with its target, to name
  the entry, so a problem there leaves the whole target out. An entry
  that km reaches through a ``$ref`` (for example ``destinations: {$ref:
  …}``) is read with its target.

- ``key:`` — optional: a mapping whose one key, ``timeout_seconds`` (a
  positive integer), is how long ``km key`` and the login menus' ``k``
  wait for an approved request (S-1146, S-2056). km has no built-in
  value: both fail without it.

Each of these top-level keys that is present must hold its value: a
present null ``directories:``, ``environments:``, ``targets:``, ``key:``
or ``projects:`` fails the load, and only an absent key takes its
default. The rule does not cover a top-level key that km does not know.

The old top-level ``publishers:`` and ``producers:`` sections are a load
error: their contents moved onto destinations.

String values may reference environment variables via ``$VAR`` or
``${VAR}``; an undefined variable is a hard error, except in ``targets:``
and ``projects:``. Any value except ``schema:`` and ``projects:`` may be
a ``$ref`` (F-177 D3); km reads the file through the
project's :class:`km.refs.Loader` and follows each ``$ref`` after the
expansion, so a value read through one is never expanded (D8). Each
target expands and follows its references, and reads its mapping files,
on its own: a target that references an unset variable, a ``$ref`` km
cannot read, or a mapping file km cannot use, fails only when a command
names it, so ``local`` still runs without the variables and files
another target needs (F-55 D1). The target's producer entries are not
part of that read (F-178 D10).
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from km import refs
from km._envexpand import expand as _expand_env_vars
from km._envexpand import undefined as _undefined_env_vars
from km.errors import describe_error
from km.errors import report_error as _error
from km.manifest import manifest_files
from km.refs import CONFIG_FILENAME

DEFAULT_DIRECTORIES: dict[str, str] = {
    "manifests": "manifests",
    "producers": "producers",
    "publishers": "publishers",
    "runbooks": "runbooks",
    "templates": "templates",
}

# ``directories:`` keys that no longer exist, with what replaced them.
RETIRED_DIRECTORIES: dict[str, str] = {
    "accounts": "a login is its manifest's `login:` block (F-56 D2)",
    "files": (
        "rendered files leave the project; each `template_file` destination names "
        "its `root:` (F-56 D4)"
    ),
    "targets": (
        "km keeps no target values file and lays nothing over a manifest; what km "
        "creates on a system is a credential in that instance's manifest (F-177 D13), "
        "and the infisical destination names it with `credentials:` (F-177 D15)"
    ),
}

# Keys of a destination entry that km reads; every other key is the
# publisher's configuration.
_DESTINATION_KEYS = frozenset({"publisher", "envs", "mapping"})

# Built-in publishers whose module (``km.publishers.<name>``) has a
# ``check_config(config)`` that km runs at load, so a bad destination
# fails the load rather than the run.
_LOAD_CHECKS = frozenset(
    {
        "template_file",  # where rendered files land (F-56 D4)
        "cloudflare_worker",  # the retired `<slug>:<secret>` api_token (F-177 D1)
        "infisical",  # `values:` is retired (F-177 D13)
    }
)

_TARGET_KEYS = frozenset({"manifests", "destinations"})
_TARGET_SHAPE = "`{manifests: [<slug>…], destinations: [...]}`"


def find_config(start: Path | None = None) -> Path:
    """Walk up from ``start`` to find ``config.yaml``.

    ``start`` defaults to :func:`km.location.default_start` (``-C/--dir``, then
    ``$KM_PROJECT_DIR``, then the cwd).

    Errors out via :class:`SystemExit` if the walk reaches the filesystem
    root without finding one.
    """
    from km.location import default_start

    cur = (start or default_start()).resolve()
    origin = cur
    while True:
        candidate = cur / CONFIG_FILENAME
        if candidate.is_file():
            return candidate
        if cur.parent == cur:
            break
        cur = cur.parent
    sys.stderr.write(f"no {CONFIG_FILENAME} found walking up from {origin}\n")
    raise SystemExit(2)


def resolve_config_path(explicit: str | None, *hints: Path) -> str:
    """Pick the right config.yaml for this command run.

    Resolution order:
    1. ``--config`` (whatever the user passed) — used as-is.
    2. Walk up from the first ``hints`` directory (a path given on the command line).
    3. Walk up from :func:`km.location.default_start` (``-C/--dir``, then
       ``$KM_PROJECT_DIR``, then the cwd).
    """
    if explicit:
        return explicit
    for h in hints:
        if h is not None:
            return str(find_config(h))
    return str(find_config())


@dataclass
class Directories:
    """Project-relative subdirectory names (resolved against the project root)."""

    manifests: str = "manifests"
    producers: str = "producers"
    publishers: str = "publishers"
    runbooks: str = "runbooks"
    templates: str = "templates"


@dataclass(frozen=True)
class MappingFile:
    """A destination's mapping file (F-181 D3), as one target reads it."""

    file: str  # project-relative path, as km prints it
    # Slug → the publisher's section, for each slug of the target's
    # ``manifests:`` that the file names: ``$VAR`` expanded, ``$ref`` followed.
    sections: dict[str, Any] = field(default_factory=dict)
    slugs: tuple[str, ...] = ()  # every slug the file names, in file order


@dataclass(frozen=True)
class Destination:
    """One entry of a target: a publisher, its envs, its mapping and its
    configuration."""

    publisher: str
    envs: tuple[str, ...]
    config: dict[str, Any]
    mapping: MappingFile
    index: int = 0  # position in the target's list (execution order)

    @property
    def label(self) -> str:
        return f"{self.index}:{self.publisher}"


@dataclass(frozen=True)
class Target:
    """One entry of ``targets:``: the manifests it publishes, and where to."""

    name: str
    manifests: tuple[str, ...]  # slugs, in the order listed
    destinations: list[Destination]


@dataclass(frozen=True)
class ProducerEntry:
    """A ``producer:`` entry of a target, kept until its producer loads
    (F-178 D10)."""

    name: str  # the producer it configures
    target: str
    pointer: str  # where the entry is in config.yaml
    # The entry without its `producer:` key, as written; plain data when
    # `followed` (the entry sits behind a `$ref` that the load followed).
    written: dict[str, Any]
    followed: bool = False

    @property
    def label(self) -> str:
        """How km names the entry in a message."""
        return f"target {self.target!r} producer {self.name!r}"

    def unset(self) -> str | None:
        """The message for the unset variables the entry references, or None."""
        names = [] if self.followed else _undefined_env_vars(self.written)
        if not names:
            return None
        return f"{self.label}: undefined env var(s): " + ", ".join(f"${n}" for n in names)


@dataclass
class LoadedConfig:
    """A project's ``config.yaml`` resolved into a typed structure."""

    path: Path  # absolute path to the config file
    project_dir: Path  # the directory containing config.yaml
    directories: Directories
    environments: list[str] = field(default_factory=list)
    targets: dict[str, Target] = field(default_factory=dict)
    # Every `producer:` entry of every target, in config order, as written.
    producer_entries: list[ProducerEntry] = field(default_factory=list)
    # Targets that reference unset variables or a ``$ref`` km cannot
    # read: name → what is wrong. Not parsed, and an error only when a
    # command names them.
    unresolved: dict[str, str] = field(default_factory=dict)
    # For a target of ``unresolved`` that failed on a mapping file: name →
    # mapping file → each ``$ref`` problem in the target's entries, for
    # ``km validate`` to report beside the reason in ``unresolved``
    # (:func:`_ref_problems`).
    mapping_problems: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    # The project's loader (F-177 D8): every reader of a manifest uses it.
    loader: refs.Loader | None = None
    # `key.timeout_seconds`: how long `km key` and the menus' `k` wait; None when not set.
    key_timeout_seconds: int | None = None

    def __post_init__(self) -> None:
        if self.loader is None:
            self.loader = refs.Loader(self.project_dir)

    def target(self, name: str) -> Target:
        """Return target ``name``; usage error if undeclared or unresolved."""
        if name in self.unresolved:
            sys.stderr.write(f"config {self.path}: target {name!r}: {self.unresolved[name]}\n")
            raise SystemExit(2)
        if name not in self.targets:
            declared = ", ".join(sorted([*self.targets, *self.unresolved])) or "(none)"
            _error(f"unknown target {name!r}; {self.path.name} declares: {declared}")
            raise SystemExit(2)
        return self.targets[name]

    def producer_config(self, name: str) -> dict[str, Any]:
        """The configuration of producer ``name``: the first ``producer:
        <name>`` entry across all targets, with ``$VAR`` expanded, each
        ``$ref`` followed and ``./`` paths resolved; ``{}`` when no entry
        names it. Raises ``ValueError`` for an unset variable and
        :class:`km.refs.RefError` for a ``$ref`` km cannot follow (a
        :class:`km.refs.RefUnavailable` for a file of another project
        that km cannot read, F-180 D2). Each message names the entry."""
        entry = next((e for e in self.producer_entries if e.name == name), None)
        if entry is None:
            return {}
        value = entry.written
        if not entry.followed:
            unset = entry.unset()
            if unset:
                raise ValueError(unset)
            value = _expand_env_vars(value, f"config.{entry.pointer}")
            try:
                value = self.loader.file(self.path).resolve(value, entry.pointer)
            except refs.RefError as e:
                raise type(e)(f"{entry.label}: {e.message}") from None
        return _resolve_relative_paths(value, self.project_dir)

    def select_envs(self, target: str, envs: list[str] | None) -> list[str]:
        """Resolve the env arguments for ``target``.

        Empty/None means every env the target's destinations accept, in
        ``environments:`` order. An env not in ``environments:`` is a usage
        error naming the declared ones.
        """
        destinations = self.target(target).destinations
        accepted = {e for d in destinations for e in d.envs}
        if not envs:
            return [e for e in self.environments if e in accepted]
        unknown = [e for e in envs if e not in self.environments]
        if unknown:
            declared = ", ".join(self.environments) or "(none)"
            _error(
                f"unknown environment(s) {', '.join(unknown)}; "
                f"{self.path.name} declares: {declared}"
            )
            raise SystemExit(2)
        not_accepted = [e for e in envs if e not in accepted]
        if not_accepted:
            _error(
                f"target {target!r} accepts no destination for "
                f"environment(s) {', '.join(not_accepted)} "
                f"(accepted: {', '.join(e for e in self.environments if e in accepted)})"
            )
            raise SystemExit(2)
        out: list[str] = []
        for e in envs:
            if e not in out:
                out.append(e)
        return out


def _fail(path: Path, msg: str) -> None:
    sys.stderr.write(f"config {path}: {msg}\n")
    raise SystemExit(2)


def load(config_path: str | Path) -> LoadedConfig:
    try:
        path = refs.resolve(Path(config_path))
        # The loader reads and checks `schema:` and `projects:` first (F-180 D6.1).
        loader = refs.Loader.open(path)
    except OSError as e:
        sys.stderr.write(f"Failed to read config from {config_path}: {describe_error(e)}\n")
        raise SystemExit(2) from e
    except yaml.YAMLError as e:
        sys.stderr.write(f"Failed to parse config {path}: {describe_error(e)}\n")
        raise SystemExit(2) from e
    except refs.RefError as e:
        _fail(path, e.message)
    file = loader.file(path)
    raw = file.written() or {}

    retired = [k for k in ("publishers", "producers") if k in raw]
    if retired:
        _fail(
            path,
            f"`{'`, `'.join(retired)}:` is no longer accepted; declare "
            "`environments:` and `targets:` instead (each destination under "
            "`targets.<name>` names its `publisher:` and `envs:` and carries the "
            "publisher's whole configuration; producer configuration is a "
            "`producer:` entry of a target)",
        )

    # The loader expands each `projects:` entry when a reference uses it,
    # and each target expands its own (F-180 D6.2, F-55 D1).
    as_written = frozenset({"targets", "projects"})
    raw = _expand_env_vars(raw, "config", skip_keys=as_written)
    try:
        raw = {
            k: v if k in as_written else file.resolve(v, refs.join_pointer((str(k),)))
            for k, v in raw.items()
        }
    except refs.RefError as e:
        _fail(path, describe_error(e))
    project_dir = path.parent

    raw_targets, producer_entries, unresolved, mapping_problems = _read_targets(
        raw.get("targets", {}), file
    )
    directories = _parse_directories(raw.get("directories", {}), path)
    environments = _parse_environments(raw.get("environments", []), path)
    key_timeout_seconds = _parse_key(raw, path)
    targets = _parse_targets(
        raw_targets,
        environments,
        path,
        project_dir,
        set(manifest_files(project_dir / directories.manifests)),
    )

    return LoadedConfig(
        path=path,
        project_dir=project_dir,
        directories=directories,
        environments=environments,
        targets=targets,
        producer_entries=producer_entries,
        unresolved=unresolved,
        mapping_problems=mapping_problems,
        loader=loader,
        key_timeout_seconds=key_timeout_seconds,
    )


def _read_targets(
    raw: Any, file: refs.File
) -> tuple[Any, list[ProducerEntry], dict[str, str], dict[str, dict[str, list[str]]]]:
    """Take each target's producer entries out (:func:`_take_producers`),
    then expand the target's ``$VAR`` references, follow its ``$ref``
    references, and read its mapping files (:func:`_read_mappings`), on
    its own.

    The second value holds the producer entries of every target, in
    config order. A target that references an unset variable, a ``$ref``
    that does not resolve, or a mapping file km cannot use is left out of
    the returned mapping and listed, with what is wrong, in the third
    value. For a target that failed on a mapping file, the fourth value
    holds the ``$ref`` problems of its mapping files. When ``targets:``
    itself is a ``$ref``, the targets are read through it as written, and
    a failure to follow it fails the load.
    """
    out: Any
    producers: list[ProducerEntry] = []
    unresolved: dict[str, str] = {}
    mapping_problems: dict[str, dict[str, list[str]]] = {}
    if refs.is_ref(raw):
        try:
            out = file.read("/targets")
        except refs.RefError as e:
            _fail(file.path, describe_error(e))
        if isinstance(out, dict):
            for tname in out:
                out[tname], found = _take_producers(tname, out[tname], file, ())
                producers.extend(found)
    elif not isinstance(raw, dict):
        return raw, [], {}, {}
    else:
        out = {}
        for tname, body in raw.items():
            body, found = _take_producers(tname, body, file)
            names = _undefined_env_vars(body)
            if names:
                unresolved[tname] = "undefined env var(s): " + ", ".join(f"${n}" for n in names)
                producers.extend(found)
                continue
            expanded = _expand_env_vars(body, f"config.targets.{tname}")
            try:
                resolved = file.resolve(expanded, refs.join_pointer(("targets", str(tname))))
            except refs.RefError as e:
                unresolved[tname] = describe_error(e)
                producers.extend(found)
                continue
            # A producer entry reached through a `$ref` (a whole entry,
            # `destinations:` or the target) is plain data now.
            out[tname], found = _take_producers(tname, resolved, file, found)
            producers.extend(found)
    if isinstance(out, dict):
        for tname in list(out):
            try:
                out[tname] = _read_mappings(out[tname], file.loader)
            except _MappingError as e:
                del out[tname]
                unresolved[tname] = e.message
                if e.problems:
                    mapping_problems[tname] = e.problems
    return out, producers, unresolved, mapping_problems


def _take_producers(
    tname: Any, body: Any, file: refs.File, written: Sequence[ProducerEntry] | None = None
) -> tuple[Any, list[ProducerEntry]]:
    """``body`` (one target) with each ``producer:`` entry cut down to its
    ``producer:`` and ``publisher:`` keys, for :func:`_parse_targets` to
    check, and the target's producer entries in config order. Each entry
    stays at its index, so the pointers of the other destinations stay
    true.

    With ``written`` None, ``body`` is the target as written: an entry
    keeps the rest of it as written (F-178 D10), and only its
    ``producer:`` value is expanded and followed, to name the producer
    (:func:`_producer_name`). Otherwise ``body`` is plain data (a
    ``$ref`` that the load followed), and ``written`` holds the entries
    of the target as written: each keeps its place, and each other entry
    is plain data."""
    earlier = {e.pointer: e for e in written or ()}
    if not isinstance(body, dict) or not isinstance(body.get("destinations"), list):
        return body, list(earlier.values())
    found: list[ProducerEntry] = []
    entries = []
    for i, entry in enumerate(body["destinations"]):
        if isinstance(entry, dict) and "producer" in entry and not refs.is_ref(entry):
            pointer = refs.join_pointer(("targets", str(tname), "destinations", str(i)))
            rest = {k: v for k, v in entry.items() if k != "producer"}
            if pointer in earlier:
                found.append(earlier[pointer])
            elif written is None:
                name = _producer_name(entry["producer"], file, f"{pointer}/producer")
                if name:
                    found.append(ProducerEntry(name, str(tname), pointer, rest))
            elif isinstance(entry["producer"], str) and entry["producer"]:
                found.append(ProducerEntry(entry["producer"], str(tname), pointer, rest, True))
            entry = {k: v for k, v in entry.items() if k in ("producer", "publisher")}
        entries.append(entry)
    return {**body, "destinations": entries}, found


def _producer_name(value: Any, file: refs.File, pointer: str) -> str | None:
    """The producer that the ``producer:`` value ``value``, as written at
    ``pointer``, names: ``$VAR`` expanded and ``$ref`` followed. None when
    km cannot read it; the target's own read then reports why."""
    if _undefined_env_vars(value):
        return None
    try:
        name = file.resolve(_expand_env_vars(value), pointer)
    except refs.RefError:
        return None
    return name if isinstance(name, str) and name else None


class _MappingError(Exception):
    """A destination's ``mapping:`` that km cannot use. ``message`` is km's
    own text: it names the destination and the file, never a value.
    ``problems`` holds the ``$ref`` problems of the target's mapping files
    (:func:`_ref_problems`)."""

    def __init__(self, message: str, problems: dict[str, list[str]] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.problems = problems or {}


def _is_publisher_entry(entry: Any) -> bool:
    return isinstance(entry, dict) and "publisher" in entry and "producer" not in entry


def _ref_problems(loader: refs.Loader, name: str, listed: list[str]) -> dict[str, list[str]]:
    """``{file: messages}``: one message for each ``$ref`` in the entries
    of ``listed`` of the mapping file ``name`` that km refuses or cannot
    read (:meth:`km.refs.File.problems`), as ``km validate`` reports a
    ``$ref`` of ``config.yaml``. A file km cannot load, or that is a
    whole-file ``$ref`` (km does not follow it), gives none here: the
    target's error names it."""
    try:
        file = loader.file(name)
        data = file.unkeyed()
        if not isinstance(data, dict) or refs.is_ref(data):
            return {}
        found = [p.message for p in file.problems(only=listed)]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, refs.RefError):
        return {}
    return {file.label: found} if found else {}


def _read_mappings(body: Any, loader: refs.Loader) -> Any:
    """``body`` (one target) with the ``mapping:`` of each ``publisher:``
    destination replaced by its :class:`MappingFile`. A shape that is not
    a target's is returned as it is, for :func:`_parse_targets` to report.
    Raises :class:`_MappingError` for a missing ``mapping:``, a file km
    cannot read, a file that is a ``$ref`` or is not a mapping of slug →
    section, and an entry of a listed slug that is null, or that
    references an unset variable or a ``$ref`` that does not resolve."""
    if not isinstance(body, dict) or not isinstance(body.get("destinations"), list):
        return body
    listed = body.get("manifests")
    listed = [m for m in listed if isinstance(m, str)] if isinstance(listed, list) else []
    entries = []
    for i, entry in enumerate(body["destinations"]):
        if _is_publisher_entry(entry):
            try:
                entry = {**entry, "mapping": _read_mapping(entry.get("mapping"), loader, listed)}
            except _MappingError as e:
                problems: dict[str, list[str]] = {}
                for other in body["destinations"]:
                    if _is_publisher_entry(other) and isinstance(other.get("mapping"), str):
                        problems |= _ref_problems(loader, other["mapping"], listed)
                raise _MappingError(f"destinations[{i}]: {e.message}", problems) from None
        entries.append(entry)
    return {**body, "destinations": entries}


def _read_mapping(name: Any, loader: refs.Loader, listed: list[str]) -> MappingFile:
    """The :class:`MappingFile` that ``mapping: <name>`` names, for a
    target that lists the slugs ``listed``. The file is read through
    ``loader`` as a manifest is (:func:`km.manifest_io.load_manifest`):
    ``$VAR`` expanded, then each ``$ref`` followed. Only the entries of
    ``listed`` are expanded and followed, so a variable or a file that
    only another target's entries need is not needed here."""
    if name is not None and not isinstance(name, str):
        raise _MappingError(
            "`mapping:` is the plain project-relative path of the mapping file, not a "
            "`$ref` or another value: km reads the file itself, so `$VAR` in it is "
            "expanded (F-181 D3)"
        )
    if not name:
        raise _MappingError(
            "`mapping:` is required: the project-relative path of the file that maps "
            "each manifest slug to the publisher's section, for example "
            "`mappings/<publisher>.yaml` (F-181 D3)"
        )
    try:
        file = loader.file(name)
        written = file.written()
    except (OSError, UnicodeDecodeError, yaml.YAMLError, refs.RefError) as e:
        raise _MappingError(f"mapping `{name}`: {describe_error(e)}") from None
    if refs.is_ref(written):
        raise _MappingError(
            f"mapping `{file.label}` is a `$ref`; km does not follow a `$ref` that is the "
            "whole mapping file: write the slugs in the file (a `$ref` inside an entry works)"
        )
    if not isinstance(written, dict) or not all(isinstance(k, str) and k for k in written):
        raise _MappingError(f"mapping `{file.label}` must be a mapping of manifest slug → section")
    sections: dict[str, Any] = {}
    for slug in listed:
        if slug not in written:
            continue
        names = _undefined_env_vars(written[slug])
        if names:
            raise _MappingError(
                f"mapping `{file.label}`: {slug}: undefined env var(s): "
                + ", ".join(f"${n}" for n in names)
            )
        expanded = _expand_env_vars(written[slug], f"{file.label}.{slug}")
        try:
            sections[slug] = file.resolve(expanded, refs.join_pointer((slug,)))
        except refs.RefError as e:
            raise _MappingError(f"mapping `{file.label}`: {describe_error(e)}") from None
        if sections[slug] is None:
            raise _MappingError(
                f"mapping `{file.label}`: {slug}: the section is null; write where the "
                "manifest's secrets go, or remove the entry"
            )
    return MappingFile(file=file.label, sections=sections, slugs=tuple(written))


def _parse_directories(raw: Any, path: Path) -> Directories:
    if not isinstance(raw, dict):
        _fail(path, "`directories:` must be a mapping of directory name → project-relative path")
    for key, why in RETIRED_DIRECTORIES.items():
        if key in raw:
            _fail(path, f"`directories.{key}` is retired: {why}; remove it")
    out = Directories()
    for key in DEFAULT_DIRECTORIES:
        if key not in raw:
            continue
        val = raw[key]
        if not isinstance(val, str) or not val:
            _fail(path, f"`directories.{key}` must be a non-empty string")
        setattr(out, key, val)
    return out


def _parse_environments(raw: Any, path: Path) -> list[str]:
    if not isinstance(raw, list) or not all(isinstance(e, str) and e for e in raw):
        _fail(path, "`environments:` must be a list of non-empty strings")
    if len(set(raw)) != len(raw):
        _fail(path, "`environments:` lists an environment twice")
    return list(raw)


def _parse_key(config: dict, path: Path) -> int | None:
    """``key.timeout_seconds`` of the config mapping ``config``, or None
    when ``key:`` or the key is absent. A present null is an error."""
    if "key" not in config:
        return None
    raw = config["key"]
    if not isinstance(raw, dict):
        _fail(path, "`key:` must be a mapping with `timeout_seconds`")
    unknown = sorted(str(k) for k in raw if k != "timeout_seconds")
    if unknown:
        _fail(path, f"`key:` has unknown key(s) {', '.join(unknown)} (allowed: timeout_seconds)")
    if "timeout_seconds" not in raw:
        return None
    seconds = raw["timeout_seconds"]
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds <= 0:
        _fail(path, "`key.timeout_seconds` must be a positive integer (seconds)")
    return seconds


def _parse_targets(
    raw: Any,
    environments: list[str],
    path: Path,
    project_dir: Path,
    slugs: set[str],
) -> dict[str, Target]:
    if not isinstance(raw, dict):
        _fail(path, f"`targets:` must be a mapping of target name → {_TARGET_SHAPE}")
    if raw and not environments:
        _fail(path, "`targets:` needs `environments:` (the envs destinations may accept)")
    targets: dict[str, Target] = {}
    for tname, body in raw.items():
        if not isinstance(tname, str) or not tname:
            _fail(path, f"target name must be a non-empty string (got {tname!r})")
        if isinstance(body, list):
            _fail(
                path,
                f"targets.{tname} is a list; a target is now a mapping {_TARGET_SHAPE}: "
                "list the manifest slugs it publishes under `manifests:` and move its "
                "entries under `destinations:`",
            )
        if not isinstance(body, dict):
            _fail(path, f"targets.{tname} must be a mapping {_TARGET_SHAPE}")
        unknown_keys = sorted(str(k) for k in body if k not in _TARGET_KEYS)
        if unknown_keys:
            _fail(
                path,
                f"targets.{tname}: unknown key(s) {', '.join(unknown_keys)} "
                f"(a target is {_TARGET_SHAPE})",
            )
        manifests = body.get("manifests")
        if (
            not isinstance(manifests, list)
            or not manifests
            or not all(isinstance(m, str) and m for m in manifests)
        ):
            _fail(path, f"targets.{tname}.manifests is required (non-empty list of slugs)")
        if len(set(manifests)) != len(manifests):
            _fail(path, f"targets.{tname}.manifests lists a slug twice")
        unknown = [m for m in manifests if m not in slugs]
        if unknown:
            _fail(
                path,
                f"targets.{tname}.manifests: {', '.join(unknown)} names no manifest "
                f"(have: {', '.join(sorted(slugs)) or '(none)'})",
            )
        entries = body.get("destinations")
        if not isinstance(entries, list) or not entries:
            _fail(path, f"targets.{tname}.destinations must be a non-empty list")
        destinations: list[Destination] = []
        for i, entry in enumerate(entries):
            where = f"targets.{tname}.destinations[{i}]"
            if not isinstance(entry, dict):
                _fail(path, f"{where} must be a mapping")
            if "producer" in entry:
                pname = entry.get("producer")
                if "publisher" in entry or not isinstance(pname, str) or not pname:
                    _fail(path, f"{where}: a `producer:` entry names one producer and no publisher")
                continue  # LoadedConfig.producer_config reads it (F-178 D10)
            pub = entry.get("publisher")
            if not isinstance(pub, str) or not pub:
                _fail(path, f"{where}.publisher is required (non-empty string)")
            envs = entry.get("envs")
            if not isinstance(envs, list) or not envs or not all(isinstance(e, str) for e in envs):
                _fail(path, f"{where}.envs is required (non-empty list of environments)")
            unknown = [e for e in envs if e not in environments]
            if unknown:
                _fail(
                    path,
                    f"{where}.envs: {', '.join(unknown)} not in `environments:` "
                    f"({', '.join(environments)})",
                )
            config = _resolve_relative_paths(
                {k: v for k, v in entry.items() if k not in _DESTINATION_KEYS}, project_dir
            )
            if pub in _LOAD_CHECKS:
                try:
                    importlib.import_module(f"km.publishers.{pub}").check_config(config)
                except ValueError as e:
                    _fail(path, f"{where}: {describe_error(e)}")
            destinations.append(
                Destination(
                    publisher=pub,
                    envs=tuple(envs),
                    config=config,
                    mapping=entry["mapping"],
                    index=len(destinations),
                )
            )
        targets[tname] = Target(name=tname, manifests=tuple(manifests), destinations=destinations)
    return targets


def _resolve_relative_paths(entry: dict[str, Any], config_dir: Path) -> dict[str, Any]:
    """Resolve ``./`` and ``../`` string values against the config dir,
    in lists and nested mappings too (``yaml_file``'s ``files:``)."""

    def resolve(v: Any) -> Any:
        if isinstance(v, str) and (v.startswith("./") or v.startswith("../")):
            return str((config_dir / v).resolve())
        if isinstance(v, list):
            return [resolve(el) for el in v]
        if isinstance(v, dict):
            return {k: resolve(el) for k, el in v.items()}
        return v

    return {k: resolve(v) for k, v in entry.items()}
