"""Producer contract.

Every producer subclasses :class:`Producer`. The constructor receives
the producer's slice of the project config
(``cfg.producer_config(<name>)``, or ``{}`` if absent); the subclass
demarshals what it needs into typed instance state. Concrete producers implement at minimum
:meth:`Producer.produce`; :meth:`Producer.output_names` has a sensible
default and only needs overriding when the producer emits synthetic
names not present in the input entries (e.g. ed25519's paired public
key).

    output_names(entries, ctx) -> list[str]
        Names this producer would write for ``entries``, without minting
        anything or touching external systems. Used by orchestration to
        preview rotations before deciding to actually run them.

    group_problems(group) -> list[str]   (class method)
        Problems of the producer's own keys in the rotation group, with
        no external call. Default: none.

    check(entries, ctx) -> list[str]
        Differences between what the vendor holds and what the group
        declares. Default: none, and no call.

    produce(entries, ctx) -> ProduceResult | list[Secret]
        Mint fresh value(s) for ``entries``. May call external systems
        (e.g. AWS, Twilio, an operator at the keyboard). Returns either
        a :class:`ProduceResult` (full result with optional removals
        and a producer-supplied ``last_rotated`` value) or, for the
        common case of "just these new values", a plain list of
        :class:`Secret` instances which the orchestration will wrap.

Each call corresponds to one rotation group: ``entries`` is the group's
list of declared secret entries.

The :class:`ProduceContext` parameter carries per-call state — the
parsed manifest yaml, the rotation group's own block (so the producer
can read its own ``last_rotated`` history, ``max_age_days``, etc.),
the manifest's full ``secrets:`` block (so a producer like ``twilio``
can read a sibling Account SID stored as a separate ``static`` group),
the operational ``revoke_old`` flag, and ``from_files``: the files that
`km rotate --from-file` names, by secret name, which only the
``interactive`` producer reads (S-961).

``current_secrets`` carries the **entire manifest's** ``secrets:`` block,
not just the group being rotated. Vendors often split immutable
identifiers into a sibling ``static`` group — the rotating producer
still needs to read those values for authentication.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ManifestEntry:
    """One secret a rotation group owns.

    ``format`` is interpreted by the producer. Some producers ignore it
    entirely; others use it to dispatch (e.g. ``aws_iam`` reads
    ``aws-access-key-id`` vs ``aws-secret-access-key``); some accept a
    mapping for typed configuration (``passphrase`` reads
    ``{length, alphabet}`` from a mapping when provided).
    """

    name: str
    format: Any
    group_name: str
    manifest_path: Path
    # The entry's ``multiline: true``: the ``interactive`` producer reads
    # the value as several lines (S-961). Other producers ignore it.
    multiline: bool = False


def _group_specs(group: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    """``(name, entry)`` of each secret in rotation group ``group``'s
    ``secrets:`` list. An entry is a name, or a mapping with a ``name``
    and optional ``format`` and ``multiline``; a bare name gives an empty
    mapping. Any other entry, and a ``secrets:`` that is not a list, is
    left out (`km validate`'s schema gate reports it)."""
    out: list[tuple[str, Mapping[str, Any]]] = []
    secrets = group.get("secrets")
    for s in secrets if isinstance(secrets, list) else []:
        if isinstance(s, Mapping) and isinstance(s.get("name"), str):
            out.append((s["name"], s))
        elif isinstance(s, str):
            out.append((s, {}))
    return out


def group_secrets_problem(group: Mapping[str, Any]) -> str | None:
    """Why rotation group ``group``'s ``secrets:`` is not a list of one or
    more entries that :func:`_group_specs` reads, in the words of `km
    validate`; None when it is. `km rotate` refuses such a group before
    its producer runs: :func:`_group_specs` reads no name from it, and a
    rotation of no names would count as done and date the group."""
    secrets = group.get("secrets") or []
    if not isinstance(secrets, list):
        return "secrets must be a list"
    if not secrets:
        return "secrets list must not be empty"
    for s in secrets:
        name = s.get("name") if isinstance(s, Mapping) else s
        if not isinstance(name, str) or not name:
            return f"bad secret entry {s!r}"
    return None


def group_secrets(group: Mapping[str, Any]) -> list[tuple[str, Any]]:
    """``(name, format)`` of each secret in rotation group ``group``'s
    ``secrets:`` list (:func:`_group_specs`)."""
    return [(name, spec.get("format")) for name, spec in _group_specs(group)]


def group_entries(group: Mapping[str, Any], *, group_name: str, manifest_path: Path) -> list[ManifestEntry]:
    """The :class:`ManifestEntry` of each secret of :func:`group_secrets`
    (F-207 D6). ``multiline`` is set only by ``multiline: true``."""
    return [
        ManifestEntry(
            name=name,
            format=spec.get("format"),
            group_name=group_name,
            manifest_path=manifest_path,
            multiline=spec.get("multiline") is True,
        )
        for name, spec in _group_specs(group)
    ]


@dataclass(frozen=True)
class Secret:
    """A produced secret: a name plus its freshly-minted value."""

    name: str
    value: str


@dataclass(frozen=True)
class ProduceContext:
    """Per-call state for a produce() / output_names() invocation."""

    manifest: Mapping[str, Any]
    current_secrets: Mapping[str, str]
    group: Mapping[str, Any] = field(default_factory=dict)
    revoke_old: bool = False
    # The manifest's effective login (km.manifest_io.effective_login): its
    # ``login:`` as plain data, every ``$ref`` followed, with a ``password``
    # only when the block states one. None when it has no ``login:``, and
    # in `km validate` also when its ``login:`` has a ``$ref`` that km
    # cannot read.
    login: Mapping[str, Any] | None = None
    # The login menu's ``k`` exchange (``km.login_menu.run_login_menu``'s
    # ``security_key``), sign-in only. `km rotate` sets it when the login
    # has a ``passkey``; else None.
    security_key: Callable[[Callable[[str], None]], bool] | None = None
    # `km rotate --from-file <name>=<path>`: the file of each named secret,
    # checked to exist by `km rotate`. Only ``interactive`` reads it.
    from_files: Mapping[str, Path] = field(default_factory=dict)


_UNSET = object()


@dataclass(frozen=True)
class ProduceResult:
    """The result of one produce() call.

    - ``secrets``: values to write into the manifest's ``secrets:``
      block (added if absent, replaced if already present).
    - ``remove``: names to delete from the manifest's ``secrets:`` block
      and from any publisher store that mirrors them. Most producers
      leave this empty; producers that maintain a bounded set of
      historical secrets emit removals when entries roll out.
    - ``last_rotated``: producer-supplied value to write into the
      rotation group's ``last_rotated`` field. ``None`` means "use the
      orchestration default" (today's date, scalar form). Producers
      that maintain a list-shape ``last_rotated`` history return the
      full updated list here.
    """

    secrets: tuple[Secret, ...] = ()
    remove: tuple[str, ...] = ()
    last_rotated: Any = None


class ProducerContractError(Exception):
    """Raised when a producer is asked to do something it cannot honor."""


class Producer(ABC):
    """Abstract base for every producer.

    Constructors receive the producer's config block (the value of
    ``cfg.producer_config(<name>)``, or ``{}`` if no block was declared) and
    are responsible for demarshalling what they need. Producers without
    config rely on the default no-op ``__init__``.
    """

    def __init__(self, config: Mapping[str, Any]) -> None:
        # Subclasses that need typed config override this and demarshal.
        return

    def output_names(self, entries: list[ManifestEntry], ctx: ProduceContext) -> list[str]:
        """Names this producer would emit for ``entries``.

        Default: one name per entry. Override when the producer derives
        synthetic names (e.g. ed25519 emits a paired public-key entry
        alongside each declared private key).

        Pure: must not call external systems or have side effects.
        """
        return [e.name for e in entries]

    @classmethod
    def group_problems(cls, group: Mapping[str, Any]) -> list[str]:
        """The problems of the producer's own keys in rotation group
        ``group`` (F-207 A8), one line each, naming the key path.

        Default: none. `km validate`'s schema gate calls it for each group
        of each listed manifest, before it builds any producer, so it is a
        class method: it reads no producer configuration and calls no
        external system.
        """
        return []

    def check(self, entries: list[ManifestEntry], ctx: ProduceContext) -> list[str]:
        """The differences between what the vendor holds for ``entries``
        and what the rotation group declares (F-207 A8), one line each.

        Default: none, and no call. `km validate`'s publication gate calls
        it for each group of each listed manifest; ``--schema-only`` skips
        it. A call that fails raises, and `km validate` reports it as a
        reach error.
        """
        return []

    @abstractmethod
    def produce(self, entries: list[ManifestEntry], ctx: ProduceContext) -> ProduceResult | list[Secret]:
        """Mint fresh values for ``entries``."""
