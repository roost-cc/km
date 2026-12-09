"""`km validate <target> [<env>...]` — is the target in a valid state?

Only the manifests the target lists are checked, except that every
manifest's ``login:`` and ``notes:`` are (a login-only manifest belongs
to no target). Three gates, run in order:

1. **Schema**: every listed manifest parses; every ``$ref`` in it
   resolves, none is a mapping key and none is at a secret of a rotation
   group (F-177 D3, D10); required keys present; producer names resolve
   via the loader, and each producer's ``group_problems`` finds no problem
   in its rotation group's own keys (F-207 A8), except in a group that
   holds a ``$ref`` km cannot read; every destination's publisher loads; in each
   destination's mapping file every slug names a manifest, and the
   publisher's ``validate()`` passes for the section of each manifest the
   target lists (F-181 D3, D6); a ``$ref`` of a manifest into a file of
   another project that km cannot read is a ``warn:`` line, and the rest
   of the manifest is checked without that node (F-180 D2, D7); no
   destination of the target has a
   ``$ref`` where its publisher writes, for example under the infisical
   destination's ``credentials:`` node (F-177 D3,
   :meth:`Publisher.destination_problems`). The ``$ref``s of the
   target's producer entries are checked as a manifest's are: one into a
   file of another project that km cannot read is a ``warn:`` line, and an
   unset variable is an error (F-178 D10).
   When a ``$ref`` of the target in ``config.yaml`` or in the target's
   entries of a mapping file does not resolve, every such ``$ref`` and
   the reason the target failed are reported, and nothing else is
   checked.
2. **Freshness**: every rotation group's ``last_rotated`` is
   non-null and within ``max_age_days``.
3. **Publication**: read back through every destination of the target
   (the same publishers ``km publish`` writes through), for the given
   envs (default: every env the target accepts). Reported in three
   buckets:
   ``missing`` (the destination doesn't have the secret at all),
   ``differs`` (it has it but the value diverges from the manifest —
   typically what you see right after ``km rotate`` and before
   ``km publish``), and ``store_only`` (the destination holds a secret
   no manifest declares — the mirror of ``missing``).
   The publication gate also calls each rotation group's producer's
   ``check`` (F-207 A8, D5), which compares what the vendor holds with
   what the group declares. Its lines go in ``producer_problems``; a
   producer that fails to load or a ``check`` that raises is a reach
   error, and a ``$ref`` km cannot read in its producer entry or in the
   group is a ``warn:`` line that skips the check. A group whose check did not run
   for one of these reasons goes in ``producers_unchecked``, so the
   ``producers`` section does not say ``ok``. km builds no producer whose
   class does not override ``check``.

The system is **valid** iff all three pass; a ``store_only`` row fails
it like a ``missing`` one, since nothing is created in a store by hand
(F-54 D6). ``template_file`` has no store-only (the rendered file is the
store). Schema errors short-circuit the file (freshness/publication
checks skip files that didn't parse); freshness and publication run
independently.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from km import refs
from km.commands._manifests import (
    READ_ERRORS,
    located,
    manifest_refs,
    manifest_secrets,
    project_manifests,
    read_error,
    secrets_errors,
)
from km.config import RETIRED_DIRECTORIES, LoadedConfig, resolve_config_path
from km.config import load as load_config
from km.errors import describe_error
from km.loader import load_producer, producer_class
from km.manifest_io import effective_login, load_manifest, login_errors, publishers_error
from km.producers.contract import ProduceContext, Producer, group_entries
from km.project import Project, load_project
from km.publishers._discovery import (
    LoadedDestination,
    build_destinations,
    close_all,
)
from km.selection import rotation_groups


def _warn(msg: str) -> None:
    sys.stderr.write(f"warn: {msg}\n")


# ---------- result rows ----------


@dataclass
class StaleRow:
    manifest_path: str  # project-relative
    group_name: str
    last_rotated: Any  # raw value from yaml (may be None / scalar / list)
    max_age_days: int
    age_days: int | None  # None when never rotated


@dataclass
class MissingRow:
    """Publisher has no entry at the address the mapping file declares."""

    slug: str  # the manifest's slug
    local_name: str | None
    env: str
    publisher: str
    store_address: str


@dataclass
class DiffersRow:
    """Publisher has an entry but the value diverges from the manifest."""

    slug: str  # the manifest's slug
    local_name: str | None
    env: str
    publisher: str
    store_address: str
    manifest_value: str | None
    store_value: str | None


@dataclass
class StoreOnlyRow:
    """Destination holds a secret no manifest declares."""

    env: str
    publisher: str
    store_address: str


@dataclass
class ProducerProblemRow:
    """A difference that a producer's ``check`` found between what the
    vendor holds and what a rotation group declares (F-207 A8, D5)."""

    slug: str  # the manifest's slug
    group_name: str
    problem: str


@dataclass
class UncheckedRow:
    """A rotation group whose producer's ``check`` did not run: the
    producer failed to load or its ``check`` raised (a reach error), or
    km skipped the check with a ``warn:`` line."""

    slug: str  # the manifest's slug
    group_name: str


@dataclass
class ValidateResult:
    project_name: str
    project_dir: Path
    manifests_dir: str  # project-relative
    files_checked: int
    target: str = ""
    envs: list[str] = field(default_factory=list)
    schema_errors: dict[str, list[str]] = field(default_factory=dict)  # rel_path -> [error]
    stale: list[StaleRow] = field(default_factory=list)
    missing: list[MissingRow] = field(default_factory=list)
    differs: list[DiffersRow] = field(default_factory=list)
    store_only: list[StoreOnlyRow] = field(default_factory=list)
    # publisher and producer reach failures
    publication_errors: list[str] = field(default_factory=list)
    producer_problems: list[ProducerProblemRow] = field(default_factory=list)
    # groups whose check did not run; a reach error or a `warn:` line says why
    producers_unchecked: list[UncheckedRow] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return (
            not self.schema_errors
            and not self.stale
            and not self.missing
            and not self.differs
            and not self.store_only
            and not self.publication_errors
            and not self.producer_problems
        )


# ---------- schema gate ----------


def _rotated_ref_errors(file: refs.File, loc: str) -> list[str]:
    """F-177 D3: one error for each secret of a rotation group that has a
    ``$ref`` at it or on its path, because `km rotate` writes the secret
    and a write never follows a ``$ref``. It reads only
    ``rotation.groups``, each reference in it on its own
    (:meth:`km.refs.File.read_each`), of the file without its ``$ref``
    keys (:meth:`km.refs.File.unkeyed`). So a broken ``$ref`` elsewhere
    in the file or in another group does not hide it."""
    written = file.unkeyed()
    try:
        groups, _ = file.read_each("/rotation/groups", written)  # File.problems reports the errors
    except refs.RefError:
        return []  # no groups, or File.problems reports the reference
    if not isinstance(groups, dict) or not isinstance(written.get("secrets"), Mapping):
        return []
    out: list[str] = []
    for gname, g in groups.items():
        gsecrets = g.get("secrets") if isinstance(g, dict) else None
        for s in gsecrets if isinstance(gsecrets, list) else []:
            sname = s.get("name") if isinstance(s, dict) else s
            if not isinstance(sname, str) or not sname:
                continue
            try:
                file.check_write(refs.join_pointer(("secrets", sname)), written)
            except refs.RefError as err:
                out.append(f"{loc}: group {gname!r} rotates {sname!r}: {describe_error(err)}")
    return out


def _warn_unavailable(problems: list[refs.Problem], loc: str) -> tuple[list[str], list[str]]:
    """``(skip, errors)`` of a manifest's ``$ref`` problems (F-180 D2, D7):
    a ``$ref`` into a file of another project that km cannot read is a
    ``warn:`` line, and its pointer goes in ``skip``, so the rest of the
    manifest is checked as if that node were absent. Every other problem
    is an error."""
    skip: list[str] = []
    errors: list[str] = []
    for p in problems:
        if p.unavailable:
            _warn(f"{loc}: {p.message}")
            skip.append(p.pointer)
        else:
            errors.append(p.message)
    return skip, errors


def _unread_groups(skip: Iterable[str]) -> set[str]:
    """The rotation groups that hold a pointer of ``skip``: a node that km
    left out because its ``$ref`` is into a project km cannot read
    (:func:`_warn_unavailable`). A producer's ``group_problems`` and
    ``check`` would read such a group as one without that node, so km
    calls neither for it."""
    out: set[str] = set()
    for pointer in skip:
        parts = refs.split_pointer(pointer)
        if len(parts) > 3 and parts[:2] == ("rotation", "groups"):
            out.add(parts[2])
    return out


def _producer_entry_errors(cfg: LoadedConfig, target: str) -> list[str]:
    """The errors of the producer entries of ``target`` in ``config.yaml``
    (F-178 D10). km reads an entry when its producer loads, so it is not
    part of the target's own read: a ``$ref`` of one into a file of
    another project that km cannot read is a ``warn:`` line, as in a
    manifest (:func:`_warn_unavailable`), and every other ``$ref``
    problem and an unset variable are errors."""
    entries = [e for e in cfg.producer_entries if e.target == target and not e.followed]
    if not entries:
        return []
    name = cfg.path.name
    others = [refs.join_pointer(("targets", t)) for t in [*cfg.targets, *cfg.unresolved]]
    problems = cfg.loader.file(cfg.path).problems(
        skip=[p for p in others if p != refs.join_pointer(("targets", target))],
        only=["targets"],
    )
    errors: list[str] = []
    for entry in entries:
        found = [
            p
            for p in problems
            if p.pointer == entry.pointer or p.pointer.startswith(entry.pointer + "/")
        ]
        _, messages = _warn_unavailable(found, f"{name}: {entry.label}")
        errors.extend(f"{name}: {entry.label}: {m}" for m in messages)
        unset = entry.unset()
        if unset:
            errors.append(f"{name}: {unset}")
    return errors


def _validate_file(
    path: Path,
    project: Project,
    cfg: LoadedConfig,
) -> tuple[list[str], dict | None]:
    """Schema-check the manifest at ``path``. Returns (errors, parsed_or_None).

    ``parsed`` is None when the file failed to parse as a yaml mapping;
    callers skip freshness/publication for those files. The sections
    that say where its secrets go are in the mapping files, which
    :func:`_validate_mapping` checks.
    """
    errors: list[str] = []
    loc = path.relative_to(project.dir).as_posix()
    try:
        file = cfg.loader.file(path)
        skip, ref_problems = _warn_unavailable(file.problems(), loc)
        rotated = _rotated_ref_errors(file, loc)
        if ref_problems:
            return [*(f"{loc}: {e}" for e in ref_problems), *rotated], None
        data = load_manifest(cfg.loader, path, skip)
    except READ_ERRORS as e:
        return [read_error(loc, e)], None
    if data is None:
        return [f"{path.name}: top-level must be a mapping"], None

    errors.extend(f"{loc}: {e}" for e in login_errors(file, skip))
    errors.extend(rotated)

    errors.extend(f"{loc}: {e}" for e in secrets_errors(data))
    secrets = data.get("secrets") if isinstance(data.get("secrets"), dict) else {}

    rotation = data.get("rotation")
    if rotation is None:
        if data.get("secrets"):
            errors.append(
                f"{loc}: login-only manifests must omit `secrets:` (no `rotation:` block declared)"
            )
        return errors, data
    if not isinstance(rotation, dict):
        errors.append(f"{loc}: `rotation:` must be a mapping")
        return errors, data

    if not data.get("secrets"):
        errors.append(
            f"{loc}: `rotation:` declared but no `secrets:` — interactive rotation "
            "has nothing to rotate"
        )

    runbook = rotation.get("runbook")
    if not isinstance(runbook, str) or not runbook:
        errors.append(f"{loc}: `rotation.runbook` is required (non-empty string)")
    # Existence of the referenced runbook file is intentionally not
    # checked here — runbook directory resolution is the next refactor
    # round. Rotation surfaces a clear message at use-time if the file
    # is missing.

    groups_raw = rotation.get("groups")
    if groups_raw is None or (isinstance(groups_raw, dict) and not groups_raw):
        errors.append(f"{loc}: `rotation.groups` must be a non-empty mapping")
        groups = {}
    elif not isinstance(groups_raw, dict):
        errors.append(f"{loc}: `rotation.groups` must be a non-empty mapping")
        groups = {}
    else:
        groups = groups_raw

    grouped_names: set[str] = set()
    unread = _unread_groups(skip)
    for gname, g in groups.items():
        if not isinstance(g, dict) or not g:
            errors.append(f"{loc}: group '{gname}' is not a non-empty mapping")
            continue
        producer = g.get("producer")
        if producer is None:
            errors.append(f"{loc}: group {gname!r}: `producer:` is required")
        elif not isinstance(producer, str):
            errors.append(f"{loc}: group {gname!r}: `producer:` must be a string")
        else:
            try:
                cls = producer_class(producer, project, cfg)
            except Exception as err:  # noqa: BLE001
                errors.append(
                    f"{loc}: group {gname!r}: producer {producer!r}: {describe_error(err)}"
                )
            else:
                # The producer's own keys of the group (F-207 A8, D5).
                if gname not in unread:
                    errors.extend(f"{loc}: group {gname!r}: {e}" for e in cls.group_problems(g))
        max_age = g.get("max_age_days")
        if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0:
            errors.append(f"{loc}: group '{gname}': max_age_days must be a non-negative int")
        elif max_age == 0 and isinstance(producer, str) and producer != "static":
            errors.append(
                f"{loc}: group {gname!r}: max_age_days=0 is only valid with "
                "'producer: static' (the never-rotated convention)."
            )
        last_rotated = g.get("last_rotated")
        if last_rotated is not None:
            from km.commands._rotate import last_rotated_date

            if isinstance(last_rotated, (str, dt.date)):
                if last_rotated_date(last_rotated) is None:
                    errors.append(f"{loc}: group '{gname}': last_rotated invalid")
            else:
                errors.append(
                    f"{loc}: group '{gname}': last_rotated invalid: "
                    f"unexpected type {type(last_rotated).__name__}"
                )

        gsecrets = g.get("secrets") or []
        if not isinstance(gsecrets, list):
            errors.append(f"{loc}: group '{gname}': secrets must be a list")
            continue
        if not gsecrets:
            # A `secrets:` that km left out (a `$ref` km cannot read) is not empty.
            if refs.join_pointer(("rotation", "groups", str(gname), "secrets")) not in skip:
                errors.append(f"{loc}: group '{gname}': secrets list must not be empty")
            continue
        for s in gsecrets:
            sname = s.get("name") if isinstance(s, dict) else s
            if not isinstance(sname, str) or not sname:
                errors.append(f"{loc}: group '{gname}': bad secret entry {s!r}")
                continue
            if sname in grouped_names:
                errors.append(f"{loc}: secret '{sname}' appears in multiple groups")
            grouped_names.add(sname)
            if secrets and sname not in secrets:
                errors.append(f"{loc}: group '{gname}' references '{sname}', not in `secrets:`")

    return errors, data


def _validate_mapping(
    ld: LoadedDestination, manifests: Mapping[str, Path], parsed: Mapping[str, dict]
) -> tuple[list[str], set[str]]:
    """Schema-check the entries of a destination's mapping file (F-181 D3,
    D6). Returns ``(errors, slugs)``: an entry whose slug names no
    manifest of the project (``manifests``) is an error, so is an entry
    for a manifest of the target with no ``secrets:``, and the publisher's
    :meth:`Publisher.validate` checks the section of each manifest of the
    target that parsed (``parsed``, slug → data), with that manifest's
    ``secrets:``. ``slugs`` names the manifests whose
    section has an error. Each message starts ``<mapping file>: <slug>:``
    (:func:`located`)."""
    mapping = ld.destination.mapping
    errors = [
        f"{mapping.file}: {s}: names no manifest" for s in mapping.slugs if s not in manifests
    ]
    bad: set[str] = set()
    if ld.publisher is None:
        return errors, bad
    pairs = ((slug, manifest_secrets(data)) for slug, data in parsed.items())
    for ref in manifest_refs(ld.destination, pairs):
        # A section says where secrets go, so a manifest with none has no
        # section; a publisher reads empty `secrets` as not known.
        none = [] if ref.secrets else ["the manifest has no `secrets:`, so it has no section"]
        found = located(
            mapping.file,
            ref.slug,
            [
                *none,
                *ld.publisher.validate(slug=ref.slug, section=ref.section, secrets=ref.secrets),
            ],
        )
        if found:
            errors.extend(found)
            bad.add(ref.slug)
    return errors, bad


# ---------- freshness gate ----------


def _check_freshness(parsed: dict, manifest_path: Path, project_dir: Path) -> list[StaleRow]:
    """Return one StaleRow per rotation group whose last_rotated is null
    or older than max_age_days. Schema-broken groups are skipped."""
    from km.commands._rotate import last_rotated_date

    rotation = parsed.get("rotation")
    if not isinstance(rotation, dict):
        return []
    groups = rotation.get("groups") or {}
    if not isinstance(groups, dict):
        return []
    today = dt.date.today()
    rel = manifest_path.relative_to(project_dir).as_posix()
    out: list[StaleRow] = []
    for gname, g in groups.items():
        if not isinstance(g, dict):
            continue
        max_age = g.get("max_age_days") or 0
        if not isinstance(max_age, int) or isinstance(max_age, bool):
            continue
        if max_age == 0:
            continue  # never-auto-rotated group
        last = g.get("last_rotated")
        last_date = last_rotated_date(last)
        if last_date is None:
            out.append(
                StaleRow(
                    manifest_path=rel,
                    group_name=gname,
                    last_rotated=last,
                    max_age_days=max_age,
                    age_days=None,
                )
            )
            continue
        age = (today - last_date).days
        if age >= max_age:
            out.append(
                StaleRow(
                    manifest_path=rel,
                    group_name=gname,
                    last_rotated=last,
                    max_age_days=max_age,
                    age_days=age,
                )
            )
    return out


# ---------- publication gate ----------


def _check_publication(
    parsed_per_file: dict[str, tuple[Path, dict]],
    loaded: list[LoadedDestination],
    envs: list[str],
) -> tuple[list[MissingRow], list[DiffersRow], list[StoreOnlyRow], list[str]]:
    """Run Publisher.collect() per (destination, env) and split the
    four-state rows into the user-facing buckets: ``missing``,
    ``differs`` and ``store_only``.

    Returns (missing, differs, store_only, reach_errors). Reach errors
    fire when a destination's publisher fails to load or raises during
    collect — they invalidate the system on their own (we couldn't
    confirm publication state).
    """
    missing: list[MissingRow] = []
    differs: list[DiffersRow] = []
    store_only: list[StoreOnlyRow] = []
    reach_errors: list[str] = []

    pairs = [(slug, manifest_secrets(parsed)) for slug, (_fp, parsed) in parsed_per_file.items()]

    for ld in loaded:
        dest, publisher = ld.destination, ld.publisher
        if publisher is None:
            reach_errors.append(
                f"destination {dest.label}: publisher {dest.publisher!r} failed to load — "
                f"{ld.error}"
            )
            continue
        refs = manifest_refs(dest, pairs)
        # Read every accepted env back, claimed by a manifest or not: a
        # store can hold strays in an env no manifest publishes to.
        dest_envs = [e for e in envs if e in dest.envs]
        if not publisher.env_partitioned:
            dest_envs = dest_envs[:1]
        for env in dest_envs:
            try:
                result = publisher.collect(env=env, manifests=refs)
            except Exception as err:  # noqa: BLE001
                reach_errors.append(
                    f"destination {dest.label} env={env!r}: collect failed — {describe_error(err)}"
                )
                continue
            for row in result.entries:
                if row.state == "same":
                    continue
                if row.state == "store_only":
                    store_only.append(
                        StoreOnlyRow(
                            env=env, publisher=dest.publisher, store_address=row.store_address
                        )
                    )
                    continue
                slug = row.slug or ""
                if row.state == "differs":
                    differs.append(
                        DiffersRow(
                            slug=slug,
                            local_name=row.local_name,
                            env=env,
                            publisher=dest.publisher,
                            store_address=row.store_address,
                            manifest_value=row.manifest_value,
                            store_value=row.value,
                        )
                    )
                else:
                    missing.append(
                        MissingRow(
                            slug=slug,
                            local_name=row.local_name,
                            env=env,
                            publisher=dest.publisher,
                            store_address=row.store_address,
                        )
                    )

    return missing, differs, store_only, reach_errors


def _check_producers(
    parsed_per_file: dict[str, tuple[Path, dict]],
    project: Project,
    cfg: LoadedConfig,
) -> tuple[list[ProducerProblemRow], list[str]]:
    """Call each rotation group's producer's ``check`` (F-207 A8, D5),
    with the entries and context `km rotate` gives ``produce``
    (``revoke_old`` false).

    A producer whose class does not override ``check`` is not built, so
    its configuration cannot fail the publication gate (the schema gate
    checks the target's producer entries). If the manifest's ``login:``
    has a ``$ref`` km cannot read, the context's ``login`` is None and the
    check still runs: the schema gate has warned about the ``$ref``.

    Returns ``(problems, reach_errors, unchecked)``. A producer that fails
    to load or a ``check`` that raises is a reach error, as a publisher's
    ``collect()`` is. A :class:`km.refs.RefUnavailable` from loading the
    producer is a ``warn:`` line naming the group, and its check is
    skipped (F-180 D2, F-178 D10). So is a group that holds a ``$ref``
    km cannot read (:func:`_unread_groups`). ``unchecked`` names each group whose
    check did not run for one of these reasons.
    """
    problems: list[ProducerProblemRow] = []
    reach_errors: list[str] = []
    unchecked: list[UncheckedRow] = []
    for slug, (fp, parsed) in parsed_per_file.items():
        rel = fp.relative_to(project.dir).as_posix()
        current_secrets = manifest_secrets(parsed)
        unread = _unread_groups(p.pointer for p in cfg.loader.file(fp).problems() if p.unavailable)
        for gname, gdata in rotation_groups(parsed).items():
            where = f"{rel}: group {gname!r}: producer {gdata['producer']!r}"
            try:
                if producer_class(gdata["producer"], project, cfg).check is Producer.check:
                    continue
                if gname in unread:
                    _warn(f"{where}: check skipped: the group has a `$ref` km cannot read")
                    unchecked.append(UncheckedRow(slug, gname))
                    continue
                producer = load_producer(gdata["producer"], project, cfg)
                found = producer.check(
                    group_entries(gdata, group_name=gname, manifest_path=fp),
                    ProduceContext(
                        manifest=parsed,
                        current_secrets=current_secrets,
                        group=gdata,
                        revoke_old=False,
                        login=_readable_login(cfg, fp),
                    ),
                )
            except refs.RefUnavailable as err:
                _warn(f"{where}: check skipped: {describe_error(err)}")
                unchecked.append(UncheckedRow(slug, gname))
                continue
            except Exception as err:  # noqa: BLE001
                reach_errors.append(f"{where}: check failed — {describe_error(err)}")
                unchecked.append(UncheckedRow(slug, gname))
                continue
            problems.extend(ProducerProblemRow(slug, gname, p) for p in found)
    return problems, reach_errors, unchecked


def _readable_login(cfg: LoadedConfig, fp: Path) -> Mapping[str, Any] | None:
    """The effective login of the manifest at ``fp``, or None when km
    cannot read it. The schema gate passed the manifest, so a login km
    cannot read has a ``$ref`` into a project km cannot read, and the
    schema gate printed its ``warn:`` line."""
    try:
        return effective_login(cfg.loader.file(fp))
    except ValueError:
        return None


# ---------- rendering ----------


def _render_human(result: ValidateResult, *, verbose: bool) -> str:
    lines: list[str] = []
    lines.append(
        f"project: {result.project_name} (manifests dir: {result.manifests_dir}/)  "
        f"target: {result.target}  envs: {' '.join(result.envs) or '(none)'}"
    )
    lines.append("")

    # schema
    if result.schema_errors:
        n_errs = sum(len(v) for v in result.schema_errors.values())
        lines.append(f"schema       {n_errs} error(s) across {len(result.schema_errors)} file(s)")
        for _fp, errs in sorted(result.schema_errors.items()):
            for e in errs:
                lines.append(f"  {e}")
    else:
        lines.append(f"schema       ok — {result.files_checked} manifest(s) checked")
    lines.append("")

    # freshness
    if result.stale:
        lines.append(f"freshness    {len(result.stale)} stale")
        for s in result.stale:
            if s.age_days is None:
                lines.append(
                    f"  {s.manifest_path} :: group {s.group_name!r}: never rotated "
                    f"(max_age_days={s.max_age_days})"
                )
            else:
                lines.append(
                    f"  {s.manifest_path} :: group {s.group_name!r}: last_rotated {s.last_rotated} "
                    f"({s.age_days} days old, max_age_days={s.max_age_days})"
                )
    else:
        lines.append("freshness    ok")
    lines.append("")

    # publication — one line per issue, sorted by (manifest, secret, env).
    def _sort_key(row: Any) -> tuple[str, str, str]:
        return (row.slug, row.local_name or "", row.env)

    if result.publication_errors or result.missing or result.differs or result.store_only:
        if result.publication_errors:
            lines.append("publication  reach errors:")
            for err in result.publication_errors:
                lines.append(f"  {err}")
        if result.missing:
            lines.append(f"publication  {len(result.missing)} missing")
            for m in sorted(result.missing, key=_sort_key):
                lines.append(
                    f"  {m.slug}  secrets[{m.local_name!r}]  env={m.env}  "
                    f"publisher={m.publisher}  {m.store_address}"
                )
        if result.differs:
            lines.append(f"publication  {len(result.differs)} differs")
            for d in sorted(result.differs, key=_sort_key):
                base = (
                    f"  {d.slug}  secrets[{d.local_name!r}]  env={d.env}  "
                    f"publisher={d.publisher}  {d.store_address}"
                )
                if verbose:
                    base += f"  manifest={d.manifest_value!r} store={d.store_value!r}"
                lines.append(base)
        if result.store_only:
            lines.append(
                f"publication  {len(result.store_only)} store_only (declared by no manifest)"
            )
            for s in sorted(result.store_only, key=lambda r: (r.publisher, r.env, r.store_address)):
                lines.append(f"  env={s.env}  publisher={s.publisher}  {s.store_address}")
    else:
        lines.append("publication  ok")
    lines.append("")

    # producer checks (F-207 A8, D5)
    if result.producer_problems or result.producers_unchecked:
        if result.producer_problems:
            lines.append(f"producers    {len(result.producer_problems)} problem(s)")
            for p in result.producer_problems:
                lines.append(f"  {p.slug} :: group {p.group_name!r}: {p.problem}")
        if result.producers_unchecked:
            lines.append(f"producers    {len(result.producers_unchecked)} not checked")
            for u in result.producers_unchecked:
                lines.append(f"  {u.slug} :: group {u.group_name!r}")
    else:
        lines.append("producers    ok")
    lines.append("")

    if result.valid:
        lines.append(f"valid: {result.files_checked} manifest(s) checked")
    else:
        n_issues = (
            sum(len(v) for v in result.schema_errors.values())
            + len(result.stale)
            + len(result.missing)
            + len(result.differs)
            + len(result.store_only)
            + len(result.publication_errors)
            + len(result.producer_problems)
        )
        lines.append(f"invalid: {n_issues} issue(s)")

    return "\n".join(lines) + "\n"


def _render_json(result: ValidateResult) -> str:
    payload = {
        "project": result.project_name,
        "target": result.target,
        "envs": list(result.envs),
        "valid": result.valid,
        "files_checked": result.files_checked,
        "schema": {
            "ok": not result.schema_errors,
            "errors": [
                {"manifest": fp, "errors": errs}
                for fp, errs in sorted(result.schema_errors.items())
            ],
        },
        "freshness": {
            "ok": not result.stale,
            "stale": [
                {
                    "manifest": s.manifest_path,
                    "group": s.group_name,
                    "max_age_days": s.max_age_days,
                    "age_days": s.age_days,
                    "last_rotated": (
                        s.last_rotated.isoformat()
                        if isinstance(s.last_rotated, dt.date)
                        else s.last_rotated
                    ),
                }
                for s in result.stale
            ],
        },
        "publication": {
            "ok": (
                not result.missing
                and not result.differs
                and not result.store_only
                and not result.publication_errors
            ),
            "missing": [
                {
                    "manifest": m.slug,
                    "local_name": m.local_name,
                    "env": m.env,
                    "publisher": m.publisher,
                    "store_address": m.store_address,
                }
                for m in result.missing
            ],
            "differs": [
                {
                    "manifest": d.slug,
                    "local_name": d.local_name,
                    "env": d.env,
                    "publisher": d.publisher,
                    "store_address": d.store_address,
                    "manifest_value": d.manifest_value,
                    "store_value": d.store_value,
                }
                for d in result.differs
            ],
            "store_only": [
                {"env": s.env, "publisher": s.publisher, "store_address": s.store_address}
                for s in result.store_only
            ],
            "reach_errors": list(result.publication_errors),
        },
        "producer_problems": [
            {"manifest": p.slug, "group": p.group_name, "problem": p.problem}
            for p in result.producer_problems
        ],
        "producers_unchecked": [
            {"manifest": u.slug, "group": u.group_name} for u in result.producers_unchecked
        ],
    }
    return json.dumps(payload, indent=2, default=str)


# ---------- orchestration ----------

# Retired directories (``km.config.RETIRED_DIRECTORIES``) that a project
# may still hold, each with what to do with its contents before deleting
# it: ``accounts/`` (F-56 D2) and ``targets/`` (F-177 D13).
_RETIRED_DIRS = {
    "accounts": "move each login into its manifest's `login:` block ({manifests}/<slug>.yaml)",
    "targets": (
        "move each value under its infisical destination's `credentials:` node "
        "in a manifest under {manifests}/ (F-177 D15)"
    ),
}


def run(args: argparse.Namespace) -> int:
    cfg = load_config(resolve_config_path(args.config))
    project = load_project(cfg.project_dir)
    target_name: str = args.target
    result = ValidateResult(
        project_name=project.name,
        project_dir=project.dir,
        manifests_dir=cfg.directories.manifests,
        files_checked=0,
        target=target_name,
    )
    if target_name in cfg.unresolved:
        # Report every `$ref` of the config that does not resolve, except
        # in other targets: their files may be ones this user cannot read.
        # The target's producer entries are checked as for a target that
        # loads (F-178 D10): the target does not read them.
        others = [*cfg.targets, *cfg.unresolved]
        producers = [e.pointer for e in cfg.producer_entries if e.target == target_name]
        # A `$ref` the target cannot read is an error here, not a warning
        # (F-180 D2 addition).
        config_errors = [
            p.message
            for p in cfg.loader.file(cfg.path).problems(
                skip=[
                    *(refs.join_pointer(("targets", str(t))) for t in others if t != target_name),
                    *producers,
                ]
            )
        ]
        lines = [
            *(f"{cfg.path.name}: {e}" for e in config_errors),
            *_producer_entry_errors(cfg, target_name),
        ]
        if lines:
            result.schema_errors[cfg.path.name] = lines
        # And every `$ref` problem of the target's mapping files.
        for file, found in cfg.mapping_problems.get(target_name, {}).items():
            result.schema_errors[file] = [f"{file}: {e}" for e in found]
        if result.schema_errors:
            # The reason the target failed, unless a line above says it.
            reason = cfg.unresolved[target_name]
            if reason not in config_errors:
                result.schema_errors[cfg.path.name] = [
                    f"{cfg.path.name}: target {target_name!r}: {reason}",
                    *result.schema_errors.get(cfg.path.name, []),
                ]
            return _report(result, args)
    target_cfg = cfg.target(target_name)
    result.envs = cfg.select_envs(target_name, list(getattr(args, "envs", None) or []))
    envs = result.envs

    all_files = project_manifests(project, cfg)
    files = {s: fp for s, fp in all_files.items() if s in target_cfg.manifests}
    unlisted = set(all_files) - set(target_cfg.manifests)
    result.files_checked = len(files)

    # Constructing a destination opens nothing (clients are lazy), so the
    # schema gate can use the target's instances for section checks.
    loaded = build_destinations(cfg, project, target_name)
    try:
        destination_errors: list[str] = []
        for ld in loaded:
            problems = [ld.error] if ld.publisher is None else ld.publisher.destination_problems()
            destination_errors.extend(
                f"{cfg.path.name}: target {target_name!r} destination {ld.destination.label}: {e}"
                for e in problems
            )
        config_errors = [*destination_errors, *_producer_entry_errors(cfg, target_name)]
        if config_errors:
            result.schema_errors[cfg.path.name] = config_errors

        # Directories of a retired layout: report a leftover one before the
        # per-manifest checks.
        for name, move in _RETIRED_DIRS.items():
            if (project.dir / name).is_dir():
                result.schema_errors[f"{name}/"] = [
                    f"{name}/: the {name} directory is retired ({RETIRED_DIRECTORIES[name]}); "
                    f"{move.format(manifests=cfg.directories.manifests)} and delete {name}/"
                ]

        by_slug: dict[str, dict] = {}  # each listed manifest that parsed
        bad: set[str] = set()  # slugs with a schema error, in the manifest or its sections
        for slug, fp in files.items():
            rel = fp.relative_to(project.dir).as_posix()
            errors, data = _validate_file(fp, project, cfg=cfg)
            if errors:
                result.schema_errors[rel] = errors
                bad.add(slug)
            if data is not None:
                by_slug[slug] = data
        # The sections, by mapping file: a file that two destinations name
        # reports each message once.
        for ld in loaded:
            errors, bad_sections = _validate_mapping(ld, all_files, by_slug)
            bad |= bad_sections
            reported = result.schema_errors.get(ld.destination.mapping.file, [])
            new = [e for e in dict.fromkeys(errors) if e not in reported]
            if new:
                result.schema_errors[ld.destination.mapping.file] = [*reported, *new]
        parsed_per_file = {s: (files[s], d) for s, d in by_slug.items() if s not in bad}
        # A manifest no target lists (a login-only one) is still read by
        # `km login`, `km mfa`, `km key` and a `$ref` to its `login:`: its `login:`
        # and `notes:` are checked whichever target is validated, and so
        # is a `publishers:` key (F-181 D6). Only they are read: a `$ref`
        # elsewhere in it is for another target.
        for slug, fp in all_files.items():
            if slug not in unlisted:
                continue
            rel = fp.relative_to(project.dir).as_posix()
            try:
                file = cfg.loader.file(fp)
                data = file.written()
                if isinstance(data, dict):
                    # A `$ref` in `login:` km cannot read is a warning, and
                    # login_errors reports the other problems of `login:`.
                    skip, _ = _warn_unavailable(file.problems(only=["login"]), rel)
                    _, problems = _warn_unavailable(file.problems(only=["notes"]), rel)
                    moved = publishers_error(file)
            except READ_ERRORS as e:
                result.schema_errors[rel] = [read_error(rel, e)]
                continue
            if not isinstance(data, dict):
                result.schema_errors[rel] = [f"{rel}: top-level must be a mapping"]
                continue
            errors = [f"{rel}: {e}" for e in [*problems, *login_errors(file, skip)]]
            if moved:  # as `load_manifest` reports it for a listed manifest
                errors.append(f"{rel}: {describe_error(ValueError(moved))}")
            if errors:
                result.schema_errors[rel] = errors

        schema_only = bool(getattr(args, "schema_only", False))
        if not schema_only:
            for fp, parsed in parsed_per_file.values():
                result.stale.extend(_check_freshness(parsed, fp, project.dir))

            missing, differs, store_only, reach = _check_publication(parsed_per_file, loaded, envs)
            result.missing.extend(missing)
            result.differs.extend(differs)
            result.store_only.extend(store_only)
            result.publication_errors.extend(reach)

            problems, reach, unchecked = _check_producers(parsed_per_file, project, cfg)
            result.producer_problems.extend(problems)
            result.publication_errors.extend(reach)
            result.producers_unchecked.extend(unchecked)
    finally:
        close_all(loaded)
    return _report(result, args)


def _report(result: ValidateResult, args: argparse.Namespace) -> int:
    """Write ``result`` to stdout and give the exit status."""
    as_json = bool(getattr(args, "json", False))
    verbose = bool(getattr(args, "verbose", False))

    if as_json:
        sys.stdout.write(_render_json(result) + "\n")
    else:
        sys.stdout.write(_render_human(result, verbose=verbose))

    if result.publication_errors:
        return 2
    return 0 if result.valid else 1
