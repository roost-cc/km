"""`km rotate` implementation.

Every rotation-bearing manifest has the same shape: a top-level
``secrets:`` block and a ``rotation:`` block whose groups each declare a ``producer:``. The
rotate command dispatches by the group's ``producer:``.

- ``km rotate`` (no slug): walks every manifest
  (``<directories.manifests>/**/*.yaml``), invokes each due group's
  producer, writes minted values back into
  the manifest's ``secrets:`` block. ``interactive`` and ``static``
  groups are silently skipped in batch mode (the former is
  operator-driven, the latter is a no-op anyway). Rotation changes the
  manifest only and calls no publisher (F-54 Decision Q2) — run
  ``km publish <target>`` afterwards to write the fresh values.
- ``km rotate <slug>``: same dispatch against the manifest
  ``<directories.manifests>/<slug>.yaml`` (an unknown slug is a usage
  error listing the slugs). An ``interactive`` group runs the login
  menu + paste-back flow. ``--from-file <name>=<path>`` gives such a
  group's secret its value from a file instead of the prompt (S-961).
  Login-only manifests with no ``rotation:`` block exit 2 with a clear
  message — they're login material, not rotation participants.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import os
import stat
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from km import logins
from km.commands import _key
from km.commands._manifests import load_or_report, project_manifests, resolve_slug
from km.config import LoadedConfig
from km.config import load as load_config
from km.errors import describe_error
from km.errors import report_error as _error
from km.loader import load_producer
from km.location import confirm_write, find_project
from km.manifest_io import check_write_secrets, effective_login, write_secrets
from km.producers.contract import (
    ProduceContext,
    ProducerContractError,
    ProduceResult,
    Secret,
    group_entries,
    group_secrets_problem,
)
from km.project import Project, load_project
from km.selection import group_owners, rotation_groups

# Producers that should be skipped when rotating in batch mode (no
# explicit path). Operator-driven producers and no-ops have nothing to
# do during a bulk sweep.
_BATCH_SKIP_PRODUCERS = frozenset({"interactive", "static"})


def last_rotated_date(last: Any) -> dt.date | None:
    """Return the rotation date for a ``last_rotated`` value, or None.

    Accepts a date, an ISO date string, or None.
    """
    if last is None:
        return None
    if isinstance(last, dt.date):
        return last
    try:
        return dt.date.fromisoformat(str(last))
    except ValueError:
        return None


def _due_groups(parsed: dict, *, force: str | None = None) -> Iterator[tuple[str, dict]]:
    today = dt.date.today()
    for gname, gdata in rotation_groups(parsed).items():
        if force is not None:
            if gname == force:
                yield (gname, gdata)
            continue
        max_age = gdata.get("max_age_days") or 0
        if max_age == 0:
            continue
        last_date = last_rotated_date(gdata.get("last_rotated"))
        if last_date is None:
            yield (gname, gdata)
            continue
        if (today - last_date).days >= max_age:
            yield (gname, gdata)


def _allowed(name: str, allowed: Iterable[str]) -> bool:
    """Whether ``name`` is in ``allowed``, a set of literal names and glob
    patterns (entries containing ``*``), or matches one of its patterns."""
    return name in allowed or any("*" in p and fnmatch.fnmatchcase(name, p) for p in allowed)


def _group_error(manifest_path: Path, gname: str, msg: str) -> None:
    """Report ``msg`` as an error of the rotation group ``gname``."""
    _error(f"{manifest_path}: group {gname!r}: {msg}")


def _validate_name(
    name: str,
    allowed: set[str],
    *,
    manifest_path: Path,
    gname: str,
) -> bool:
    """Validate that ``name`` is in the producer's allowed-names set
    (:func:`_allowed`)."""
    if _allowed(name, allowed):
        return True
    _group_error(
        manifest_path,
        gname,
        f"producer returned name {name!r} not declared in group's secrets list or producer output_names()",
    )
    return False


def _collect_results(
    secrets: list[Secret],
    allowed_names: set[str],
    *,
    manifest_path: Path,
    gname: str,
) -> dict[str, str] | None:
    """Validate a producer's returned Secrets against the group's contract."""
    name_to_value: dict[str, str] = {}
    for r in secrets:
        if not isinstance(r, Secret):
            _group_error(manifest_path, gname, f"producer returned a non-Secret result: {r!r}")
            return None
        if not _validate_name(r.name, allowed_names, manifest_path=manifest_path, gname=gname):
            return None
        name_to_value[r.name] = r.value
    return name_to_value


def _rotate_one_manifest(
    manifest_path: Path,
    slug: str,
    *,
    parsed: dict,
    groups: list[tuple[str, dict]],
    cfg,
    project: Project,
    revoke_old: bool,
    dry_run: bool,
    skip_producers: frozenset[str] = frozenset(),
    from_files: dict[str, Path] | None = None,
) -> tuple[int, int]:
    """Run ``groups``, the groups that the caller selected
    (:func:`_due_groups`) from ``parsed``, the manifest as the caller read
    it. Returns (rotated, failed) counts."""
    try:
        login = effective_login(cfg.loader.file(manifest_path))
    except ValueError as err:
        _error(f"{manifest_path}: {describe_error(err)}")
        return (0, 1)
    # The rotation menu's k only signs in: the rotation writes the manifest
    # after the menu, so the menu never stores a passkey.
    security_key = (
        _key.menu_exchange(cfg, logins.manifests_dir(cfg, project), slug, register=False)
        if login is not None and "passkey" in login
        else None
    )

    rotated_n = 0
    failed_n = 0
    secrets_block = parsed.get("secrets") or {}
    if not isinstance(secrets_block, dict):
        secrets_block = {}

    for gname, gdata in groups:
        producer_name = gdata.get("producer")
        if not isinstance(producer_name, str) or not producer_name:
            _group_error(manifest_path, gname, "no `producer:` set — required for rotation")
            failed_n += 1
            continue
        if producer_name in skip_producers:
            continue
        problem = group_secrets_problem(gdata)
        if problem is not None:
            _group_error(manifest_path, gname, problem)
            failed_n += 1
            continue
        try:
            producer = load_producer(producer_name, project, cfg)
        except Exception as err:  # noqa: BLE001
            _group_error(manifest_path, gname, describe_error(err))
            failed_n += 1
            continue

        entries = group_entries(gdata, group_name=gname, manifest_path=manifest_path)
        current_secrets = {n: v for n, v in secrets_block.items() if isinstance(n, str)}

        ctx = ProduceContext(
            manifest=parsed,
            current_secrets=current_secrets,
            group=gdata,
            revoke_old=revoke_old,
            login=login,
            security_key=security_key,
            from_files=from_files or {},
        )

        # Producers self-declare their authoritative name set via
        # output_names(); we union it with declared entries so producers
        # that don't override output_names still work.
        try:
            declared_output_names = producer.output_names(entries, ctx)
        except ProducerContractError as err:
            _group_error(manifest_path, gname, f"contract violation: {describe_error(err)}")
            failed_n += 1
            continue
        allowed_names = {e.name for e in entries} | set(declared_output_names)

        # A producer may make a change km cannot undo (a new credential,
        # a deleted one), so a write the manifest would refuse stops the
        # group before any producer runs. A glob is checked through each
        # current secret that it matches.
        names = {n for n in {*allowed_names, *current_secrets} if "*" not in n}
        try:
            check_write_secrets(
                cfg.loader,
                manifest_path,
                gname,
                sorted(n for n in names if _allowed(n, allowed_names)),
            )
        except Exception as err:  # noqa: BLE001 -- what the write below would fail on
            _group_error(manifest_path, gname, f"cannot write the new values: {describe_error(err)}")
            failed_n += 1
            continue

        sys.stdout.write(
            f"rotating {manifest_path.name} group={gname!r} "
            f"producer={producer_name!r}{' [dry-run]' if dry_run else ''}\n"
        )

        if dry_run:
            invalid = [
                n
                for n in declared_output_names
                if not _validate_name(n, allowed_names, manifest_path=manifest_path, gname=gname)
            ]
            if invalid:
                failed_n += 1
                continue
            sys.stdout.write(f"  [dry-run] would update secrets: {', '.join(sorted(declared_output_names))}\n")
            rotated_n += 1
            continue

        try:
            raw_result = producer.produce(entries, ctx)
        except ProducerContractError as err:
            _group_error(manifest_path, gname, f"contract violation: {describe_error(err)}")
            failed_n += 1
            continue
        except Exception as err:  # noqa: BLE001
            _group_error(manifest_path, gname, describe_error(err))
            failed_n += 1
            continue

        result = _normalize_produce_result(raw_result)
        if result is None:
            _group_error(
                manifest_path,
                gname,
                f"producer returned unsupported result type: {type(raw_result).__name__}",
            )
            failed_n += 1
            continue

        name_to_value = _collect_results(
            list(result.secrets),
            allowed_names,
            manifest_path=manifest_path,
            gname=gname,
        )
        if name_to_value is None:
            failed_n += 1
            continue

        last_rotated_kw: dict[str, Any] = {}
        if result.last_rotated is not None:
            last_rotated_kw["last_rotated"] = result.last_rotated

        try:
            write_secrets(
                cfg.loader,
                manifest_path,
                gname,
                name_to_value,
                remove=result.remove,
                **last_rotated_kw,
            )
        except Exception as err:  # noqa: BLE001
            _group_error(manifest_path, gname, f"failed to write manifest: {describe_error(err)}")
            failed_n += 1
            continue
        secrets_block = {n: v for n, v in {**secrets_block, **name_to_value}.items() if n not in set(result.remove)}
        msg_parts = [f"updated {len(name_to_value)} secret(s): {', '.join(sorted(name_to_value))}"]
        if result.remove:
            msg_parts.append(f"removed {len(result.remove)}: {', '.join(sorted(result.remove))}")
        sys.stdout.write("  " + "; ".join(msg_parts) + "\n")

        rotated_n += 1

    return (rotated_n, failed_n)


def _normalize_produce_result(raw: Any) -> ProduceResult | None:
    if isinstance(raw, ProduceResult):
        return raw
    if isinstance(raw, list):
        return ProduceResult(secrets=tuple(raw))
    return None


def _project(args: argparse.Namespace) -> tuple[LoadedConfig, Project]:
    """The config and the project of ``km rotate``: found, asked about before a write (F-230 D7),
    then loaded."""
    located = find_project(args.config)
    if not args.dry_run:
        confirm_write(located, "rotate", args.yes)
    cfg = load_config(located.config)
    return cfg, load_project(cfg.project_dir)


def _usable_file(path_s: str) -> tuple[Path | None, str | None]:
    """``(path, None)`` for the readable regular file that ``path_s`` names
    (``~`` expanded), else ``(None, problem)``. The check reads the text
    as given: :class:`~pathlib.Path` drops a final ``/`` or ``/.``, which
    makes the path name a directory."""
    expanded = os.path.expanduser(path_s)
    try:
        if stat.S_ISREG(os.stat(expanded).st_mode) and os.access(expanded, os.R_OK):
            return Path(expanded), None
        return None, f"{path_s} is not a readable file"
    except (OSError, ValueError) as err:  # ValueError: a NUL in the path
        return None, f"{path_s}: {describe_error(err)}"


def _parse_from_file(raw: list[str] | None) -> dict[str, Path] | None:
    """The files of ``--from-file <name>=<path>`` (``raw``), by secret name.
    Each name must be given once, and its path a readable file. It reads no
    file of the project, so it runs before the project question (S-961
    R1-5). On the first bad argument, report it and return None."""
    if not raw:
        return {}
    out: dict[str, Path] = {}
    for arg in raw:
        name, sep, path_s = arg.partition("=")
        if not sep or not name or not path_s:
            _error(f"--from-file {arg!r}: expected NAME=PATH")
            return None
        if name in out:
            _error(f"--from-file {name}: given more than once")
            return None
        path, problem = _usable_file(path_s)
        if path is None:
            _error(f"--from-file {name}: {problem}")
            return None
        out[name] = path
    return out


def _from_file_groups(from_files: dict[str, Path], parsed: dict, manifest_path: Path) -> dict[str, str] | None:
    """The rotation group of each ``--from-file`` name, by name: the one
    group that declares the name, once, with ``producer: interactive``
    (:func:`km.selection.group_owners`). On the first other name, report
    it and return None."""
    owners = group_owners(parsed) if from_files else {}
    groups = rotation_groups(parsed)
    out: dict[str, str] = {}
    for name in from_files:
        owned = owners.get(name, [])
        if len(owned) > 1:
            _error(
                f"--from-file {name}: declared {len(owned)} times in the rotation groups of "
                f"{manifest_path.name} ({', '.join(owned)}); run `km validate`"
            )
            return None
        if not owned or groups[owned[0]].get("producer") != "interactive":
            _error(f"--from-file {name}: not a secret of an `interactive` rotation group in {manifest_path.name}")
            return None
        out[name] = owned[0]
    return out


def _run_single(args: argparse.Namespace) -> int:
    from_files = _parse_from_file(args.from_file)
    if from_files is None:
        return 2
    cfg, project = _project(args)
    manifest_path = resolve_slug(project, cfg, args.slug)

    loaded, parsed = load_or_report(cfg.loader, manifest_path)
    if not loaded:
        return 2
    if parsed is None:
        _error(f"{manifest_path}: top-level must be a mapping")
        return 2
    if parsed.get("rotation") is None:
        _error(f"{manifest_path}: login-only manifest, no rotation block — did you mean to edit it?")
        return 2

    if args.force is not None:
        if args.force not in rotation_groups(parsed):
            return _error(f"{manifest_path}: --force value {args.force!r} matches no rotation group")

    file_groups = _from_file_groups(from_files, parsed, manifest_path)
    if file_groups is None:
        return 2

    # One read and one selection for the --from-file check, the rotation
    # and the warning, so a change to the file or the date during the run
    # cannot set them apart.
    groups = list(_due_groups(parsed, force=args.force))
    rotated, failed = _rotate_one_manifest(
        manifest_path,
        args.slug,
        parsed=parsed,
        groups=groups,
        cfg=cfg,
        project=project,
        revoke_old=args.revoke_old,
        dry_run=args.dry_run,
        from_files=from_files,
    )
    selected = {gname for gname, _ in groups}
    for name, gname in file_groups.items():
        if gname not in selected:
            sys.stderr.write(f"warn: --from-file {name}: group {gname} not rotated\n")
    if rotated == 0 and failed == 0 and args.force is None:
        sys.stdout.write(
            f"{manifest_path.name}: no rotation groups are due — "
            "skipping (re-run with `--force <group>` to rotate anyway)\n"
        )
    sys.stdout.write(f"\nrotated: {rotated}, failed: {failed}\n")
    if rotated and not args.dry_run:
        sys.stdout.write(
            "hint: run `km publish <target> [<env>...] --all --execute` to write the new values to each target\n"
        )
    return 1 if failed else 0


def _run_batch(args: argparse.Namespace) -> int:
    if args.from_file:
        _error("--from-file needs a manifest <slug>")
        return 2
    cfg, project = _project(args)
    files = project_manifests(project, cfg).items()

    total_rotated = 0
    total_failed = 0
    for slug, f in files:
        loaded, parsed = load_or_report(cfg.loader, f)
        if not loaded:
            total_failed += 1
            continue
        if parsed is None:
            continue
        if parsed.get("rotation") is None:
            continue
        skip = _BATCH_SKIP_PRODUCERS if args.force is None else frozenset()
        rotated, failed = _rotate_one_manifest(
            f,
            slug,
            parsed=parsed,
            groups=list(_due_groups(parsed, force=args.force)),
            cfg=cfg,
            project=project,
            revoke_old=args.revoke_old,
            dry_run=args.dry_run,
            skip_producers=skip,
        )
        total_rotated += rotated
        total_failed += failed

    sys.stdout.write(f"\nbatch rotated: {total_rotated}, failed: {total_failed}\n")
    if total_rotated and not args.dry_run:
        sys.stdout.write(
            "hint: run `km publish <target> [<env>...] --all --execute` to write the new values to each target\n"
        )
    return 1 if total_failed else 0


def run(args: argparse.Namespace) -> int:
    if getattr(args, "slug", None):
        return _run_single(args)
    return _run_batch(args)
