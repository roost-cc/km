"""`km infisical rotate-encryption-key|rotate-auth-secret <target> [--execute]`.

Each command rotates one of the two master keys of the target's Infisical
instance (S-853). Like ``km publish``, each is a dry run unless
``--execute`` is given. Both log in as the instance admin
(``admin_email`` from the infisical destination, ``admin_password`` and
``org_id`` from ``targets/<target>.yaml``), and record each new value in
the target file the moment it exists. Every file render and restart is a
``km publish <target> --only <slug>:<secret>`` of the new value's
``values:`` slot, so the target's own ``template_file`` render and
``apply`` do it.

``rotate-encryption-key``: Infisical generates the new key and keeps the
old one usable for its retention window (``KMS_ROOT_KEY_RETENTION_DAYS``,
7 days by default); the first start with the new key makes it active.

``rotate-auth-secret``: km generates the new secret. It invalidates every
token the instance issued, so km then logs in again, mints a new token
for each identity it records, re-renders the services' token, checks the
new tokens and only then revokes the old token records.
"""

from __future__ import annotations

import argparse
import sys

import httpx

from km import targets as targets_mod
from km.commands import _publish
from km.config import load as load_config
from km.config import resolve_config_path
from km.generators import generate_base64_32
from km.project import load_project
from km.publishers._discovery import LoadedDestination, build_destinations, close_all
from km.publishers.infisical import InfisicalPublisher


def run(args: argparse.Namespace) -> int:
    cfg = load_config(resolve_config_path(args.config))
    project = load_project(cfg.project_dir)
    target = targets_mod.load(project.dir, cfg.directories.targets, args.target)
    loaded = build_destinations(cfg, project, target)
    try:
        found = [ld for ld in loaded if ld.destination.publisher == InfisicalPublisher.name]
        if not found:
            sys.stderr.write(f"error: target {args.target!r} has no infisical destination\n")
            return 2
        if found[0].publisher is None:
            sys.stderr.write(
                f"error: target {args.target!r} destination {found[0].destination.label}: "
                f"{found[0].error}\n"
            )
            return 2
        rotate = (
            _rotate_encryption_key
            if args.infisical_command == "rotate-encryption-key"
            else _rotate_auth_secret
        )
        try:
            return rotate(args, found[0])
        except (RuntimeError, OSError, httpx.HTTPError) as err:
            # OSError: the target file could not be written.
            sys.stderr.write(f"error: {err}\n")
            return 1
    finally:
        close_all(loaded)


def _publish_value(args: argparse.Namespace, where: tuple[str, str], *, execute: bool) -> int:
    """Render and apply what uses ``<slug>:<secret>``: ``km publish --only``."""
    slug, secret = where
    return _publish.run(
        argparse.Namespace(
            config=args.config,
            target=args.target,
            envs=[],
            all=False,
            only=[f"{slug}:{secret}"],
            execute=execute,
        )
    )


def _publish_dry_runs(args: argparse.Namespace, slots: list[tuple[str, str]]) -> int:
    """Run the publish dry run of each slot, before any change; return the
    first non-zero exit, else 0. It rejects a slot whose manifest the
    target does not list, or whose secret that manifest does not declare."""
    for where in slots:
        rc = _publish_value(args, where, execute=False)
        if rc != 0:
            if args.execute:
                sys.stderr.write("error: the publish dry run above fails; nothing changed\n")
            return rc
    return 0


def _finish(args: argparse.Namespace) -> None:
    sys.stderr.write(
        f"\nnext: km validate {args.target}, then commit targets/{args.target}.yaml "
        "in the credentials repo\n"
    )


def _rotate_encryption_key(args: argparse.Namespace, ld: LoadedDestination) -> int:
    pub = ld.publisher
    assert isinstance(pub, InfisicalPublisher)
    where = pub.value_location("encryption_key")
    with pub.admin_login() as admin:
        before = admin.root_key()
        sys.stderr.write(
            f"root key: active={before.active_label} staged={before.staged_label} "
            f"expiring={before.expiring_label}\n"
        )
        # A run that stopped after the restart left its key recorded and
        # active: finish that run. A new rotation would remove the expiring
        # key, which is the way back.
        label = pub.unconfirmed_root_key()
        resume = label is not None and label == before.active_label
        if resume:
            sys.stderr.write(
                f"{'[dry-run] would finish' if not args.execute else 'finishing'} the run that "
                f"recorded root key {label}: it is active, but no run checked it\n"
            )
        if not args.execute:
            if not resume:
                replaces = (
                    f", replacing staged key {before.staged_label}" if before.staged_label else ""
                )
                sys.stderr.write(f"[dry-run] would create a root-key rotation{replaces}\n")
                if before.expiring_label:
                    sys.stderr.write(
                        f"[dry-run] its promotion would remove expiring key "
                        f"{before.expiring_label}\n"
                    )
                sys.stderr.write(f"[dry-run] would record it as {where[0]}:{where[1]}, then:\n")
        rc = _publish_dry_runs(args, [where])
        if rc != 0 or not args.execute:
            return rc

        if not resume:
            rotation = pub.rotate_encryption_key(admin)
            label = rotation.label
            sys.stderr.write(f"created and recorded root key {label}\n")
            if rotation.removes_label:
                sys.stderr.write(f"its promotion removes expiring key {rotation.removes_label}\n")
        if _publish_value(args, where, execute=True) != 0:
            sys.stderr.write(
                f"error: the new key is recorded, but rendering or restarting failed; rerun "
                f"this command, or run `km publish {args.target} --only {where[0]}:{where[1]} "
                "--execute`\n"
            )
            return 1
        pub.wait_ready()
        after = admin.root_key()
        if after.active_label != label:
            sys.stderr.write(
                f"error: Infisical runs on root key {after.active_label}, not on the new key "
                f"{label}; check that `apply` restarts it with the rendered file\n"
            )
            return 1
        pub.confirm_root_key(after.active_label)
    sys.stderr.write(
        f"root key {label} is active; {after.expiring_label} stays usable until "
        f"{after.expiring_expires_at}\n"
    )
    _finish(args)
    return 0


def _rotate_auth_secret(args: argparse.Namespace, ld: LoadedDestination) -> int:
    pub = ld.publisher
    assert isinstance(pub, InfisicalPublisher)
    where = pub.value_location("auth_secret")
    # The token of this login was signed with the secret Infisical runs now.
    with pub.admin_login() as before:
        plan = pub.token_plan(before)
        if not args.execute:
            for entry in plan:
                sys.stderr.write(
                    f"[dry-run] would mint token {pub.token_name()!r} for identity "
                    f"{entry.identity.name!r} ({entry.key}) and revoke its "
                    f"{len(entry.old_ids)} old token record(s)\n"
                )
            sys.stderr.write(
                f"[dry-run] would record a new secret as {where[0]}:{where[1]}, then:\n"
            )
        services = pub.value_slot("services_token")
        rc = _publish_dry_runs(args, [where, *([services] if services else [])])
        if rc != 0 or not args.execute:
            return rc

        # Recorded before Infisical takes it, as ensure records the admin password.
        pub.record_auth_secret(generate_base64_32())
        sys.stderr.write(f"recorded a new AUTH_SECRET as {where[0]}:{where[1]}\n")
        if _publish_value(args, where, execute=True) != 0:
            sys.stderr.write(
                "error: the new secret is recorded, but rendering or restarting failed; rerun "
                "this command (it logs in with the password, whichever secret Infisical runs)\n"
            )
            return 1
        pub.wait_ready()
    with pub.admin_login() as admin:  # the earlier login token is now invalid
        if not pub.runs_recorded_auth_secret(admin):
            sys.stderr.write(
                "error: Infisical signs a new login token with another secret, so it does not "
                "run on the recorded AUTH_SECRET; check that `apply` restarts it with the "
                "rendered file, then rerun this command; nothing minted or revoked\n"
            )
            return 1
        pub.reissue_tokens(admin, plan)
        if services and _publish_value(args, services, execute=True) != 0:
            sys.stderr.write(
                "error: the new tokens are recorded, but rendering or restarting with the "
                f"services' token failed; run `km publish {args.target} --only "
                f"{services[0]}:{services[1]} --execute`, or rerun this command (it rotates "
                "the secret again, then revokes every older token)\n"
            )
            return 1
        try:
            pub.check_tokens(ld.destination.envs)
        except (RuntimeError, httpx.HTTPError) as err:
            sys.stderr.write(
                f"error: a new token does not read the project: {err}; nothing revoked\n"
            )
            return 1
        pub.revoke_old_tokens(admin, plan)
    _finish(args)
    return 0


__all__ = ["run"]
