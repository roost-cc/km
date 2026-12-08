"""InfisicalPublisher — Infisical-backed implementation of :class:`Publisher`.

Owns the per-env :class:`InfisicalClient` lifecycle for secrets and
uses :class:`InfisicalAdmin` for what :meth:`InfisicalPublisher.ensure`
creates: from an instance with no admin to a project with its
environments, folders and machine identities (F-54 D3), recorded under
the destination's ``credentials:`` node in its instance's manifest
(F-177 D13, D15).
"""

from __future__ import annotations

import contextlib
import fnmatch
import sys
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import ruamel.yaml.error
import yaml

from km import refs
from km.errors import describe_error
from km.generators import ALPHANUMERIC, random_string
from km.infisical import (
    Identity,
    InfisicalAdmin,
    InfisicalClient,
    RootKeyRotation,
    signed_with,
)
from km.publishers import (
    CollectedEntry,
    CollectResult,
    EnsureResult,
    ManifestRef,
    Publisher,
    PublishResult,
)


def _split_full_path(full: str) -> tuple[str, str]:
    """Split ``/foo/bar/baz`` into ``("baz", "/foo/bar")``."""
    fp = full.rstrip("/")
    folder, _, secret = fp.rpartition("/")
    if not folder:
        folder = "/"
    return secret, folder


def _coerce_runtime_key(raw_path: str, name: str) -> tuple[str, str]:
    path = raw_path if raw_path.startswith("/") else "/" + raw_path
    path = path.rstrip("/") or "/"
    return (path, name)


def _resolve_addresses(
    env_map: Mapping[str, Any],
    secrets_keys: Iterable[str],
) -> list[tuple[str, str]]:
    """Expand an env-map into ``(local_name, full_path)`` pairs.

    Keys containing ``*`` are globs: every secret name matching the
    glob (via :func:`fnmatch.fnmatchcase`) gets its own pair, with the
    full path computed as ``<prefix>/<matched_name>`` (the value is
    treated as a folder prefix). Literal keys produce one pair as-is.
    """
    secrets_list = list(secrets_keys)
    out: list[tuple[str, str]] = []
    for local_pattern, ipath in env_map.items():
        if not isinstance(local_pattern, str) or not isinstance(ipath, str):
            continue
        if "*" in local_pattern:
            prefix = ipath.rstrip("/")
            for sk in secrets_list:
                if fnmatch.fnmatchcase(sk, local_pattern):
                    full = f"{prefix}/{sk}" if prefix else f"/{sk}"
                    out.append((sk, full))
        else:
            out.append((local_pattern, ipath))
    return out


def _mint_admin_password() -> str:
    """A 32-char alphanumeric password that meets Infisical's policy
    (at least one letter and one digit)."""
    while True:
        pw = random_string(32, ALPHANUMERIC)
        if any(c.isdigit() for c in pw) and any(c.isalpha() for c in pw):
            return pw


# (key, identity name, project role) for each identity ensure keeps; the key
# is where its token is recorded under the credentials node.
_IDENTITIES = (
    ("token", "km", "admin"),
    ("services_token", "services", "viewer"),
)
# The identity Infisical's bootstrap creates (its super-admin service), whose
# token ensure records as ``admin_token``.
_ADMIN_IDENTITY = "Instance Admin Identity"
# (key, identity name) for each token km records: what a new AUTH_SECRET
# makes km mint again.
_TOKENS = (("admin_token", _ADMIN_IDENTITY), *((k, n) for k, n, _r in _IDENTITIES))
# The keys under the credentials node, by the operation that records them.
# Each write (`_set`) names its operation's keys and refuses any other key,
# so `provides` (ensure's keys) and `destination_problems` (every key) miss
# no key that a write records.
# The keys ensure records; a reissued token goes to its ensured key too.
_ENSURED = (
    "admin_password",
    "admin_token",
    "org_id",
    "project_id",
    *(k for k, _n, _r in _IDENTITIES),
)
# The instance's two master keys and the root key's labels, which
# `km infisical rotate-*` records.
_ROTATED = ("encryption_key", "auth_secret", "root_key_label", "root_key_active")
_RECORDED = (*_ENSURED, *_ROTATED)
_READY_TIMEOUT_S = 300
# What Infisical creates with every new project.
_DEFAULT_ENVS = frozenset({"dev", "staging", "prod"})


def check_config(config: Mapping[str, Any]) -> None:
    """The load-time check of an infisical destination (``config.yaml``):
    ``values:`` is retired. Raises :class:`ValueError`."""
    if "values" in config:
        raise ValueError(
            "`values:` is retired: km keeps no target values file (F-177 D13); the "
            "infisical destination records what it creates under one `credentials:` "
            "node of its instance's manifest, for example "
            "`credentials: manifests/infisical/local.yaml#/secrets` (F-177 D15)"
        )


@dataclass
class TokenPlan:
    """One token :meth:`InfisicalPublisher.reissue_tokens` mints again."""

    key: str  # where km records it under the credentials node
    identity: Identity
    old_ids: list[str]  # the identity's Token Auth tokens not yet revoked
    recorded: str  # the token the credentials node held when km planned


class InfisicalPublisher(Publisher):
    """Drives Infisical via per-env :class:`InfisicalClient` instances.

    Destination configuration (a ``targets.<target>`` entry):

    - ``host``: Infisical API base URL.
    - ``admin_email``, ``org_name``: the instance admin and organisation
      :meth:`ensure` creates when the instance has no admin yet.
    - ``project_name``: the project :meth:`ensure` creates when the
      credentials node has no project id yet.
    - ``credentials``: required. The node of the instance's manifest that
      holds what km creates on the instance and km's own credentials for
      it (F-177 D13, D15), for example
      ``manifests/infisical/local.yaml#/secrets``. It is one plain
      pointer string, not a ``$ref``, because km writes there; it is
      parsed like a ``$ref`` (:func:`km.refs.parse_ref`) and resolves
      against ``config.yaml``.

    The three before ``credentials`` are needed only when there is
    something to create. The rotate commands log in as ``admin_email``.

    The keys under the credentials node, each read and written by this
    publisher, by these names (a token is only valid against the instance
    that minted it, so each instance has its own node):

    - ``project_id``: the project to talk to.
    - ``token``: km's machine-identity token (project ``admin``) used for
      every project request.
    - ``services_token``: the ``services`` identity's token (project
      ``viewer``), which a template renders like any other secret.
    - ``admin_password``, ``admin_token``, ``org_id``: the instance
      admin's password and the bootstrap identity's token, recorded when
      :meth:`ensure` bootstrapped the instance; the token creates the
      project and the identities.
    - ``encryption_key``, ``auth_secret``: the instance's
      ``ENCRYPTION_KEY`` and ``AUTH_SECRET``, which ``km infisical
      rotate-encryption-key`` and ``rotate-auth-secret`` record.
    - ``root_key_label``, ``root_key_active``: the label of the
      ``ENCRYPTION_KEY`` that ``rotate-encryption-key`` recorded, and the
      label a run last saw active. When they differ, a rerun finishes the
      earlier run instead of starting a new rotation.

    A km environment maps to the Infisical environment slug of the same
    name inside the project. Clients are constructed lazily —
    :meth:`validate` never opens one.
    """

    name = "infisical"

    def __init__(self, config: Mapping[str, Any]) -> None:
        super().__init__(config)
        moved = [k for k in ("token", "workspace_id") if k in config]
        if moved:
            raise ValueError(
                f"infisical publisher: {', '.join(moved)} moved out of config.yaml; "
                "km reads `project_id` and `token` under the destination's "
                "`credentials:` node (F-177 D15)"
            )
        known = {"host", "admin_email", "org_name", "project_name", "credentials"}
        unknown = sorted(set(config) - known)
        if unknown:
            raise ValueError(f"infisical publisher: unknown config key(s) {', '.join(unknown)}")
        if not isinstance(config.get("host"), str) or not config["host"]:
            raise ValueError("infisical publisher: config.host is required (non-empty string)")
        for key in ("admin_email", "org_name", "project_name"):
            if key in config and (not isinstance(config[key], str) or not config[key]):
                raise ValueError(f"infisical publisher: config.{key} must be a non-empty string")
        if not isinstance(config.get("credentials"), str) or not config["credentials"]:
            raise ValueError(
                "infisical publisher: config.credentials is required: the node of the "
                "instance's manifest that km records the instance's credentials under, "
                "for example `manifests/infisical/local.yaml#/secrets` (F-177 D15)"
            )
        self._host: str = config["host"]
        self._admin_email: str | None = config.get("admin_email")
        self._org_name: str | None = config.get("org_name")
        self._project_name: str | None = config.get("project_name")
        self._credentials_ref: str = config["credentials"]
        # The credentials node: its file and pointer parts (bind_config).
        self._file: refs.File = None  # type: ignore[assignment]
        self._parts: tuple[str, ...] = ()
        self._clients: dict[str, InfisicalClient] = {}
        self._instance_ensured = False
        self._planned = False  # dry run: the project does not exist yet
        self._planned_envs: set[str] = set()  # dry run: envs that do not exist yet

    def bind_config(self, cfg: Any) -> None:
        """Find the ``credentials:`` node through the project's loader. It
        resolves against ``config.yaml``, like a ``$ref`` written there.
        Raises :class:`km.refs.RefError` for a malformed pointer or a file
        outside the project."""
        self._file, pointer = cfg.loader.ref(self._credentials_ref, cfg.path)
        self._parts = tuple(pointer.parts)

    # --- the credentials node ---

    def _pointer(self, key: str | None = None) -> str:
        """The pointer of the credentials node, or of ``key`` under it."""
        return refs.join_pointer(self._parts if key is None else (*self._parts, key))

    def label(self, key: str | None = None) -> str:
        """``<file>#<pointer>`` of the credentials node, or of ``key``."""
        return f"{self._file.label}#{self._pointer(key)}"

    def location(self, key: str) -> tuple[Path, tuple[str, ...]]:
        """The file and the pointer parts where ``key`` is recorded."""
        return self._file.path, (*self._parts, key)

    def _state(self) -> dict[str, Any]:
        """The credentials node as plain data; null is empty."""
        try:
            node = self._file.read(self._pointer())
        except refs.RefError as err:
            raise RuntimeError(f"infisical publisher: {describe_error(err)}") from err
        if node is None:
            return {}
        if not isinstance(node, dict):
            raise RuntimeError(f"infisical publisher: `{self.label()}` must be a mapping")
        return node

    def _get(self, key: str) -> str:
        value = self._state().get(key)
        return value if isinstance(value, str) else ""

    def _set(self, owned: tuple[str, ...], updates: Mapping[str, str]) -> None:
        """Record ``updates`` (key → value) under the credentials node, in
        one write of its file. ``owned`` holds the keys of the operation
        that writes (:data:`_ENSURED` or :data:`_ROTATED`); a key outside
        it raises :class:`RuntimeError` and writes nothing.

        Written after every step, so a later failure never loses a
        credential the instance has already issued.
        """
        stray = sorted(set(updates) - set(owned))
        if stray:
            raise RuntimeError(
                f"infisical publisher: {', '.join(stray)} is not a key that this "
                "operation records under the credentials node"
            )
        self._file.write({self._pointer(k): v for k, v in updates.items()})

    def provides(self) -> set[tuple[Path, str]]:
        """Only what :meth:`ensure` records: an empty master key fails
        ``km publish``, since only a rotate command records one."""
        return {(self._file.path, self._pointer(k)) for k in _ENSURED}

    def destination_problems(self) -> list[str]:
        """A ``$ref`` at or above a key the publisher writes under the
        credentials node (F-177 D3): km would refuse to write it."""
        out: list[str] = []
        for key in _RECORDED:
            try:
                self._file.check_write(self._pointer(key))
            except refs.RefError as err:
                out.append(describe_error(err))
            except (
                OSError,
                UnicodeDecodeError,
                yaml.YAMLError,
                ruamel.yaml.error.YAMLError,
            ) as err:
                return [f"cannot load `{self._file.label}`: {describe_error(err)}"]
        return out

    def check_writable(self) -> None:
        """Raise :class:`RuntimeError` with :meth:`destination_problems`,
        if any. :meth:`ensure` and the rotate commands call it before the
        instance changes: a write refused after the instance issued a
        credential would lose that credential."""
        problems = self.destination_problems()
        if problems:
            raise RuntimeError(f"infisical publisher: {'; '.join(problems)}")

    def _credentials(self) -> tuple[str, str]:
        project_id, token = self._get("project_id"), self._get("token")
        missing = [k for k, v in (("project_id", project_id), ("token", token)) if not v]
        if missing:
            raise RuntimeError(
                f"infisical publisher: `{self.label()}` has no "
                f"{' / '.join(missing)} for {self._host}"
            )
        return project_id, token

    def _client_for(self, env: str) -> InfisicalClient:
        if env not in self._clients:
            project_id, token = self._credentials()
            self._clients[env] = self._project_client(token, project_id, env)
        return self._clients[env]

    def _project_client(self, token: str, project_id: str, env: str) -> InfisicalClient:
        return InfisicalClient(
            host=self._host,
            token=token,
            project_id=project_id,
            environment=env,
        )

    def _admin(self, token: str | None) -> InfisicalAdmin:
        return InfisicalAdmin(host=self._host, token=token)

    def token_name(self) -> str:
        """The name of every Token Auth token km mints for this target."""
        return f"km-{self.target_name or 'target'}"

    # --- ensure ---

    def ensure(
        self,
        *,
        env: str,
        manifests: list[ManifestRef],
        dry_run: bool,
    ) -> EnsureResult:
        """Bring the destination to what ``manifests`` need for ``env``.

        Once per run: bootstrap the instance if it has no admin, create
        the project if the credentials node has none, and the ``km``
        (admin) and ``services`` (viewer) identities with Token Auth
        tokens, each recorded under the credentials node as soon as it
        exists. Then, per env: the environment, then every folder the
        manifests' paths need. A node that already holds the project id
        and both tokens touches nothing at instance level.

        Outside a dry run, the whole ensure holds the lock of the node's
        file (:meth:`km.refs.File.locked`) and reads the node fresh, so
        two runs never both create one resource: the second waits and
        sees what the first recorded.

        Raises :class:`RuntimeError` when the instance already has an
        admin but km holds no credential for it (F-54 D3), and when the
        instance has no admin but the node holds credentials (they belong
        to an earlier instance), and, a dry run too, for a ``$ref`` where
        the publisher writes (:meth:`check_writable`).
        """
        created: list[str] = []
        with contextlib.nullcontext() if dry_run else self._file.locked():
            self.check_writable()
            if not self._instance_ensured:
                created.extend(self._ensure_instance(dry_run))
                self._instance_ensured = True
            created.extend(self._ensure_environment(env, dry_run))
            folders = self._ensure_folders(env, manifests, dry_run)
        return EnsureResult(created=tuple(created) + folders.created, failed=folders.failed)

    def _ensure_instance(self, dry_run: bool) -> list[str]:
        state = self._state()
        with self._admin(None) as anon:
            initialized = anon.is_initialized()
        known = [k for k in ("project_id", "token", "admin_token") if state.get(k)]
        if not initialized and known:
            raise RuntimeError(
                f"target {self.target_name!r}: the Infisical at {self._host} has no admin, "
                f"but `{self.label()}` holds {', '.join(known)}: they belong to an earlier "
                f"instance; remove {', '.join(k for k in _ENSURED if k in state)} from it "
                "and publish again"
            )
        need_project = not self._get("project_id")
        need_tokens = [t for t in _IDENTITIES if not self._get(t[0])]
        if not need_project and not need_tokens:
            return []

        what = (["the project"] if need_project else []) + [
            f"the {name!r} identity's token" for _k, name, _r in need_tokens
        ]
        created: list[str] = []
        admin_token = self._get("admin_token")
        if not admin_token:
            if initialized:
                raise RuntimeError(
                    f"target {self.target_name!r}: the Infisical at {self._host} already has "
                    f"an admin, and `{self.label()}` lacks {' and '.join(what)} and has no "
                    "admin_token to create them; restore the values from the credentials "
                    "repo, or start from an empty instance"
                )
            missing = [
                k
                for k, v in (("admin_email", self._admin_email), ("org_name", self._org_name))
                if not v
            ]
            if missing:
                raise RuntimeError(
                    f"target {self.target_name!r}: the Infisical at {self._host} has no admin; "
                    f"bootstrapping it needs config.{' and config.'.join(missing)} on the "
                    "infisical destination"
                )
            label = f"instance admin {self._admin_email} (organisation {self._org_name!r})"
            if dry_run:
                self._planned = need_project
                sys.stderr.write(f"  [dry-run] would bootstrap {label}\n")
                created.append(f"bootstrap {label}")
                return created + self._plan_rest(need_project, need_tokens)
            # The password is recorded before the instance takes it, so a
            # failure to record the token afterwards still leaves km a way in.
            password = _mint_admin_password()
            self._set(_ENSURED, {"admin_password": password})
            with self._admin(None) as anon:
                boot = anon.bootstrap(
                    email=self._admin_email,  # type: ignore[arg-type]
                    password=password,
                    organization=self._org_name,  # type: ignore[arg-type]
                )
            self._set(_ENSURED, {"admin_token": boot.token, "org_id": boot.org_id})
            sys.stderr.write(f"  bootstrapped {label}\n")
            created.append(f"bootstrap {label}")
            admin_token = boot.token

        with self._admin(admin_token) as admin:
            if need_project:
                if not self._project_name:
                    raise RuntimeError(
                        f"target {self.target_name!r}: creating the project needs "
                        "config.project_name on the infisical destination"
                    )
                if dry_run:
                    self._planned = True
                    return created + self._plan_rest(True, need_tokens)
                project_id = admin.create_project(self._project_name)
                try:
                    self._set(_ENSURED, {"project_id": project_id})
                except Exception as err:
                    raise RuntimeError(
                        f"target {self.target_name!r}: created project {self._project_name!r} "
                        f"({project_id}) on {self._host} but could not record it in "
                        f"`{self.label()}`: {describe_error(err)}; set "
                        f"`{self.label('project_id')}` to {project_id} before publishing again"
                    ) from err
                sys.stderr.write(f"  created project {self._project_name!r} ({project_id})\n")
                created.append(f"project {self._project_name}")
            project_id = self._get("project_id")
            if not need_tokens:
                return created
            org_id = self._get("org_id")
            if not org_id:
                raise RuntimeError(
                    f"target {self.target_name!r}: `{self.label()}` has no "
                    "org_id to create identities in"
                )
            existing = {i.name: i for i in admin.list_identities(org_id)}
            roles = admin.project_identity_roles(project_id)
            for key, ident_name, role in need_tokens:
                ident = existing.get(ident_name)
                if dry_run:
                    # Without km's token the project cannot be read yet.
                    self._planned = self._planned or key == "token"
                    if ident is None:
                        created.append(f"identity {ident_name}")
                    created.append(f"identity {ident_name} token")
                    sys.stderr.write(
                        f"  [dry-run] would create a token for identity {ident_name!r}\n"
                    )
                    continue
                if ident is None:
                    ident = Identity(
                        id=admin.create_identity(ident_name, org_id),
                        name=ident_name,
                        auth_methods=[],
                    )
                    created.append(f"identity {ident_name}")
                if "token-auth" not in ident.auth_methods:
                    admin.attach_token_auth(ident.id)
                    created.append(f"identity {ident_name} token auth")
                if role not in roles.get(ident.id, []):
                    admin.add_identity_to_project(project_id, ident.id, role)
                    created.append(f"identity {ident_name} project role {role}")
                self._mint_recorded(admin, ident.id, key, "")
                sys.stderr.write(f"  created identity {ident_name!r} ({role}) and its token\n")
                created.append(f"identity {ident_name} token")
        return created

    def _mint_recorded(
        self, admin: InfisicalAdmin, identity_id: str, key: str, expected: str
    ) -> bool:
        """Mint a token for the identity and record it as ``key``, so that no
        usable token stays outside the file. The lock of the file covers the
        whole step, so another km run cannot mint or record in between.

        - If Infisical's answer to the mint fails, km revokes each token
          record that the identity got since km listed its records.
        - If ``key`` no longer holds ``expected`` (the value this run
          replaces), another run recorded a new token: km keeps that one,
          revokes the token it minted, and returns False.
        - If the write reports an error, km reads the file again. It keeps
          the token when the file holds it, and revokes it when not.
        """
        with self._file.locked():
            before = self._live_token_ids(admin, identity_id)
            try:
                token = admin.create_token(identity_id, self.token_name())
            except Exception as err:
                cause = f"Infisical's answer to a new {key} failed: {describe_error(err)}"
                revoked = self._revoke_minted(
                    admin,
                    cause,
                    lambda: sorted(self._live_token_ids(admin, identity_id) - before),
                )
                raise RuntimeError(f"{self._where()}: {cause}{revoked}") from err
            if self._read_fresh(key) != expected:
                self._revoke_minted(admin, f"another run recorded a new {key}", lambda: [token.id])
                sys.stderr.write(
                    f"  another run recorded a new {key}; km keeps it and revoked the token "
                    "this run minted\n"
                )
                return False
            try:
                self._set(_ENSURED, {key: token.access_token})
            except Exception as err:
                if self._read_fresh(key) == token.access_token:
                    raise RuntimeError(
                        f"{self._where()}: the write of a new {key} to `{self.label()}` reported "
                        f"an error ({describe_error(err)}), but the file records the token; km "
                        "kept it"
                    ) from err
                cause = (
                    f"km could not record a new {key} in `{self.label()}`: {describe_error(err)}"
                )
                revoked = self._revoke_minted(admin, cause, lambda: [token.id])
                raise RuntimeError(f"{self._where()}: {cause}{revoked}") from err
        return True

    def _where(self) -> str:
        return f"target {self.target_name!r}"

    def _live_token_ids(self, admin: InfisicalAdmin, identity_id: str) -> set[str]:
        return {t.id for t in admin.list_tokens(identity_id) if not t.revoked}

    def _read_fresh(self, key: str) -> str:
        """``key`` as the file holds it now, not as this run read it before."""
        with self._file.locked():
            return self._get(key)

    def _revoke_minted(
        self, admin: InfisicalAdmin, cause: str, find: Callable[[], list[str]]
    ) -> str:
        """Revoke the token records that ``find`` returns. Return
        "; km revoked that token" when there was one, else "". If the revoke
        fails, raise :class:`RuntimeError` with ``cause`` and what to revoke
        by hand."""
        try:
            record_ids = find()
            for record_id in record_ids:
                admin.revoke_token(record_id)
        except Exception as revoke_err:  # noqa: BLE001
            raise RuntimeError(
                f"{self._where()}: {cause}, and km could not revoke the new token "
                f"({describe_error(revoke_err)}); revoke by hand each live token record named "
                f"{self.token_name()!r} that `{self.label()}` does not record"
            ) from revoke_err
        return "; km revoked that token" if record_ids else ""

    def _plan_rest(
        self, need_project: bool, need_tokens: Iterable[tuple[str, str, str]]
    ) -> list[str]:
        """Dry-run labels for what a fresh project would need."""
        out: list[str] = []
        if need_project:
            sys.stderr.write(f"  [dry-run] would create project {self._project_name!r}\n")
            out.append(f"project {self._project_name}")
        for _key, ident_name, role in need_tokens:
            sys.stderr.write(
                f"  [dry-run] would create identity {ident_name!r} ({role}) and its token\n"
            )
            out.append(f"identity {ident_name} token")
        return out

    def _ensure_environment(self, env: str, dry_run: bool) -> list[str]:
        if self._planned:
            if env in _DEFAULT_ENVS:
                return []
            sys.stderr.write(f"  [dry-run] would create environment {env!r}\n")
            return [f"environment {env}"]
        project_id, token = self._credentials()
        with self._admin(token) as admin:
            if env in admin.list_environments(project_id):
                return []
            if dry_run:
                # Infisical cannot list the folders of an env it lacks.
                self._planned_envs.add(env)
                sys.stderr.write(f"  [dry-run] would create environment {env!r}\n")
            else:
                admin.create_environment(project_id, env)
                sys.stderr.write(f"  created environment {env!r}\n")
        return [f"environment {env}"]

    def _ensure_folders(
        self, env: str, manifests: list[ManifestRef], dry_run: bool
    ) -> EnsureResult:
        needed: set[str] = set()
        for ref in manifests:
            env_map = ref.section.get(env) if isinstance(ref.section, Mapping) else None
            if not isinstance(env_map, Mapping):
                continue
            for _local, full_path in _resolve_addresses(env_map, ref.secrets.keys()):
                _name, folder = _split_full_path(full_path)
                # Every ancestor too, so creation goes top-down.
                parts = [p for p in folder.split("/") if p]
                for i in range(1, len(parts) + 1):
                    needed.add("/" + "/".join(parts[:i]))
        if not needed:
            return EnsureResult()
        client = None if self._planned or env in self._planned_envs else self._client_for(env)
        existing_by_parent: dict[str, set[str]] = {}
        created: list[str] = []
        failed = 0
        for folder in sorted(needed, key=lambda f: (f.count("/"), f)):
            parent, _, name = folder.rpartition("/")
            parent = parent or "/"
            if parent not in existing_by_parent:
                if client is None or any(c == parent for c in created):
                    existing_by_parent[parent] = set()  # just created (or would be): empty
                else:
                    existing_by_parent[parent] = {f["name"] for f in client.list_folders(parent)}
            if name in existing_by_parent[parent]:
                continue
            label = f"env={env} folder {folder}"
            if dry_run:
                sys.stderr.write(f"  [dry-run] would create {label}\n")
                created.append(folder)
                continue
            try:
                client.create_folder(folder)
                sys.stderr.write(f"  created {label}\n")
                created.append(folder)
            except Exception as err:  # noqa: BLE001
                sys.stderr.write(f"  ERROR creating {label}: {describe_error(err)}\n")
                failed += 1
        return EnsureResult(created=tuple(f"env={env} folder {f}" for f in created), failed=failed)

    # --- master-key rotation (`km infisical rotate-*`) ---

    def admin_login(self) -> InfisicalAdmin:
        """Log in as the instance admin; return an admin client on a token
        scoped to the target's organisation."""
        state = self._state()
        missing = [] if self._admin_email else ["config.admin_email on the infisical destination"]
        missing += [f"`{self.label(k)}`" for k in ("admin_password", "org_id") if not state.get(k)]
        if missing:
            raise RuntimeError(
                f"target {self.target_name!r}: logging in as the instance admin needs "
                f"{' and '.join(missing)}"
            )
        with self._admin(None) as anon:
            token = anon.login(self._admin_email, state["admin_password"], state["org_id"])  # type: ignore[arg-type]
        return self._admin(token)

    def wait_ready(self) -> None:
        with self._admin(None) as anon:
            anon.wait_ready(_READY_TIMEOUT_S)

    def rotate_encryption_key(self, admin: InfisicalAdmin) -> RootKeyRotation:
        """Create a new ``ENCRYPTION_KEY`` on the instance and record it at once."""
        rotation = admin.rotate_root_key()
        try:
            self._set(_ROTATED, {"encryption_key": rotation.key, "root_key_label": rotation.label})
        except Exception as err:
            raise RuntimeError(
                f"target {self.target_name!r}: Infisical staged root key {rotation.label}, but "
                f"km could not record it in `{self.label()}`: {describe_error(err)}; the instance still "
                "runs on its old key, and a rerun replaces the staged key"
            ) from err
        return rotation

    def unconfirmed_root_key(self) -> str | None:
        """The label of the recorded ``ENCRYPTION_KEY`` when no run has
        seen that key active yet; else None."""
        label = self._get("root_key_label")
        return label if label and label != self._get("root_key_active") else None

    def confirm_root_key(self, label: str) -> None:
        """Record that a run saw root key ``label`` active."""
        self._set(_ROTATED, {"root_key_active": label})

    def record_auth_secret(self, value: str) -> None:
        self._set(_ROTATED, {"auth_secret": value})

    def runs_recorded_auth_secret(self, admin: InfisicalAdmin) -> bool:
        """Whether Infisical signed ``admin``'s login token with the
        recorded ``AUTH_SECRET``: proof that the instance runs on it."""
        return signed_with(admin.token or "", self._get("auth_secret"))

    def token_plan(self, admin: InfisicalAdmin) -> list[TokenPlan]:
        """For each token km records, its identity and old token records.

        Raises :class:`RuntimeError` naming an identity the organisation
        lacks, before anything is minted.
        """
        by_name = {i.name: i for i in admin.list_identities(self._get("org_id"))}
        plan: list[TokenPlan] = []
        for key, name in _TOKENS:
            if not self._get(key):
                continue
            ident = by_name.get(name)
            if ident is None:
                raise RuntimeError(
                    f"target {self.target_name!r}: `{self.label()}` records a {key} "
                    f"but the organisation has no identity {name!r} to mint it for"
                )
            old = [t.id for t in admin.list_tokens(ident.id) if not t.revoked]
            plan.append(TokenPlan(key=key, identity=ident, old_ids=old, recorded=self._get(key)))
        return plan

    def reissue_tokens(self, admin: InfisicalAdmin, plan: list[TokenPlan]) -> None:
        """Mint a token for each entry of ``plan``, each recorded the
        moment Infisical issues it."""
        for entry in plan:
            if not self._mint_recorded(admin, entry.identity.id, entry.key, entry.recorded):
                continue
            sys.stderr.write(
                f"  minted and recorded {entry.key} (identity {entry.identity.name!r})\n"
            )

    def check_tokens(self) -> None:
        """Raise unless km's token reads the project's environments and
        each token km records lists ``/`` in each of them."""
        project_id, token = self._credentials()
        with self._admin(token) as km:
            project_envs = km.list_environments(project_id)
        if not project_envs:  # a check that reads nothing proves nothing
            raise RuntimeError(f"project {project_id} lists no environments to read")
        for key, _name in _TOKENS:
            recorded = self._get(key)
            if not recorded:
                continue
            for env in project_envs:
                try:
                    with self._project_client(recorded, project_id, env) as client:
                        client.list("/")
                except RuntimeError as err:
                    raise RuntimeError(f"{key} in env {env}: {describe_error(err)}") from err

    def revoke_old_tokens(self, admin: InfisicalAdmin, plan: list[TokenPlan]) -> None:
        """Revoke the token records that ``plan`` found live before km
        minted the new ones. km lists no records after it mints, so a
        mint cannot take an identity past what :meth:`token_plan` saw."""
        for entry in plan:
            for record_id in entry.old_ids:
                admin.revoke_token(record_id)
                sys.stderr.write(f"  revoked token record {record_id} ({entry.key})\n")

    def close(self) -> None:
        for c in self._clients.values():
            c.close()
        self._clients.clear()

    # --- validate ---

    def validate(
        self,
        *,
        slug: str,
        section: Mapping[str, Any],
        secrets: Mapping[str, Any] | None = None,
    ) -> list[str]:
        errors: list[str] = []
        if not isinstance(section, Mapping):
            return ["must be a mapping"]
        for key, value in section.items():
            if isinstance(key, str) and key.startswith("_"):
                # Reserved meta keys (none defined today). Silently skip.
                continue
            if not isinstance(key, str) or not key:
                errors.append(f"key must be a non-empty env name (got {key!r})")
                continue
            env_name = key
            if not isinstance(value, Mapping):
                errors.append(
                    f"[{env_name!r}] must be a mapping of "
                    f"local_name → infisical_path (got {type(value).__name__}). "
                    "The supported shape is env-parent — list every secret "
                    "under every env it should exist in, repeating as needed."
                )
                continue
            for local_name, ipath in value.items():
                if not isinstance(local_name, str) or not local_name:
                    errors.append(
                        f"[{env_name!r}] key must be a "
                        f"non-empty local secret name (got {local_name!r})"
                    )
                    continue
                if not isinstance(ipath, str) or not ipath.startswith("/"):
                    errors.append(
                        f"[{env_name!r}][{local_name!r}]: "
                        f"path must be a string starting with '/' (got {ipath!r})"
                    )
                # A glob key names the secrets it matches, possibly none.
                if secrets and "*" not in local_name and local_name not in secrets:
                    errors.append(f"[{env_name!r}][{local_name!r}]: names no secret in `secrets:`")
        return errors

    # --- publish ---

    def publish(
        self,
        *,
        slug: str,
        env: str,
        secrets: Mapping[str, str],
        section: Mapping[str, Any],
        dry_run: bool,
        names: Collection[str] | None = None,
    ) -> PublishResult:
        env_map = section.get(env)
        if not isinstance(env_map, Mapping):
            return PublishResult(written=0, skipped=0, failed=0)

        ok = 0
        skipped = 0
        fail = 0

        for local_name, full_path in _resolve_addresses(env_map, secrets.keys()):
            if names is not None and local_name not in names:
                continue
            if local_name not in secrets:
                sys.stderr.write(
                    f"  {slug}: infisical entry for '{local_name}' "
                    "has no matching secret; skipped\n"
                )
                skipped += 1
                continue
            value = secrets[local_name]
            if value is None or value == "":
                sys.stderr.write(f"  {slug}: secret '{local_name}' is empty; skipped\n")
                skipped += 1
                continue
            secret_name, folder = _split_full_path(full_path)
            if dry_run:
                sys.stderr.write(
                    f"  [dry-run] would write env={env} path={folder} name={secret_name}\n"
                )
                ok += 1
                continue
            try:
                self._client_for(env).set(secret_name, str(value), folder)
                ok += 1
            except Exception as err:
                sys.stderr.write(
                    f"  ERROR writing {folder}/{secret_name} (env={env}): {describe_error(err)}\n"
                )
                fail += 1

        return PublishResult(written=ok, skipped=skipped, failed=fail)

    # --- unpublish ---

    def unpublish(
        self,
        *,
        slug: str,
        section: Mapping[str, Any],
        names: list[str],
        envs: list[str] | None = None,
        dry_run: bool = False,
    ) -> PublishResult:
        deleted = 0
        failed = 0
        name_set = set(names)
        if not name_set:
            return PublishResult(written=0, skipped=0, failed=0)
        for env_name, env_map in section.items():
            if not isinstance(env_name, str) or env_name.startswith("_"):
                continue
            if envs is not None and env_name not in envs:
                continue
            if not isinstance(env_map, Mapping):
                continue
            for local_name, full_path in _resolve_addresses(env_map, name_set):
                if local_name not in name_set:
                    continue
                secret_name, folder = _split_full_path(full_path)
                if dry_run:
                    sys.stderr.write(
                        f"  [dry-run] would delete env={env_name} path={folder} name={secret_name}\n"
                    )
                    deleted += 1
                    continue
                try:
                    self._client_for(env_name).delete(secret_name, folder)
                    deleted += 1
                except Exception as err:
                    sys.stderr.write(
                        f"  ERROR deleting {folder}/{secret_name} (env={env_name}): {describe_error(err)}\n"
                    )
                    failed += 1
        return PublishResult(written=deleted, skipped=0, failed=failed)

    # --- collect ---

    def collect(
        self,
        *,
        env: str,
        manifests: list[ManifestRef],
    ) -> CollectResult:
        client = self._client_for(env)
        runtime_infos = client.list("/", recursive=True)
        runtime: dict[tuple[str, str], str] = {}
        for info in runtime_infos:
            key = _coerce_runtime_key(info.path, info.name)
            runtime[key] = info.value

        entries: list[CollectedEntry] = []
        claimed: set[tuple[str, str]] = set()

        for ref in manifests:
            env_map = ref.section.get(env)
            if not isinstance(env_map, Mapping):
                continue
            for local_name, full_path in _resolve_addresses(env_map, ref.secrets.keys()):
                secret_name, folder = _split_full_path(full_path)
                key = (folder, secret_name)
                claimed.add(key)
                manifest_value = ref.secrets.get(local_name)
                manifest_value_str = None if manifest_value is None else str(manifest_value)
                if key in runtime:
                    runtime_value = runtime[key]
                    if manifest_value_str is None or manifest_value_str == "":
                        entries.append(
                            CollectedEntry(
                                state="same",
                                slug=ref.slug,
                                local_name=local_name,
                                store_address=full_path,
                                value=runtime_value,
                            )
                        )
                    elif manifest_value_str == runtime_value:
                        entries.append(
                            CollectedEntry(
                                state="same",
                                slug=ref.slug,
                                local_name=local_name,
                                store_address=full_path,
                                value=runtime_value,
                            )
                        )
                    else:
                        entries.append(
                            CollectedEntry(
                                state="differs",
                                slug=ref.slug,
                                local_name=local_name,
                                store_address=full_path,
                                value=runtime_value,
                                manifest_value=manifest_value_str,
                            )
                        )
                else:
                    entries.append(
                        CollectedEntry(
                            state="manifest_only",
                            slug=ref.slug,
                            local_name=local_name,
                            store_address=full_path,
                            value=manifest_value_str or "",
                        )
                    )

        for key, runtime_value in sorted(runtime.items()):
            if key in claimed:
                continue
            folder, secret_name = key
            store_address = f"{folder}/{secret_name}" if folder != "/" else f"/{secret_name}"
            entries.append(
                CollectedEntry(
                    state="store_only",
                    slug=None,
                    local_name=None,
                    store_address=store_address,
                    value=runtime_value,
                )
            )

        return CollectResult(entries=entries)


__all__ = ["InfisicalPublisher", "check_config"]
