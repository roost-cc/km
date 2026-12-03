"""An in-memory Infisical instance: the :class:`km.infisical.InfisicalAdmin`
surface that ensure and the rotate commands use.

Shared by ``publishers_infisical_unit_test.py`` and
``infisical_rotate_unit_test.py``. ``tokens`` holds the tokens the
instance accepts now; a restart with a new ``AUTH_SECRET``
(:meth:`FakeAdmin.restart`) empties it, as a new secret invalidates every
signature. ``records`` holds each identity's Token Auth token records,
which outlive the secret, as Infisical's do.
"""

from __future__ import annotations

import warnings
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jwt
import yaml
from jwt.warnings import InsecureKeyLengthWarning

from km.infisical import (
    Bootstrap,
    Identity,
    RootKey,
    RootKeyRotation,
    Token,
    TokenRecord,
    TokenRecordLimit,
)
from km.refs import Loader

ADMIN_IDENTITY = "Instance Admin Identity"

# The infisical destination's `credentials:` node in the tests' projects.
CREDENTIALS = "manifests/infisical/t.yaml#/secrets"


def credentials_manifest(project_dir: Path, secrets: dict[str, str] | None = None) -> Path:
    """Write the manifest that :data:`CREDENTIALS` names, its ``secrets:``
    being ``secrets`` (null when there are none); return its path."""
    path = project_dir / "manifests" / "infisical" / "t.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"service": "infisical", "secrets": secrets or None}))
    return path


def bind(pub: Any, project_dir: Path) -> None:
    """Bind ``pub`` to the project at ``project_dir`` as the loader does,
    with a loader of its own (one km run)."""
    pub.bind_config(SimpleNamespace(path=project_dir / "config.yaml", loader=Loader(project_dir)))


def recorded(manifest: Path) -> dict[str, Any]:
    """The ``secrets:`` of the manifest at ``manifest``, as on disk."""
    return yaml.safe_load(manifest.read_text()).get("secrets") or {}


class FakeAdmin:
    def __init__(self, *, initialized: bool = False) -> None:
        self.initialized = initialized
        self.projects: dict[str, set[str]] = {}
        self.identities: dict[str, Identity] = {}
        self.roles: dict[tuple[str, str], list[str]] = {}
        self.tokens: dict[str, str] = {}  # live token → identity id
        self.records: dict[str, list[TokenRecord]] = {}  # identity id → its records
        self.record_of: dict[str, str] = {}  # token → its record id
        self.calls: list[str] = []  # mutating calls, in order
        self.minted = 0
        # The instance admin user and what it may do.
        self.users: dict[str, dict[str, Any]] = {}
        self.user_tokens: set[str] = set()
        # The master keys the instance runs on.
        self.auth_secret = "secret-0"
        self.keys: dict[str, str] = {"label-0": "key-0"}
        self.active = "label-0"
        self.staged: str | None = None
        self.expiring: str | None = None
        self.hsm = False
        self.rotations = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    # --- sessions: a client bound to a token ---

    def session(self, token: str | None) -> _Session:
        """What ``InfisicalPublisher._admin(token)`` returns: every call but
        the unauthenticated ones needs a token the instance accepts."""
        return _Session(self, token)

    def reader(self, token: str) -> _Reader:
        """What ``InfisicalPublisher._project_client`` returns."""
        return _Reader(self, token)

    def authorize(self, token: str) -> None:
        if token not in self.tokens and token not in self.user_tokens:
            raise RuntimeError("401 Token verification failed")

    # --- instance ---

    def is_initialized(self) -> bool:
        return self.initialized

    def bootstrap(self, *, email: str, password: str, organization: str) -> Bootstrap:
        assert not self.initialized
        assert len(password) >= 14
        self.initialized = True
        self.calls.append(f"bootstrap {email} {organization}")
        self.users[email] = {"password": password, "mfa": False, "super_admin": True}
        self.identities["admin-id"] = Identity(
            id="admin-id", name=ADMIN_IDENTITY, auth_methods=["token-auth"]
        )
        self._record("admin-tok", "admin-id")
        return Bootstrap(org_id="org-1", token="admin-tok")

    def login(self, email: str, password: str, org_id: str) -> str:
        user = self.users.get(email)
        if user is None or user["password"] != password:
            raise RuntimeError(f"Failed to log in as {email}: 400 Login failed")
        if user["mfa"]:
            raise RuntimeError(f"{email} has MFA, so Infisical issues km no token")
        if not user["super_admin"]:
            raise RuntimeError(f"{email} is not an instance admin")
        # Signed with the secret the instance runs on, as Infisical's are.
        with warnings.catch_warnings():  # the first secret is a short label
            warnings.simplefilter("ignore", InsecureKeyLengthWarning)
            token = jwt.encode({"n": len(self.user_tokens)}, self.auth_secret, algorithm="HS256")
        self.user_tokens.add(token)
        return token

    def wait_ready(self, timeout_s: float) -> None:
        return

    def restart(self, *, encryption_key: str, auth_secret: str) -> None:
        """Start the instance on these keys, as the restart after a render does."""
        if self.staged is not None and encryption_key == self.keys[self.staged]:
            if self.expiring is not None:
                del self.keys[self.expiring]
            self.expiring, self.active, self.staged = self.active, self.staged, None
        elif encryption_key not in (self.keys[self.active], self.keys.get(self.expiring or "")):
            raise RuntimeError("the instance cannot start: unknown ENCRYPTION_KEY")
        if auth_secret != self.auth_secret:
            self.auth_secret = auth_secret
            self.tokens.clear()
            self.user_tokens.clear()

    # --- root key ---

    def root_key(self) -> RootKey:
        return RootKey(
            active_label=self.active,
            staged_label=self.staged,
            expiring_label=self.expiring,
            expiring_expires_at="2026-12-09T00:00:00Z" if self.expiring else None,
        )

    def rotate_root_key(self) -> RootKeyRotation:
        if self.hsm:
            raise RuntimeError(
                "Failed to create a root-key rotation: 400 This instance wraps its root key "
                "with an HSM"
            )
        self.rotations += 1
        label, key = f"label-{self.rotations}", f"key-{self.rotations}"
        if self.staged is not None:
            del self.keys[self.staged]
        self.keys[label] = key
        self.staged = label
        self.calls.append(f"rotate {label}")
        return RootKeyRotation(label=label, key=key, removes_label=self.expiring)

    # --- projects and environments ---

    def create_project(self, name: str) -> str:
        pid = f"proj-{len(self.projects) + 1}"
        self.projects[pid] = {"dev", "staging", "prod"}
        self.calls.append(f"project {name}")
        return pid

    def list_environments(self, project_id: str) -> list[str]:
        return sorted(self.projects[project_id])

    def create_environment(self, project_id: str, slug: str) -> None:
        self.projects[project_id].add(slug)
        self.calls.append(f"env {slug}")

    # --- machine identities ---

    def list_identities(self, org_id: str) -> list[Identity]:
        return list(self.identities.values())

    def create_identity(self, name: str, org_id: str) -> str:
        iid = f"id-{name}"
        self.identities[iid] = Identity(id=iid, name=name, auth_methods=[])
        self.calls.append(f"identity {name}")
        return iid

    def attach_token_auth(self, identity_id: str) -> None:
        self.identities[identity_id].auth_methods.append("token-auth")
        self.calls.append(f"token-auth {identity_id}")

    def create_token(self, identity_id: str, name: str) -> Token:
        tok = f"tok-{identity_id}-{self.minted}"
        self.minted += 1
        record = self._record(tok, identity_id, name)
        self.calls.append(f"token {identity_id}")
        return Token(id=record, access_token=tok)

    def _record(self, tok: str, identity_id: str, name: str = "") -> str:
        record = f"rec-{tok}"
        self.tokens[tok] = identity_id
        self.record_of[tok] = record
        self.records.setdefault(identity_id, []).append(
            TokenRecord(id=record, name=name, revoked=False)
        )
        return record

    def list_tokens(self, identity_id: str) -> list[TokenRecord]:
        records = list(self.records.get(identity_id, []))
        if len(records) >= 200:  # as InfisicalAdmin.list_tokens: Infisical lists 200 at most
            raise TokenRecordLimit(identity_id)
        return records

    def cleanup(self) -> None:
        """Infisical's hourly resource cleanup: it deletes revoked records."""
        for identity_id, records in self.records.items():
            self.records[identity_id] = [r for r in records if not r.revoked]

    def live_records(self, identity_id: str) -> list[str]:
        return [r.id for r in self.records.get(identity_id, []) if not r.revoked]

    def revoke_token(self, token_id: str) -> None:
        for records in self.records.values():
            for i, r in enumerate(records):
                if r.id == token_id:
                    assert not r.revoked, f"{token_id} is already revoked"
                    records[i] = TokenRecord(id=r.id, name=r.name, revoked=True)
        for tok, record in self.record_of.items():
            if record == token_id:
                self.tokens.pop(tok, None)
        self.calls.append(f"revoke {token_id}")

    def project_identity_roles(self, project_id: str) -> dict[str, list[str]]:
        return {i: r for (p, i), r in self.roles.items() if p == project_id}

    def add_identity_to_project(self, project_id: str, identity_id: str, role: str) -> None:
        self.roles[(project_id, identity_id)] = [role]
        self.calls.append(f"member {identity_id} {role}")


_UNAUTHENTICATED = frozenset({"is_initialized", "bootstrap", "login", "wait_ready"})


class _Session:
    def __init__(self, fake: FakeAdmin, token: str | None) -> None:
        self._fake = fake
        self.token = token  # as InfisicalAdmin.token

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def close(self) -> None:
        pass

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._fake, name)
        if name in _UNAUTHENTICATED or not callable(attr):
            return attr

        def call(*args: Any, **kw: Any) -> Any:
            if self.token is None:
                raise RuntimeError(f"401 {name} needs a token")
            self._fake.authorize(self.token)
            return attr(*args, **kw)

        return call


class _Reader:
    """A project client reading with one token."""

    def __init__(self, fake: FakeAdmin, token: str) -> None:
        self._fake = fake
        self._token = token

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def list(self, path: str, *, recursive: bool = False) -> list:
        self._fake.authorize(self._token)
        return []


__all__ = ["ADMIN_IDENTITY", "FakeAdmin"]
