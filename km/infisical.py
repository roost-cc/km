"""Infisical HTTP client.

Port of `src/adapters/infisical.js` — matches the post-S-305 public surface
(no tag methods). Uses `httpx.Client` for synchronous connection-pooled
HTTP — the CLI is linear so there's no throughput gain from asyncio.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urljoin

import httpx
import jwt

from km.errors import describe_error
from km.http_auth import header_token

ALREADY_EXISTS_RE = re.compile(r"already exists", re.IGNORECASE)


def signed_with(token: str, secret: str) -> bool:
    """Whether ``secret`` signed the JWT ``token``. Infisical signs every
    token it issues with its ``AUTH_SECRET`` (HS256), so a token it issues
    now shows which secret it runs on. Raises :class:`RuntimeError` when
    ``token`` is not an HS256 JWT."""
    try:
        jwt.PyJWS().decode(token, secret, algorithms=["HS256"])
    except jwt.InvalidSignatureError:
        return False
    except jwt.PyJWTError as err:
        raise RuntimeError(f"Infisical's token is not an HS256 JWT: {describe_error(err)}") from err
    return True


@dataclass
class SecretMetadata:
    updated_at: str
    comment: str


@dataclass
class SecretInfo:
    name: str
    path: str
    value: str
    metadata: SecretMetadata


class InfisicalClient:
    """Synchronous Infisical HTTP client.

    Host/token/project/environment are fixed at construction; methods
    accept only the per-call identifying data.
    """

    def __init__(
        self,
        *,
        host: str,
        token: str,
        project_id: str,
        environment: str,
    ) -> None:
        self.host = host.rstrip("/")
        self.token = token
        self.project_id = project_id
        self.environment = environment
        self._client = httpx.Client(
            headers={
                "Authorization": f"Bearer {header_token(token, 'the Infisical token')}",
                "Content-Type": "application/json",
            },
            timeout=30.0,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> InfisicalClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _url(self, path: str, params: dict[str, Any] | None = None) -> str:
        full = urljoin(self.host + "/", path.lstrip("/"))
        if params:
            clean = {k: str(v) for k, v in params.items() if v is not None}
            if clean:
                full += "?" + urlencode(clean)
        return full

    @staticmethod
    def _parse_secret(raw: dict[str, Any]) -> SecretInfo:
        return SecretInfo(
            name=raw["secretKey"],
            path=raw.get("secretPath") or "/",
            value=raw.get("secretValue") or "",
            metadata=SecretMetadata(
                updated_at=raw.get("updatedAt") or "",
                comment=raw.get("secretComment") or "",
            ),
        )

    # --- secret CRUD ---

    def list(self, path: str, *, recursive: bool = False) -> list[SecretInfo]:
        url = self._url(
            "/api/v3/secrets/raw",
            {
                "workspaceId": self.project_id,
                "environment": self.environment,
                "secretPath": path,
                "recursive": "true" if recursive else "false",
            },
        )
        res = self._client.get(url)
        if res.status_code >= 400:
            raise RuntimeError(f"Failed to list secrets: {res.status_code} {res.text}")
        data = res.json()
        return [self._parse_secret(s) for s in data.get("secrets", [])]

    def get(self, name: str, path: str) -> SecretInfo | None:
        url = self._url(
            f"/api/v3/secrets/raw/{quote(name, safe='')}",
            {
                "workspaceId": self.project_id,
                "environment": self.environment,
                "secretPath": path,
            },
        )
        res = self._client.get(url)
        if res.status_code == 404:
            return None
        if res.status_code >= 400:
            raise RuntimeError(f'Failed to get secret "{name}": {res.status_code} {res.text}')
        data = res.json()
        return self._parse_secret(data["secret"])

    def set(
        self,
        name: str,
        value: str,
        path: str,
        *,
        comment: str | None = None,
    ) -> None:
        existing = self.get(name, path)
        endpoint = f"/api/v3/secrets/raw/{quote(name, safe='')}"
        body: dict[str, Any] = {
            "workspaceId": self.project_id,
            "environment": self.environment,
            "secretPath": path,
            "secretValue": value,
        }
        if comment is not None:
            body["secretComment"] = comment

        if existing is not None:
            res = self._client.patch(self._url(endpoint), json=body)
            if res.status_code >= 400:
                raise RuntimeError(
                    f'Failed to update secret "{name}": {res.status_code} {res.text}'
                )
        else:
            if path != "/":
                self.create_folder(path)
            body["type"] = "shared"
            res = self._client.post(self._url(endpoint), json=body)
            if res.status_code >= 400:
                raise RuntimeError(
                    f'Failed to create secret "{name}": {res.status_code} {res.text}'
                )

    def delete(self, name: str, path: str) -> None:
        endpoint = f"/api/v3/secrets/raw/{quote(name, safe='')}"
        res = self._client.request(
            "DELETE",
            self._url(endpoint),
            json={
                "workspaceId": self.project_id,
                "environment": self.environment,
                "secretPath": path,
            },
        )
        if res.status_code == 404:
            return
        if res.status_code >= 400:
            raise RuntimeError(f'Failed to delete secret "{name}": {res.status_code} {res.text}')

    # --- workspace metadata ---

    def list_environments(self) -> list[str]:
        """Return the workspace's environment slugs (e.g. ['dev', 'prod']).

        Doesn't depend on ``self.environment`` — workspace metadata is
        global. Sorted for stable output.
        """
        url = self._url(f"/api/v1/workspace/{quote(self.project_id, safe='')}")
        res = self._client.get(url)
        if res.status_code >= 400:
            raise RuntimeError(
                f"Failed to list workspace environments: {res.status_code} {res.text}"
            )
        data = res.json()
        workspace = data.get("workspace") or data
        envs = workspace.get("environments") or []
        slugs: list[str] = []
        for e in envs:
            if isinstance(e, dict):
                slug = e.get("slug") or e.get("name")
                if isinstance(slug, str) and slug:
                    slugs.append(slug)
        return sorted(slugs)

    # --- folder CRUD ---

    def create_folder(self, path: str) -> None:
        """Create a folder (and any missing ancestors) at ``path``. Idempotent.

        Treats 400/409 "already exists" as success so speculative calls are
        safe. `/` is a no-op.
        """
        if not isinstance(path, str) or not path.startswith("/"):
            raise TypeError("path must be an absolute string starting with /")
        segments = [s for s in path.split("/") if s]
        directory = "/"
        for name in segments:
            res = self._client.post(
                self._url("/api/v1/folders"),
                json={
                    "workspaceId": self.project_id,
                    "environment": self.environment,
                    "directory": directory,
                    "name": name,
                },
            )
            if res.status_code >= 400:
                body = res.text
                already = (
                    res.status_code in (400, 409) and ALREADY_EXISTS_RE.search(body) is not None
                )
                if not already:
                    full = f"{directory}{'' if directory.endswith('/') else '/'}{name}"
                    raise RuntimeError(
                        f'Failed to create folder "{full}": {res.status_code} {body}'
                    )
            directory = f"/{name}" if directory == "/" else f"{directory}/{name}"

    def list_folders(self, path: str) -> list[dict[str, str]]:
        url = self._url(
            "/api/v1/folders",
            {
                "workspaceId": self.project_id,
                "environment": self.environment,
                "path": path,
            },
        )
        res = self._client.get(url)
        if res.status_code >= 400:
            raise RuntimeError(f'Failed to list folders at "{path}": {res.status_code} {res.text}')
        data = res.json()
        return [
            {"id": f.get("id") or f.get("_id"), "name": f["name"]} for f in data.get("folders", [])
        ]

    def delete_folder(self, path: str) -> None:
        """Delete the folder at ``path``. Idempotent: missing folder is success."""
        if not isinstance(path, str) or not path.startswith("/") or path == "/":
            raise TypeError("path must be an absolute non-root string starting with /")
        idx = path.rfind("/")
        parent = "/" if idx == 0 else path[:idx]
        name = path[idx + 1 :]

        siblings = self.list_folders(parent)
        match = next((f for f in siblings if f["name"] == name), None)
        if match is None:
            return  # already gone

        res = self._client.request(
            "DELETE",
            self._url(f"/api/v1/folders/{quote(str(match['id']), safe='')}"),
            json={
                "workspaceId": self.project_id,
                "environment": self.environment,
                "path": parent,
            },
        )
        if res.status_code == 404:
            return
        if res.status_code >= 400:
            raise RuntimeError(f'Failed to delete folder "{path}": {res.status_code} {res.text}')


@dataclass
class Bootstrap:
    """What ``POST /api/v1/admin/bootstrap`` returns that km keeps."""

    org_id: str
    token: str  # the instance admin identity's Token Auth token


@dataclass
class Identity:
    id: str
    name: str
    auth_methods: list[str]


@dataclass
class Token:
    """A Token Auth token that :meth:`InfisicalAdmin.create_token` minted."""

    id: str  # the token record's id (``tokenData.id``)
    access_token: str  # the JWT


@dataclass
class TokenRecord:
    """One Token Auth token record of an identity (no JWT: Infisical shows
    a token once, when it is minted)."""

    id: str
    name: str
    revoked: bool


def _token_record(identity_id: str, t: Any) -> TokenRecord:
    """One listed record. km revokes by these, so it refuses a record
    without a string id or a boolean ``isAccessTokenRevoked``."""
    if (
        not isinstance(t, dict)
        or not isinstance(t.get("id"), str)
        or not t["id"]
        or not isinstance(t.get("isAccessTokenRevoked"), bool)
    ):
        raise RuntimeError(
            f"Infisical listed a Token Auth token record of identity {identity_id} without a "
            "string `id` and a boolean `isAccessTokenRevoked`"
        )
    return TokenRecord(id=t["id"], name=t.get("name") or "", revoked=t["isAccessTokenRevoked"])


class TokenRecordLimit(RuntimeError):
    """An identity has more Token Auth token records than Infisical lists.

    Infisical deletes revoked records in its resource cleanup, which runs
    at each full hour, so a retry after it can succeed."""

    def __init__(self, identity_id: str) -> None:
        super().__init__(
            f"identity {identity_id} has 200 or more Token Auth token records, and Infisical "
            "lists at most 200: km cannot see each live token. Infisical deletes revoked "
            "records at each full hour; rerun this command after the next full hour"
        )


@dataclass
class RootKey:
    """The instance's root-key labels (``GET /api/v1/admin/encryption/root-key``).

    ``active`` wraps the KMS root key now; ``staged`` is a rotation that no
    instance has started with yet; ``expiring`` is the key the last
    promotion replaced, which an instance can still start with until
    ``expiring_expires_at``.
    """

    active_label: str | None
    staged_label: str | None
    expiring_label: str | None
    expiring_expires_at: str | None


@dataclass
class RootKeyRotation:
    """A new ``ENCRYPTION_KEY`` (``POST …/root-key/rotations``). Infisical
    returns ``key`` once; ``removes_label`` is the expiring key that the
    promotion of this one removes."""

    label: str
    key: str
    removes_label: str | None


class InfisicalAdmin:
    """Instance and organisation calls: no fixed project or environment.

    ``token`` is optional because the two instance-setup calls
    (:meth:`is_initialized`, :meth:`bootstrap`) are unauthenticated; every
    other call needs an identity allowed to create projects and
    identities in the organisation (the bootstrap identity) or, for the
    project calls, a project admin.
    """

    def __init__(self, *, host: str, token: str | None = None) -> None:
        self.host = host.rstrip("/")
        self.token = token
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {header_token(token, 'the Infisical token')}"
        self._client = httpx.Client(headers=headers, timeout=30.0)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> InfisicalAdmin:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _url(self, path: str) -> str:
        return urljoin(self.host + "/", path.lstrip("/"))

    def _call(self, method: str, path: str, what: str, **kw: Any) -> dict[str, Any]:
        res = self._client.request(method, self._url(path), **kw)
        if res.status_code >= 400:
            raise RuntimeError(f"Failed to {what}: {res.status_code} {res.text}")
        return res.json()

    # --- instance ---

    def is_initialized(self) -> bool:
        """Whether the instance has an admin (``GET /api/v1/admin/config``)."""
        data = self._call("GET", "/api/v1/admin/config", "read the instance config")
        return bool((data.get("config") or {}).get("initialized"))

    def bootstrap(self, *, email: str, password: str, organization: str) -> Bootstrap:
        """Create the instance's admin user, organisation and admin identity.

        Infisical answers 400 "already been set up" on a second call; km
        checks :meth:`is_initialized` first.
        """
        data = self._call(
            "POST",
            "/api/v1/admin/bootstrap",
            "bootstrap the instance",
            json={"email": email, "password": password, "organization": organization},
        )
        return Bootstrap(
            org_id=data["organization"]["id"],
            token=data["identity"]["credentials"]["token"],
        )

    # --- projects and environments ---

    def create_project(self, name: str) -> str:
        """Create a secret-manager project; return its id."""
        data = self._call(
            "POST",
            "/api/v2/workspace",
            f'create project "{name}"',
            json={"projectName": name, "type": "secret-manager"},
        )
        return data["project"]["id"]

    def list_environments(self, project_id: str) -> list[str]:
        """The project's environment slugs, sorted."""
        data = self._call(
            "GET",
            f"/api/v1/workspace/{quote(project_id, safe='')}",
            "list project environments",
        )
        envs = (data.get("workspace") or {}).get("environments") or []
        return sorted(e["slug"] for e in envs if isinstance(e, dict) and e.get("slug"))

    def create_environment(self, project_id: str, slug: str) -> None:
        self._call(
            "POST",
            f"/api/v1/workspace/{quote(project_id, safe='')}/environments",
            f'create environment "{slug}"',
            json={"name": slug, "slug": slug},
        )

    # --- machine identities ---

    def list_identities(self, org_id: str) -> list[Identity]:
        data = self._call(
            "GET",
            f"/api/v2/organizations/{quote(org_id, safe='')}/identity-memberships",
            "list machine identities",
            params={"limit": 1000},
        )
        out: list[Identity] = []
        for m in data.get("identityMemberships") or []:
            ident = m.get("identity") or {}
            out.append(
                Identity(
                    id=ident.get("id") or m.get("identityId"),
                    name=ident.get("name") or "",
                    auth_methods=list(ident.get("authMethods") or []),
                )
            )
        return out

    def create_identity(self, name: str, org_id: str) -> str:
        """Create an organisation identity with no organisation access
        (its access comes from project membership); return its id."""
        data = self._call(
            "POST",
            "/api/v1/identities",
            f'create machine identity "{name}"',
            json={"name": name, "organizationId": org_id, "role": "no-access"},
        )
        return data["identity"]["id"]

    def attach_token_auth(self, identity_id: str) -> None:
        """Attach Token Auth with non-expiring, unlimited-use tokens."""
        self._call(
            "POST",
            f"/api/v1/auth/token-auth/identities/{quote(identity_id, safe='')}",
            "attach Token Auth",
            json={
                "accessTokenTTL": 0,
                "accessTokenMaxTTL": 0,
                "accessTokenNumUsesLimit": 0,
                "accessTokenTrustedIps": [{"ipAddress": "0.0.0.0/0"}, {"ipAddress": "::/0"}],
            },
        )

    def create_token(self, identity_id: str, name: str) -> Token:
        """Mint a Token Auth token for the identity."""
        data = self._call(
            "POST",
            f"/api/v1/auth/token-auth/identities/{quote(identity_id, safe='')}/tokens",
            "create a Token Auth token",
            json={"name": name},
        )
        return Token(id=data["tokenData"]["id"], access_token=data["accessToken"])

    def list_tokens(self, identity_id: str) -> list[TokenRecord]:
        """Every Token Auth token record of the identity, revoked ones too
        (Infisical keeps a revoked record and marks it).

        Infisical accepts a limit and an offset of at most 100 each, so km
        can see at most 200 records. Raises :class:`TokenRecordLimit` when
        the identity has 200 or more: km cannot tell whether a record it
        does not see is live."""
        out: list[TokenRecord] = []
        page = 100
        for offset in (0, page):
            data = self._call(
                "GET",
                f"/api/v1/auth/token-auth/identities/{quote(identity_id, safe='')}/tokens",
                "list Token Auth tokens",
                params={"limit": page, "offset": offset},
            )
            batch = data.get("tokens") if isinstance(data, dict) else None
            if not isinstance(batch, list):
                raise RuntimeError(
                    f"Infisical's token list of identity {identity_id} has no `tokens` list"
                )
            out.extend(_token_record(identity_id, t) for t in batch)
            if len(batch) < page:
                return out
        raise TokenRecordLimit(identity_id)

    def revoke_token(self, token_id: str) -> None:
        # An empty body with the client's JSON content type gets a 500.
        self._call(
            "POST",
            f"/api/v1/auth/token-auth/tokens/{quote(token_id, safe='')}/revoke",
            "revoke a Token Auth token",
            json={},
        )

    # --- instance admin (a user token from :meth:`login`) ---

    def login(self, email: str, password: str, org_id: str) -> str:
        """Log in as an instance admin; return a token scoped to ``org_id``.

        The login token carries no organisation, and the root-key and
        Token Auth routes refuse such a token, so km selects the
        organisation with it. Raises :class:`RuntimeError` naming
        ``email`` when the user has MFA (Infisical then issues no usable
        token) or is not an instance admin.
        """
        login = self._call(
            "POST",
            "/api/v3/auth/login",
            f"log in as {email}",
            json={"email": email, "password": password},
        )
        auth = {
            "Authorization": f"Bearer {header_token(login['accessToken'], 'the Infisical login token')}"
        }
        selected = self._call(
            "POST",
            "/api/v3/auth/select-organization",
            f"select organisation {org_id} as {email}",
            json={"organizationId": org_id},
            headers=auth,
        )
        if selected.get("isMfaEnabled"):
            raise RuntimeError(
                f"{email} has MFA, so Infisical issues km no token; "
                "km needs an instance admin without MFA"
            )
        token = selected["token"]
        user = self._call(
            "GET",
            "/api/v1/user",
            f"read the user {email}",
            headers={
                "Authorization": f"Bearer {header_token(token, 'the Infisical organisation token')}"
            },
        )
        if not (user.get("user") or {}).get("superAdmin"):
            raise RuntimeError(f"{email} is not an instance admin of {self.host}")
        return token

    def wait_ready(self, timeout_s: float) -> None:
        """Poll ``GET /api/status`` until it answers 200."""
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                if self._client.get(self._url("/api/status"), timeout=5.0).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError(f"Infisical at {self.host} was not ready after {timeout_s:.0f}s")
            time.sleep(2)

    def root_key(self) -> RootKey:
        data = self._call("GET", "/api/v1/admin/encryption/root-key", "read the root key")
        root = data.get("rootKey") if isinstance(data, dict) else None
        # Infisical's schema requires both: without them km would read "no
        # active key" and start a rotation instead of finishing one.
        if not isinstance(root, dict) or not isinstance(root.get("active"), dict):
            raise RuntimeError("Infisical's root-key answer has no `rootKey.active`")
        active = root["active"]
        staged = root.get("staged") or {}
        expiring = root.get("expiring") or {}
        return RootKey(
            active_label=active.get("label"),
            staged_label=staged.get("label"),
            expiring_label=expiring.get("label"),
            expiring_expires_at=expiring.get("expiresAt"),
        )

    def rotate_root_key(self) -> RootKeyRotation:
        """Create a new ``ENCRYPTION_KEY``; it replaces a staged one."""
        data = self._call(
            "POST",
            "/api/v1/admin/encryption/root-key/rotations",
            "create a root-key rotation",
            json={"replaceStaged": True},
        )
        rotation = data["rotation"]
        return RootKeyRotation(
            label=rotation["label"],
            key=rotation["key"],
            removes_label=(rotation.get("removesExpiringKey") or {}).get("label"),
        )

    def project_identity_roles(self, project_id: str) -> dict[str, list[str]]:
        """identity id → its role slugs in the project."""
        data = self._call(
            "GET",
            f"/api/v2/workspace/{quote(project_id, safe='')}/identity-memberships",
            "list project identities",
        )
        out: dict[str, list[str]] = {}
        for m in data.get("identityMemberships") or []:
            out[m["identityId"]] = [r.get("role") for r in m.get("roles") or []]
        return out

    def add_identity_to_project(self, project_id: str, identity_id: str, role: str) -> None:
        self._call(
            "POST",
            f"/api/v2/workspace/{quote(project_id, safe='')}/identity-memberships/"
            f"{quote(identity_id, safe='')}",
            f'add identity to the project as "{role}"',
            json={"role": role},
        )
