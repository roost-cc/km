"""CloudflareWorkerPublisher — sets Cloudflare Worker secrets through Cloudflare's API.

Destination configuration (a ``targets.<target>`` entry)::

    - publisher: cloudflare_worker
      envs: [prod]
      account_id: c10318540b7aba8e13f5836e5390862c
      api_token: cloudflare-workers:api_token

``account_id`` is the Cloudflare account that owns the Workers.
``api_token`` is a ``<manifest slug>:<secret>`` reference to the API
token km calls Cloudflare with (an account-owned token with
``Workers Scripts:Edit``). km reads it from that manifest, which must
declare it, with the target's per-target values laid over it. The
manifest need not be in the target's ``manifests:``, unless the target
gives the token a per-target value: ``km publish`` rejects a per-target
value for a manifest the target does not list.

Manifest section shape (env-parent): each env maps a local secret name
to the address ``<worker>/<VARIABLE>``::

    publishers:
      cloudflare_worker:
        prod:
          signing_key: paraph-tsa/TSA_SIGNING_KEY
          signing_cert: paraph-tsa/TSA_SIGNING_CERT

A secret that no env body names is never sent.

The two API calls, on ``/accounts/<account_id>/workers/scripts/<worker>/secrets``:

- ``PUT`` with ``{"name": <VARIABLE>, "text": <value>, "type": "secret_text"}``
  sets one secret (:meth:`CloudflareWorkerPublisher.publish`).
- ``GET`` lists the Worker's secret names
  (:meth:`CloudflareWorkerPublisher.collect`).

Cloudflare never returns a secret's value, so ``km validate`` checks
presence only: a mapped variable the Worker lacks is ``manifest_only``,
a Worker secret no manifest maps for the env is ``store_only``.
``publish`` never deletes a secret.
"""

from __future__ import annotations

import json as _json
import sys
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from km.errors import describe_error
from km.manifest_io import parse_secret_ref, read_secret_ref
from km.publishers import (
    CollectedEntry,
    CollectResult,
    EnsureResult,
    ManifestRef,
    Publisher,
    PublishResult,
)

API_BASE = "https://api.cloudflare.com/client/v4"
_KNOWN_KEYS = frozenset({"account_id", "api_token"})


def _is_segment(value: Any) -> bool:
    """True when ``value`` can be one URL path segment: a non-empty
    string other than ``.`` or ``..`` (:func:`_segment` encodes the rest)."""
    return isinstance(value, str) and value not in ("", ".", "..")


def _segment(value: str) -> str:
    """``value`` percent-encoded as one URL path segment, so ``/``, ``?``
    and ``#`` stay inside it."""
    return quote(value, safe="")


def _split_address(addr: Any) -> tuple[str, str] | None:
    """``(worker, VARIABLE)`` from ``<worker>/<VARIABLE>``; None unless
    ``addr`` is a string with exactly one ``/``, a Worker name that is a
    path segment (:func:`_is_segment`) and a non-empty variable."""
    if not isinstance(addr, str) or addr.count("/") != 1:
        return None
    worker, _, var = addr.partition("/")
    return (worker, var) if _is_segment(worker) and var else None


def _secret_names(worker: str, result: Any) -> set[str]:
    """The secret names in a GET ``result``; RuntimeError unless it is a
    list of mappings, each with a non-empty string ``name``."""
    if not isinstance(result, list) or not all(
        isinstance(item, Mapping) and isinstance(item.get("name"), str) and item["name"]
        for item in result
    ):
        raise RuntimeError(f"GET {worker}: result is not a list of named secrets")
    return {item["name"] for item in result}


def _env_pairs(section: Any, env: str) -> list[tuple[str, str, str]]:
    """``(local_name, worker, VARIABLE)`` for every well-formed entry of
    ``section[env]``."""
    env_map = section.get(env) if isinstance(section, Mapping) else None
    if not isinstance(env_map, Mapping):
        return []
    out = []
    for local_name, addr in env_map.items():
        parts = _split_address(addr)
        if isinstance(local_name, str) and parts is not None:
            out.append((local_name, *parts))
    return out


def _map_addresses(
    env: str, manifests: list[ManifestRef]
) -> tuple[dict[str, dict[str, tuple[ManifestRef, str]]], dict[str, str]]:
    """``worker → VARIABLE → (ref, local_name)`` for ``env``, keeping the
    first mapping of each address, and ``address → message`` for every
    address that a second mapping in ``manifests`` also names."""
    mapped: dict[str, dict[str, tuple[ManifestRef, str]]] = {}
    collisions: dict[str, str] = {}
    for ref in manifests:
        for local_name, worker, var in _env_pairs(ref.section, env):
            by_var = mapped.setdefault(worker, {})
            if var not in by_var:
                by_var[var] = (ref, local_name)
                continue
            other, other_name = by_var[var]
            collisions.setdefault(
                f"{worker}/{var}",
                f"address {worker}/{var} (env={env}) is mapped by "
                f"{other.path.name} ({other_name!r}) and {ref.path.name} ({local_name!r})",
            )
    return mapped, collisions


class CloudflareWorkerPublisher(Publisher):
    name = "cloudflare_worker"

    def __init__(self, config: Mapping[str, Any]) -> None:
        super().__init__(config)
        unknown = sorted(str(k) for k in set(config) - _KNOWN_KEYS)
        if unknown:
            raise ValueError(
                f"cloudflare_worker publisher: config.{', config.'.join(unknown)}: unknown key "
                f"(known: {', '.join(sorted(_KNOWN_KEYS))})"
            )
        account_id = config.get("account_id")
        if not _is_segment(account_id):
            raise ValueError(
                "cloudflare_worker publisher: config.account_id is required "
                "(non-empty string, not `.` or `..`)"
            )
        try:
            token_ref = parse_secret_ref(config.get("api_token"))
        except ValueError as err:
            raise ValueError(
                f"cloudflare_worker publisher: config.api_token {describe_error(err)}"
            ) from err
        self._account_id: str | None = account_id
        self._token_ref: tuple[str, str] | None = token_ref
        self._client: httpx.Client | None = None
        self._sent_token: str | None = None
        self._manifests_dir: Path | None = None
        self._collisions: dict[str, dict[str, str]] = {}

    @classmethod
    def schema_instance(cls) -> CloudflareWorkerPublisher:
        """An instance with no destination, good for :meth:`validate` only."""
        inst = cls.__new__(cls)
        inst._account_id = inst._token_ref = None
        inst._client = inst._sent_token = inst._manifests_dir = None
        inst._collisions = {}
        return inst

    def bind_config(self, cfg: Any) -> None:
        self._manifests_dir = cfg.project_dir / cfg.directories.manifests

    # --- HTTP ---

    def _token(self) -> str:
        """The API token; RuntimeError naming the reference, never the
        token, unless it resolves to visible ASCII (the only text an HTTP
        header carries unchanged)."""
        try:
            token = read_secret_ref(self._manifests_dir, self._token_ref, self.target_values)
        except ValueError as err:
            raise RuntimeError(
                f"cloudflare_worker publisher: api_token {describe_error(err)}"
            ) from err
        if not all("!" <= c <= "~" for c in token):
            slug, secret = self._token_ref
            raise RuntimeError(
                f"cloudflare_worker publisher: api_token `{slug}:{secret}` holds a character "
                "that is not visible ASCII"
            )
        return token

    def _http(self) -> httpx.Client:
        if self._client is None:
            self._sent_token = self._token()
            self._client = httpx.Client(
                base_url=API_BASE,
                headers={"Authorization": f"Bearer {self._sent_token}"},
                timeout=30.0,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _call(self, method: str, worker: str, json: Mapping[str, Any] | None = None) -> Any:
        """``result`` of one request on the Worker's secrets; RuntimeError
        naming the method, the Worker, the status and Cloudflare's error
        messages unless it succeeded. The message never holds the token or
        the value sent, even when Cloudflare or the transport echoes them."""
        path = f"/accounts/{_segment(self._account_id)}/workers/scripts/{_segment(worker)}/secrets"
        try:
            resp = self._http().request(method, path, json=json)
        except UnicodeError:
            # The exception's text holds the text it failed to encode.
            raise RuntimeError(f"{method} {worker}: the request cannot be encoded") from None
        except httpx.HTTPError as err:
            raise RuntimeError(
                self._redact(f"{method} {worker}: {describe_error(err)}", json)
            ) from err
        try:
            body = resp.json()
        except ValueError:
            body = None
        ok = isinstance(body, Mapping) and body.get("success") is True
        if resp.is_success and ok:
            return body.get("result")
        errors = body.get("errors") if isinstance(body, Mapping) else None
        messages = [
            e["message"]
            for e in (errors if isinstance(errors, list) else [])
            if isinstance(e, Mapping) and isinstance(e.get("message"), str)
        ]
        detail = "; ".join(messages) or "no error message"
        raise RuntimeError(
            self._redact(f"{method} {worker}: HTTP {resp.status_code}: {detail}", json)
        )

    def _redact(self, text: str, json: Mapping[str, Any] | None) -> str:
        """``text`` with the token sent and the value in ``json`` replaced,
        each as written and JSON-escaped, longest form first."""
        forms = {
            form
            for secret in (self._sent_token, (json or {}).get("text"))
            if isinstance(secret, str) and secret
            for form in (
                secret,
                _json.dumps(secret)[1:-1],
                _json.dumps(secret, ensure_ascii=False)[1:-1],
            )
        }
        for form in sorted(forms, key=len, reverse=True):
            text = text.replace(form, "<redacted>")
        return text

    # --- validate ---

    def validate(
        self,
        *,
        manifest_path: Path,
        section: Any,
        secrets: Mapping[str, Any] | None = None,
    ) -> list[str]:
        loc = f"{manifest_path}: publishers.cloudflare_worker"
        if not isinstance(section, Mapping):
            return [f"{loc} must be a mapping of env → {{local_name: <worker>/<VARIABLE>}}"]
        errors: list[str] = []
        for env, body in section.items():
            if isinstance(env, str) and env.startswith("_"):
                continue
            if not isinstance(env, str) or not env:
                errors.append(f"{loc} key must be a non-empty env name (got {env!r})")
                continue
            here = f"{loc}[{env!r}]"
            if not isinstance(body, Mapping):
                errors.append(f"{here} must be a mapping of local_name → <worker>/<VARIABLE>")
                continue
            seen: dict[str, str] = {}
            for local_name, addr in body.items():
                if not isinstance(local_name, str) or not local_name:
                    errors.append(
                        f"{here} key must be a non-empty local secret name (got {local_name!r})"
                    )
                    continue
                if _split_address(addr) is None:
                    errors.append(
                        f"{here}[{local_name!r}]: address must be `<worker>/<VARIABLE>` "
                        f"(got {addr!r})"
                    )
                    continue
                if addr in seen:
                    errors.append(
                        f"{here}[{local_name!r}]: address {addr!r} is also the address of "
                        f"{seen[addr]!r}"
                    )
                else:
                    seen[addr] = local_name
                if secrets and local_name not in secrets:
                    errors.append(f"{here}[{local_name!r}]: names no secret in `secrets:`")
        return errors

    # --- publish ---

    def ensure(
        self,
        *,
        env: str,
        manifests: list[ManifestRef],
        dry_run: bool,
    ) -> EnsureResult:
        """Create nothing; remember the addresses that two of ``manifests``
        map for ``env``, so :meth:`publish` writes none of them."""
        self._collisions[env] = _map_addresses(env, manifests)[1]
        return EnsureResult()

    def publish(
        self,
        *,
        manifest_path: Path,
        env: str,
        secrets: Mapping[str, str],
        section: Any,
        dry_run: bool,
        names: Collection[str] | None = None,
    ) -> PublishResult:
        pairs = _env_pairs(section, env)
        if not pairs:
            return PublishResult(written=0, skipped=0, failed=0)
        self._token()  # an unresolvable reference fails the dry run too
        ok = skipped = failed = 0
        label = manifest_path.name
        for local_name, worker, var in pairs:
            if names is not None and local_name not in names:
                continue
            value = secrets.get(local_name)
            if local_name not in secrets:
                sys.stderr.write(
                    f"  {label}: cloudflare_worker entry for {local_name!r} "
                    "has no matching secret; skipped\n"
                )
                skipped += 1
                continue
            if value is None or value == "":
                sys.stderr.write(f"  {label}: secret {local_name!r} is empty; skipped\n")
                skipped += 1
                continue
            address = f"{worker}/{var}"
            collision = self._collisions.get(env, {}).get(address)
            if collision is not None:
                sys.stderr.write(f"  ERROR cloudflare_worker {address} (env={env}): {collision}\n")
                failed += 1
                continue
            if dry_run:
                sys.stderr.write(f"  [dry-run] env={env} secrets[{local_name!r}] -> {address}\n")
                ok += 1
                continue
            try:
                self._call("PUT", worker, {"name": var, "text": str(value), "type": "secret_text"})
                ok += 1
            except RuntimeError as err:
                sys.stderr.write(
                    f"  ERROR cloudflare_worker {address} (env={env}): {describe_error(err)}\n"
                )
                failed += 1
        return PublishResult(written=ok, skipped=skipped, failed=failed)

    # --- collect ---

    def collect(
        self,
        *,
        env: str,
        manifests: list[ManifestRef],
    ) -> CollectResult:
        mapped, collisions = _map_addresses(env, manifests)
        if collisions:
            raise RuntimeError(next(iter(collisions.values())))
        entries: list[CollectedEntry] = []
        for worker in sorted(mapped):
            present = _secret_names(worker, self._call("GET", worker))
            for var, (ref, local_name) in sorted(mapped[worker].items()):
                value = ref.secrets.get(local_name)
                entries.append(
                    CollectedEntry(
                        state="same" if var in present else "manifest_only",
                        manifest_path=ref.path,
                        local_name=local_name,
                        store_address=f"{worker}/{var}",
                        value="" if value is None else str(value),
                    )
                )
            for name in sorted(present - set(mapped[worker])):
                entries.append(
                    CollectedEntry(
                        state="store_only",
                        manifest_path=None,
                        local_name=None,
                        store_address=f"{worker}/{name}",
                        value="",
                    )
                )
        return CollectResult(entries=entries)


__all__ = ["CloudflareWorkerPublisher"]
