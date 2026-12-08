"""CloudflareWorkerPublisher — sets Cloudflare Worker secrets through Cloudflare's API.

Destination configuration (a ``targets.<target>`` entry)::

    - publisher: cloudflare_worker
      envs: [prod]
      account_id: c10318540b7aba8e13f5836e5390862c
      api_token: { $ref: "manifests/cloudflare-workers.yaml#/secrets/api_token" }

``account_id`` is the Cloudflare account that owns the Workers.
``api_token`` is the API token km calls Cloudflare with (an account-owned
token with ``Workers Scripts:Edit``), a string. A ``$ref`` gives it the
value of a manifest's secret (F-177 D1); km follows it when it loads the
config, and the manifest need not be in the target's ``manifests:``.
:func:`check_config` refuses the retired ``<manifest slug>:<secret>``
string at load.

Section shape (env-parent), under the manifest's slug in the mapping
file: each env maps a local secret name to the address
``<worker>/<VARIABLE>``::

    # mappings/cloudflare_worker.yaml
    tsa:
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

import sys
from collections.abc import Collection, Mapping
from typing import Any

from km import cloudflare
from km.errors import describe_error
from km.publishers import (
    CollectedEntry,
    CollectResult,
    EnsureResult,
    ManifestRef,
    Publisher,
    PublishResult,
)

_WHO = "cloudflare_worker publisher"


def _split_address(addr: Any) -> tuple[str, str] | None:
    """``(worker, VARIABLE)`` from ``<worker>/<VARIABLE>``; None unless
    ``addr`` is a string with exactly one ``/``, a Worker name that is a
    path segment (:func:`km.cloudflare.is_segment`) and a non-empty variable."""
    if not isinstance(addr, str) or addr.count("/") != 1:
        return None
    worker, _, var = addr.partition("/")
    return (worker, var) if cloudflare.is_segment(worker) and var else None


def check_config(config: Mapping[str, Any]) -> None:
    """Raise :class:`ValueError` when ``config`` is not a valid destination
    configuration. ``km.config`` runs it at load, so a bad destination
    fails the load rather than the run. No message holds the token."""
    cloudflare.check_config(config, _WHO)
    # A Cloudflare API token holds no `:`, and the retired reference
    # `<manifest slug>:<secret>` always holds one.
    if ":" in config["api_token"]:
        raise ValueError(
            f"{_WHO}: config.api_token holds a `:`; the "
            f"`<manifest slug>:<secret>` form is retired: write {cloudflare.TOKEN_REF}"
        )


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
                f"{other.slug} ({other_name!r}) and {ref.slug} ({local_name!r})",
            )
    return mapped, collisions


class CloudflareWorkerPublisher(Publisher):
    name = "cloudflare_worker"

    def __init__(self, config: Mapping[str, Any]) -> None:
        super().__init__(config)
        check_config(config)
        self._account_id: str = config["account_id"]
        self._api_token: str = config["api_token"]
        self._client: cloudflare.Client | None = None
        self._collisions: dict[str, dict[str, str]] = {}

    def _cf(self) -> cloudflare.Client:
        if self._client is None:
            self._client = cloudflare.Client(self._account_id, self._api_token, _WHO)
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _call(self, method: str, worker: str, json: Mapping[str, Any] | None = None) -> Any:
        """``result`` of one request on the Worker's secrets; the value in
        ``json`` never shows in an error (:meth:`km.cloudflare.Client.call`)."""
        return self._cf().call(
            method,
            f"/workers/scripts/{cloudflare.segment(worker)}/secrets",
            label=worker,
            json=json,
            secrets=((json or {}).get("text"),),
        )

    # --- validate ---

    def validate(
        self,
        *,
        slug: str,
        section: Any,
        secrets: Mapping[str, Any] | None = None,
    ) -> list[str]:
        if not isinstance(section, Mapping):
            return ["must be a mapping of env → {local_name: <worker>/<VARIABLE>}"]
        errors: list[str] = []
        for env, body in section.items():
            if isinstance(env, str) and env.startswith("_"):
                continue
            if not isinstance(env, str) or not env:
                errors.append(f"key must be a non-empty env name (got {env!r})")
                continue
            here = f"[{env!r}]"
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
        slug: str,
        env: str,
        secrets: Mapping[str, str],
        section: Any,
        dry_run: bool,
        names: Collection[str] | None = None,
    ) -> PublishResult:
        pairs = _env_pairs(section, env)
        if not pairs:
            return PublishResult(written=0, skipped=0, failed=0)
        self._cf().check_token()  # a token km cannot send fails the dry run too
        ok = skipped = failed = 0
        for local_name, worker, var in pairs:
            if names is not None and local_name not in names:
                continue
            value = secrets.get(local_name)
            if local_name not in secrets:
                sys.stderr.write(
                    f"  {slug}: cloudflare_worker entry for {local_name!r} "
                    "has no matching secret; skipped\n"
                )
                skipped += 1
                continue
            if value is None or value == "":
                sys.stderr.write(f"  {slug}: secret {local_name!r} is empty; skipped\n")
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
                        slug=ref.slug,
                        local_name=local_name,
                        store_address=f"{worker}/{var}",
                        value="" if value is None else str(value),
                    )
                )
            for name in sorted(present - set(mapped[worker])):
                entries.append(
                    CollectedEntry(
                        state="store_only",
                        slug=None,
                        local_name=None,
                        store_address=f"{worker}/{name}",
                        value="",
                    )
                )
        return CollectResult(entries=entries)


__all__ = ["CloudflareWorkerPublisher"]
