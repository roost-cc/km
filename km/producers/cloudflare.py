"""Cloudflare producer: replaces an account-owned Cloudflare API token.

Configuration (a ``producer:`` entry of a target, read when the producer
loads)::

    - producer: cloudflare
      account_id: c10318540b7aba8e13f5836e5390862c
      api_token: { $ref: "https://github.com/roost-cc/credentials/manifests/cloudflare-admin.yaml#/secrets/api_token" }

``account_id`` is the account that owns the tokens. ``api_token`` is the
admin token: an account-owned token with Account API Tokens Write. Any
other key fails the construction (:func:`km.cloudflare.check_config`).

The rotation group declares exactly one secret, the token. Its current
value in the manifest's ``secrets:`` is the token that the rotation
replaces. :meth:`Cloudflare.produce` makes these calls on
``/accounts/<account_id>``, in order:

1. ``GET /tokens/verify`` with the current token gives its ``id``; the
   token must be ``active``.
2. ``GET /tokens/<id>`` with the admin token gives its ``name``,
   ``policies`` and ``condition``.
3. ``POST /tokens`` with the admin token creates a token with the same
   name and permissions (:func:`create_body`); its ``value`` is the new
   secret. If the call fails, Cloudflare may hold the new token anyway, so
   the message says to look in the dashboard before a retry. Older tokens
   may have the same name (each rotation keeps the replaced token), so it
   says to delete only a token of that name created at the minute of the
   call or later, and to keep every older token of that name.
4. With ``--revoke-old`` only: ``DELETE /tokens/<id>`` with the admin
   token deletes the old token. If the delete fails, an ``error:`` line
   names the old token's id and says that it may still be valid, and the
   new value is still returned.

The first token of a kind is created by hand in the dashboard, because
the producer copies the permissions of the token it replaces.
"""

from __future__ import annotations

import datetime as dt
import sys
from collections.abc import Collection, Mapping
from typing import Any

from km import cloudflare
from km.errors import describe_error
from km.producers.contract import Producer, ProducerContractError, Secret

_WHO = "cloudflare producer"
_FALLBACK = (
    "to replace it by hand, set the group's `producer:` to `interactive` and paste a "
    "token created in the Cloudflare dashboard"
)


def create_body(token: Any) -> dict[str, Any]:
    """The ``POST /tokens`` body that copies ``token``, a token read from
    Cloudflare: its ``name``, its ``policies`` (``effect``, permission groups
    by ``id`` only, ``resources``) and its ``condition`` when it has one.
    ``expires_on``, ``not_before`` and each policy's ``id`` stay out.
    :class:`ProducerContractError` when ``token`` lacks one of them."""
    try:
        body: dict[str, Any] = {
            "name": token["name"],
            "policies": [
                {
                    "effect": policy["effect"],
                    "permission_groups": [{"id": g["id"]} for g in policy["permission_groups"]],
                    "resources": policy["resources"],
                }
                for policy in token["policies"]
            ],
        }
    except (KeyError, TypeError):
        raise ProducerContractError(
            f"{_WHO}: the token that Cloudflare returned has no name, or a policy without "
            "effect, permission group ids or resources"
        ) from None
    if token.get("condition"):
        body["condition"] = token["condition"]
    return body


def _request(
    client: cloudflare.Client,
    method: str,
    path: str,
    hidden: Collection[str],
    json: Mapping[str, Any] | None = None,
) -> Any:
    """``result`` of one call, with a progress line on stderr; the
    client's RuntimeError when it fails. No line or message holds a token
    or any of ``hidden``."""
    result = client.call(method, path, label=path, json=json, secrets=hidden)
    sys.stderr.write(f"cloudflare: {method} {path} -> ok\n")
    return result


def _call(
    client: cloudflare.Client,
    method: str,
    path: str,
    hidden: Collection[str],
    json: Mapping[str, Any] | None = None,
    hint: str = "",
) -> Any:
    """:func:`_request`, with a ProducerContractError naming the call, and
    ending in ``hint`` when there is one, if it fails."""
    try:
        return _request(client, method, path, hidden, json)
    except RuntimeError as err:
        raise ProducerContractError(
            f"{_WHO}: {describe_error(err)}{f'; {hint}' if hint else ''}"
        ) from None


class Cloudflare(Producer):
    def __init__(self, config: Mapping[str, Any]) -> None:
        super().__init__(config)
        cloudflare.check_config(config, _WHO)
        self._account_id: str = config["account_id"]
        self._api_token: str = config["api_token"]

    def produce(self, entries, ctx):
        if len(entries) != 1:
            raise ProducerContractError(
                f"{_WHO}: the rotation group must declare exactly one secret (the token); "
                f"got {len(entries)}"
            )
        entry = entries[0]
        current = ctx.current_secrets.get(entry.name)
        if not isinstance(current, str) or not current:
            raise ProducerContractError(
                f"{_WHO}: secrets.{entry.name} has no current token: create the first "
                "token in the Cloudflare dashboard and paste it with `producer: interactive`; "
                "this producer copies the permissions of the token it replaces"
            )
        hidden = [current, self._api_token]
        own = cloudflare.Client(self._account_id, current, _WHO, token_key=f"secrets.{entry.name}")
        admin = cloudflare.Client(self._account_id, self._api_token, _WHO)
        # A token km cannot send fails before the first call, with a
        # RuntimeError that names the token's key, never the token.
        own.check_token()
        admin.check_token()
        try:
            verified = _call(own, "GET", "/tokens/verify", hidden, hint=_FALLBACK)
            verified = verified if isinstance(verified, Mapping) else {}
            old_id = verified.get("id")
            if not cloudflare.is_segment(old_id):
                raise ProducerContractError(
                    f"{_WHO}: GET /tokens/verify: the reply has no token id"
                )
            status = verified.get("status")
            if status != "active":
                raise ProducerContractError(
                    f"{_WHO}: token {old_id} is {status!r}, not 'active'; {_FALLBACK}"
                )

            path = f"/tokens/{cloudflare.segment(old_id)}"
            body = create_body(_call(admin, "GET", path, hidden))

            # The new token has the old token's name (D7), and older tokens
            # may have it too (D3 keeps each replaced token). So a new token
            # km has no id for is found by its name and its creation time.
            since = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
            only_new = (
                f"delete only a token named {body['name']!r} that was created at {since} "
                f"or later, which this attempt may have made; keep every older token named "
                f"{body['name']!r}, token {old_id} included: a consumer may still use them"
            )
            created = _call(
                admin,
                "POST",
                "/tokens",
                hidden,
                json=body,
                hint="Cloudflare may have created the new token: before a retry, look in "
                f"the Cloudflare dashboard, and {only_new}",
            )
            # The new token exists: only its value matters from here, and
            # its id only names it in a message.
            created = created if isinstance(created, Mapping) else {}
            value = created.get("value")
            new_id = created.get("id")
            new_id = new_id if cloudflare.is_segment(new_id) else None
            if not isinstance(value, str) or not value:
                find = f"delete the new token {new_id}" if new_id else only_new
                raise ProducerContractError(
                    f"{_WHO}: POST /tokens: the reply has no token value; in the Cloudflare "
                    f"dashboard, {find}"
                )
            new_id = new_id or f"named {body['name']!r}"
            hidden.append(value)
            sys.stderr.write(f"cloudflare: created token {new_id} to replace {old_id}\n")

            if ctx.revoke_old:
                # The new token exists: a failed delete must not lose its value.
                try:
                    _request(admin, "DELETE", path, hidden)
                except RuntimeError as err:
                    sys.stderr.write(
                        f"error: {_WHO}: {describe_error(err)}; the old token {old_id} may "
                        "still be valid: look for it in the Cloudflare dashboard, and delete "
                        "it if it is there\n"
                    )
        finally:
            own.close()
            admin.close()
        return [Secret(name=entry.name, value=value)]


__all__ = ["Cloudflare", "create_body"]
