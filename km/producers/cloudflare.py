"""Cloudflare producer: creates or replaces an account-owned Cloudflare API
token from its declaration.

Configuration (a ``producer:`` entry of a target, read when the producer
loads)::

    - producer: cloudflare
      account_id: c10318540b7aba8e13f5836e5390862c
      api_token: { $ref: "https://github.com/roost-cc/credentials/manifests/cloudflare-admin.yaml#/secrets/api_token" }

``account_id`` is the account that owns the tokens. ``api_token`` is the
admin token: an account-owned token with Account API Tokens Write, and
Zone Read on the zones that a ``zone`` policy names (F-207 A2). Any
other key fails the construction (:func:`km.cloudflare.check_config`).

The rotation group declares its token in a ``token:`` key (F-207 D1):
its ``name``, and its ``policies``, each with a ``kind`` (``account`` or
``zone``), ``permissions`` (Cloudflare's permission group names) and, for
a ``zone`` policy, ``zones`` (zone names). :func:`parse_declaration`
reads it, and :meth:`Cloudflare.group_problems` gives its problems to
`km validate`'s schema gate.

The rotation group declares exactly one secret, the token, and
:meth:`Cloudflare.group_problems` reports a group that does not. Its current
value in the manifest's ``secrets:``, if it has one, is the token that the
rotation replaces. :meth:`Cloudflare.produce` runs these steps, in order
(F-207 D3), with calls on ``/accounts/<account_id>``:

1. :func:`parse_declaration` reads the declaration, and
   :func:`token_body` builds the ``POST /tokens`` body from it with the
   admin token. A problem stops the rotation before km creates anything.
2. With a current value only: ``GET /tokens/verify`` with the current
   token gives the old token's ``id``. If no reply comes, the rotation
   stops. If the reply is a failure, or the token is not ``active`` (a
   user token, or a deleted one), a ``warn:`` line says that km does not
   delete it and that the operator deletes it in the dashboard if it still
   exists; the rotation then has no old token. With no current value, this
   is a first token, and there is no call and no warning.
3. ``POST /tokens`` with the admin token creates the token; its ``value``
   is the new secret. If the call fails, Cloudflare may hold the new token
   anyway, so the message says to look in the dashboard before a retry.
   Older tokens may have the same name (each rotation keeps the replaced
   token), so it says to delete only a token of that name created at the
   minute of the call or later, and to keep every older token of that
   name.
4. With ``--revoke-old`` and an old token only: ``DELETE /tokens/<id>``
   with the admin token deletes the old token. If the delete fails, an
   ``error:`` line names the old token's id and says that it may still be
   valid, and the new value is still returned.

:meth:`Cloudflare.check` (`km validate`'s publication gate, F-207 D4)
builds the same body, then reports each difference between it and the
current token, one line each. With no current value, the line is
``no token``. If verify does not say the token is ``active``, one line
says so and no other call follows. Otherwise ``GET /tokens/<id>`` with
the admin token reads the token, and km compares its name, its policies
as a multiset of (effect, the set of permission group ids, resources),
and its condition. A line names permissions by name and zones by their
declared names. A call that fails raises.

No message or line holds a token.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
from collections import Counter
from collections.abc import Collection, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from km import cloudflare
from km.errors import describe_error
from km.errors import report_error as _error
from km.producers.contract import (
    ManifestEntry,
    ProduceContext,
    Producer,
    ProducerContractError,
    Secret,
    group_secrets,
)

_WHO = "cloudflare producer"


@dataclass(frozen=True)
class TokenPolicy:
    """One policy of a token declaration (F-207 D1). An ``account``
    policy's resource is the producer entry's account, so its ``zones``
    is empty; a ``zone`` policy names its zones."""

    kind: str
    permissions: tuple[str, ...]
    zones: tuple[str, ...] = ()


@dataclass(frozen=True)
class TokenDeclaration:
    """A rotation group's ``token:`` key (F-207 D1): the token's name and
    its policies, each of effect ``allow``."""

    name: str
    policies: tuple[TokenPolicy, ...]


_TOKEN_KEYS = ("name", "policies")
_POLICY_KEYS = ("kind", "permissions", "zones")
# The scope of a policy kind's permission groups and resources (F-207 D2).
_SCOPES = {"account": "com.cloudflare.api.account", "zone": "com.cloudflare.api.account.zone"}
_KINDS = tuple(_SCOPES)
_NAME_MAX = 120  # Cloudflare's limit on a token's name


def _unknown_keys(block: Mapping[str, Any], known: tuple[str, ...], at: str) -> list[str]:
    unknown = [str(k) for k in block if k not in known]
    if not unknown:
        return []
    return [f"{at}: unknown key(s) {', '.join(unknown)}; known keys: {', '.join(known)}"]


def _names(value: Any, at: str) -> tuple[tuple[str, ...], list[str]]:
    """``value`` as a non-empty list of distinct non-empty strings, and
    the problems that keep it from being one."""
    if not isinstance(value, list) or not value:
        return (), [f"{at}: must be a non-empty list"]
    problems: list[str] = []
    seen: list[str] = []
    for i, item in enumerate(value):
        if not isinstance(item, str) or not item:
            problems.append(f"{at}[{i}]: must be a non-empty string")
        elif item in seen:
            problems.append(f"{at}[{i}]: {item!r} is repeated")
        else:
            seen.append(item)
    return tuple(seen), problems


def _parse_policy(policy: Any, at: str) -> tuple[TokenPolicy | None, list[str]]:
    if not isinstance(policy, Mapping):
        return None, [f"{at}: must be a mapping"]
    problems = _unknown_keys(policy, _POLICY_KEYS, at)
    kind = policy.get("kind")
    if kind not in _KINDS:
        problems.append(f"{at}.kind: must be one of {', '.join(_KINDS)}")
    permissions, found = _names(policy.get("permissions"), f"{at}.permissions")
    problems.extend(found)
    zones: tuple[str, ...] = ()
    if kind == "zone":
        if "zones" not in policy:
            problems.append(f"{at}.zones: required for kind 'zone'")
        else:
            zones, found = _names(policy["zones"], f"{at}.zones")
            problems.extend(found)
    elif kind == "account" and "zones" in policy:
        problems.append(f"{at}.zones: not allowed for kind 'account' (its resource is the account)")
    if problems:
        return None, problems
    return TokenPolicy(kind=kind, permissions=permissions, zones=zones), []


def parse_declaration(group: Mapping[str, Any]) -> tuple[TokenDeclaration | None, list[str]]:
    """The token declaration of rotation group ``group`` (its ``token:``
    key, F-207 D1), and every problem with it, one line each, naming the
    key path. The declaration is None when there is a problem."""
    token = group.get("token")
    if token is None:
        return None, ["token: required (the token's name and policies)"]
    if not isinstance(token, Mapping):
        return None, ["token: must be a mapping"]
    problems = _unknown_keys(token, _TOKEN_KEYS, "token")
    name = token.get("name")
    if not isinstance(name, str) or not name:
        problems.append("token.name: required (a non-empty string)")
    elif len(name) > _NAME_MAX:
        problems.append(f"token.name: at most {_NAME_MAX} characters (got {len(name)})")
    raw = token.get("policies")
    policies: list[TokenPolicy] = []
    if not isinstance(raw, list) or not raw:
        problems.append("token.policies: must be a non-empty list")
    else:
        for i, item in enumerate(raw):
            policy, found = _parse_policy(item, f"token.policies[{i}]")
            problems.extend(found)
            if policy is not None:
                policies.append(policy)
    if problems:
        return None, problems
    return TokenDeclaration(name=name, policies=tuple(policies)), []


def _request(
    client: cloudflare.Client,
    method: str,
    path: str,
    hidden: Collection[str],
    json: Mapping[str, Any] | None = None,
    *,
    params: Mapping[str, str] | None = None,
    root: bool = False,
) -> Any:
    """``result`` of one call, with a progress line on stderr; the
    client's RuntimeError when it fails. No line or message holds a token
    or any of ``hidden``."""
    label = f"{path}?{urlencode(params)}" if params else path
    result = client.call(
        method, path, label=label, json=json, params=params, root=root, secrets=hidden
    )
    sys.stderr.write(f"cloudflare: {method} {label} -> ok\n")
    return result


def _scopes(group: Mapping[str, Any]) -> list[Any]:
    scopes = group.get("scopes")
    return scopes if isinstance(scopes, list) else []


def _permission_id(groups: list[Mapping[str, Any]], name: str, kind: str) -> str:
    """The id of the permission group named ``name`` in ``kind``'s scope
    (F-207 D2 step 1); ProducerContractError naming ``name`` and the
    selectable names of that scope that share its first word (all of them
    when none does), and saying so when ``name`` is in the other scope."""
    scope = _SCOPES[kind]
    for group in groups:
        if group.get("name") == name and scope in _scopes(group) and group.get("id"):
            return group["id"]
    offered = sorted(
        {
            g["name"]
            for g in groups
            if scope in _scopes(g)
            and g.get("is_selectable") is not False
            and isinstance(g.get("name"), str)
        }
    )
    # A blank name, ours or Cloudflare's, has no first word.
    first = name.split()[:1]
    near = [n for n in offered if first and n.split()[:1] == first] or offered
    other = next(k for k in _SCOPES if k != kind)
    elsewhere = any(g.get("name") == name and _SCOPES[other] in _scopes(g) for g in groups)
    where = f" ({name!r} is a permission of kind {other!r})" if elsewhere else ""
    raise ProducerContractError(
        f"{_WHO}: permission {name!r} is not a permission of kind {kind!r}{where}; "
        f"names of kind {kind!r}: {', '.join(near)}"
    )


def _call(
    client: cloudflare.Client,
    method: str,
    path: str,
    hidden: Collection[str],
    json: Mapping[str, Any] | None = None,
    hint: str = "",
    **kw: Any,
) -> Any:
    """:func:`_request`, with a ProducerContractError naming the call, and
    ending in ``hint`` when there is one, if it fails."""
    try:
        return _request(client, method, path, hidden, json, **kw)
    except RuntimeError as err:
        raise ProducerContractError(
            f"{_WHO}: {describe_error(err)}{f'; {hint}' if hint else ''}"
        ) from None


@dataclass(frozen=True)
class _Resolved:
    """A token's request body (F-207 D2), and the names of the ids in it:
    each permission group id of the permission-groups reply, and each
    declared zone's id."""

    body: dict[str, Any]
    permission_names: dict[str, str]
    zone_names: dict[str, str]


def token_body(
    declaration: TokenDeclaration,
    client: cloudflare.Client,
    account_id: str,
    hidden: Collection[str],
) -> dict[str, Any]:
    """The ``POST /accounts/<account_id>/tokens`` body that creates the
    token ``declaration`` declares (F-207 D2), built with ``client``, the
    admin token's: ``GET /tokens/permission_groups`` once maps each
    permission name to its id, and ``GET /zones`` once per distinct zone
    maps each zone name to its id. ProducerContractError for a permission
    or a zone that does not resolve, or a call that fails; no message holds
    a token or any of ``hidden``."""
    return _resolve(declaration, client, account_id, hidden).body


def _resolve(
    declaration: TokenDeclaration,
    client: cloudflare.Client,
    account_id: str,
    hidden: Collection[str],
) -> _Resolved:
    """:func:`token_body`, with the names of the ids the body holds."""
    reply = _call(client, "GET", "/tokens/permission_groups", hidden)
    groups = [g for g in reply if isinstance(g, Mapping)] if isinstance(reply, list) else []
    zone_ids: dict[str, str] = {}
    policies = []
    for policy in declaration.policies:
        if policy.kind == "account":
            resources = {f"{_SCOPES['account']}.{account_id}": "*"}
        else:
            for zone in policy.zones:
                if zone not in zone_ids:
                    zone_ids[zone] = _zone_id(client, zone, account_id, hidden)
            resources = {f"{_SCOPES['zone']}.{zone_ids[z]}": "*" for z in policy.zones}
        policies.append(
            {
                "effect": "allow",
                "permission_groups": [
                    {"id": _permission_id(groups, name, policy.kind)} for name in policy.permissions
                ],
                "resources": resources,
            }
        )
    return _Resolved(
        body={"name": declaration.name, "policies": policies},
        permission_names={
            g["id"]: g["name"]
            for g in groups
            if isinstance(g.get("id"), str) and isinstance(g.get("name"), str)
        },
        zone_names={zone_id: zone for zone, zone_id in zone_ids.items()},
    )


def _zone_id(client: cloudflare.Client, zone: str, account_id: str, hidden: Collection[str]) -> str:
    """The id of the account's zone named ``zone`` (F-207 D2 step 2);
    ProducerContractError naming it unless exactly one zone matches."""
    params = {"name": zone, "account.id": account_id}
    found = _call(client, "GET", "/zones", hidden, params=params, root=True)
    found = found if isinstance(found, list) else []
    if len(found) != 1:
        raise ProducerContractError(
            f"{_WHO}: zone {zone!r}: GET /zones found {len(found)} zones of that name in "
            f"account {account_id}; expected exactly 1"
        )
    zone_id = found[0].get("id") if isinstance(found[0], Mapping) else None
    if not isinstance(zone_id, str) or not zone_id:
        raise ProducerContractError(f"{_WHO}: zone {zone!r}: the GET /zones reply has no zone id")
    return zone_id


def _show_resources(resources: Any, zone_names: Mapping[str, str], account_id: str) -> str:
    """A policy's ``resources`` for a line: ``account <id>`` for the
    account, ``zone <name>`` for a zone (its declared name, or its id when
    the declaration does not name it), and JSON for anything else."""
    if not isinstance(resources, Mapping) or not resources:
        return json.dumps(resources)
    zone = f"{_SCOPES['zone']}."
    shown = []
    for key, value in resources.items():
        if value == "*" and key == f"{_SCOPES['account']}.{account_id}":
            shown.append(f"account {account_id}")
        elif value == "*" and isinstance(key, str) and key.startswith(zone):
            zone_id = key.removeprefix(zone)
            shown.append(f"zone {zone_names.get(zone_id, zone_id)}")
        else:
            shown.append(json.dumps({key: value}, sort_keys=True))
    return ", ".join(sorted(shown))


def _policy(policy: Any, resolved: _Resolved, account_id: str) -> tuple[tuple, str]:
    """A policy as what the comparison counts (F-207 D4: its effect, the
    set of its permission group ids, and its resources), and as a line
    shows it: permissions by name, zones by declared name."""
    policy = policy if isinstance(policy, Mapping) else {}
    groups = policy.get("permission_groups")
    ids = frozenset(
        g["id"]
        for g in (groups if isinstance(groups, list) else [])
        if isinstance(g, Mapping) and isinstance(g.get("id"), str)
    )
    effect = str(policy.get("effect"))
    resources = policy.get("resources")
    names = sorted(resolved.permission_names.get(i, i) for i in ids)
    shown = (
        f"{effect} {', '.join(names) or 'no permission'} on "
        f"{_show_resources(resources, resolved.zone_names, account_id)}"
    )
    return (effect, ids, json.dumps(resources, sort_keys=True)), shown


def _surplus(these: list[tuple[tuple, str]], those: list[tuple[tuple, str]]) -> list[str]:
    """How each policy of ``these`` that ``those`` lacks shows, counting
    repeats: the policies as a multiset (F-207 D4)."""
    left = Counter(key for key, _ in those)
    out = []
    for key, shown in these:
        if left[key]:
            left[key] -= 1
        else:
            out.append(shown)
    return out


def _differences(token: Any, resolved: _Resolved, account_id: str) -> list[str]:
    """One line for each difference between ``token``, the reply of
    ``GET /tokens/<id>``, and the body ``resolved`` holds (F-207 D4): the
    name, a declared policy the token lacks, a policy of the token that
    is not declared, and a condition. No line holds a token value."""
    if not isinstance(token, Mapping):
        raise ProducerContractError(f"{_WHO}: GET /tokens/<id>: the reply is not a token")
    lines = []
    name = resolved.body["name"]
    if token.get("name") != name:
        lines.append(
            f"name: the token is named {token.get('name')!r}; the declaration says {name!r}"
        )
    declared = [_policy(p, resolved, account_id) for p in resolved.body["policies"]]
    raw = token.get("policies")
    held = [_policy(p, resolved, account_id) for p in (raw if isinstance(raw, list) else [])]
    lines += [f"declared policy the token lacks: {shown}" for shown in _surplus(declared, held)]
    lines += [f"token policy not declared: {shown}" for shown in _surplus(held, declared)]
    if token.get("condition"):
        lines.append(
            "condition: the token has one, and the declaration has none: "
            f"{json.dumps(token['condition'], sort_keys=True)}"
        )
    return lines


def _one_secret(count: int) -> list[str]:
    """The problem of a group with ``count`` secrets: it declares exactly
    one, the token."""
    if count == 1:
        return []
    return [f"secrets: must declare exactly one secret (the token); got {count}"]


class Cloudflare(Producer):
    def __init__(self, config: Mapping[str, Any]) -> None:
        super().__init__(config)
        cloudflare.check_config(config, _WHO)
        self._account_id: str = config["account_id"]
        self._api_token: str = config["api_token"]

    @classmethod
    def group_problems(cls, group: Mapping[str, Any]) -> list[str]:
        """The problems of the group's secrets and token declaration
        (F-207 D1): every refusal of :meth:`_start`, with no call. A
        ``secrets:`` that is not a list gets no count: `km validate`'s
        schema gate says that it must be a list."""
        listed = isinstance(group.get("secrets"), list)
        count = _one_secret(len(group_secrets(group))) if listed else []
        return [*count, *parse_declaration(group)[1]]

    def _start(
        self, entries: list[ManifestEntry], ctx: ProduceContext
    ) -> tuple[ManifestEntry, TokenDeclaration, str | None]:
        """The group's one entry, its token declaration, and the entry's
        current value (None when empty); ProducerContractError, before any
        call, for any other number of entries or a declaration with a
        problem."""
        problems = _one_secret(len(entries))
        if problems:
            raise ProducerContractError(f"{_WHO}: the rotation group's {problems[0]}")
        entry = entries[0]
        declaration, problems = parse_declaration(ctx.group)
        if declaration is None:
            raise ProducerContractError(
                f"{_WHO}: the rotation group's token declaration: {'; '.join(problems)}"
            )
        current = ctx.current_secrets.get(entry.name)
        return entry, declaration, current if isinstance(current, str) and current else None

    @contextmanager
    def _clients(
        self, current: str | None, key: str
    ) -> Iterator[tuple[cloudflare.Client | None, cloudflare.Client]]:
        """The current token's client (None with no current token) and the
        admin token's client, closed at the end. A token km cannot send
        fails before the first call, with a RuntimeError that names the
        token's key (``key`` for the current token), never the token."""
        own = cloudflare.Client(self._account_id, current, _WHO, token_key=key) if current else None
        admin = cloudflare.Client(self._account_id, self._api_token, _WHO)
        if own is not None:
            own.check_token()
        admin.check_token()
        try:
            yield own, admin
        finally:
            if own is not None:
                own.close()
            admin.close()

    def check(self, entries, ctx):
        """The differences between the current token's grants and the
        group's declaration (F-207 D4), one line each. Raises when a call
        fails, so `km validate` reports a reach error."""
        entry, declaration, current = self._start(entries, ctx)
        hidden = [self._api_token, *([current] if current else [])]
        with self._clients(current, f"secrets.{entry.name}") as (own, admin):
            resolved = _resolve(declaration, admin, self._account_id, hidden)
            if own is None:
                return ["no token"]
            token_id, why = self._verify(own, hidden)
            if token_id is None:
                return [
                    f"the current token is not an active account token of {self._account_id} "
                    f"({why})"
                ]
            token = _call(admin, "GET", f"/tokens/{cloudflare.segment(token_id)}", hidden)
        return _differences(token, resolved, self._account_id)

    def produce(self, entries, ctx):
        entry, declaration, current = self._start(entries, ctx)
        key = f"secrets.{entry.name}"
        hidden = [self._api_token, *([current] if current else [])]
        with self._clients(current, key) as (own, admin):
            body = token_body(declaration, admin, self._account_id, hidden)
            old_id = None if own is None else self._old_id(own, key, hidden)

            # The new token has the declared name, and older tokens may have
            # it too (each rotation keeps the replaced token). So a new token
            # km has no id for is found by its name and its creation time.
            since = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
            older = f", token {old_id} included" if old_id else ""
            only_new = (
                f"delete only a token named {declaration.name!r} that was created at {since} "
                f"or later, which this attempt may have made; keep every older token named "
                f"{declaration.name!r}{older}: a consumer may still use them"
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
            new_id = new_id or f"named {declaration.name!r}"
            hidden.append(value)
            replaces = f" to replace {old_id}" if old_id else ""
            sys.stderr.write(f"cloudflare: created token {new_id}{replaces}\n")

            if ctx.revoke_old and old_id:
                # The new token exists: a failed delete must not lose its value.
                try:
                    _request(admin, "DELETE", f"/tokens/{cloudflare.segment(old_id)}", hidden)
                except RuntimeError as err:
                    _error(
                        f"{_WHO}: {describe_error(err)}; the old token {old_id} may "
                        "still be valid: look for it in the Cloudflare dashboard, and delete "
                        "it if it is there"
                    )
        return [Secret(name=entry.name, value=value)]

    @staticmethod
    def _verify(own: cloudflare.Client, hidden: Collection[str]) -> tuple[str | None, str]:
        """``(id, "")`` of the current token, which ``own`` sends, when
        verify says it is an active token of the account (F-207 D3 step 2,
        D4 step 2). Otherwise ``(None, why)``. ProducerContractError when
        no reply comes, or an active token's reply has no id."""
        try:
            verified = _request(own, "GET", "/tokens/verify", hidden)
        except cloudflare.ReplyError as err:
            return None, describe_error(err)
        except RuntimeError as err:
            raise ProducerContractError(f"{_WHO}: {describe_error(err)}") from None
        verified = verified if isinstance(verified, Mapping) else {}
        status = verified.get("status")
        if status != "active":
            return None, f"GET /tokens/verify: status {status!r}"
        token_id = verified.get("id")
        if not cloudflare.is_segment(token_id):
            raise ProducerContractError(f"{_WHO}: GET /tokens/verify: the reply has no token id")
        return token_id, ""

    def _old_id(self, own: cloudflare.Client, key: str, hidden: Collection[str]) -> str | None:
        """The id of the current token when :meth:`_verify` gives one.
        Otherwise None, after a ``warn:`` line (Decision A4)."""
        old_id, why = self._verify(own, hidden)
        if old_id is not None:
            return old_id
        sys.stderr.write(
            f"warn: {_WHO}: the current token ({key}) is not an active token of account "
            f"{self._account_id} ({why}), so km does not delete it: if it still exists, "
            "delete it in the Cloudflare dashboard\n"
        )
        return None


__all__ = [
    "Cloudflare",
    "TokenDeclaration",
    "TokenPolicy",
    "parse_declaration",
    "token_body",
]
