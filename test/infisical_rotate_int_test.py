"""Integration test: `km infisical rotate-*` rotate both master keys (S-853).

On a throwaway Infisical (``test/conftest.py`` ``infisical_instance``),
against a fixture project whose target ``t`` renders the instance's server
env file and a client env file (its ``apply:`` restarts the instance), then
publishes to that Infisical:

1. ``km publish t --all --execute`` bootstraps the instance.
2. ``rotate-encryption-key`` without ``--execute`` changes nothing; with it,
   the printed label becomes active, the old one expiring, and the target
   file and the rendered server file hold the new key.
3. ``rotate-auth-secret`` without ``--execute`` changes nothing; with it,
   the target file holds a new secret, every recorded token is new and
   reads the project, the old tokens get 401, each identity keeps one
   live token, and the client file holds the new services' token.
4. Every secret reads back with the new services' token, and
   ``km validate t`` is green.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
from pathlib import Path

import pytest
import yaml

from km.commands import _infisical, _publish, _validate
from km.infisical import InfisicalAdmin, InfisicalClient

pytestmark = pytest.mark.integration

EMAIL = "admin@example.com"

CONFIG = """schema: 1
environments: [dev, test]
targets:
  t:
    manifests: [server, client, db]
    destinations:
      - publisher: template_file
        envs: [dev]
        root: {root}
        apply: {apply}
      - publisher: infisical
        host: {host}
        envs: [dev, test]
        admin_email: {email}
        org_name: km-rotate
        project_name: km-rotate
        values:
          project_id: client:project
          services_token: client:token
          encryption_key: server:encryption_key
          auth_secret: server:auth_secret
"""

MANIFESTS = {
    # The instance's own keys: per-target values, recorded by the rotate commands.
    "server.yaml": """service: server
secrets:
  encryption_key: ''
  auth_secret: ''
publishers:
  template_file:
    - template: server.tmpl.env
      output: infisical-server.env
      envs:
        dev:
          encryption_key: encryption_key
          auth_secret: auth_secret
rotation:
  runbook: runbooks/r.md
  groups:
    keys:
      max_age_days: 0
      producer: static
      secrets:
        - name: encryption_key
        - name: auth_secret
""",
    "client.yaml": """service: client
secrets:
  token: ''
  project: ''
publishers:
  template_file:
    - template: client.tmpl.env
      output: client.dev.env
      envs:
        dev:
          token: token
          project: project
rotation:
  runbook: runbooks/r.md
  groups:
    clients:
      max_age_days: 0
      producer: static
      secrets:
        - name: token
        - name: project
""",
    "db.yaml": """service: db
secrets:
  password: ''
publishers:
  infisical:
    dev:
      password: /db/password
    test:
      password: /db/password
rotation:
  runbook: runbooks/r.md
  groups:
    db:
      max_age_days: 365
      producer: passphrase
      secrets:
        - name: password
""",
}


def _project(tmp_path: Path, instance) -> Path:
    proj = tmp_path / "proj"
    for d in ("manifests", "runbooks", "templates", "targets"):
        (proj / d).mkdir(parents=True)
    apply = [*instance.compose, "up", "-d", "--force-recreate", "--no-deps", "--wait", "infisical"]
    (proj / "config.yaml").write_text(
        CONFIG.format(
            root=instance.server_env.parent,
            apply=json.dumps(apply),
            host=instance.host,
            email=EMAIL,
        )
    )
    (proj / "runbooks" / "r.md").write_text("# stub\n")
    (proj / "templates" / "server.tmpl.env").write_text(
        "ENCRYPTION_KEY=${encryption_key}\nAUTH_SECRET=${auth_secret}\n"
    )
    (proj / "templates" / "client.tmpl.env").write_text("TOKEN=${token}\nPROJECT=${project}\n")
    for name, body in MANIFESTS.items():
        (proj / "manifests" / name).write_text(body)
    # The keys the instance started with, recorded as the target's values.
    keys = dict(line.split("=", 1) for line in instance.server_env.read_text().splitlines() if line)
    (proj / "targets" / "t.yaml").write_text(
        yaml.safe_dump(
            {
                "server": {
                    "encryption_key": keys["ENCRYPTION_KEY"],
                    "auth_secret": keys["AUTH_SECRET"],
                }
            }
        )
    )
    return proj


def _rotate(proj: Path, command: str, *, execute: bool) -> int:
    return _infisical.run(
        argparse.Namespace(
            config=str(proj / "config.yaml"), target="t", infisical_command=command, execute=execute
        )
    )


def _values(proj: Path) -> dict:
    return yaml.safe_load((proj / "targets" / "t.yaml").read_text())


def _tokens(values: dict) -> dict[str, str]:
    state = values["_publishers"]["infisical"]
    return {
        "admin_token": state["admin_token"],
        "token": state["token"],
        "services_token": values["client"]["token"],
    }


def _admin(host: str, values: dict) -> InfisicalAdmin:
    state = values["_publishers"]["infisical"]
    with InfisicalAdmin(host=host) as anon:
        token = anon.login(EMAIL, state["admin_password"], state["org_id"])
    return InfisicalAdmin(host=host, token=token)


def _validate_green(proj: Path, capsys) -> None:
    capsys.readouterr()
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj / "config.yaml"),
            target="t",
            envs=["dev", "test"],
            json=True,
            schema_only=False,
            verbose=False,
        )
    )
    report = capsys.readouterr().out
    assert rc == 0, report


def _read_all(host: str, token: str, project_id: str, env: str) -> dict[str, str]:
    with InfisicalClient(host=host, token=token, project_id=project_id, environment=env) as c:
        return {f"{s.path.rstrip('/')}/{s.name}": s.value for s in c.list("/", recursive=True)}


def test_rotate_both_master_keys(infisical_instance, tmp_path, capsys) -> None:
    host = infisical_instance.host
    proj = _project(tmp_path, infisical_instance)
    target_file = proj / "targets" / "t.yaml"
    rendered_server = infisical_instance.server_env
    rendered_client = infisical_instance.server_env.parent / "client.dev.env"

    # --- 1. bootstrap ---
    publish = argparse.Namespace(
        config=str(proj / "config.yaml"), target="t", envs=[], all=True, only=None, execute=True
    )
    assert _publish.run(publish) == 0, capsys.readouterr().err
    capsys.readouterr()
    values = _values(proj)
    old_tokens = _tokens(values)
    project_id = values["_publishers"]["infisical"]["project_id"]
    password = yaml.safe_load((proj / "manifests" / "db.yaml").read_text())["secrets"]["password"]

    # --- 2. ENCRYPTION_KEY: dry run, then execute ---
    with _admin(host, values) as admin:
        before = admin.root_key()
    snapshot = target_file.read_bytes()
    assert _rotate(proj, "rotate-encryption-key", execute=False) == 0
    err = capsys.readouterr().err
    assert f"active={before.active_label} staged=None expiring=None" in err
    with _admin(host, values) as admin:
        assert admin.root_key() == before
    assert target_file.read_bytes() == snapshot

    assert _rotate(proj, "rotate-encryption-key", execute=True) == 0, capsys.readouterr().err
    err = capsys.readouterr().err
    label = re.search(r"created and recorded root key (\S+)", err).group(1)  # type: ignore[union-attr]
    with _admin(host, values) as admin:
        after = admin.root_key()
    assert (after.active_label, after.expiring_label) == (label, before.active_label)
    new_key = _values(proj)["server"]["encryption_key"]
    assert new_key != values["server"]["encryption_key"]
    assert f"ENCRYPTION_KEY={new_key}\n" in rendered_server.read_text()
    _validate_green(proj, capsys)

    # --- 3. AUTH_SECRET: dry run, then execute ---
    snapshot = target_file.read_bytes()
    assert _rotate(proj, "rotate-auth-secret", execute=False) == 0
    assert "would mint token 'km-t' for identity 'services'" in capsys.readouterr().err
    assert target_file.read_bytes() == snapshot
    with InfisicalClient(
        host=host, token=old_tokens["token"], project_id=project_id, environment="dev"
    ) as c:
        c.list("/")  # the dry run left the old secret in place

    assert _rotate(proj, "rotate-auth-secret", execute=True) == 0, capsys.readouterr().err
    values = _values(proj)
    secret = values["server"]["auth_secret"]
    assert len(base64.b64decode(secret, validate=True)) == 32
    assert f"AUTH_SECRET={secret}\n" in rendered_server.read_text()
    new_tokens = _tokens(values)
    for key, token in new_tokens.items():
        assert token != old_tokens[key], key
    assert rendered_client.read_text() == (
        f"TOKEN={new_tokens['services_token']}\nPROJECT={project_id}\n"
    )
    # The new secret invalidates every old token's signature. v0.165.16 answers
    # 403 "invalid signature" (a TokenError), not 401.
    for token in old_tokens.values():
        with (
            InfisicalClient(host=host, token=token, project_id=project_id, environment="dev") as c,
            pytest.raises(RuntimeError, match="403 .*invalid signature"),
        ):
            c.list("/")
    with InfisicalAdmin(host=host, token=new_tokens["token"]) as km:
        project_envs = km.list_environments(project_id)
    assert {"dev", "test"} <= set(project_envs)
    for token in new_tokens.values():
        for env in project_envs:  # as check_tokens: every env of the project
            with InfisicalClient(
                host=host, token=token, project_id=project_id, environment=env
            ) as c:
                c.list("/")
    with _admin(host, values) as admin:
        org_id = values["_publishers"]["infisical"]["org_id"]
        identities = {i.name: i.id for i in admin.list_identities(org_id)}
        for name in ("Instance Admin Identity", "km", "services"):
            live = [t for t in admin.list_tokens(identities[name]) if not t.revoked]
            assert len(live) == 1, name

    # --- 4. every secret reads back with the new services' token; validate ---
    for env in ("dev", "test"):
        assert _read_all(host, new_tokens["services_token"], project_id, env) == {
            "/db/password": password
        }
    _validate_green(proj, capsys)
