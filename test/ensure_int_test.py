"""Integration test: `km publish` takes an empty Infisical to complete (F-54 S-958).

Brings up ``infisical/infisical:v0.165.16`` with its postgres and redis
from ``test/infisical-empty.compose.yml`` (``test/conftest.py``
``infisical_instance``), under its own compose project name on a free
port, so it never touches the dev stack. Against a
fixture project whose target ``t`` is a rendered file followed by that
Infisical, it checks:

1. ``km publish t dev test --all --execute`` bootstraps the instance,
   creates the project, the ``test`` environment, every folder, the
   ``km`` and ``services`` identities and their tokens, mints the empty
   generated secrets, writes every value, records what it created
   under the destination's ``credentials:`` node (the ``secrets:`` of
   manifest ``infisical/t``, F-177 D13, D15) and re-renders the client
   file with those values in the same run.
2. Every manifest address resolves, read with the services' token.
3. ``km validate t dev test`` is green.
4. A second publish creates nothing, leaves the ``infisical/t``
   manifest byte-identical, and validate is still green. No ``targets/``
   file is ever written.

Needs Docker with the compose plugin; there is no env gate (an
integration test that cannot run fails, it does not skip). The compose
project is removed with its volumes on teardown.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest
import yaml

from km import refs
from km.commands import _publish, _validate
from km.infisical import InfisicalClient

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def infisical_host(infisical_instance):
    """An empty Infisical (test/conftest.py); yields its base URL."""
    return infisical_instance.host


CONFIG = """schema: 2
environments: [dev, test]
targets:
  t:
    manifests: [jwt, db, infisical/t]
    destinations:
      # The rendered client file comes first, as on the workstation.
      - publisher: template_file
        envs: [dev]
        mapping: mappings/template_file.yaml
        root: ./secrets
      - publisher: infisical
        host: {host}
        envs: [dev, test]
        mapping: mappings/infisical.yaml
        admin_email: admin@example.com
        org_name: km-ensure
        project_name: km-ensure
        credentials: manifests/infisical/t.yaml#/secrets
"""

# Each manifest's secrets start empty: publish mints the generated ones.
MANIFESTS = {
    "jwt.yaml": """service: jwt
secrets:
  account_private_key: ''
rotation:
  runbook: runbooks/r.md
  groups:
    account:
      max_age_days: 90
      producer: ed25519
      secrets:
        - name: account_private_key
          format: ed25519
""",
    "db.yaml": """service: db
secrets:
  password: ''
  pepper: ''
rotation:
  runbook: runbooks/r.md
  groups:
    db:
      max_age_days: 365
      producer: passphrase
      secrets:
        - name: password
        - name: pepper
""",
    # The instance's credentials: declared here, valued by ensure.
    "infisical/t.yaml": """service: infisical
secrets:
  services_token: ''
  project_id: ''
rotation:
  runbook: runbooks/r.md
  groups:
    clients:
      max_age_days: 0
      producer: static
      secrets:
        - name: services_token
        - name: project_id
""",
}

# Where each destination puts the manifests' secrets (F-181 D3).
MAPPINGS = {
    "infisical.yaml": """jwt:
  dev:
    account_private_key: /jwt/account/private_key
  test:
    account_private_key: /jwt/account/private_key
db:
  dev:
    password: /db/app/password
    pepper: /db/pepper
  test:
    password: /db/app/password
""",
    "template_file.yaml": """infisical/t:
  - template: client.tmpl.env
    output: client/client.dev.env
    envs:
      dev:
        services_token: token
        project_id: project
""",
}


def _project(tmp_path: Path, host: str) -> Path:
    proj = tmp_path / "proj"
    for d in ("manifests/infisical", "mappings", "runbooks", "templates"):
        (proj / d).mkdir(parents=True)
    (proj / refs.MARKER).touch()
    (proj / "config.yaml").write_text(CONFIG.format(host=host))
    (proj / "runbooks" / "r.md").write_text("# stub\n")
    (proj / "templates" / "client.tmpl.env").write_text("TOKEN=${token}\nPROJECT=${project}\n")
    for name, body in MANIFESTS.items():
        (proj / "manifests" / name).write_text(body)
    for name, body in MAPPINGS.items():
        (proj / "mappings" / name).write_text(body)
    return proj


def _publish_args(proj: Path) -> argparse.Namespace:
    return argparse.Namespace(
        config=str(proj / "config.yaml"),
        target="t",
        envs=["dev", "test"],
        all=True,
        only=None,
        execute=True,
        yes=False,
    )


def _run_validate(proj: Path, capsys) -> tuple[int, dict]:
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
    return rc, json.loads(capsys.readouterr().out)


def test_publish_takes_an_empty_instance_to_complete(infisical_host, tmp_path, capsys) -> None:
    proj = _project(tmp_path, infisical_host)
    manifest = proj / "manifests" / "infisical" / "t.yaml"

    # --- 1. from empty ---
    assert _publish.run(_publish_args(proj)) == 0, capsys.readouterr().err
    err = capsys.readouterr().err
    assert "bootstrapped instance admin admin@example.com" in err
    assert "created environment 'test'" in err

    state = yaml.safe_load(manifest.read_text())["secrets"]
    for key in ("admin_password", "admin_token", "org_id", "project_id", "token"):
        assert state.get(key), f"manifests/infisical/t.yaml lacks secrets.{key}"
    services_token = state["services_token"]
    assert services_token and services_token != state["token"]
    assert not (proj / "targets").exists()

    # The rendered file, published before Infisical existed, carries the values.
    rendered = (proj / "secrets" / "client" / "client.dev.env").read_text()
    assert rendered == f"TOKEN={services_token}\nPROJECT={state['project_id']}\n"

    # --- 2. every address resolves, read as the services ---
    minted = {}
    for name in ("jwt.yaml", "db.yaml"):
        minted.update(yaml.safe_load((proj / "manifests" / name).read_text())["secrets"])
    expected = {
        "dev": {
            "/jwt/account/private_key": minted["account_private_key"],
            "/db/app/password": minted["password"],
            "/db/pepper": minted["pepper"],
        },
        "test": {
            "/jwt/account/private_key": minted["account_private_key"],
            "/db/app/password": minted["password"],
        },
    }
    for env, addresses in expected.items():
        with InfisicalClient(
            host=infisical_host,
            token=services_token,
            project_id=state["project_id"],
            environment=env,
        ) as client:
            store = {
                (f"{s.path.rstrip('/')}/{s.name}" if s.path != "/" else f"/{s.name}"): s.value
                for s in client.list("/", recursive=True)
            }
        assert store == addresses, f"env={env}"
        assert all(addresses.values())

    # --- 3. validate is green ---
    rc, report = _run_validate(proj, capsys)
    assert rc == 0, report

    # --- 4. a second run creates nothing and changes nothing ---
    before = manifest.read_bytes()
    assert _publish.run(_publish_args(proj)) == 0
    err = capsys.readouterr().err
    assert ", created: 0," in err, err
    assert "new recorded values" not in err
    assert manifest.read_bytes() == before
    rc, report = _run_validate(proj, capsys)
    assert rc == 0, report
