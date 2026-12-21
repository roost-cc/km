"""Unit tests for `km validate` schema checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from _malformed_yaml import FAILURES, PYYAML_FAILURES, SECRET, text_and_ending
from _mappings import write_mapping

from km import refs
from km.commands._validate import _validate_file, _validate_mapping
from km.config import Destination, Directories, LoadedConfig, MappingFile
from km.loader import load_publisher
from km.project import Project
from km.publishers._discovery import LoadedDestination


def _cfg(project_dir: Path) -> LoadedConfig:
    return LoadedConfig(
        path=project_dir / "config.yaml",
        project_dir=project_dir,
        directories=Directories(),
    )


# A destination's configuration for each publisher a test checks a section
# with. validate() itself never opens a client.
_DESTINATIONS = {
    "infisical": {"host": "http://x", "credentials": "m.yaml#/secrets"},
    "template_file": {"root": "/nonexistent/out"},
    "yaml_file": {"files": {"s": "/nonexistent/s.{env}.yaml"}},
    "cloudflare_worker": {"account_id": "a", "api_token": "t"},
    "postgresql": {"dev": {"host": "h", "database": "d", "user": "u"}},
}


def _project(tmp_path: Path) -> tuple[Project, LoadedConfig]:
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    (proj_dir / "config.yaml").write_text("schema: 2\n")
    (proj_dir / refs.MARKER).touch()
    (proj_dir / "mappings").mkdir()
    for name in _DESTINATIONS:
        (proj_dir / "mappings" / f"{name}.yaml").write_text("{}\n")
    runbooks = proj_dir / "runbooks"
    runbooks.mkdir()
    (runbooks / "r.md").write_text("# stub\n")
    project = Project(dir=proj_dir.resolve())
    return project, _cfg(proj_dir.resolve())


def _write(proj: Project, name: str, body: str) -> Path:
    p = proj.dir / name
    p.write_text(body)
    return p


def _errs(p: Path, project: Project, cfg: LoadedConfig, sections: dict[str, Any] | None = None) -> list[str]:
    """The schema errors of manifest ``p`` and of its ``sections``
    (publisher → section), each section in ``mappings/<publisher>.yaml``
    and checked by a destination of that publisher, as `km validate`
    checks them."""
    errors, data = _validate_file(p, project, cfg=cfg)
    parsed = {} if data is None else {p.stem: data}
    for name, section in (sections or {}).items():
        mapping = MappingFile(f"mappings/{name}.yaml", sections={p.stem: section}, slugs=(p.stem,))
        dest = Destination(name, ("dev",), dict(_DESTINATIONS[name]), mapping)
        ld = LoadedDestination(destination=dest, publisher=load_publisher(dest, project, cfg))
        errors.extend(_validate_mapping(ld, {p.stem: p}, parsed)[0])
    return errors


def test_login_only_manifest_is_valid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "aws-root.yaml",
        "service: aws\n"
        "login:\n"
        "  url: https://signin.aws.amazon.com/console\n"
        "  id: root@example.com\n"
        "  mfa: SECRET\n"
        "notes: {}\n",
    )
    assert _errs(p, proj, cfg) == []


@pytest.mark.parametrize(("value", "ok"), [("true", True), ("false", True), ('"yes"', False), ("1", False)])
def test_validate_checks_a_secret_entry_s_multiline(tmp_path: Path, value: str, ok: bool) -> None:
    """S-961: `multiline` on a rotation secret entry must be a boolean."""
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "apple.yaml",
        "service: apple\n"
        "secrets:\n"
        "  key: OLD\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    apple:\n"
        "      max_age_days: 180\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: key\n"
        f"          multiline: {value}\n",
    )
    error = "apple.yaml: group 'apple': secret 'key': multiline must be true or false"
    assert (error in _errs(p, proj, cfg)) is not ok
    if ok:
        assert _errs(p, proj, cfg) == []


@pytest.mark.parametrize(
    ("block", "error"),
    [
        ("secrets:\n  k: {a: 1}\n", "secrets['k']: value must be a scalar (got dict)"),
        ("secrets:\n  k: [1]\n", "secrets['k']: value must be a scalar (got list)"),
        ("secrets: []\n", "`secrets:` must be a mapping"),
        ("secrets: ''\n", "`secrets:` must be a mapping"),
    ],
)
def test_validate_reports_a_bad_secrets_block(tmp_path: Path, block: str, error: str) -> None:
    """The shared `secrets:` check (F-200 D2) names the secret, never its value."""
    proj, cfg = _project(tmp_path)
    p = _write(proj, "m.yaml", "service: m\n" + block)
    assert f"m.yaml: {error}" in _errs(p, proj, cfg)


def test_login_with_password_and_rotation_is_valid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "apple-user.yaml",
        "service: apple\n"
        "login: {url: u, id: me}\n"
        "notes:\n"
        "  backup_codes: [1, 2]\n"
        "secrets:\n"
        "  password: HUNTER2\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    password:\n"
        "      max_age_days: 0\n"
        "      producer: static\n"
        "      secrets:\n"
        "        - name: password\n",
    )
    assert _errs(p, proj, cfg) == []


def _manifests(proj: Project, **files: str) -> Path:
    d = proj.dir / "manifests"
    d.mkdir(exist_ok=True)
    for slug, body in files.items():
        (d / f"{slug.replace('_', '-')}.yaml").write_text(body)
    return d


def test_a_login_ref_to_a_manifest_with_a_login_is_valid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    d = _manifests(
        proj,
        apple_user="service: apple\nlogin: {url: u, id: me, password: {$ref: '#/secrets/pw'}}\nsecrets: {pw: x}\n",
        apple_api="service: apple\nlogin: {$ref: 'apple-user.yaml#/login'}\n",
        chained="service: apple\nlogin: {$ref: 'apple-api.yaml#/login'}\n",
    )
    assert _errs(d / "apple-api.yaml", proj, cfg) == []
    assert _errs(d / "chained.yaml", proj, cfg) == []


# The login schema errors, with each old form naming its `$ref` replacement.
_LOGIN_ERRORS = [
    ("account:\n  id: me\n", "`account:` was renamed to `login:`"),
    ("login: {}\n", "`login: {}` is empty"),
    ("login: [a]\n", "`login:` must be a mapping"),
    ("login: {url: u, id: me, hint: HUNTER2}\n", "unknown key(s) hint"),
    ("login: {url: u, mfa: 123}\n", "`login.mfa` must be a string"),
    ("login: {command: [HUNTER2, 42]}\n", "`login.command` must be a non-empty list of strings"),
    ("login: {id: me}\n", "`login:` needs exactly one of `url` and `command`"),
    ("login: {url: u, command: [aws]}\n", "`login:` needs exactly one of `url` and `command`"),
    (
        "login: {url: u, id: {$ref: '#/notes/k'}}\nnotes: {k: [HUNTER2]}\n",
        "`login.id` must be a string (read through `$ref: #/notes/k`)",
    ),
    (
        "login: {url: u, from: apple-user}\n",
        '`login.from` was replaced by `login: {$ref: "<file>.yaml#/login"}`',
    ),
    (
        "login: {url: u, id_secret: k}\n",
        '`login.id_secret` was replaced by `login.id: {$ref: "#/secrets/<name>"}`',
    ),
    (
        "login: {url: u, password_secret: k}\n",
        '`login.password_secret` was replaced by `login.password: {$ref: "#/secrets/<name>"}`',
    ),
    ("login: {$ref: 'no-login.yaml#/login'}\n", "has no `login`"),
    ("notes: [HUNTER2]\n", "`notes:` must be a mapping"),
    ("login: {url: u, passkey: HUNTER2}\n", "`login.passkey` must be a mapping of rp_id"),
    (
        "login: {url: u, passkey: {rp_id: HUNTER2, credential_id: HUNTER2, user_handle: HUNTER2}}\n",
        "`login.passkey` is missing private_key",
    ),
    (
        "login: {url: u, passkey: {rp_id: a, credential_id: b, user_handle: c, private_key: d, hint: HUNTER2}}\n",
        "`login.passkey` has unknown key(s) hint",
    ),
    (
        "login: {url: u, passkey: {rp_id: [HUNTER2], credential_id: b, user_handle: c, private_key: d}}\n",
        "`login.passkey.rp_id` must be a non-empty string",
    ),
]


def test_a_login_with_a_passkey_is_valid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "npm.yaml",
        "service: npm\nlogin:\n  url: u\n  passkey:\n    rp_id: www.npmjs.com\n"
        "    credential_id: Y3JlZA\n    user_handle: dXNlcg\n    private_key: PEM\n",
    )
    assert _errs(p, proj, cfg) == []


@pytest.mark.parametrize(("block", "message"), _LOGIN_ERRORS)
def test_login_and_notes_schema_errors_name_the_manifest(tmp_path: Path, block: str, message: str) -> None:
    proj, cfg = _project(tmp_path)
    d = _manifests(proj, no_login="service: none\n", bad="service: bad\n" + block)
    errs = _errs(d / "bad.yaml", proj, cfg)
    assert [e for e in errs if message in e] == [e for e in errs if e.startswith("manifests/bad.yaml: ")]
    assert any(message in e for e in errs), errs
    assert not any("HUNTER2" in e for e in errs)


_LISTED = (
    "service: published\nsecrets:\n  x: value\nrotation:\n  runbook: r.md\n"
    "  groups:\n    g:\n      max_age_days: 0\n      producer: static\n"
    "      secrets:\n        - name: x\n"
)


@pytest.mark.parametrize(
    ("block", "message"),
    [
        ("", None),
        ("login: {$ref: 'chained.yaml#/login'}\n", None),
        *_LOGIN_ERRORS,
        ("- a\n", "top-level must be a mapping"),
        # A `$ref` outside `login:` and `notes:` is for another target.
        ("secrets: {k: {$ref: 'missing.yaml#/k'}}\n", None),
        ("rotation: {$ref: '#/nope'}\nother: {$ref: '#/nope'}\n", None),
        ("rotation: {path: $UNDEFINED_KM_VAR}\n", None),
        # A `$ref` used as a key is not reported as one, but `km login`
        # cannot load a file that has one (PyYAML refuses such a key).
        ("secrets:\n  ? {$ref: '#/x'}\n  : y\n", "YAML parse error: ConstructorError: line 3"),
        # One in `login:` or `notes:` is checked.
        ("login: {url: u, id: {$ref: '#/secrets/nope'}}\nsecrets: {k: v}\n", "has no `nope`"),
        ("notes: {a: {$ref: '#/nope'}, b: {$ref: '#/also'}}\n", "has no `also`"),
    ],
)
def test_validate_checks_login_schema_for_every_manifest(
    tmp_path: Path, monkeypatch, capsys, block: str, message: str | None
) -> None:
    """A manifest no target lists still has its `login:`/`notes:` checked
    by `km validate <target>`, whichever target, and nothing else of it."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(
        proj,
        published=_LISTED,
        apple_user="service: apple\nlogin: {url: u, id: me}\n",
        chained="service: apple\nlogin: {$ref: 'apple-user.yaml#/login'}\n",
        no_login="service: none\n",
        unlisted=block if block.startswith("-") else "service: unlisted\n" + block,
    )
    (proj.dir / "config.yaml").write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [published]\n"
        "    destinations:\n      - publisher: template_file\n"
        "        mapping: mappings/template_file.yaml\n        envs: [dev]\n"
        f"        root: {tmp_path / 'out'}\n"
    )
    monkeypatch.chdir(proj.dir)
    args = argparse.Namespace(
        config=str(proj.dir / "config.yaml"),
        target="local",
        envs=[],
        schema_only=True,
        json=False,
        verbose=False,
    )
    rc = _validate.run(args)
    out = capsys.readouterr().out
    if message is None:
        assert rc == 0, out
        return
    assert rc == 1, out
    assert any(line.strip().startswith("manifests/unlisted.yaml: ") and message in line for line in out.splitlines()), (
        out
    )
    assert "HUNTER2" not in out


_YAML_FILE_MANIFEST = (
    "service: x\nsecrets:\n  k: v\n"
    "rotation:\n  runbook: r.md\n  groups:\n    g:\n      max_age_days: 0\n"
    "      producer: static\n      secrets:\n        - name: k\n"
)


def _validate_yaml_file_target(
    tmp_path: Path,
    monkeypatch,
    capsys,
    manifests: dict[str, str],
    target_file: str,
    schema_only: bool = False,
) -> tuple[int, str]:
    """Run `km validate local` on a project whose `local` target lists
    manifest ``x`` and writes ``s`` through yaml_file; give its rc and its
    stdout and stderr together."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, **manifests)
    write_mapping(proj.dir, "x", {"yaml_file": {"dev": {"k": "s:$.k"}}})
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "s.dev.yaml").write_text(target_file)
    (proj.dir / "config.yaml").write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        "    destinations:\n      - publisher: yaml_file\n"
        "        mapping: mappings/yaml_file.yaml\n        envs: [dev]\n"
        f"        files:\n          s: {out_dir}/s.{{env}}.yaml\n"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=["dev"],
            json=False,
            verbose=False,
            schema_only=schema_only,
        )
    )
    captured = capsys.readouterr()
    return rc, captured.out + captured.err


@pytest.mark.parametrize("shape", PYYAML_FAILURES)
@pytest.mark.parametrize("slug", ["x", "unlisted"])
def test_validate_reports_a_manifest_that_does_not_parse_without_its_secret(
    tmp_path: Path, monkeypatch, capsys, shape: str, slug: str
) -> None:
    """F-176: listed or not, the error gives the YAML error's type and line."""
    text, ending = text_and_ending(shape)
    manifests = {"x": _YAML_FILE_MANIFEST, slug: text}
    rc, output = _validate_yaml_file_target(tmp_path, monkeypatch, capsys, manifests, "k: v\n", schema_only=True)
    assert rc == 1, output
    assert SECRET not in output
    assert f"manifests/{slug}.yaml: YAML parse error: " in output
    assert ending in output


@pytest.mark.parametrize("shape", FAILURES)
def test_validate_reports_a_yaml_file_target_file_that_does_not_parse_without_its_secret(
    tmp_path: Path, monkeypatch, capsys, shape: str
) -> None:
    """F-176: `collect` reads the target file, and its YAML error gives its
    type and line, never the text it quotes."""
    text, ending = text_and_ending(shape)
    rc, output = _validate_yaml_file_target(tmp_path, monkeypatch, capsys, {"x": _YAML_FILE_MANIFEST}, text)
    assert rc != 0, output
    assert SECRET not in output
    assert "collect failed — " in output
    assert ending in output


@pytest.mark.parametrize("name", ["km_account", "vault", "not_a_publisher", "synapse"])
def test_a_destination_naming_an_unknown_publisher_is_a_schema_error(
    tmp_path: Path, monkeypatch, capsys, name: str
) -> None:
    """`km_account` is retired and `yaml_file` replaced `synapse` (S-963):
    a destination naming one fails the schema gate too."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, x="service: x\n")
    (proj.dir / "mappings" / f"{name}.yaml").write_text("x: {dev: {k: /x/k}}\n")
    (proj.dir / "config.yaml").write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        f"    destinations:\n      - publisher: {name}\n        envs: [dev]\n"
        f"        mapping: mappings/{name}.yaml\n"
    )
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            schema_only=True,
            json=False,
            verbose=False,
        )
    )
    out = capsys.readouterr().out
    assert rc == 1, out
    assert (f"config.yaml: target 'local' destination 0:{name}: RuntimeError: no publisher {name!r} found") in out


def test_login_only_with_secrets_and_no_rotation_is_invalid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "bad.yaml",
        "service: bad\nsecrets:\n  k: v\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("login-only manifests must omit" in e for e in errs)


_ROTATED_K = (
    "service: x\n"
    "secrets:\n"
    "  k: v\n"
    "rotation:\n"
    "  runbook: runbooks/r.md\n"
    "  groups:\n"
    "    g:\n"
    "      max_age_days: 30\n"
    "      last_rotated: null\n"
    "      producer: interactive\n"
    "      secrets:\n"
    "        - name: k\n"
)


def test_uniform_rotation_with_known_producer_is_valid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "ok.yaml", _ROTATED_K)
    assert _errs(p, proj, cfg, {"infisical": {"dev": {"k": "/ok/k"}}}) == []


def test_unknown_producer_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "x.yaml", _ROTATED_K.replace("producer: interactive", "producer: nope"))
    errs = _errs(p, proj, cfg, {"infisical": {"dev": {"k": "/x/k"}}})
    assert any("'nope'" in e for e in errs)


def test_partial_rotation_block_no_groups_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "x.yaml", "service: x\nsecrets:\n  k: v\nrotation:\n  runbook: runbooks/r.md\n")
    errs = _errs(p, proj, cfg, {"infisical": {"dev": {"k": "/x/k"}}})
    assert any("must be a non-empty mapping" in e for e in errs)


def test_partial_rotation_block_empty_group_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\nsecrets:\n  k: v\nrotation:\n  runbook: runbooks/r.md\n  groups:\n    g:\n",
    )
    errs = _errs(p, proj, cfg, {"infisical": {"dev": {"k": "/x/k"}}})
    assert any("non-empty mapping" in e for e in errs)


def test_rotation_without_secrets_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "x.yaml", _ROTATED_K.replace("secrets:\n  k: v\n", "", 1))
    errs = _errs(p, proj, cfg)
    assert any("interactive rotation has nothing to rotate" in e for e in errs)


def test_a_group_secret_not_in_secrets_is_rejected(tmp_path: Path) -> None:
    """F-181 D6: a section names where a secret goes, never a secret, so a
    group's secret must be in `secrets:`."""
    proj, cfg = _project(tmp_path)
    p = _write(proj, "x.yaml", _ROTATED_K.replace("  k: v\n", "  other: v\n", 1))
    errs = _errs(p, proj, cfg, {"infisical": {"dev": {"other": "/x/other"}}})
    assert errs == ["x.yaml: group 'g' references 'k', not in `secrets:`"]


def test_publisher_validate_catches_bad_path(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "x.yaml", _ROTATED_K)
    errs = _errs(p, proj, cfg, {"infisical": {"dev": {"k": "not-an-absolute-path"}}})
    assert errs == [
        "mappings/infisical.yaml: x: ['dev']['k']: path must be a string starting with '/' (got 'not-an-absolute-path')"
    ]


def test_infisical_entry_for_a_secret_the_manifest_lacks_is_rejected(tmp_path: Path) -> None:
    """F-181 D6: the check moved from the manifest into the publisher."""
    proj, cfg = _project(tmp_path)
    p = _write(proj, "x.yaml", _ROTATED_K)
    errs = _errs(p, proj, cfg, {"infisical": {"dev": {"k": "/x/k", "gone": "/x/gone"}}})
    assert errs == ["mappings/infisical.yaml: x: ['dev']['gone']: names no secret in `secrets:`"]


# A well-formed section of each publisher for the secret `k`.
_K_SECTIONS: dict[str, Any] = {
    "infisical": {"dev": {"k": "/x/k"}},
    "template_file": [{"template": "t.tmpl", "output": "o.{env}", "envs": {"dev": {"k": "K"}}}],
    "yaml_file": {"dev": {"k": "s:$.k"}},
    "cloudflare_worker": {"dev": {"k": "w/K"}},
    "postgresql": {"dev": {"k": "role"}},
}


@pytest.mark.parametrize("publisher", sorted(_K_SECTIONS))
@pytest.mark.parametrize(
    "manifest",
    [
        "service: x\nlogin: {url: u, id: a}\n",
        "service: x\nsecrets: {}\n",
        "service: x\nsecret: {k: v}\n",
    ],
    ids=["login-only", "empty-secrets", "misspelt-secrets-key"],
)
def test_validate_reports_a_mapping_entry_for_a_manifest_with_no_secrets(
    tmp_path: Path, publisher: str, manifest: str
) -> None:
    """A section says where secrets go: an entry for a manifest that has
    none is an error, for every publisher."""
    proj, cfg = _project(tmp_path)
    (proj.dir / "templates").mkdir()
    (proj.dir / "templates" / "t.tmpl").write_text("K=${K}\n")
    p = _write(proj, "x.yaml", manifest)
    assert _errs(p, proj, cfg) == []
    errs = _errs(p, proj, cfg, {publisher: _K_SECTIONS[publisher]})
    assert f"mappings/{publisher}.yaml: x: the manifest has no `secrets:`, so it has no section" in (errs)
    # The same section of a manifest that has the secret passes.
    p.write_text(_ROTATED_K)
    assert _errs(p, proj, cfg, {publisher: _K_SECTIONS[publisher]}) == []


# --- S-378: template_file publisher validation ---


def _setup_env_template(tmp_path: Path) -> tuple[Project, LoadedConfig]:
    """Create a project with a template under templates/ and a files/ dir."""
    proj, cfg = _project(tmp_path)
    templates = proj.dir / "templates"
    templates.mkdir(exist_ok=True)
    (templates / "infisical.tmpl.env").write_text(
        "DB_CONNECTION_URI=postgresql://infisical:${password}@postgres:5432/infisical\n"
    )
    (proj.dir / "files").mkdir(exist_ok=True)
    return proj, cfg


_PASSWORD = _ROTATED_K.replace("k: v", "infisical_password: pw").replace("name: k", "name: infisical_password")


def _template_spec(template: str, var: str) -> dict[str, Any]:
    return {
        "template_file": [
            {
                "template": template,
                "output": "infisical.{env}.env",
                "envs": {"dev": {"infisical_password": var}},
            }
        ]
    }


def test_template_file_publisher_validate_accepts_well_formed_section(tmp_path: Path) -> None:
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(proj, "postgresql.yaml", _PASSWORD)
    assert _errs(p, proj, cfg, _template_spec("infisical.tmpl.env", "password")) == []


def test_template_file_publisher_validate_rejects_missing_template(tmp_path: Path) -> None:
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(proj, "postgresql.yaml", _PASSWORD)
    errs = _errs(p, proj, cfg, _template_spec("missing.tmpl.env", "foo"))
    assert any("file does not exist" in e for e in errs)


def test_template_file_publisher_validate_rejects_template_var_mismatch(tmp_path: Path) -> None:
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(proj, "postgresql.yaml", _PASSWORD)
    errs = _errs(p, proj, cfg, _template_spec("infisical.tmpl.env", "not_password"))
    assert any("${password}" in e for e in errs)


def test_yaml_file_query_parse_error_is_a_schema_error(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "x.yaml", "service: x\nsecrets: {k: v}\n")
    errs = _errs(p, proj, cfg, {"yaml_file": {"dev": {"k": "config:$.targets[?@.x=="}}})
    errs = [e for e in errs if "does not parse" in e]
    assert len(errs) == 1, errs
    assert errs[0].startswith("mappings/yaml_file.yaml: x: ")
    assert "['k']" in errs[0] and "config:" not in errs[0]


def test_drift_flag_rejected_at_argparse(capsys) -> None:
    """`--drift` was retired in S-372; argparse rejects it with exit 2."""
    from km.cli import build_parser

    parser = build_parser()
    with pytest.raises(SystemExit) as ei:
        parser.parse_args(["validate", "local", "--drift"])
    assert ei.value.code == 2
    err = capsys.readouterr().err
    assert "unrecognized arguments" in err
    assert "--drift" in err


# --- _validate_file return-shape contract (S-432) ---


def test_validate_file_returns_tuple_with_parsed_on_success(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "ok.yaml",
        "service: ok\nlogin:\n  url: u\n  id: v\n",
    )
    errs, parsed = _validate_file(p, proj, cfg=cfg)
    assert errs == []
    assert parsed is not None
    assert parsed["service"] == "ok"


def test_validate_file_returns_none_for_non_mapping_top_level(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "bad.yaml", "- a\n- b\n")  # list at top-level, not mapping
    errs, parsed = _validate_file(p, proj, cfg=cfg)
    assert errs
    assert parsed is None


def test_cloudflare_worker_section_is_checked(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "tsa.yaml",
        "secrets:\n"
        "  signing_key: K\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    tsa:\n"
        "      max_age_days: 0\n"
        "      producer: static\n"
        "      secrets: [signing_key]\n",
    )
    errs = _errs(p, proj, cfg, {"cloudflare_worker": {"prod": {"signing_key": "TSA_SIGNING_KEY"}}})
    assert len(errs) == 1, errs
    assert errs[0].startswith("mappings/cloudflare_worker.yaml: tsa: ")
    assert "<worker>/<VARIABLE>" in errs[0]


# ---------- $ref (F-177 D3, D10) ----------

_SHARED = "secrets:\n  s: SHARED-SECRET\n"

_REF_MANIFEST = (
    "service: x\n"
    "secrets:\n  k: {k}\n  shared: {{$ref: '../shared/values.yaml#/secrets/s'}}\n"
    "rotation:\n  runbook: r.md\n  groups:\n    g:\n      max_age_days: 0\n"
    "      producer: static\n      secrets:\n        - name: k\n"
)
_REF_SECTION = {"dev": {"k": "s:$.k", "shared": "s:$.shared"}}


def _validate_refs(
    tmp_path: Path,
    monkeypatch,
    capsys,
    manifest: str,
    *,
    extra_destination: str = "",
    other_target: str = "",
    section: Any = None,
) -> tuple[int, str]:
    """`km validate local` on a project whose `local` target lists
    manifest ``x`` (text ``manifest``) and writes ``s`` through yaml_file
    (``x``'s section ``section``, by default :data:`_REF_SECTION`);
    ``shared/values.yaml`` holds `SHARED-SECRET`. Gives the rc and the
    output."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, x=manifest)
    write_mapping(proj.dir, "x", {"yaml_file": section or _REF_SECTION})
    (proj.dir / "shared").mkdir()
    (proj.dir / "shared" / "values.yaml").write_text(_SHARED)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "s.dev.yaml").write_text("k: v\nshared: SHARED-SECRET\n")
    (proj.dir / "config.yaml").write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        "    destinations:\n      - publisher: yaml_file\n"
        "        mapping: mappings/yaml_file.yaml\n        envs: [dev]\n"
        f"        files:\n          s: {out_dir}/s.{{env}}.yaml\n{extra_destination}{other_target}"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=["dev"],
            json=False,
            verbose=False,
            schema_only=False,
        )
    )
    captured = capsys.readouterr()
    return rc, captured.out + captured.err


def test_validate_reads_a_ref_in_secrets_and_in_a_mapping_file_as_plain_data(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """The ref'd secret is compared with the store as plain data, and a
    mapping entry that is a `$ref` is checked like a written one."""
    manifest = _REF_MANIFEST.format(k="v") + (
        "notes:\n  yaml_file:\n    dev:\n        k: s:$.k\n        shared: s:$.shared\n"
    )
    rc, out = _validate_refs(
        tmp_path,
        monkeypatch,
        capsys,
        manifest,
        section={"$ref": "../manifests/x.yaml#/notes/yaml_file"},
    )
    assert rc == 0, out
    assert "SHARED-SECRET" not in out


def test_validate_reports_every_ref_that_does_not_resolve(tmp_path: Path, monkeypatch, capsys) -> None:
    manifest = _REF_MANIFEST.format(k="v").replace(
        "#/secrets/s'}", "#/secrets/nope'}\n  other: {$ref: 'absent.yaml#/x'}"
    )
    rc, out = _validate_refs(tmp_path, monkeypatch, capsys, manifest)
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines()]
    assert (
        "manifests/x.yaml: RefError: cannot read `manifests/x.yaml#/secrets/shared` through "
        "`manifests/x.yaml#/secrets/shared` ($ref: ../shared/values.yaml#/secrets/nope): "
        "`shared/values.yaml#/secrets` has no `nope`"
    ) in lines
    assert any(
        line.startswith("manifests/x.yaml: RefError: cannot read `manifests/x.yaml#/secrets/other`")
        and "cannot load `manifests/absent.yaml`" in line
        for line in lines
    ), out
    assert "SHARED-SECRET" not in out


def test_validate_reports_a_ref_as_a_mapping_key(tmp_path: Path, monkeypatch, capsys) -> None:
    """The key and every other reference that does not resolve."""
    manifest = _REF_MANIFEST.format(k="v") + "notes:\n  ? {$ref: '#/secrets/k'}\n  : v\n  bad: {$ref: '#/nope'}\n"
    rc, out = _validate_refs(tmp_path, monkeypatch, capsys, manifest)
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines()]
    assert ("manifests/x.yaml: `manifests/x.yaml#/notes` has a `$ref` as a key; a `$ref` is a value") in lines
    assert any("`manifests/x.yaml#/notes/bad`" in line and "has no `nope`" in line for line in lines)


@pytest.mark.parametrize("broken", ["", "notes: {bad: {$ref: '#/nope'}}\n"])
def test_validate_reports_a_ref_at_a_secret_of_a_rotation_group(
    tmp_path: Path, monkeypatch, capsys, broken: str
) -> None:
    """Also next to another reference that does not resolve."""
    manifest = _REF_MANIFEST.format(k="{$ref: '#/secrets/shared'}") + broken
    rc, out = _validate_refs(tmp_path, monkeypatch, capsys, manifest)
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines()]
    assert (
        "manifests/x.yaml: group 'g' rotates 'k': RefError: cannot write "
        "`manifests/x.yaml#/secrets/k`: `manifests/x.yaml#/secrets/k` is a reference "
        "($ref: #/secrets/shared), and km never writes through one"
    ) in lines
    assert bool(broken) == any("`manifests/x.yaml#/notes/bad`" in line for line in lines)
    assert "SHARED-SECRET" not in out


_ROTATED_REF = _REF_MANIFEST.format(k="{$ref: '#/secrets/shared'}")


@pytest.mark.parametrize(
    ("manifest", "sibling"),
    [
        # Another group is a `$ref` that does not resolve.
        (_ROTATED_REF + "    other: {$ref: '#/nope'}\n", "has no `nope`"),
        # Another group's secrets list is one.
        (
            _ROTATED_REF + "    other: {max_age_days: 0, producer: static, secrets: {$ref: '#/nope'}}\n",
            "has no `nope`",
        ),
        # The same group's producer is one.
        (_ROTATED_REF.replace("producer: static", "producer: {$ref: '#/nope'}"), "has no `nope`"),
        # Another item of the same group's secrets list is one.
        (_ROTATED_REF + "        - {$ref: '#/nope'}\n", "has no `nope`"),
        # A `$ref` used as a key elsewhere in the file.
        (
            _ROTATED_REF + "notes:\n  ? {$ref: '#/nope'}\n  : v\n",
            "`manifests/x.yaml#/notes` has a `$ref` as a key",
        ),
    ],
    ids=["other-group", "other-group-secrets", "same-group-producer", "same-group-item", "key"],
)
def test_validate_reports_rotated_refs_with_broken_group_siblings(
    tmp_path: Path, monkeypatch, capsys, manifest: str, sibling: str
) -> None:
    """A `$ref` that does not resolve in `rotation.groups`, or a bad one
    elsewhere, is reported, and so is the `$ref` at the rotated secret
    next to it."""
    rc, out = _validate_refs(tmp_path, monkeypatch, capsys, manifest)
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines()]
    assert (
        "manifests/x.yaml: group 'g' rotates 'k': RefError: cannot write "
        "`manifests/x.yaml#/secrets/k`: `manifests/x.yaml#/secrets/k` is a reference "
        "($ref: #/secrets/shared), and km never writes through one"
    ) in lines
    assert any(sibling in line for line in lines), out
    assert "SHARED-SECRET" not in out


@pytest.mark.parametrize(
    "login",
    [
        "login: {id: {$ref: '#/missing_id'}, password: {$ref: '#/missing_password'}}\n",
        # Through a file that is not a manifest, so only the login read checks it.
        "login: {$ref: '../shared/login.yaml#/login'}\n",
        "login: {id: {$ref: '../shared/login.yaml#/login/id'}, "
        "password: {$ref: '../shared/login.yaml#/login/password'}}\n",
    ],
    ids=["direct", "login-ref", "field-refs"],
)
@pytest.mark.parametrize("listed", [False, True], ids=["unlisted", "listed"])
def test_validate_reports_each_broken_ref_in_unlisted_login(
    tmp_path: Path, monkeypatch, capsys, login: str, listed: bool
) -> None:
    """Each `$ref` in a manifest's `login:` that does not resolve is
    reported: one that fails does not hide the next one."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, published=_LISTED, unlisted="service: unlisted\n" + login)
    (proj.dir / "shared").mkdir()
    (proj.dir / "shared" / "login.yaml").write_text(
        "login: {id: {$ref: '#/missing_id'}, password: {$ref: '#/missing_password'}}\n"
    )
    manifests = "[published, unlisted]" if listed else "[published]"
    (proj.dir / "config.yaml").write_text(
        f"schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: {manifests}\n"
        "    destinations:\n      - publisher: template_file\n"
        "        mapping: mappings/template_file.yaml\n        envs: [dev]\n"
        f"        root: {tmp_path / 'out'}\n"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            schema_only=True,
            json=False,
            verbose=False,
        )
    )
    out = capsys.readouterr().out
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines()]
    for missing in ("missing_id", "missing_password"):
        assert any(line.startswith("manifests/unlisted.yaml: ") and f"has no `{missing}`" in line for line in lines), (
            out
        )


@pytest.mark.parametrize("listed", [False, True], ids=["unlisted", "listed"])
def test_validate_reports_a_manifest_that_links_outside_the_project(
    tmp_path: Path, monkeypatch, capsys, listed: bool
) -> None:
    """F-200: a manifest km refuses to open (a symlink out of the project)
    is a schema row, not a traceback, whether the target lists it or not."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    d = _manifests(proj, published=_LISTED)
    (tmp_path / "outside.yaml").write_text("service: outside\n")
    (d / "linked.yaml").symlink_to(tmp_path / "outside.yaml")
    manifests = "[published, linked]" if listed else "[published]"
    (proj.dir / "config.yaml").write_text(
        f"schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: {manifests}\n"
        "    destinations:\n      - publisher: template_file\n"
        "        mapping: mappings/template_file.yaml\n        envs: [dev]\n"
        f"        root: {tmp_path / 'out'}\n"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            schema_only=True,
            json=False,
            verbose=False,
        )
    )
    out = capsys.readouterr().out
    assert rc == 1, out
    assert any(line.strip().startswith("manifests/linked.yaml: RefError: ") for line in out.splitlines()), out


@pytest.mark.parametrize(
    ("body", "files"),
    [
        (
            "service: z\nlogin: {url: x}\npublishers:\n  template_file: []\n",
            "`mappings/template_file.yaml`",
        ),
        ("{$ref: '../shared/z.yaml'}\n", "`mappings/template_file.yaml`"),
        (
            "service: z\nlogin: {url: x}\npublishers: {$ref: '../shared/z.yaml#/publishers'}\n",
            "`mappings/<publisher>.yaml`",
        ),
    ],
    ids=["as-written", "through-a-whole-file-ref", "block-is-a-ref"],
)
@pytest.mark.parametrize("listed", [False, True], ids=["unlisted", "listed"])
def test_validate_reports_publishers_in_a_manifest_no_target_lists(
    tmp_path: Path, monkeypatch, capsys, body: str, files: str, listed: bool
) -> None:
    """F-181 D6: a `publishers:` key is an error in every manifest, with
    one message, whether the validated target lists the manifest or not."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, published=_LISTED, other_z=body)
    (proj.dir / "shared").mkdir()
    (proj.dir / "shared" / "z.yaml").write_text("service: z\nlogin: {url: x}\npublishers:\n  template_file: []\n")
    manifests = "[published, other-z]" if listed else "[published]"
    (proj.dir / "config.yaml").write_text(
        f"schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: {manifests}\n"
        "    destinations:\n      - publisher: template_file\n"
        "        mapping: mappings/template_file.yaml\n        envs: [dev]\n"
        f"        root: {tmp_path / 'out'}\n"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            schema_only=True,
            json=False,
            verbose=False,
        )
    )
    out = capsys.readouterr().out
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines()]
    assert (
        "manifests/other-z.yaml: ValueError: `publishers:` is no longer read from a manifest: "
        f"move each section to {files} under the manifest's slug, and "
        "name that file with `mapping:` on the target's destination (F-181 D3)"
    ) in lines, out


def test_validate_refuses_a_ref_at_schema(tmp_path: Path, monkeypatch, capsys) -> None:
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    (proj.dir / "config.yaml").write_text("schema: {$ref: 'shared.yaml#/schema'}\n")
    with pytest.raises(SystemExit) as e:
        _validate.run(argparse.Namespace(config=str(proj.dir / "config.yaml"), target="local"))
    assert e.value.code == 2
    assert "`config.yaml#/schema` is a `$ref`" in capsys.readouterr().err


def test_validate_reports_every_ref_of_the_target_in_the_config(tmp_path: Path, monkeypatch, capsys) -> None:
    """The target's own references that do not resolve are reported, each
    naming the file and pointer; another target's are not checked."""
    extra = (
        "      - publisher: cloudflare_worker\n"
        "        mapping: mappings/cloudflare_worker.yaml\n        envs: [dev]\n"
        "        account_id: {$ref: 'shared/values.yaml#/nope'}\n"
        "        api_token: {$ref: 'shared/values.yaml#/secrets/absent'}\n"
    )
    other = (
        "  other:\n    manifests: [x]\n    destinations:\n"
        "      - publisher: yaml_file\n"
        "        mapping: mappings/yaml_file.yaml\n        envs: [dev]\n"
        "        files: {$ref: 'shared/missing.yaml#/files'}\n"
    )
    rc, out = _validate_refs(
        tmp_path,
        monkeypatch,
        capsys,
        _REF_MANIFEST.format(k="v"),
        extra_destination=extra,
        other_target=other,
    )
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines() if line.startswith("  config.yaml: ")]
    assert len(lines) == 2, out
    assert "cannot read `config.yaml#/targets/local/destinations/1/account_id`" in lines[0]
    assert "cannot read `config.yaml#/targets/local/destinations/1/api_token`" in lines[1]
    assert "missing.yaml" not in out and "SHARED-SECRET" not in out


@pytest.mark.parametrize(
    ("secrets", "named"),
    [
        (
            "secrets:\n  token: {$ref: '../../shared/values.yaml#/secrets/s'}\n",
            "`manifests/infisical/local.yaml#/secrets/token` is a reference "
            "($ref: ../../shared/values.yaml#/secrets/s)",
        ),
        (
            "secrets: {$ref: '../../shared/values.yaml#/secrets'}\n",
            "`manifests/infisical/local.yaml#/secrets` is a reference ($ref: ../../shared/values.yaml#/secrets)",
        ),
    ],
)
def test_validate_reports_a_ref_at_or_above_a_key_under_credentials(
    tmp_path: Path, capsys, secrets: str, named: str
) -> None:
    """F-177 D3: the infisical publisher writes every key under its
    `credentials:` node, and a write never follows a `$ref`."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, x=_REF_MANIFEST.format(k="v"))
    (proj.dir / "shared").mkdir()
    (proj.dir / "shared" / "values.yaml").write_text("secrets: {s: SHARED-SECRET}\n")
    (proj.dir / "manifests" / "infisical").mkdir()
    (proj.dir / "manifests" / "infisical" / "local.yaml").write_text("service: infisical\n" + secrets)
    (proj.dir / "config.yaml").write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        "    destinations:\n      - publisher: infisical\n"
        "        mapping: mappings/infisical.yaml\n        envs: [dev]\n"
        "        host: http://x\n"
        "        credentials: manifests/infisical/local.yaml#/secrets\n"
    )
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=["dev"],
            json=False,
            verbose=False,
            schema_only=True,
        )
    )
    out = capsys.readouterr().out
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines() if line.startswith("  config.yaml: ")]
    assert lines, out
    assert all(
        line.startswith("config.yaml: target 'local' destination 0:infisical: RefError: cannot write")
        and named in line
        and "km never writes through one" in line
        for line in lines
    ), out
    assert "SHARED-SECRET" not in out


# The reason that the `local` target of the tests below failed, when its
# first destination (yaml_file) fails on its mapping file.
_WHY_YAML_FILE = "target 'local': destinations[0]: mapping `mappings/yaml_file.yaml`"


@pytest.mark.parametrize(
    ("mappings", "expected"),
    [
        (
            {
                "yaml_file": "x:\n  dev: {k: {$ref: 'nope1.yaml#/a'}, j: {$ref: 'nope2.yaml#/b'}}\n"
                "other: {$ref: '#/nope'}\n"
            },
            {
                "config.yaml": [_WHY_YAML_FILE],
                "mappings/yaml_file.yaml": [
                    "cannot read `mappings/yaml_file.yaml#/x/dev/k`",
                    "cannot read `mappings/yaml_file.yaml#/x/dev/j`",
                ],
            },
        ),
        (
            {"yaml_file": "x: {$ref: '#/nope'}\n", "template_file": "x: {$ref: '#/nope'}\n"},
            {
                "config.yaml": [_WHY_YAML_FILE],
                "mappings/yaml_file.yaml": ["cannot read `mappings/yaml_file.yaml#/x`"],
                "mappings/template_file.yaml": ["cannot read `mappings/template_file.yaml#/x`"],
            },
        ),
        (
            {"yaml_file": "? {$ref: 'a.yaml'}\n: 1\n"},
            {
                "config.yaml": [_WHY_YAML_FILE],
                "mappings/yaml_file.yaml": ["`mappings/yaml_file.yaml#` has a `$ref` as a key; a `$ref` is a value"],
            },
        ),
        (
            {"yaml_file": "x:\n  ? {$ref: 'a.yaml'}\n  : 1\n"},
            {
                "config.yaml": [_WHY_YAML_FILE],
                "mappings/yaml_file.yaml": ["`mappings/yaml_file.yaml#/x` has a `$ref` as a key; a `$ref` is a value"],
            },
        ),
    ],
    ids=["two-in-one-entry", "one-in-each-file", "key-at-the-top", "key-in-an-entry"],
)
def test_validate_reports_every_broken_ref_of_a_mapping_file(
    tmp_path: Path, monkeypatch, capsys, mappings: dict[str, str], expected: dict[str, list[str]]
) -> None:
    """A `$ref` that does not resolve, or that is a key, in the target's
    entries of a mapping file is reported in the report, each one, as a
    `$ref` of `config.yaml` is: exit 1, not a usage error. The entry of a
    slug that the target does not list is not read."""
    import argparse
    import json

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, x=_ROTATED_K)
    for name, text in mappings.items():
        (proj.dir / "mappings" / f"{name}.yaml").write_text(text)
    (proj.dir / "config.yaml").write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        "    destinations:\n"
        "      - publisher: yaml_file\n        mapping: mappings/yaml_file.yaml\n"
        f"        envs: [dev]\n        files:\n          s: {tmp_path}/s.{{env}}.yaml\n"
        "      - publisher: template_file\n        mapping: mappings/template_file.yaml\n"
        f"        envs: [dev]\n        root: {tmp_path}/out\n"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            json=True,
            verbose=False,
            schema_only=True,
        )
    )
    out = capsys.readouterr().out
    assert rc == 1, out
    reported = {e["manifest"]: e["errors"] for e in json.loads(out)["schema"]["errors"]}
    assert sorted(reported) == sorted(expected), out
    for file, messages in expected.items():
        assert len(reported[file]) == len(messages), out
        for message, line in zip(messages, reported[file], strict=True):
            assert line.startswith(f"{file}: ") and message in line, out
    assert "#/other" not in out


_BROKEN_W = "w: {$ref: '#/nope'}\n"  # a broken `$ref` in the entry of listed slug `w`
_WHOLE_FILE = "km does not follow a `$ref` that is the whole mapping file"
_Y = "mappings/yaml_file.yaml"
_T = "mappings/template_file.yaml"


@pytest.mark.parametrize(
    ("mapping", "files", "config_extra", "why", "config_lines", "reported"),
    [
        (None, {}, "", "`mapping:` is required", 1, [_T]),
        ("../outside.yaml", {}, "", "mapping `../outside.yaml`", 1, [_T]),
        (_Y, {_Y: "x:\n" + _BROKEN_W}, "", "x: the section is null", 1, [_Y, _T]),
        (
            _Y,
            {_Y: "x: {dev: {k: $KM_F181_UNSET}}\n" + _BROKEN_W},
            "",
            "x: undefined env var(s): $KM_F181_UNSET",
            1,
            [_Y, _T],
        ),
        (_Y, {_Y: "1: {dev: {}}\n" + _BROKEN_W}, "", "manifest slug → section", 1, [_Y, _T]),
        (_Y, {_Y: "{$ref: 'nope.yaml'}\n"}, "", _WHOLE_FILE, 1, [_T]),
        (_Y, {_Y: "$ref: real.yaml\nx: {dev: {}}\n"}, "", _WHOLE_FILE, 1, [_T]),
        (
            _Y,
            {_Y: "$ref: real.yaml\n", "mappings/real.yaml": "x: {dev: {}}\no: {$ref: '#/nope'}\n"},
            "",
            _WHOLE_FILE,
            1,
            [_T],
        ),
        (
            _Y,
            {_Y: "x: {dev: {}}\n"},
            "        note: $KM_F181_UNSET\n        other: {$ref: '#/nope'}\n",
            "undefined env var(s): $KM_F181_UNSET",
            2,
            [],
        ),
        (
            _Y,
            {_Y: "x: {dev: {}}\n"},
            "        other: {$ref: '#/nope'}\n",
            "cannot read `config.yaml#/targets/local/destinations/1/other`",
            1,
            [],
        ),
    ],
    ids=[
        "destination-without-mapping",
        "mapping-outside-the-project",
        "null-section",
        "unset-variable-in-a-listed-entry",
        "slug-key-not-a-string",
        "whole-file-ref-that-does-not-resolve",
        "whole-file-ref-beside-a-key",
        "whole-file-ref-to-a-broken-ref-in-an-unlisted-entry",
        "config-unset-variable-beside-a-broken-ref",
        "config-broken-ref-is-the-reason",
    ],
)
def test_validate_reports_why_a_target_failed_beside_its_broken_refs(
    tmp_path: Path,
    monkeypatch,
    capsys,
    mapping: str | None,
    files: dict[str, str],
    config_extra: str,
    why: str,
    config_lines: int,
    reported: list[str],
) -> None:
    """When `km validate` stops on a target that failed to load and
    reports a broken `$ref` of the target, the report also says why the
    target failed: the first `config.yaml` line, unless a `$ref` line
    already says it. A mapping file that is a whole-file `$ref` gives no
    `$ref` problem: km does not follow it. Here every case also has a
    broken `$ref` in the `w` entry of `template_file.yaml`, read when the
    target fails on a mapping file."""
    import argparse
    import json

    from km.commands import _validate

    monkeypatch.delenv("KM_F181_UNSET", raising=False)
    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, x=_ROTATED_K, w=_ROTATED_K)
    (proj.dir / _T).write_text(_BROKEN_W)
    for name, text in files.items():
        (proj.dir / name).write_text(text)
    mapping_line = f"        mapping: {mapping}\n" if mapping else ""
    (proj.dir / "config.yaml").write_text(
        "schema: 2\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x, w]\n"
        f"    destinations:\n      - publisher: yaml_file\n{mapping_line}"
        f"        envs: [dev]\n        files:\n          s: {tmp_path}/s.{{env}}.yaml\n"
        f"      - publisher: template_file\n        mapping: {_T}\n"
        f"        envs: [dev]\n        root: {tmp_path}/out\n{config_extra}"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            json=True,
            verbose=False,
            schema_only=True,
        )
    )
    out = capsys.readouterr().out
    assert rc == 1, out
    errors = {e["manifest"]: e["errors"] for e in json.loads(out)["schema"]["errors"]}
    assert sorted(errors) == sorted(["config.yaml", *reported]), out
    assert len(errors["config.yaml"]) == config_lines, out
    assert errors["config.yaml"][0].startswith("config.yaml: "), out
    assert why in errors["config.yaml"][0], out
    if config_lines == 2:  # the reason, then the `$ref`
        assert errors["config.yaml"][0].startswith("config.yaml: target 'local': "), out
    for file in reported:
        assert all(line.startswith(f"{file}: ") for line in errors[file]), out
        assert any(f"cannot read `{file}#/w`" in line for line in errors[file]), out
    assert "#/o`" not in out


# --- A `$ref` into a file of another project that km cannot read (F-180 D2, D7) ---

_OTHER = "https://example.test/other/"
_LOGIN_REF = f"{_OTHER}manifests/user.yaml#/login"


def _other_project(
    tmp_path: Path,
    monkeypatch,
    case: str,
    manifest: str,
    destination_extra: str = "",
    unlisted: str | None = None,
) -> int:
    """`km validate local --schema-only` of a home project whose manifest
    ``workers`` is ``manifest``, and whose ``projects:`` maps :data:`_OTHER`
    to ``$KM_TEST_OTHER``: a readable checkout (``ok``), or one km cannot
    read (``unset``, ``no-checkout``, ``locked``). ``unlisted``, when
    given, is a manifest ``user`` that the target does not list."""
    import argparse

    from km import refs
    from km.commands import _validate

    other = tmp_path / "other"
    (other / "manifests").mkdir(parents=True)
    (other / "config.yaml").write_text("schema: 2\n")
    (other / refs.MARKER).touch()
    (other / "manifests" / "user.yaml").write_text("login: {id: me, url: https://x.test}\n")
    monkeypatch.setenv("KM_TEST_OTHER", str(other))
    if case == "unset":
        monkeypatch.delenv("KM_TEST_OTHER")
    elif case == "no-checkout":
        monkeypatch.setenv("KM_TEST_OTHER", str(tmp_path / "absent"))
    elif case == "locked":
        (other / "manifests" / "user.yaml").write_bytes(refs.GIT_CRYPT_HEADER + b"\x8f\xff")
    elif case == "no-file":
        (other / "manifests" / "user.yaml").unlink()
    elif case in ("denied", "denied-config"):
        denied = other / ("config.yaml" if case == "denied-config" else "manifests/user.yaml")
        read_bytes = Path.read_bytes

        def blocked(self: Path) -> bytes:
            if self == denied:
                raise PermissionError(13, "Permission denied", str(self))
            return read_bytes(self)

        monkeypatch.setattr(Path, "read_bytes", blocked)
    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, workers=manifest, **({"user": unlisted} if unlisted else {}))
    (proj.dir / "config.yaml").write_text(
        f"schema: 2\nprojects:\n  '{_OTHER}': $KM_TEST_OTHER\nenvironments: [dev]\n"
        "targets:\n  local:\n    manifests: [workers]\n"
        "    destinations:\n      - publisher: template_file\n"
        "        mapping: mappings/template_file.yaml\n        envs: [dev]\n"
        f"        root: {tmp_path / 'out'}\n{destination_extra}"
    )
    monkeypatch.chdir(proj.dir)
    return _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            schema_only=True,
            json=False,
            verbose=False,
        )
    )


_WORKERS = f"service: workers\nlogin: {{$ref: '{_LOGIN_REF}'}}\n" + _LISTED.split("\n", 1)[1]


@pytest.mark.parametrize("case", ["unset", "no-checkout", "locked"])
def test_validate_warns_for_a_login_in_a_project_it_cannot_read(tmp_path: Path, monkeypatch, capsys, case: str) -> None:
    rc = _other_project(tmp_path, monkeypatch, case, _WORKERS)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    warns = [line for line in err.splitlines() if line.startswith("warn: ")]
    assert len(warns) == 1, err
    assert warns[0].startswith("warn: manifests/workers.yaml: RefUnavailable: "), err
    assert f"($ref: {_LOGIN_REF})" in warns[0] and f"`{_OTHER}" in warns[0], err
    assert "valid: 1 manifest(s) checked" in out


@pytest.mark.parametrize("case", ["no-file", "denied"])
def test_foreign_manifest_io_warns_but_missing_pointer_errors(tmp_path: Path, monkeypatch, capsys, case: str) -> None:
    """A file of another project that km cannot open is a warning; a
    pointer missing from a file km can read stays an error."""
    rc = _other_project(tmp_path, monkeypatch, case, _WORKERS)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    warns = [line for line in err.splitlines() if line.startswith("warn: ")]
    assert len(warns) == 1, err
    assert warns[0].startswith("warn: manifests/workers.yaml: RefUnavailable: "), err
    assert f"update the checkout of `{_OTHER}`" in warns[0], err
    (tmp_path / "2").mkdir()
    rc = _other_project(tmp_path / "2", monkeypatch, "ok", _WORKERS.replace("#/login", "#/nope"))
    out, err = capsys.readouterr()
    assert rc == 1 and "has no `nope`" in out and "warn:" not in err, out + err


def test_foreign_config_permission_warns(tmp_path: Path, monkeypatch, capsys) -> None:
    rc = _other_project(tmp_path, monkeypatch, "denied-config", _WORKERS)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    warns = [line for line in err.splitlines() if line.startswith("warn: ")]
    assert len(warns) == 1, err
    assert "PermissionError" in warns[0] and "put a checkout of that project at" in warns[0], err


def test_validate_still_reports_the_other_errors_of_that_manifest(tmp_path: Path, monkeypatch, capsys) -> None:
    manifest = _WORKERS.replace("runbook: r.md\n", "") + "notes: [x]\n"
    rc = _other_project(tmp_path, monkeypatch, "unset", manifest)
    out, err = capsys.readouterr()
    assert rc == 1, out
    assert len([line for line in err.splitlines() if line.startswith("warn: ")]) == 1, err
    assert "manifests/workers.yaml: `notes:` must be a mapping" in out
    assert "manifests/workers.yaml: `rotation.runbook` is required" in out
    assert "login" not in out


def test_validate_reads_the_login_of_a_project_it_can_read(tmp_path: Path, monkeypatch, capsys) -> None:
    rc = _other_project(tmp_path, monkeypatch, "ok", _WORKERS)
    out, err = capsys.readouterr()
    assert rc == 0 and "warn:" not in err, out + err
    bad = _WORKERS.replace("#/login", "#/nope")
    (tmp_path / "2").mkdir()
    rc = _other_project(tmp_path / "2", monkeypatch, "ok", bad)
    out, err = capsys.readouterr()
    assert rc == 1, out
    assert f"`{_OTHER}manifests/user.yaml#` has no `nope`" in out
    assert "warn:" not in err


def test_validate_warns_for_an_unlisted_login_in_a_project_it_cannot_read(tmp_path: Path, monkeypatch, capsys) -> None:
    unlisted = f"service: user\nlogin: {{$ref: '{_LOGIN_REF}'}}\nnotes: [x]\n"
    rc = _other_project(tmp_path, monkeypatch, "unset", _LISTED, unlisted=unlisted)
    out, err = capsys.readouterr()
    assert rc == 1, out
    warns = [line for line in err.splitlines() if line.startswith("warn: ")]
    assert len(warns) == 1 and warns[0].startswith("warn: manifests/user.yaml: "), err
    assert "manifests/user.yaml: `notes:` must be a mapping" in out


def _producer_entry(ref: str, extra: str = "") -> str:
    """A producer entry `cloudflare` whose `api_token` is a `$ref` to ``ref``."""
    return f"      - producer: cloudflare\n        api_token: {{$ref: '{ref}'}}\n{extra}"


def test_validate_warns_for_a_producer_entry_in_a_project_it_cannot_read(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-178 D10: km reads a producer entry when its producer loads, so a
    `$ref` in one that km cannot read is a warning, and the rest of the
    target is checked."""
    entry = _producer_entry(f"{_OTHER}manifests/user.yaml#/secrets/api_token")
    rc = _other_project(tmp_path, monkeypatch, "unset", _LISTED, entry)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    warns = [line for line in err.splitlines() if line.startswith("warn: ")]
    assert len(warns) == 1, err
    assert warns[0].startswith(
        "warn: config.yaml: target 'local' producer 'cloudflare': RefUnavailable: cannot read "
        "`config.yaml#/targets/local/destinations/1/api_token`"
    ), err
    assert "valid: 1 manifest(s) checked" in out


def test_validate_reports_the_errors_of_a_producer_entry(tmp_path: Path, monkeypatch, capsys) -> None:
    """A missing path in a file km can read, and an unset variable, in a
    producer entry are errors, and the rest of the target is checked."""
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    entry = _producer_entry(f"{_OTHER}manifests/user.yaml#/nope", "        account_id: $KM_TEST_UNSET\n")
    manifest = _LISTED.replace("runbook: r.md\n", "")
    rc = _other_project(tmp_path, monkeypatch, "ok", manifest, entry)
    out, err = capsys.readouterr()
    assert rc == 1, out
    assert "warn:" not in err
    assert (
        "config.yaml: target 'local' producer 'cloudflare': RefError: cannot read "
        "`config.yaml#/targets/local/destinations/1/api_token`"
    ) in out
    assert f"`{_OTHER}manifests/user.yaml#` has no `nope`" in out
    assert ("config.yaml: target 'local' producer 'cloudflare': undefined env var(s): $KM_TEST_UNSET") in out
    assert "manifests/workers.yaml: `rotation.runbook` is required" in out


_ENTRY_AT = "target 'local' producer 'cloudflare'"


@pytest.mark.parametrize(
    ("cause", "reason"),
    [
        ("root: $KM_TEST_ROOT_UNSET", "undefined env var(s): $KM_TEST_ROOT_UNSET"),
        ("root: {$ref: 'manifests/workers.yaml#/nope'}", "`manifests/workers.yaml#` has no `nope`"),
    ],
    ids=["unset-variable", "missing-pointer"],
)
@pytest.mark.parametrize(
    ("case", "entry", "line"),
    [
        (
            "ok",
            _producer_entry(f"{_OTHER}manifests/user.yaml#/login/id") + "        account_id: $KM_TEST_UNSET\n",
            f"config.yaml: {_ENTRY_AT}: undefined env var(s): $KM_TEST_UNSET",
        ),
        (
            "ok",
            _producer_entry(f"{_OTHER}manifests/user.yaml#/nope"),
            f"config.yaml: {_ENTRY_AT}: RefError: cannot read `config.yaml#/targets/local/destinations/2/api_token`",
        ),
        (
            "unset",
            _producer_entry(f"{_OTHER}manifests/user.yaml#/login/id"),
            f"warn: config.yaml: {_ENTRY_AT}: RefUnavailable: cannot read "
            "`config.yaml#/targets/local/destinations/2/api_token`",
        ),
    ],
    ids=["entry-unset-variable", "entry-missing-pointer", "entry-unreadable-project"],
)
def test_validate_reports_producer_entry_problems_of_an_unresolved_target(
    tmp_path: Path, monkeypatch, capsys, cause, reason, case, entry, line
) -> None:
    """F-178 D10: when km leaves the target out for another reason, `km
    validate <target>` still reports the problems of its producer entries
    as for a target that loads: a `$ref` km cannot read is a `warn:` line,
    and every other problem is an error. The reason is reported too."""
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    monkeypatch.delenv("KM_TEST_ROOT_UNSET", raising=False)
    other = (
        "      - publisher: template_file\n        mapping: mappings/template_file.yaml\n"
        f"        envs: [dev]\n        {cause}\n"
    )
    try:
        rc = _other_project(tmp_path, monkeypatch, case, _LISTED, other + entry)
    except SystemExit as e:
        rc = e.code
    out, err = capsys.readouterr()
    assert rc != 0
    assert line in (err if line.startswith("warn: ") else out), out + err
    assert reason in out + err
    assert ("warn:" in err) is line.startswith("warn: ")


_DECLARED = (
    "service: cloudflare\nsecrets:\n  api_token: cf-token-TTT\nrotation:\n  runbook: r.md\n"
    "  groups:\n    ioc:\n      max_age_days: 365\n      last_rotated: null\n"
    "      producer: cloudflare\n"
    "      token:\n"
    "        name: Roost IoC Token\n"
    "        policies:\n"
    "          - kind: account\n"
    "            permissions: [Cloudflare Tunnel Read, Cloudflare Tunnel Write]\n"
    "          - kind: zone\n"
    "            permissions: [DNS Read, DNS Write]\n"
    "            zones: [roost.cc]\n"
    "      secrets:\n        - name: api_token\n"
)


def _validate_declared(
    tmp_path: Path, monkeypatch, capsys, manifest: str, *, schema_only: bool = True
) -> tuple[int, str]:
    """`km validate local` (by default with `--schema-only`) of a target
    that lists manifest ``ioc`` and has a `cloudflare` producer entry; its
    rc, and its stderr followed by its stdout. ``projects:`` maps
    :data:`_OTHER` to ``$KM_TEST_OTHER``."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, ioc=manifest)
    (proj.dir / "config.yaml").write_text(
        f"schema: 2\nprojects:\n  '{_OTHER}': $KM_TEST_OTHER\n"
        "environments: [dev]\ntargets:\n  local:\n    manifests: [ioc]\n"
        "    destinations:\n      - publisher: template_file\n"
        "        mapping: mappings/template_file.yaml\n        envs: [dev]\n"
        f"        root: {tmp_path / 'out'}\n"
        "      - producer: cloudflare\n        account_id: acc\n        api_token: cf-admin-AAA\n"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            schema_only=schema_only,
            json=False,
            verbose=False,
        )
    )
    captured = capsys.readouterr()
    return rc, captured.err + captured.out


def test_validate_reports_a_cloudflare_token_that_differs_from_its_declaration(
    tmp_path: Path, monkeypatch, capsys, httpx_mock
) -> None:
    """F-207 D4, D5: the publication gate's check of a `cloudflare` group
    reads the token and reports its difference under `producer_problems`."""
    api = "https://api.cloudflare.com/client/v4"
    account, zone = "com.cloudflare.api.account", "com.cloudflare.api.account.zone"
    groups = [
        {"id": "pg-tr", "name": "Cloudflare Tunnel Read", "scopes": [account]},
        {"id": "pg-tw", "name": "Cloudflare Tunnel Write", "scopes": [account]},
        {"id": "pg-dr", "name": "DNS Read", "scopes": [zone]},
        {"id": "pg-dw", "name": "DNS Write", "scopes": [zone]},
    ]
    held = {
        "id": "tok-1",
        "name": "Roost IoC Token",
        "policies": [
            {
                "effect": "allow",
                "permission_groups": [{"id": "pg-tr"}, {"id": "pg-tw"}],
                "resources": {f"{account}.acc": "*"},
            },
            {
                "effect": "allow",
                "permission_groups": [{"id": "pg-dr"}],
                "resources": {f"{zone}.z-roost": "*"},
            },
        ],
    }
    for url, result in [
        (f"{api}/accounts/acc/tokens/permission_groups", groups),
        (f"{api}/zones?name=roost.cc&account.id=acc", [{"id": "z-roost"}]),
        (f"{api}/accounts/acc/tokens/verify", {"id": "tok-1", "status": "active"}),
        (f"{api}/accounts/acc/tokens/tok-1", held),
    ]:
        httpx_mock.add_response(method="GET", url=url, json={"success": True, "result": result})
    rc, out = _validate_declared(tmp_path, monkeypatch, capsys, _DECLARED, schema_only=False)
    assert rc == 1, out
    assert (
        "producers    2 problem(s)\n"
        "  ioc :: group 'ioc': declared policy the token lacks: allow DNS Read, DNS Write on "
        "zone roost.cc\n"
        "  ioc :: group 'ioc': token policy not declared: allow DNS Read on zone roost.cc\n"
    ) in out
    assert "cf-token-TTT" not in out
    assert "cf-admin-AAA" not in out


def test_validate_accepts_a_token_declaration_with_no_http_call(
    tmp_path: Path, monkeypatch, capsys, httpx_mock
) -> None:
    """F-207 D1, D5: a valid declaration is no schema error, and
    `--schema-only` makes no Cloudflare call."""
    rc, out = _validate_declared(tmp_path, monkeypatch, capsys, _DECLARED)
    assert rc == 0, out
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize(
    ("change", "line"),
    [
        (("      token:\n", "      tokens:\n"), "group 'ioc': token: required"),
        (
            ("            zones: [roost.cc]\n", ""),
            "group 'ioc': token.policies[1].zones: required for kind 'zone'",
        ),
        (
            ("        - name: api_token\n", "        - name: api_token\n        - name: other\n"),
            "group 'ioc': secrets: must declare exactly one secret (the token); got 2",
        ),
    ],
)
def test_validate_reports_a_bad_token_declaration_as_a_schema_error(
    tmp_path: Path, monkeypatch, capsys, httpx_mock, change: tuple[str, str], line: str
) -> None:
    """F-207 A8, D5: the schema gate reports each problem of the cloudflare
    producer's `group_problems`, with the manifest and the group."""
    rc, out = _validate_declared(tmp_path, monkeypatch, capsys, _DECLARED.replace(*change))
    assert rc == 1, out
    assert f"  manifests/ioc.yaml: {line}" in out
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize("value", ["5", "true", "1.5", "api_token", "{api_token: x}"], ids=str)
@pytest.mark.parametrize("schema_only", [True, False], ids=["schema-only", "full"])
def test_validate_reports_non_list_secrets_of_a_cloudflare_group_without_a_crash(
    tmp_path: Path, monkeypatch, capsys, httpx_mock, value: str, schema_only: bool
) -> None:
    """F-207 A8: for a `secrets:` that is not a list, the schema gate
    reports only that it must be a list: no crash, and no count of
    secrets."""
    manifest = _DECLARED.replace("      secrets:\n        - name: api_token\n", f"      secrets: {value}\n")
    rc, out = _validate_declared(tmp_path, monkeypatch, capsys, manifest, schema_only=schema_only)
    assert rc == 1, out
    assert "  manifests/ioc.yaml: group 'ioc': secrets must be a list\n" in out
    assert "must declare exactly one secret" not in out
    assert httpx_mock.get_requests() == []


@pytest.mark.parametrize(
    ("node", "change"),
    [
        ("token", ("      token:\n", "      token: {$ref: '{other}t.yaml#/t'}\n      unused:\n")),
        ("token/name", ("name: Roost IoC Token", "name: {$ref: '{other}t.yaml#/n'}")),
        (
            "token/policies",
            (
                "        policies:\n",
                "        policies: {$ref: '{other}t.yaml#/p'}\n        unused:\n",
            ),
        ),
        (
            "token/policies/0/permissions",
            ("[Cloudflare Tunnel Read, Cloudflare Tunnel Write]", "{$ref: '{other}t.yaml#/a'}"),
        ),
        ("token/policies/1/zones", ("[roost.cc]", "{$ref: '{other}t.yaml#/z'}")),
        (
            "secrets",
            (
                "      secrets:\n        - name: api_token\n",
                "      secrets: {$ref: '{other}t.yaml#/s'}\n",
            ),
        ),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
@pytest.mark.parametrize("schema_only", [True, False], ids=["schema-only", "full"])
def test_validate_warns_for_an_unreadable_ref_in_a_token_declaration(
    tmp_path: Path,
    monkeypatch,
    capsys,
    httpx_mock,
    node: str,
    change: tuple[str, str],
    schema_only: bool,
) -> None:
    """F-180 D2, F-207 D5: a `$ref` in a `cloudflare` group into a project
    km cannot read is a `warn:` line. The schema gate does not report the
    left-out node as missing, and the publication gate lists the group as
    not checked and makes no Cloudflare call."""
    import datetime as dt

    monkeypatch.delenv("KM_TEST_OTHER", raising=False)
    old, new = change
    manifest = _DECLARED.replace(old, new.replace("{other}", _OTHER))
    assert manifest != _DECLARED
    manifest = manifest.replace("last_rotated: null", f"last_rotated: {dt.date.today()}")
    rc, out = _validate_declared(tmp_path, monkeypatch, capsys, manifest, schema_only=schema_only)
    assert rc == 0, out
    assert "schema       ok" in out
    assert (
        f"warn: manifests/ioc.yaml: RefUnavailable: cannot read `manifests/ioc.yaml#/rotation/groups/ioc/{node}`" in out
    )
    if not schema_only:
        assert (
            "warn: manifests/ioc.yaml: group 'ioc': producer 'cloudflare': check skipped: "
            "the group has a `$ref` km cannot read"
        ) in out
        assert "producers    1 not checked\n  ioc :: group 'ioc'\n" in out
    assert httpx_mock.get_requests() == []


def test_validate_fails_a_target_whose_ref_it_cannot_read(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-180 D2 addition: a target's `$ref` into a file km cannot read
    leaves the target unresolved, and `km validate` exits with the error."""
    extra = f"        account: {{$ref: '{_OTHER}values.yaml#/a'}}\n"
    rc = _other_project(tmp_path, monkeypatch, "unset", _LISTED, extra)
    out, err = capsys.readouterr()
    assert rc == 1, out
    assert "warn:" not in err
    assert "config.yaml: RefUnavailable: cannot read `config.yaml#/targets/local/" in out
    assert "needs undefined env var(s): $KM_TEST_OTHER" in out


# --- The producer check of the publication gate (F-207 A8, D5) ---

# A project producer whose `check` records each call in the file
# `record:` names, and whose `mode:` says what it returns. Its constructor
# records that it was built.
_CHECKING = """\
import json
from km.producers.contract import Producer


class Checking(Producer):
    def __init__(self, config):
        self.config = dict(config)
        self._record({"built": True})

    def _record(self, data):
        with open(self.config["record"], "a") as f:
            f.write(json.dumps(data) + "\\n")

    def produce(self, entries, ctx):
        return []

    def check(self, entries, ctx):
        self._record({
            "entries": [[e.name, e.format, e.group_name, str(e.manifest_path)] for e in entries],
            "service": ctx.manifest["service"],
            "current_secrets": dict(ctx.current_secrets),
            "group": ctx.group["producer"],
            "revoke_old": ctx.revoke_old,
            "login": ctx.login,
        })
        if self.config["mode"] == "raise":
            raise RuntimeError("the vendor did not answer")
        return ["the token's grants differ"] if self.config["mode"] == "problem" else []
"""


def _checked_manifest(login: str = "{url: https://x.test, id: me}", plain: str = "") -> str:
    """The manifest ``checked``. With ``plain``, it also has a group
    ``plain`` whose ``producer:`` value and further lines are ``plain``."""
    import datetime as dt

    today = dt.date.today().isoformat()
    groups = (
        f"    plain:\n      max_age_days: 30\n      last_rotated: {today}\n"
        f"      producer: {plain}      secrets: [plain]\n"
        if plain
        else ""
    )
    return (
        f"service: checked\nlogin: {login}\n"
        f"secrets:\n  token: TTT\n  other: OOO\n{'  plain: PPP\n' if plain else ''}"
        "rotation:\n  runbook: r.md\n  groups:\n"
        f"    keys:\n      max_age_days: 30\n      last_rotated: {dt.date.today().isoformat()}\n"
        "      producer: checking\n      secrets:\n        - name: token\n          format: hex\n"
        "    kept:\n      max_age_days: 0\n      producer: static\n      secrets: [other]\n"
        f"{groups}"
    )


# A project producer with no `check` of its own; its constructor records
# that it was built.
_PLAIN = """\
import json
from km.producers.contract import Producer


class Plain(Producer):
    def __init__(self, config):
        with open(config["record"], "a") as f:
            f.write(json.dumps({"built": "plain"}) + "\\n")

    def produce(self, entries, ctx):
        return []
"""


def _validate_checked(
    tmp_path: Path,
    monkeypatch,
    entry: str,
    *,
    schema_only: bool = False,
    as_json: bool = False,
    manifest: str | None = None,
    staging: str = "",
) -> tuple[int, list[dict]]:
    """`km validate local` of a target that lists manifest ``checked``
    (``manifest``, by default :func:`_checked_manifest`), whose group
    ``keys`` has the producer ``checking`` (:data:`_CHECKING`) with the
    producer entry lines ``entry``. ``staging`` holds the producer entry
    lines of a second target, ``staging``, which ``local`` does not read.
    Returns the rc and the producer's records (``{record}`` in ``staging``
    names the record file)."""
    import argparse
    import json

    from km.commands import _validate

    monkeypatch.delenv("KM_TEST_OTHER", raising=False)
    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, checked=manifest if manifest is not None else _checked_manifest())
    (proj.dir / "producers").mkdir()
    (proj.dir / "producers" / "checking.py").write_text(_CHECKING)
    (proj.dir / "producers" / "plain.py").write_text(_PLAIN)
    record = tmp_path / "record.jsonl"
    destinations = (
        "    destinations:\n      - publisher: template_file\n"
        "        mapping: mappings/template_file.yaml\n        envs: [dev]\n"
        f"        root: {tmp_path / 'out'}\n"
    )
    others = f"  staging:\n    manifests: [checked]\n{destinations}{staging.format(record=record)}" if staging else ""
    (proj.dir / "config.yaml").write_text(
        f"schema: 2\nprojects:\n  '{_OTHER}': $KM_TEST_OTHER\nenvironments: [dev]\n"
        f"targets:\n  local:\n    manifests: [checked]\n{destinations}"
        f"      - producer: checking\n        record: {record}\n{entry}{others}"
    )
    monkeypatch.chdir(proj.dir)
    rc = _validate.run(
        argparse.Namespace(
            config=str(proj.dir / "config.yaml"),
            target="local",
            envs=[],
            schema_only=schema_only,
            json=as_json,
            verbose=False,
        )
    )
    lines = record.read_text().splitlines() if record.exists() else []
    return rc, [json.loads(line) for line in lines]


def test_validate_calls_each_groups_check_with_the_rotate_context(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-207 D5: the publication gate builds each group's producer and
    calls `check` with the group's entries and the context `km rotate`
    gives `produce`, with `revoke_old` false. A check with no problem
    leaves the target valid."""
    rc, records = _validate_checked(tmp_path, monkeypatch, "        mode: none\n")
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert "producers    ok" in out
    manifest = str(tmp_path / "proj" / "manifests" / "checked.yaml")
    assert records == [
        {"built": True},
        {
            "entries": [["token", "hex", "keys", manifest]],
            "service": "checked",
            "current_secrets": {"token": "TTT", "other": "OOO"},
            "group": "checking",
            "revoke_old": False,
            "login": {"url": "https://x.test", "id": "me"},
        },
    ]


def test_validate_reports_a_check_problem_under_producer_problems(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-207 D5: a line from `check` names the manifest and the group, and
    makes the result invalid (exit 1)."""
    rc, _ = _validate_checked(tmp_path, monkeypatch, "        mode: problem\n")
    out, err = capsys.readouterr()
    assert rc == 1, out + err
    assert "producers    1 problem(s)\n  checked :: group 'keys': the token's grants differ\n" in out
    assert "invalid: 1 issue(s)" in out


def test_validate_reports_a_check_problem_in_json(tmp_path: Path, monkeypatch, capsys) -> None:
    import json

    rc, _ = _validate_checked(tmp_path, monkeypatch, "        mode: problem\n", as_json=True)
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["valid"] is False
    assert payload["producer_problems"] == [
        {"manifest": "checked", "group": "keys", "problem": "the token's grants differ"}
    ]


def test_validate_reports_a_check_that_raises_as_a_reach_error(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-207 A8: a check that fails is a reach error (exit 2), as a
    publisher's `collect()` is."""
    rc, _ = _validate_checked(tmp_path, monkeypatch, "        mode: raise\n")
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert (
        "  manifests/checked.yaml: group 'keys': producer 'checking': check failed — "
        "RuntimeError: the vendor did not answer"
    ) in out


def test_validate_reports_a_producer_that_fails_to_load_as_a_reach_error(tmp_path: Path, monkeypatch, capsys) -> None:
    """An unset variable in the producer entry is a schema error, and a
    reach error of the check, which never runs."""
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    rc, records = _validate_checked(tmp_path, monkeypatch, "        mode: none\n        account: $KM_TEST_UNSET\n")
    out, err = capsys.readouterr()
    assert rc == 2, out + err
    assert records == []
    assert (
        "  manifests/checked.yaml: group 'keys': producer 'checking': check failed — "
        "ValueError: target 'local' producer 'checking': undefined env var(s): $KM_TEST_UNSET"
    ) in out


def test_validate_warns_and_skips_the_check_of_an_unreadable_producer_entry(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """F-180 D2, F-207 D4: a `$ref` of the producer entry into a project km
    cannot read is a `warn:` line naming the group, and the check is
    skipped."""
    entry = f"        mode: problem\n        api_token: {{$ref: '{_OTHER}admin.yaml#/t'}}\n"
    rc, records = _validate_checked(tmp_path, monkeypatch, entry)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert records == []
    assert ("warn: manifests/checked.yaml: group 'keys': producer 'checking': check skipped: RefUnavailable: ") in err
    assert "producers    1 not checked\n  checked :: group 'keys'\n" in out
    assert "producers    ok" not in out


@pytest.mark.parametrize(
    ("entry", "rc"),
    [
        pytest.param("        mode: raise\n", 2, id="check-raises"),
        pytest.param("        mode: none\n        account: $KM_TEST_UNSET\n", 2, id="load-fails"),
        pytest.param(
            f"        mode: problem\n        api_token: {{$ref: '{_OTHER}admin.yaml#/t'}}\n",
            0,
            id="ref-unavailable-skip",
        ),
    ],
)
@pytest.mark.parametrize("as_json", [False, True], ids=["human", "json"])
def test_validate_reports_a_check_that_did_not_run_as_not_checked(
    tmp_path: Path, monkeypatch, capsys, entry: str, rc: int, as_json: bool
) -> None:
    """F-207 D5: every path on which a check does not run lists the group
    as not checked, and the `producers` section never says `ok`."""
    import json

    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    got, _ = _validate_checked(tmp_path, monkeypatch, entry, as_json=as_json)
    out, err = capsys.readouterr()
    assert got == rc, out + err
    if as_json:
        payload = json.loads(out)
        assert payload["producer_problems"] == []
        assert payload["producers_unchecked"] == [{"manifest": "checked", "group": "keys"}]
    else:
        assert "producers    1 not checked\n  checked :: group 'keys'\n" in out
        assert "producers    ok" not in out


def test_validate_runs_the_check_when_the_login_ref_is_unreadable(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-207 D4, D5: a `login:` with a `$ref` km cannot read does not skip
    the check. The schema gate warns about the `$ref`, and `check` gets
    the context with `login` None."""
    manifest = _checked_manifest(login=f"{{$ref: '{_LOGIN_REF}'}}")
    rc, records = _validate_checked(tmp_path, monkeypatch, "        mode: problem\n", manifest=manifest)
    out, err = capsys.readouterr()
    assert rc == 1, out + err
    assert [r["login"] for r in records if "login" in r] == [None]
    assert "producers    1 problem(s)\n" in out
    assert "producer checks skipped" not in err


@pytest.mark.parametrize(
    ("plain", "staging"),
    [
        pytest.param(
            "plain\n",
            "      - producer: plain\n        record: {record}\n",
            id="project-producer-built-by-no-check",
        ),
        pytest.param(
            "plain\n",
            "      - producer: plain\n        record: {record}\n        x: $KM_TEST_UNSET\n",
            id="project-producer-unset-variable",
        ),
        pytest.param(
            "plain\n",
            f"      - producer: plain\n        record: {{record}}\n        x: {{{{$ref: '{_OTHER}admin.yaml#/t'}}}}\n",
            id="project-producer-unreadable-ref",
        ),
        pytest.param(
            "aws_iam\n      iam_user: u\n",
            "      - producer: aws_iam\n        aws_profile: $KM_TEST_UNSET\n",
            id="aws-iam-unset-variable",
        ),
    ],
)
def test_validate_builds_no_producer_that_has_no_check(
    tmp_path: Path, monkeypatch, capsys, plain: str, staging: str
) -> None:
    """F-207 D5: km builds no producer whose class does not override
    `check`. So its producer entry, here in another target, is not read:
    an unset variable or a `$ref` km cannot read in it is no reach error
    and no `warn:` line, and the check of the other groups still runs."""
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    rc, records = _validate_checked(
        tmp_path,
        monkeypatch,
        "        mode: none\n",
        manifest=_checked_manifest(plain=plain),
        staging=staging,
    )
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert {"built": "plain"} not in records
    assert [r["service"] for r in records if "service" in r] == ["checked"]
    assert "warn:" not in err
    assert "producers    ok" in out


def test_validate_schema_only_builds_no_producer(tmp_path: Path, monkeypatch, capsys) -> None:
    """F-207 A5, D5: `--schema-only` builds no producer and calls no check."""
    rc, records = _validate_checked(tmp_path, monkeypatch, "        mode: problem\n", schema_only=True)
    out, err = capsys.readouterr()
    assert rc == 0, out + err
    assert records == []
