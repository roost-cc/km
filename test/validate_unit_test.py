"""Unit tests for `km validate` schema checks."""

from __future__ import annotations

from pathlib import Path

import pytest
from _malformed_yaml import FAILURES, PYYAML_FAILURES, SECRET, text_and_ending

from km.commands._validate import _validate_file
from km.config import Directories, LoadedConfig
from km.project import Project
from km.publishers.infisical import InfisicalPublisher


def _cfg(project_dir: Path) -> LoadedConfig:
    return LoadedConfig(
        path=project_dir / "config.yaml",
        project_dir=project_dir,
        directories=Directories(),
    )


# The schema gate checks sections with the target's publisher instances;
# infisical needs a destination's `host` and `credentials` to construct.
# validate() itself never opens an HTTP client.
_TARGET_PUBLISHERS = {
    "infisical": InfisicalPublisher({"host": "http://x", "credentials": "m.yaml#/secrets"})
}


def _project(tmp_path: Path) -> tuple[Project, LoadedConfig]:
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    (proj_dir / "config.yaml").write_text("schema: 1\n")
    runbooks = proj_dir / "runbooks"
    runbooks.mkdir()
    (runbooks / "r.md").write_text("# stub\n")
    project = Project(dir=proj_dir.resolve())
    return project, _cfg(proj_dir.resolve())


def _write(proj: Project, name: str, body: str) -> Path:
    p = proj.dir / name
    p.write_text(body)
    return p


def _errs(p: Path, project: Project, cfg: LoadedConfig) -> list[str]:
    return _validate_file(p.stem, p, project, cfg=cfg, publishers=_TARGET_PUBLISHERS)[0]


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


def test_login_with_password_and_rotation_is_valid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "apple-user.yaml",
        "service: apple\n"
        "login: {id: me}\n"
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
        apple_user="service: apple\nlogin: {id: me, password: {$ref: '#/secrets/pw'}}\n"
        "secrets: {pw: x}\n",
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
    ("login: {id: me, hint: HUNTER2}\n", "unknown key(s) hint"),
    ("login: {mfa: 123}\n", "`login.mfa` must be a string"),
    (
        "login: {id: {$ref: '#/notes/k'}}\nnotes: {k: [HUNTER2]}\n",
        "`login.id` must be a string (read through `$ref: #/notes/k`)",
    ),
    (
        "login: {from: apple-user}\n",
        '`login.from` was replaced by `login: {$ref: "<file>.yaml#/login"}`',
    ),
    (
        "login: {id_secret: k}\n",
        '`login.id_secret` was replaced by `login.id: {$ref: "#/secrets/<name>"}`',
    ),
    (
        "login: {password_secret: k}\n",
        '`login.password_secret` was replaced by `login.password: {$ref: "#/secrets/<name>"}`',
    ),
    ("login: {$ref: 'no-login.yaml#/login'}\n", "has no `login`"),
    ("notes: [HUNTER2]\n", "`notes:` must be a mapping"),
]


@pytest.mark.parametrize(("block", "message"), _LOGIN_ERRORS)
def test_login_and_notes_schema_errors_name_the_manifest(
    tmp_path: Path, block: str, message: str
) -> None:
    proj, cfg = _project(tmp_path)
    d = _manifests(proj, no_login="service: none\n", bad="service: bad\n" + block)
    errs = _errs(d / "bad.yaml", proj, cfg)
    assert [e for e in errs if message in e] == [
        e for e in errs if e.startswith("manifests/bad.yaml: ")
    ]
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
        ("publishers: {$ref: '#/nope'}\nother: {$ref: '#/nope'}\n", None),
        ("rotation: {path: $UNDEFINED_KM_VAR}\n", None),
        # A `$ref` used as a key is not reported as one, but `km login`
        # cannot load a file that has one (PyYAML refuses such a key).
        ("secrets:\n  ? {$ref: '#/x'}\n  : y\n", "YAML parse error: ConstructorError: line 3"),
        # One in `login:` or `notes:` is checked.
        ("login: {id: {$ref: '#/secrets/nope'}}\nsecrets: {k: v}\n", "has no `nope`"),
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
        apple_user="service: apple\nlogin: {id: me}\n",
        chained="service: apple\nlogin: {$ref: 'apple-user.yaml#/login'}\n",
        no_login="service: none\n",
        unlisted=block if block.startswith("-") else "service: unlisted\n" + block,
    )
    (proj.dir / "config.yaml").write_text(
        "schema: 1\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [published]\n"
        "    destinations:\n      - publisher: template_file\n        envs: [dev]\n"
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
    assert any(
        line.strip().startswith("manifests/unlisted.yaml: ") and message in line
        for line in out.splitlines()
    ), out
    assert "HUNTER2" not in out


_YAML_FILE_MANIFEST = (
    "service: x\nsecrets:\n  k: v\npublishers:\n  yaml_file:\n    dev:\n      k: s:$.k\n"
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
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "s.dev.yaml").write_text(target_file)
    (proj.dir / "config.yaml").write_text(
        "schema: 1\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        "    destinations:\n      - publisher: yaml_file\n        envs: [dev]\n"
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
    rc, output = _validate_yaml_file_target(
        tmp_path, monkeypatch, capsys, manifests, "k: v\n", schema_only=True
    )
    assert rc == 1, output
    assert SECRET not in output
    assert f"{slug}.yaml: YAML parse error: " in output
    assert ending in output


@pytest.mark.parametrize("shape", FAILURES)
def test_validate_reports_a_yaml_file_target_file_that_does_not_parse_without_its_secret(
    tmp_path: Path, monkeypatch, capsys, shape: str
) -> None:
    """F-176: `collect` reads the target file, and its YAML error gives its
    type and line, never the text it quotes."""
    text, ending = text_and_ending(shape)
    rc, output = _validate_yaml_file_target(
        tmp_path, monkeypatch, capsys, {"x": _YAML_FILE_MANIFEST}, text
    )
    assert rc != 0, output
    assert SECRET not in output
    assert "collect failed — " in output
    assert ending in output


def test_km_account_publisher_is_unknown(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\n"
        "secrets:\n"
        "  password: P\n"
        "publishers:\n"
        "  km_account:\n"
        "    password: password\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 0\n"
        "      producer: static\n"
        "      secrets:\n"
        "        - name: password\n",
    )
    errs = _errs(p, proj, cfg)
    assert any(
        "publisher 'km_account'" in e and "no publisher 'km_account' found" in e for e in errs
    )


def test_login_only_with_secrets_and_no_rotation_is_invalid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "bad.yaml",
        "service: bad\nsecrets:\n  k: v\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("login-only manifests must omit" in e for e in errs)


def test_uniform_rotation_with_known_producer_is_valid(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "ok.yaml",
        "service: ok\n"
        "secrets:\n"
        "  k: v\n"
        "publishers:\n"
        "  infisical:\n"
        "    dev:\n"
        "      k: /ok/k\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      last_rotated: null\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: k\n",
    )
    assert _errs(p, proj, cfg) == []


def test_unknown_producer_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\n"
        "secrets:\n"
        "  k: v\n"
        "publishers:\n"
        "  infisical:\n"
        "    dev:\n"
        "      k: /x/k\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      last_rotated: null\n"
        "      producer: nope\n"
        "      secrets:\n"
        "        - name: k\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("'nope'" in e for e in errs)


def test_partial_rotation_block_no_groups_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\n"
        "secrets:\n"
        "  k: v\n"
        "publishers:\n"
        "  infisical:\n"
        "    dev:\n"
        "      k: /x/k\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("must be a non-empty mapping" in e for e in errs)


def test_partial_rotation_block_empty_group_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\n"
        "secrets:\n"
        "  k: v\n"
        "publishers:\n"
        "  infisical:\n"
        "    dev:\n"
        "      k: /x/k\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("non-empty mapping" in e for e in errs)


def test_rotation_without_secrets_or_publishers_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      last_rotated: null\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: k\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("interactive rotation has nothing to rotate" in e for e in errs)


# --- S-372: --drift flag removal ---


def test_unknown_publisher_is_rejected(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\npublishers:\n  vault:\n    dev:\n      k: /x/k\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("'vault'" in e for e in errs)


def test_publisher_validate_catches_bad_path(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\n"
        "secrets:\n"
        "  k: v\n"
        "publishers:\n"
        "  infisical:\n"
        "    dev:\n"
        "      k: not-an-absolute-path\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: k\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("must be a string starting with '/'" in e for e in errs)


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


def test_template_file_publisher_validate_accepts_well_formed_section(tmp_path: Path) -> None:
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(
        proj,
        "postgresql.yaml",
        "service: postgresql\n"
        "secrets:\n"
        "  infisical_password: pw\n"
        "publishers:\n"
        "  template_file:\n"
        "    - template: infisical.tmpl.env\n"
        "      output: infisical.{env}.env\n"
        "      envs:\n"
        "        dev:\n"
        "          infisical_password: password\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: infisical_password\n",
    )
    assert _errs(p, proj, cfg) == []


def test_template_file_publisher_validate_rejects_missing_template(tmp_path: Path) -> None:
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(
        proj,
        "postgresql.yaml",
        "service: postgresql\n"
        "secrets:\n"
        "  k: v\n"
        "publishers:\n"
        "  template_file:\n"
        "    - template: missing.tmpl.env\n"
        "      output: missing.{env}.env\n"
        "      envs:\n"
        "        dev:\n"
        "          k: foo\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: k\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("file does not exist" in e for e in errs)


def test_template_file_publisher_validate_rejects_template_var_mismatch(tmp_path: Path) -> None:
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(
        proj,
        "postgresql.yaml",
        "service: postgresql\n"
        "secrets:\n"
        "  infisical_password: pw\n"
        "publishers:\n"
        "  template_file:\n"
        "    - template: infisical.tmpl.env\n"
        "      output: infisical.{env}.env\n"
        "      envs:\n"
        "        dev:\n"
        "          infisical_password: not_password\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: infisical_password\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("${password}" in e for e in errs)


def test_template_file_unknown_publisher_in_publishers_block(tmp_path: Path) -> None:
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\npublishers:\n  not_a_publisher:\n    dev:\n      k: /x/k\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("'not_a_publisher'" in e for e in errs)


def test_synapse_is_an_unknown_publisher(tmp_path: Path) -> None:
    """`yaml_file` replaced `synapse` (S-963)."""
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\npublishers:\n  synapse:\n    dev:\n      k: homeserver:k\n",
    )
    errs = _errs(p, proj, cfg)
    assert any("publisher 'synapse': RuntimeError: no publisher 'synapse' found" in e for e in errs)


def test_yaml_file_query_parse_error_is_a_schema_error(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "x.yaml",
        "service: x\n"
        "secrets: {k: v}\n"
        "publishers:\n"
        "  yaml_file:\n"
        "    dev:\n"
        '      k: "config:$.targets[?@.x=="\n',
    )
    errs = [e for e in _errs(p, proj, cfg) if "does not parse" in e]
    assert len(errs) == 1, errs
    assert "x.yaml" in errs[0] and "['k']" in errs[0] and "config:" not in errs[0]


def test_rotation_cross_reference_resolves_via_template_file(tmp_path: Path) -> None:
    """System-style manifest declares secrets used by template_file's per-env body —
    cross-reference should accept it without a "neither in secrets nor publishers" error."""
    proj, cfg = _setup_env_template(tmp_path)
    p = _write(
        proj,
        "system.yaml",
        "service: system\n"
        "secrets:\n"
        "  infisical_password: pw\n"
        "publishers:\n"
        "  template_file:\n"
        "    - template: infisical.tmpl.env\n"
        "      output: infisical.{env}.env\n"
        "      envs:\n"
        "        dev:\n"
        "          infisical_password: password\n"
        "rotation:\n"
        "  runbook: runbooks/r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 30\n"
        "      producer: interactive\n"
        "      secrets:\n"
        "        - name: infisical_password\n",
    )
    errs = _errs(p, proj, cfg)
    assert not any("is in neither secrets nor publishers" in e for e in errs), errs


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
        "service: ok\nlogin:\n  id: v\n",
    )
    errs, parsed = _validate_file(p.stem, p, proj, cfg=cfg)
    assert errs == []
    assert parsed is not None
    assert parsed["service"] == "ok"


def test_validate_file_returns_none_for_non_mapping_top_level(tmp_path: Path) -> None:
    proj, cfg = _project(tmp_path)
    p = _write(proj, "bad.yaml", "- a\n- b\n")  # list at top-level, not mapping
    errs, parsed = _validate_file(p.stem, p, proj, cfg=cfg)
    assert errs
    assert parsed is None


def test_cloudflare_worker_section_checked_without_a_destination(tmp_path: Path) -> None:
    # S-1752: the section is checked also when the target has no
    # cloudflare_worker destination (no target publishers at all).
    proj, cfg = _project(tmp_path)
    p = _write(
        proj,
        "tsa.yaml",
        "secrets:\n"
        "  signing_key: K\n"
        "publishers:\n"
        "  cloudflare_worker:\n"
        "    prod:\n"
        "      signing_key: TSA_SIGNING_KEY\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    tsa:\n"
        "      max_age_days: 0\n"
        "      producer: static\n"
        "      secrets: [signing_key]\n",
    )
    errs, _parsed = _validate_file(p.stem, p, proj, cfg=cfg)
    assert len(errs) == 1, errs
    assert "cloudflare_worker" in errs[0]
    assert "<worker>/<VARIABLE>" in errs[0]


# ---------- $ref (F-177 D3, D10) ----------

_SHARED = "secrets:\n  s: SHARED-SECRET\n"

_REF_MANIFEST = (
    "service: x\n"
    "secrets:\n  k: {k}\n  shared: {{$ref: '../shared/values.yaml#/secrets/s'}}\n"
    "publishers:\n  yaml_file:\n    dev:\n      k: s:$.k\n      shared: s:$.shared\n"
    "rotation:\n  runbook: r.md\n  groups:\n    g:\n      max_age_days: 0\n"
    "      producer: static\n      secrets:\n        - name: k\n"
)


def _validate_refs(
    tmp_path: Path,
    monkeypatch,
    capsys,
    manifest: str,
    *,
    extra_destination: str = "",
    other_target: str = "",
) -> tuple[int, str]:
    """`km validate local` on a project whose `local` target lists
    manifest ``x`` (text ``manifest``) and writes ``s`` through yaml_file;
    ``shared/values.yaml`` holds `SHARED-SECRET`. Gives the rc and the
    output."""
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    _manifests(proj, x=manifest)
    (proj.dir / "shared").mkdir()
    (proj.dir / "shared" / "values.yaml").write_text(_SHARED)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "s.dev.yaml").write_text("k: v\nshared: SHARED-SECRET\n")
    (proj.dir / "config.yaml").write_text(
        "schema: 1\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        "    destinations:\n      - publisher: yaml_file\n        envs: [dev]\n"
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


def test_validate_reads_a_ref_in_secrets_and_publishers_as_plain_data(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """The ref'd secret is compared with the store as plain data, and a
    `publishers:` block that is a `$ref` is checked like a written one."""
    manifest = _REF_MANIFEST.format(k="v").replace(
        "publishers:\n  yaml_file:\n    dev:\n      k: s:$.k\n      shared: s:$.shared\n",
        "publishers: {$ref: '#/notes/publishers'}\n"
        "notes:\n  publishers:\n    yaml_file:\n      dev:\n"
        "        k: s:$.k\n        shared: s:$.shared\n",
    )
    rc, out = _validate_refs(tmp_path, monkeypatch, capsys, manifest)
    assert rc == 0, out
    assert "SHARED-SECRET" not in out


def test_validate_reports_every_ref_that_does_not_resolve(
    tmp_path: Path, monkeypatch, capsys
) -> None:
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
    manifest = (
        _REF_MANIFEST.format(k="v")
        + "notes:\n  ? {$ref: '#/secrets/k'}\n  : v\n  bad: {$ref: '#/nope'}\n"
    )
    rc, out = _validate_refs(tmp_path, monkeypatch, capsys, manifest)
    assert rc == 1, out
    lines = [line.strip() for line in out.splitlines()]
    assert (
        "manifests/x.yaml: `manifests/x.yaml#/notes` has a `$ref` as a key; a `$ref` is a value"
    ) in lines
    assert any(
        "`manifests/x.yaml#/notes/bad`" in line and "has no `nope`" in line for line in lines
    )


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
            _ROTATED_REF
            + "    other: {max_age_days: 0, producer: static, secrets: {$ref: '#/nope'}}\n",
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
        f"schema: 1\nenvironments: [dev]\ntargets:\n  local:\n    manifests: {manifests}\n"
        "    destinations:\n      - publisher: template_file\n        envs: [dev]\n"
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
        assert any(
            line.startswith("manifests/unlisted.yaml: ") and f"has no `{missing}`" in line
            for line in lines
        ), out


def test_validate_refuses_a_ref_at_schema(tmp_path: Path, monkeypatch, capsys) -> None:
    import argparse

    from km.commands import _validate

    proj, _cfg_ = _project(tmp_path)
    (proj.dir / "config.yaml").write_text("schema: {$ref: 'shared.yaml#/schema'}\n")
    with pytest.raises(SystemExit) as e:
        _validate.run(argparse.Namespace(config=str(proj.dir / "config.yaml"), target="local"))
    assert e.value.code == 2
    assert "`config.yaml#/schema` is a `$ref`" in capsys.readouterr().err


def test_validate_reports_every_ref_of_the_target_in_the_config(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """The target's own references that do not resolve are reported, each
    naming the file and pointer; another target's are not checked."""
    extra = (
        "      - publisher: cloudflare_worker\n        envs: [dev]\n"
        "        account_id: {$ref: 'shared/values.yaml#/nope'}\n"
        "        api_token: {$ref: 'shared/values.yaml#/secrets/absent'}\n"
    )
    other = (
        "  other:\n    manifests: [x]\n    destinations:\n"
        "      - publisher: yaml_file\n        envs: [dev]\n"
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
            "`manifests/infisical/local.yaml#/secrets` is a reference "
            "($ref: ../../shared/values.yaml#/secrets)",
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
    (proj.dir / "manifests" / "infisical" / "local.yaml").write_text(
        "service: infisical\n" + secrets
    )
    (proj.dir / "config.yaml").write_text(
        "schema: 1\nenvironments: [dev]\ntargets:\n  local:\n    manifests: [x]\n"
        "    destinations:\n      - publisher: infisical\n        envs: [dev]\n"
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
        line.startswith(
            "config.yaml: target 'local' destination 0:infisical: RefError: cannot write"
        )
        and named in line
        and "km never writes through one" in line
        for line in lines
    ), out
    assert "SHARED-SECRET" not in out
