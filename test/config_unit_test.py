"""Unit tests for `config.yaml` parsing: schema, environments, targets, retired keys."""

from __future__ import annotations

from pathlib import Path

import pytest

from km.config import Destination, Directories, MappingFile, load
from km.refs import RefError, RefUnavailable

SCHEMA = "schema: 2\n"


def _load(
    tmp_path: Path,
    body: str,
    manifests: tuple[str, ...] = ("app", "svc"),
    *,
    schema: str = SCHEMA,
):
    """Load ``body`` as config.yaml, with a manifest per slug of
    ``manifests`` and an empty mapping file ``mappings/m.yaml``."""
    for slug in manifests:
        path = tmp_path / "manifests" / f"{slug}.yaml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("service: x\n")
    (tmp_path / "mappings").mkdir(exist_ok=True)
    if not (tmp_path / "mappings" / "m.yaml").exists():
        (tmp_path / "mappings" / "m.yaml").write_text("{}\n")
    p = tmp_path / "config.yaml"
    p.write_text(schema + body)
    return load(p)


@pytest.mark.parametrize(
    ("schema", "message"),
    [
        ("", "schema: is required; km supports: 2"),
        ("schema:\n", "schema: None is not supported; km supports: 2"),
        ("schema: 1\n", "schema: 1 is not supported; km supports: 2"),
        ("schema: '2'\n", "schema: '2' is not supported; km supports: 2"),
        ("schema: 2.0\n", "schema: 2.0 is not supported; km supports: 2"),
        ("schema: true\n", "schema: True is not supported; km supports: 2"),
        ("schema: [2]\n", "schema: [2] is not supported; km supports: 2"),
        (
            "schema: {$ref: 'manifests/app.yaml#/v'}\n",
            "`config.yaml#/schema` is a `$ref`; km reads `schema:` before it follows any "
            "reference, so write the number (km supports: 2)",
        ),
    ],
)
def test_a_missing_or_unsupported_schema_exits_2(tmp_path, capsys, schema, message) -> None:
    """The schema is read first: the message is the only one, even for a
    file whose other keys are also wrong."""
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, "publishers: {}\n", schema=schema)
    assert e.value.code == 2
    assert capsys.readouterr().err == f"config {tmp_path / 'config.yaml'}: {message}\n"


CONFIG = """environments: [dev, test]
targets:
  local:
    manifests: [svc, app]
    destinations:
      - publisher: template_file
        envs: [dev]
        mapping: mappings/m.yaml
        root: ./secrets
      - publisher: infisical
        host: http://localhost:8888
        envs: [dev, test]
        mapping: mappings/m.yaml
      - publisher: postgresql
        envs: [dev, test]
        mapping: mappings/m.yaml
        dev: {host: localhost, database: postgres, user: roost}
        test: {host: localhost, database: postgres, user: roost}
      - producer: aws_iam
        credentials_file: ./aws/credentials
  remote:
    manifests: [app]
    destinations:
      - publisher: infisical
        host: $KM_TEST_HOST
        envs: [test]
        mapping: mappings/m.yaml
"""


def test_targets_and_environments_parse_in_order(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("KM_TEST_HOST", "http://192.0.2.1:8888")
    cfg = _load(tmp_path, CONFIG)
    assert cfg.environments == ["dev", "test"]
    assert cfg.targets["local"].manifests == ("svc", "app")
    assert cfg.targets["remote"].manifests == ("app",)
    assert [d.publisher for d in cfg.targets["local"].destinations] == [
        "template_file",
        "infisical",
        "postgresql",
    ]
    infisical = cfg.targets["local"].destinations[1]
    assert infisical == Destination(
        publisher="infisical",
        envs=("dev", "test"),
        config={"host": "http://localhost:8888"},
        mapping=MappingFile(file="mappings/m.yaml"),
        index=1,
    )
    # Every destination carries its whole configuration; nothing inherited.
    assert cfg.targets["local"].destinations[0].config == {"root": str((tmp_path / "secrets").resolve())}
    assert set(cfg.targets["local"].destinations[2].config) == {"dev", "test"}
    # $VAR expands.
    assert cfg.targets["remote"].destinations[0].config == {"host": "http://192.0.2.1:8888"}
    # A `producer:` entry is producer configuration, not a destination;
    # relative paths resolve against the config dir.
    assert cfg.producer_config("aws_iam") == {"credentials_file": str((tmp_path / "aws/credentials").resolve())}


@pytest.mark.parametrize("key", ["publishers", "producers"])
def test_retired_sections_are_a_load_error_naming_the_new_keys(tmp_path, capsys, key) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, f"{key}:\n  infisical:\n    host: x\n")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert f"`{key}:` is no longer accepted" in err
    assert "`environments:`" in err and "`targets:`" in err


def test_directories_accounts_is_retired(tmp_path, capsys) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, "directories:\n  accounts: accounts\n")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert err.endswith(": `directories.accounts` is retired: a login is its manifest's `login:` block; remove it\n")


def test_directories_have_no_accounts(tmp_path) -> None:
    cfg = _load(tmp_path, "directories:\n  manifests: m\n")
    assert cfg.directories.manifests == "m"
    assert not hasattr(cfg.directories, "accounts")
    assert not hasattr(cfg.directories, "files")


def test_directories_files_is_retired(tmp_path, capsys) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, "directories:\n  files: files\n")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert err.endswith(
        ": `directories.files` is retired: rendered files leave the project; "
        "each `template_file` destination names its `root:`; remove it\n"
    )


def test_directories_targets_is_retired(tmp_path, capsys) -> None:
    """km keeps no target values file."""
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, "directories:\n  targets: targets\n")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert err.endswith(
        ": `directories.targets` is retired: km keeps no target values file and lays nothing "
        "over a manifest; what km creates on a system is a credential in that instance's "
        "manifest, and the infisical destination names it with `credentials:`; remove it\n"
    )


def test_directories_have_no_targets(tmp_path) -> None:
    assert not hasattr(_load(tmp_path, "").directories, "targets")


def test_values_on_an_infisical_destination_fails_the_load(tmp_path, capsys) -> None:
    body = (
        "environments: [dev]\ntargets:\n  t:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: infisical\n        envs: [dev]\n        host: http://x\n        mapping: mappings/m.yaml\n"
        "        values: {services_token: 'infisical:secret_manager_token'}\n"
    )
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, body)
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "targets.t.destinations[0]" in err and "`values:` is retired: km keeps no target values file; " in err
    assert err.endswith("for example `credentials: manifests/infisical/local.yaml#/secrets`\n")


def _template_file(extra: str) -> str:
    return (
        "environments: [dev]\ntargets:\n  t:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: template_file\n        envs: [dev]\n        mapping: mappings/m.yaml\n" + extra
    )


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ("", "`root` is required"),
        ("        root: secrets\n", "`root` must be absolute"),
        (
            "        transport: [sh, -c]\n        remote_dir: /r\n        root: /s\n",
            "`root` is a local destination's",
        ),
        ("        transport: [sh, -c]\n", "`transport` needs `remote_dir`"),
    ],
)
def test_a_template_file_destination_without_a_valid_root_fails_the_load(
    tmp_path, capsys, extra: str, message: str
) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, _template_file(extra))
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "targets.t.destinations[0]" in err and message in err


def test_a_template_file_root_is_absolute_or_config_relative(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("KM_TEST_ROOT", "/srv/secrets")
    cfg = _load(tmp_path, _template_file("        root: $KM_TEST_ROOT\n"))
    assert cfg.targets["t"].destinations[0].config == {"root": "/srv/secrets"}
    cfg = _load(tmp_path, _template_file("        root: ../secrets\n"))
    assert cfg.targets["t"].destinations[0].config == {"root": str((tmp_path.parent / "secrets").resolve())}
    remote = _template_file("        transport: [sh, -c]\n        remote_dir: /r\n")
    assert _load(tmp_path, remote).targets["t"].destinations[0].config["remote_dir"] == "/r"


def test_relative_paths_resolve_in_nested_mappings(tmp_path) -> None:
    body = (
        "environments: [dev]\ntargets:\n  t:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: yaml_file\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
        "        files: {config: ./config.yaml, abs: /etc/x.yaml}\n"
    )
    cfg = _load(tmp_path, body)
    assert cfg.targets["t"].destinations[0].config["files"] == {
        "config": str((tmp_path / "config.yaml").resolve()),
        "abs": "/etc/x.yaml",
    }


def test_undefined_variable_fails_only_the_target_that_references_it(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.delenv("KM_TEST_HOST", raising=False)
    cfg = _load(tmp_path, CONFIG)
    assert [d.publisher for d in cfg.target("local").destinations] == [
        "template_file",
        "infisical",
        "postgresql",
    ]
    with pytest.raises(SystemExit) as e:
        cfg.target("remote")
    assert e.value.code == 2
    assert "target 'remote': undefined env var(s): $KM_TEST_HOST" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cfg.select_envs("remote", [])
    with pytest.raises(SystemExit):
        cfg.target("staging")
    assert "declares: local, remote" in capsys.readouterr().err


def test_undefined_variable_outside_targets_is_a_hard_error(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("KM_TEST_DIR", raising=False)
    with pytest.raises(SystemExit):
        _load(tmp_path, "directories:\n  manifests: $KM_TEST_DIR\n")


def _target(destinations: str, manifests: str = "manifests: [app]\n") -> str:
    """``environments: [dev]`` and one target ``t``."""
    head = f"    {manifests}" if manifests else ""
    return f"environments: [dev]\ntargets:\n  t:\n{head}    destinations:\n{destinations}"


@pytest.mark.parametrize(
    "body, message",
    [
        (
            _target("      - publisher: x\n        envs: [prod]\n        mapping: mappings/m.yaml\n"),
            "targets.t.destinations[0].envs: prod not in `environments:`",
        ),
        (_target("      - publisher: x\n        mapping: mappings/m.yaml\n"), ".envs is required"),
        (_target("      - envs: [dev]\n"), ".publisher is required"),
        (_target("      []\n"), "targets.t.destinations must be a non-empty list"),
        (
            "targets:\n  t:\n    manifests: [app]\n    destinations:\n"
            "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n",
            "needs `environments:`",
        ),
        ("environments: dev\n", "must be a list"),
        # A target lists the manifests it publishes, by slug.
        (
            _target(
                "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n",
                manifests="",
            ),
            "targets.t.manifests is required (non-empty list of slugs)",
        ),
        (
            _target(
                "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n",
                manifests="manifests: []\n",
            ),
            "targets.t.manifests is required",
        ),
        (
            _target(
                "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n",
                manifests="manifests: [app, nope]\n",
            ),
            "targets.t.manifests: nope names no manifest (have: app, svc)",
        ),
        (
            _target(
                "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n",
                manifests="manifests: [app, app]\n",
            ),
            "targets.t.manifests lists a slug twice",
        ),
        (
            "environments: [dev]\ntargets:\n  t:\n    manifests: [app]\n    publishers: []\n",
            "targets.t: unknown key(s) publishers",
        ),
        (
            "environments: [dev]\ntargets:\n  t: oops\n",
            "targets.t must be a mapping `{manifests: [<slug>…], destinations: [...]}`",
        ),
    ],
)
def test_malformed_targets_are_load_errors(tmp_path, capsys, body, message) -> None:
    with pytest.raises(SystemExit):
        _load(tmp_path, body)
    assert message in capsys.readouterr().err


def test_a_bare_list_target_names_the_new_shape(tmp_path, capsys) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, "environments: [dev]\ntargets:\n  t:\n    - publisher: x\n      envs: [dev]\n")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "targets.t is a list; a target is now a mapping" in err
    assert "`{manifests: [<slug>…], destinations: [...]}`" in err


def test_a_slug_is_the_path_under_manifests(tmp_path, capsys) -> None:
    """A nested manifest's slug is its path; a file below a
    dot directory and a name that is not a path name none."""
    (tmp_path / "manifests" / ".hidden").mkdir(parents=True)
    (tmp_path / "manifests" / ".hidden" / "x.yaml").write_text("service: x\n")
    cfg = _load(
        tmp_path,
        _target(
            "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n",
            "manifests: [infisical/local]\n",
        ),
        manifests=("app", "infisical/local"),
    )
    assert cfg.targets["t"].manifests == ("infisical/local",)
    for slug in ("local", "apple", ".hidden/x"):
        with pytest.raises(SystemExit) as e:
            _load(
                tmp_path,
                _target(
                    "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n",
                    f"manifests: [{slug}]\n",
                ),
            )
        assert e.value.code == 2
        assert f"{slug} names no manifest" in capsys.readouterr().err


def test_producer_entries_sit_among_the_destinations(tmp_path) -> None:
    cfg = _load(
        tmp_path,
        _target(
            "      - producer: aws_iam\n        aws_profile: p\n      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
        ),
    )
    assert [d.label for d in cfg.targets["t"].destinations] == ["0:x"]
    assert cfg.producer_config("aws_iam") == {"aws_profile": "p"}


def test_unknown_target_is_a_usage_error_naming_the_declared_ones(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("KM_TEST_HOST", "h")
    cfg = _load(tmp_path, CONFIG)
    with pytest.raises(SystemExit) as e:
        cfg.target("staging")
    assert e.value.code == 2
    assert "unknown target 'staging'; config.yaml declares: local, remote" in capsys.readouterr().err


def test_select_envs(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("KM_TEST_HOST", "h")
    cfg = _load(tmp_path, CONFIG)
    assert cfg.select_envs("local", []) == ["dev", "test"]
    assert cfg.select_envs("remote", []) == ["test"]
    assert cfg.select_envs("local", ["test", "dev", "test"]) == ["test", "dev"]
    with pytest.raises(SystemExit):
        cfg.select_envs("local", ["prod"])
    assert "unknown environment(s) prod; config.yaml declares: dev, test" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cfg.select_envs("remote", ["dev"])
    assert "target 'remote' accepts no destination for environment(s) dev" in (capsys.readouterr().err)


def test_a_config_of_only_its_schema_has_no_targets(tmp_path) -> None:
    cfg = _load(tmp_path, "")
    assert cfg.environments == [] and cfg.targets == {} and cfg.producer_entries == []


_DIRECTORIES = "`directories:` must be a mapping of directory name → project-relative path"
_DIRECTORY = "`directories.manifests` must be a non-empty string"
_ENVIRONMENTS = "`environments:` must be a list of non-empty strings"
_TARGETS = "`targets:` must be a mapping of target name → `{manifests: [<slug>…], destinations: [...]}`"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("directories:\n", _DIRECTORIES),
        ("directories: ~\n", _DIRECTORIES),
        ("directories:\n  # manifests: m\n", _DIRECTORIES),
        ("directories:\n  manifests:\n", _DIRECTORY),
        ("directories: {manifests: ~}\n", _DIRECTORY),
        ("environments:\n", _ENVIRONMENTS),
        ("environments: ~\n", _ENVIRONMENTS),
        ("targets:\n", _TARGETS),
        ("targets: ~\n", _TARGETS),
    ],
)
def test_a_present_null_section_fails_the_load(tmp_path, capsys, body, message) -> None:
    """A present null is an error, as for `key:` and `projects:`; only an
    absent key takes the default."""
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, body)
    assert e.value.code == 2
    assert capsys.readouterr().err == f"config {tmp_path / 'config.yaml'}: {message}\n"


@pytest.mark.parametrize(
    "body",
    [
        "directories: {unknown: ~}\n",
        "directories: {unknown: x}\n",
        "unknown: ~\n",
        "unknown: x\n",
    ],
)
def test_unknown_directory_null_rule(tmp_path, body) -> None:
    """The null rule covers the five known `directories.<key>` and the
    known top-level keys, not a key that km does not know: `unknown: ~`
    loads as `unknown: x` does."""
    cfg = _load(tmp_path, body)
    assert cfg.directories == Directories()


def test_an_absent_directory_key_takes_its_conventional_name(tmp_path) -> None:
    cfg = _load(tmp_path, "directories: {runbooks: docs/runbooks}\n")
    assert (cfg.directories.manifests, cfg.directories.runbooks) == ("manifests", "docs/runbooks")


def test_a_targets_ref_to_null_fails_the_load(tmp_path, capsys) -> None:
    (tmp_path / "t.yaml").write_text("none: ~\n")
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, "targets: {$ref: 't.yaml#/none'}\n")
    assert e.value.code == 2
    assert capsys.readouterr().err == f"config {tmp_path / 'config.yaml'}: {_TARGETS}\n"


# ---------- key: ----------


@pytest.mark.parametrize("body", ["", "key: {}\n"])
def test_an_absent_key_timeout_is_none(tmp_path, body) -> None:
    assert _load(tmp_path, body).key_timeout_seconds is None


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("key:\n", "`key:` must be a mapping with `timeout_seconds`"),
        ("key: ~\n", "`key:` must be a mapping with `timeout_seconds`"),
        (
            "key: {timeout_seconds: ~}\n",
            "`key.timeout_seconds` must be a positive integer (seconds)",
        ),
        (
            "key:\n  timeout_seconds:\n",
            "`key.timeout_seconds` must be a positive integer (seconds)",
        ),
    ],
)
def test_key_config_rejects_explicit_nulls(tmp_path, capsys, body, message) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, body)
    assert e.value.code == 2
    assert capsys.readouterr().err == f"config {tmp_path / 'config.yaml'}: {message}\n"


def test_key_timeout_seconds_loads(tmp_path) -> None:
    assert _load(tmp_path, "key:\n  timeout_seconds: 120\n").key_timeout_seconds == 120


_TIMEOUT = "`key.timeout_seconds` must be a positive integer (seconds)"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("key: {timeout_seconds: 0}\n", _TIMEOUT),
        ("key: {timeout_seconds: -1}\n", _TIMEOUT),
        ("key: {timeout_seconds: '120'}\n", _TIMEOUT),
        ("key: {timeout_seconds: 1.5}\n", _TIMEOUT),
        ("key: {timeout_seconds: true}\n", _TIMEOUT),
        ("key: {timeout_seconds: [120]}\n", _TIMEOUT),
        ("key: [120]\n", "`key:` must be a mapping with `timeout_seconds`"),
        (
            "key: {timeout_seconds: 120, retries: 2}\n",
            "`key:` has unknown key(s) retries (allowed: timeout_seconds)",
        ),
    ],
)
def test_a_wrong_key_block_fails_the_load(tmp_path, capsys, body, message) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, body)
    assert e.value.code == 2
    assert capsys.readouterr().err == f"config {tmp_path / 'config.yaml'}: {message}\n"


# ---------- projects: ----------


def test_projects_loads_with_an_unset_variable_and_the_loader_keeps_it_as_written(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    cfg = _load(tmp_path, "projects:\n  https://example.test/other/: $KM_TEST_UNSET/other\n")
    assert cfg.loader.projects == {"https://example.test/other/": "$KM_TEST_UNSET/other"}


@pytest.mark.parametrize(
    ("projects", "message"),
    [
        (
            "{'https://example.test/p': x}",
            "`projects:` key `https://example.test/p` is not an absolute `https://` URL that "
            "ends in `/` and has no query or fragment",
        ),
        (
            "{'https://example.test/p/': 3}",
            "`projects:` entry `https://example.test/p/`: the value must be the directory of a "
            "checkout of that project (a string without a NUL character)",
        ),
        (
            "{$ref: 'manifests/app.yaml#/p'}",
            "`config.yaml#/projects` is a `$ref`; km reads `projects:` before it follows any "
            "reference, so write the mapping",
        ),
    ],
)
def test_a_wrong_projects_exits_2(tmp_path, capsys, projects, message) -> None:
    with pytest.raises(SystemExit) as e:
        _load(tmp_path, f"projects: {projects}\n")
    assert e.value.code == 2
    assert capsys.readouterr().err == f"config {tmp_path / 'config.yaml'}: {message}\n"


# ---------- $ref in config.yaml ----------

_REF_MANIFEST = "secrets:\n  token: 'has $KM_TEST_HOST inside'\n"


def _ref_project(tmp_path: Path, body: str):
    (tmp_path / "manifests").mkdir(exist_ok=True)
    (tmp_path / "manifests" / "cf.yaml").write_text(_REF_MANIFEST)
    return _load(tmp_path, body, manifests=("app",))


def test_a_ref_in_a_destination_and_a_producer_entry_reaches_them_as_plain_data(tmp_path, monkeypatch) -> None:
    """A `$ref` gives the value as written: the config's own strings are
    expanded, a value read through a `$ref` is not."""
    monkeypatch.setenv("KM_TEST_HOST", "expanded")
    cfg = _ref_project(
        tmp_path,
        _target(
            "      - producer: aws_iam\n"
            "        aws_profile: {$ref: 'manifests/cf.yaml#/secrets/token'}\n"
            "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
            "        host: $KM_TEST_HOST\n"
            "        token: {$ref: 'manifests/cf.yaml#/secrets/token'}\n"
            "        all: {$ref: 'manifests/cf.yaml#/secrets'}\n"
        ),
    )
    (dest,) = cfg.targets["t"].destinations
    assert dest.config["host"] == "expanded"
    assert dest.config["token"] == "has $KM_TEST_HOST inside"
    assert dest.config["all"]["token"] == "has $KM_TEST_HOST inside"
    assert cfg.producer_config("aws_iam") == {"aws_profile": "has $KM_TEST_HOST inside"}


# ---------- a producer entry is read when its producer loads ----------

_ABSENT = "https://example.test/other/"


def _producer_target(entry: str) -> str:
    """Target ``t`` with a usable destination and the producer entry
    ``entry`` (its keys, under ``producer: p``); ``projects:`` maps
    :data:`_ABSENT` to a directory that does not exist."""
    return f"projects:\n  '{_ABSENT}': ./absent\n" + _target(
        f"      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n      - producer: p\n{entry}"
    )


@pytest.mark.parametrize(
    ("entry", "error", "message"),
    [
        (
            "        token: $KM_TEST_UNSET\n",
            ValueError,
            "target 't' producer 'p': undefined env var(s): $KM_TEST_UNSET",
        ),
        (
            f"        token: {{$ref: '{_ABSENT}manifests/admin.yaml#/secrets/token'}}\n",
            RefUnavailable,
            "target 't' producer 'p': cannot read `config.yaml#/targets/t/destinations/1/token`",
        ),
        (
            "        token: {$ref: 'manifests/app.yaml#/nope'}\n",
            RefError,
            "target 't' producer 'p': cannot read `config.yaml#/targets/t/destinations/1/token`",
        ),
    ],
    ids=["unset-variable", "unreadable-project", "missing-pointer"],
)
def test_a_producer_entry_that_cannot_be_read_fails_only_its_producer(
    tmp_path, monkeypatch, entry, error, message
) -> None:
    """The target loads, and `producer_config` raises, naming the target
    and the entry, and no value."""
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    cfg = _load(tmp_path, _producer_target(entry))
    assert [d.label for d in cfg.target("t").destinations] == ["0:x"]
    assert cfg.unresolved == {}
    with pytest.raises(error) as e:
        cfg.producer_config("p")
    assert str(e.value).startswith(message), e.value
    assert type(e.value) is error


def test_producer_config_reads_the_first_entry_expanded_and_followed(tmp_path, monkeypatch) -> None:
    """The first `producer: <name>` entry across all targets: `$VAR`
    expanded, `$ref` followed, `./` paths resolved; `{}` for a producer
    no entry names."""
    monkeypatch.setenv("KM_TEST_HOST", "expanded")
    cfg = _ref_project(
        tmp_path,
        "environments: [dev]\ntargets:\n"
        "  one:\n    manifests: [app]\n    destinations:\n"
        "      - producer: p\n        host: $KM_TEST_HOST\n        file: ./aws/credentials\n"
        "        token: {$ref: 'manifests/cf.yaml#/secrets/token'}\n"
        "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
        "  two:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
        "      - producer: p\n        host: second\n",
    )
    assert cfg.producer_config("p") == {
        "host": "expanded",
        "file": str((tmp_path / "aws/credentials").resolve()),
        "token": "has $KM_TEST_HOST inside",
    }
    assert cfg.producer_config("other") == {}


def test_a_producer_entry_read_through_targets_ref_is_plain_data(tmp_path) -> None:
    """When `targets:` is a `$ref`, the load follows it whole, and the
    producer entry is plain data: nothing in it is expanded."""
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests" / "t.yaml").write_text(
        "notes:\n  targets:\n    t:\n      manifests: [app]\n"
        "      destinations:\n"
        "        - {publisher: x, envs: [dev], mapping: mappings/m.yaml}\n"
        "        - {producer: p, host: $NOT_EXPANDED, file: ./f}\n"
    )
    cfg = _load(
        tmp_path,
        "environments: [dev]\ntargets: {$ref: 'manifests/t.yaml#/notes/targets'}\n",
        manifests=("app",),
    )
    assert [d.label for d in cfg.target("t").destinations] == ["0:x"]
    assert cfg.producer_config("p") == {
        "host": "$NOT_EXPANDED",
        "file": str((tmp_path / "f").resolve()),
    }


@pytest.mark.parametrize(
    "destinations",
    [
        "\n      - {publisher: x, envs: [dev], mapping: mappings/m.yaml}\n"
        "      - {$ref: 'manifests/n.yaml#/notes/entry'}\n",
        " {$ref: 'manifests/n.yaml#/notes/destinations'}\n",
    ],
    ids=["whole-entry", "destinations"],
)
def test_a_producer_entry_behind_a_ref_in_its_target_is_read(tmp_path, destinations) -> None:
    """A producer entry that the target's read reaches through a `$ref`
    still configures its producer, as plain data."""
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests" / "n.yaml").write_text(
        "notes:\n  entry: {producer: p, host: h}\n  destinations:\n"
        "    - {publisher: x, envs: [dev], mapping: mappings/m.yaml}\n"
        "    - {producer: p, host: h}\n"
    )
    cfg = _load(
        tmp_path,
        f"environments: [dev]\ntargets:\n  t:\n    manifests: [app]\n    destinations:{destinations}",
        manifests=("app",),
    )
    assert [d.label for d in cfg.target("t").destinations] == ["0:x"]
    assert cfg.producer_config("p") == {"host": "h"}


_NOTES = (
    "notes:\n  name: p\n  first: {producer: p, host: first}\n"
    "  second: {producer: p, host: second}\n"
    "  destinations:\n    - {publisher: x, envs: [dev], mapping: mappings/m.yaml}\n"
    "    - {producer: p, host: first}\n"
)
_PUB = "      - {publisher: x, envs: [dev], mapping: mappings/m.yaml}\n"


@pytest.mark.parametrize(
    ("name", "unresolved"),
    [
        (name, unresolved)
        for name in (
            "p",
            "$KM_TEST_NAME",
            "'${KM_TEST_NAME}'",
            "{$ref: 'manifests/n.yaml#/notes/name'}",
        )
        for unresolved in (False, True)
    ],
    ids=[
        f"{name}-{target}"
        for name in ("literal", "var", "braced-var", "ref")
        for target in ("resolved-target", "unresolved-target")
    ],
)
def test_producer_config_reads_a_producer_name_written_as_ref_or_var(tmp_path, monkeypatch, name, unresolved) -> None:
    """The entry configures the producer that its `producer:` value names
    after the expansion and the `$ref`, in a target km leaves out too, and
    keeps its other keys as written until that producer loads."""
    monkeypatch.setenv("KM_TEST_NAME", "p")
    monkeypatch.setenv("KM_TEST_HOST", "h")
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests" / "n.yaml").write_text(_NOTES)
    other = "files: $KM_TEST_UNSET, " if unresolved else ""
    cfg = _load(
        tmp_path,
        "environments: [dev]\ntargets:\n  t:\n    manifests: [app]\n    destinations:\n"
        f"      - {{publisher: x, envs: [dev], {other}mapping: mappings/m.yaml}}\n"
        f"      - {{producer: {name}, host: $KM_TEST_HOST}}\n",
        manifests=("app",),
    )
    assert ("t" in cfg.unresolved) is unresolved
    assert [(e.name, e.written) for e in cfg.producer_entries] == [("p", {"host": "$KM_TEST_HOST"})]
    assert cfg.producer_config("p") == {"host": "h"}


@pytest.mark.parametrize(
    "targets",
    [
        "  t:\n    manifests: [app]\n    destinations:\n" + _PUB + f"      - {first}\n      - {second}\n"
        for first, second in [
            ("{$ref: 'manifests/n.yaml#/notes/first'}", "{producer: p, host: second}"),
            ("{producer: p, host: first}", "{$ref: 'manifests/n.yaml#/notes/second'}"),
            (
                "{producer: {$ref: 'manifests/n.yaml#/notes/name'}, host: first}",
                "{producer: p, host: second}",
            ),
            ("{producer: $KM_TEST_NAME, host: first}", "{producer: p, host: second}"),
        ]
    ]
    + [
        "  one:\n    manifests: [app]\n"
        "    destinations: {$ref: 'manifests/n.yaml#/notes/destinations'}\n"
        "  two:\n    manifests: [app]\n    destinations:\n" + _PUB + "      - {producer: p, host: second}\n",
    ],
    ids=["whole-entry-ref-first", "whole-entry-ref-second", "name-ref", "name-var", "targets"],
)
def test_producer_config_takes_the_first_entry_in_config_order(tmp_path, monkeypatch, targets) -> None:
    """Of two entries for one producer, the first in config order wins,
    whether a `$ref` or the target's own read reaches it."""
    monkeypatch.setenv("KM_TEST_NAME", "p")
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests" / "n.yaml").write_text(_NOTES)
    cfg = _load(tmp_path, "environments: [dev]\ntargets:\n" + targets, manifests=("app",))
    assert cfg.unresolved == {}
    assert cfg.producer_config("p") == {"host": "first"}


def test_a_ref_outside_targets_resolves_at_load(tmp_path) -> None:
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests" / "layout.yaml").write_text("notes: {envs: [dev, prod]}\n")
    cfg = _load(
        tmp_path,
        "environments: {$ref: 'manifests/layout.yaml#/notes/envs'}\n",
        manifests=("app",),
    )
    assert cfg.environments == ["dev", "prod"]


def test_a_ref_outside_targets_that_does_not_resolve_fails_the_load(tmp_path, capsys) -> None:
    with pytest.raises(SystemExit) as e:
        _ref_project(tmp_path, "environments: {$ref: 'manifests/cf.yaml#/nope'}\n")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "cannot read `config.yaml#/environments`" in err and "has no `nope`" in err
    assert "has $KM_TEST_HOST" not in err


def test_a_ref_that_does_not_resolve_fails_only_the_target_that_has_it(tmp_path, capsys) -> None:
    """Like an unset variable: another target still loads, and the target
    fails when a command names it, with the reference and no value."""
    body = (
        "environments: [dev]\ntargets:\n"
        "  good:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
        "  bad:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
        "        token: {$ref: 'manifests/cf.yaml#/secrets/nope'}\n"
    )
    cfg = _ref_project(tmp_path, body)
    assert [d.publisher for d in cfg.target("good").destinations] == ["x"]
    with pytest.raises(SystemExit) as e:
        cfg.target("bad")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "target 'bad': RefError: cannot read `config.yaml#/targets/bad/destinations/0/token`" in err
    assert "`manifests/cf.yaml#/secrets` has no `nope`" in err
    assert "has $KM_TEST_HOST" not in err


def test_targets_may_be_a_ref(tmp_path) -> None:
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests" / "t.yaml").write_text(
        "notes:\n  targets:\n    t:\n      manifests: [app]\n"
        "      destinations: [{publisher: x, envs: [dev], mapping: mappings/m.yaml, host: $NOT_EXPANDED}]\n"
    )
    cfg = _load(
        tmp_path,
        "environments: [dev]\ntargets: {$ref: 'manifests/t.yaml#/notes/targets'}\n",
        manifests=("app",),
    )
    assert cfg.targets["t"].destinations[0].config == {"host": "$NOT_EXPANDED"}


# ---------- a destination's mapping file ----------


def _two_targets(mapping: str) -> str:
    """Target ``good`` with a usable mapping file, and target ``bad`` whose
    destination's mapping is ``mapping`` (a line, or nothing)."""
    return (
        "environments: [dev]\ntargets:\n"
        "  good:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: x\n        envs: [dev]\n        mapping: mappings/m.yaml\n"
        "  bad:\n    manifests: [app, svc]\n    destinations:\n"
        "      - producer: aws_iam\n"
        f"      - publisher: x\n        envs: [dev]\n{mapping}"
    )


@pytest.mark.parametrize(
    ("mapping", "content", "message"),
    [
        pytest.param(
            "",
            None,
            "destinations[1]: `mapping:` is required: the project-relative path of the file that maps "
            "each manifest slug to the publisher's section, for example `mappings/<publisher>.yaml`\n",
            id="-None-destinations[1]: `mapping:` is required",
        ),
        ("        mapping: ''\n", None, "destinations[1]: `mapping:` is required"),
        (
            "        mapping: {$ref: 'mappings/m.yaml'}\n",
            None,
            "destinations[1]: `mapping:` is the plain project-relative path of the mapping "
            "file, not a `$ref` or another value: km reads the file itself, so `$VAR` in it is "
            "expanded\n",
        ),
        (
            "        mapping: [mappings/m.yaml]\n",
            None,
            "destinations[1]: `mapping:` is the plain project-relative path of the mapping file",
        ),
        (
            "        mapping: mappings/nope.yaml\n",
            None,
            "destinations[1]: mapping `mappings/nope.yaml`: FileNotFoundError:",
        ),
        (
            "        mapping: ../outside.yaml\n",
            None,
            "destinations[1]: mapping `../outside.yaml`: RefError: `../outside.yaml` is outside",
        ),
        (
            "        mapping: mappings/x.yaml\n",
            "- app\n",
            "destinations[1]: mapping `mappings/x.yaml` must be a mapping of manifest slug → section",
        ),
        (
            "        mapping: mappings/x.yaml\n",
            "1: {dev: {}}\n",
            "destinations[1]: mapping `mappings/x.yaml` must be a mapping of manifest slug → section",
        ),
        (
            "        mapping: mappings/x.yaml\n",
            "app: [unclosed\n",
            "destinations[1]: mapping `mappings/x.yaml`: ParserError: line 2, column 1",
        ),
        (
            "        mapping: mappings/x.yaml\n",
            "svc: {dev: {k: $KM_TEST_UNSET/k}}\n",
            "destinations[1]: mapping `mappings/x.yaml`: svc: undefined env var(s): $KM_TEST_UNSET",
        ),
        (
            "        mapping: mappings/x.yaml\n",
            "app: {$ref: '../manifests/app.yaml#/nope'}\n",
            "destinations[1]: mapping `mappings/x.yaml`: RefError: cannot read `mappings/x.yaml#/app`",
        ),
        (
            "        mapping: mappings/x.yaml\n",
            b"\xff\xfe",
            "destinations[1]: mapping `mappings/x.yaml`: UnicodeDecodeError: ",
        ),
    ],
)
def test_a_destination_without_a_usable_mapping_fails_only_its_target(
    tmp_path, monkeypatch, capsys, mapping, content, message
) -> None:
    """A missing `mapping:`, a file km cannot read, and a file that is not
    a mapping of slug → section fail the target as an unresolved `$ref`
    does: another target still loads, and the target fails when a command
    names it."""
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    (tmp_path / "mappings").mkdir()
    if content is not None:
        path = tmp_path / "mappings" / "x.yaml"
        path.write_bytes(content) if isinstance(content, bytes) else path.write_text(content)
    cfg = _load(tmp_path, _two_targets(mapping))
    assert [d.publisher for d in cfg.target("good").destinations] == ["x"]
    with pytest.raises(SystemExit) as e:
        cfg.target("bad")
    assert e.value.code == 2
    assert f"target 'bad': {message}" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [
        "app:\n",
        "app: null\n",
        "app: {$ref: '#/nothing'}\nnothing: null\n",
        "app: {$ref: '../manifests/app.yaml#/empty'}\n",
    ],
    ids=["no-value", "null", "ref-to-null", "ref-to-null-in-another-file"],
)
def test_a_null_section_of_a_listed_slug_is_reported(tmp_path, capsys, content) -> None:
    """An entry of a listed slug that is null, as written or read through a
    `$ref`, fails its target with a message; it is never dropped. A null
    entry of a slug that the target does not list is not read."""
    (tmp_path / "mappings").mkdir()
    (tmp_path / "mappings" / "x.yaml").write_text(content + "svc: {dev: {}}\nother: null\n")
    (tmp_path / "manifests").mkdir()
    (tmp_path / "manifests" / "app.yaml").write_text("empty: null\n")
    (tmp_path / "manifests" / "svc.yaml").write_text("service: x\n")
    cfg = _load(tmp_path, _two_targets("        mapping: mappings/x.yaml\n"), manifests=())
    assert [d.publisher for d in cfg.target("good").destinations] == ["x"]
    with pytest.raises(SystemExit) as e:
        cfg.target("bad")
    assert e.value.code == 2
    assert (
        "target 'bad': destinations[1]: mapping `mappings/x.yaml`: app: the section is null"
    ) in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    ["$ref: real.yaml\n", "{$ref: 'real.yaml#'}\n", "{$ref: 'nope.yaml'}\n"],
    ids=["ref", "ref-with-empty-pointer", "ref-that-does-not-resolve"],
)
def test_a_mapping_file_that_is_a_whole_file_ref_is_followed_or_fails_its_target(tmp_path, capsys, content) -> None:
    """km does not follow a `$ref` that is the whole mapping file, and says
    so; it never reads `$ref` as a slug."""
    (tmp_path / "mappings").mkdir()
    (tmp_path / "mappings" / "x.yaml").write_text(content)
    (tmp_path / "mappings" / "real.yaml").write_text("app: {dev: {k: /a/k}}\n")
    cfg = _load(tmp_path, _two_targets("        mapping: mappings/x.yaml\n"))
    with pytest.raises(SystemExit) as e:
        cfg.target("bad")
    assert e.value.code == 2
    assert (
        "target 'bad': destinations[1]: mapping `mappings/x.yaml` is a `$ref`; km does not "
        "follow a `$ref` that is the whole mapping file"
    ) in capsys.readouterr().err


def test_a_mapping_file_gives_each_destination_the_sections_of_its_target(tmp_path, monkeypatch) -> None:
    """One mapping file, two targets: each destination holds the sections of
    the slugs its target lists, `$VAR` expanded and `$ref` followed; an
    unset variable in another target's entry does not matter. `mapping:`
    is not part of the publisher's configuration."""
    monkeypatch.setenv("KM_TEST_DIR", "/srv/t")
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    (tmp_path / "mappings").mkdir()
    (tmp_path / "mappings" / "x.yaml").write_text(
        "app:\n  dev: {k: $KM_TEST_DIR/k, r: {$ref: '../manifests/svc.yaml#/service'}}\n"
        "svc:\n  dev: {k: $KM_TEST_UNSET/k}\n"
        "gone:\n  dev: {}\n"
    )
    cfg = _load(
        tmp_path,
        "environments: [dev]\ntargets:\n"
        "  one:\n    manifests: [app]\n    destinations:\n"
        "      - publisher: x\n        envs: [dev]\n        mapping: mappings/x.yaml\n"
        "        host: h\n"
        "  two:\n    manifests: [svc]\n    destinations:\n"
        "      - publisher: x\n        envs: [dev]\n        mapping: ./mappings/x.yaml\n",
    )
    (dest,) = cfg.target("one").destinations
    assert dest.config == {"host": "h"}
    assert dest.mapping == MappingFile(
        file="mappings/x.yaml",
        sections={"app": {"dev": {"k": "/srv/t/k", "r": "x"}}},
        slugs=("app", "svc", "gone"),
    )
    with pytest.raises(SystemExit):
        cfg.target("two")
