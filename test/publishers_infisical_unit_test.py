"""Unit tests for InfisicalPublisher (ensure / publish / collect / validate).

Uses an in-memory adapter — no network. The adapter implements the
:class:`InfisicalClient` surface used by the publisher (``list``,
``set``, ``delete``, ``close``).
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

import pytest
import yaml
from _fake_infisical import CREDENTIALS, FakeAdmin, bind, credentials_manifest, recorded
from _malformed_yaml import SECRET, YAML_FILE_FAILURES, break_yaml_file

from km import refs
from km.errors import describe_error
from km.infisical import Identity, SecretInfo, SecretMetadata
from km.publishers import ManifestRef, infisical
from km.publishers.infisical import InfisicalPublisher, check_config


class _FakeAdapter:
    """In-memory Infisical client. One instance per env."""

    def __init__(self, env: str) -> None:
        self.env = env
        # store[(folder, name)] = value
        self.store: dict[tuple[str, str], str] = {}

    def list(self, path: str, *, recursive: bool = False) -> list[SecretInfo]:
        return [
            SecretInfo(
                name=name,
                path=folder,
                value=value,
                metadata=SecretMetadata(updated_at="", comment=""),
            )
            for (folder, name), value in self.store.items()
        ]

    def set(self, name: str, value: str, path: str, *, comment: str | None = None) -> None:
        self.store[(path, name)] = value

    def get(self, name, path):
        return None

    def delete(self, name, path):
        self.store.pop((path, name), None)

    def close(self) -> None:
        pass


_BASE_CONFIG = {"host": "http://x", "credentials": CREDENTIALS}


def _pub_with_clients() -> tuple[InfisicalPublisher, dict[str, _FakeAdapter]]:
    """Return a publisher whose `_client_for(env)` returns a per-env fake."""
    pub = InfisicalPublisher(_BASE_CONFIG)
    adapters: dict[str, _FakeAdapter] = {}

    def _client_for(env: str) -> _FakeAdapter:
        if env not in adapters:
            adapters[env] = _FakeAdapter(env)
        return adapters[env]

    pub._client_for = _client_for  # type: ignore[method-assign]
    return pub, adapters


@pytest.fixture
def pub_and_adapters():
    return _pub_with_clients()


# --- construction ---


def test_constructor_requires_host_and_credentials() -> None:
    with pytest.raises(ValueError, match="host"):
        InfisicalPublisher({"credentials": CREDENTIALS})
    for credentials in (None, "", ["a"]):
        with pytest.raises(ValueError, match=r"config\.credentials is required.*F-177 D15"):
            InfisicalPublisher({"host": "h", "credentials": credentials})
    with pytest.raises(ValueError, match="credentials"):
        InfisicalPublisher({"host": "h"})


def test_constructor_rejects_token_and_workspace_in_config() -> None:
    """km's token and project id are credentials in a manifest, not configuration."""
    with pytest.raises(ValueError, match="`credentials:` node"):
        InfisicalPublisher({**_BASE_CONFIG, "token": "t"})
    with pytest.raises(ValueError, match="workspace_id"):
        InfisicalPublisher({**_BASE_CONFIG, "workspace_id": "ws"})


def test_values_is_retired_at_load() -> None:
    check_config(_BASE_CONFIG)
    with pytest.raises(ValueError) as err:
        check_config({**_BASE_CONFIG, "values": {"project_id": "infisical:project"}})
    assert "`credentials:`" in str(err.value) and "F-177 D13" in str(err.value)


def test_credentials_resolve_against_the_config_file_and_stay_in_the_project(
    tmp_path: Path,
) -> None:
    manifest = credentials_manifest(tmp_path, {"project_id": "ws", "token": "t"})
    pub = InfisicalPublisher(_BASE_CONFIG)
    bind(pub, tmp_path)
    assert pub.location("token") == (manifest.resolve(), ("secrets", "token"))
    client = pub._client_for("dev")
    assert (client.project_id, client.token, client.environment) == ("ws", "t", "dev")
    pub.close()
    for credentials, problem in (
        ("../elsewhere.yaml#/secrets", "outside the project directory"),
        ("manifests/infisical/t.yaml#secrets", "JsonPointerException"),
    ):
        with pytest.raises(refs.RefError, match=problem):
            bind(InfisicalPublisher({**_BASE_CONFIG, "credentials": credentials}), tmp_path)


def test_credentials_name_the_node_when_project_id_or_token_is_missing(tmp_path: Path) -> None:
    credentials_manifest(tmp_path, {"project_id": "ws"})
    pub = InfisicalPublisher(_BASE_CONFIG)
    bind(pub, tmp_path)
    with pytest.raises(RuntimeError, match=r"`manifests/infisical/t\.yaml#/secrets` has no token"):
        pub._client_for("dev")


# --- validate ---


def test_validate_accepts_well_formed_section() -> None:
    pub = InfisicalPublisher(_BASE_CONFIG)
    section: Mapping = {
        "dev": {"client_id": "/oauth/google/client_id"},
        "prod": {"client_id": "/oauth/google/client_id"},
    }
    assert pub.validate(slug="x", section=section) == []


def test_validate_rejects_non_mapping_section() -> None:
    pub = InfisicalPublisher(_BASE_CONFIG)
    errs = pub.validate(slug="x", section=[])  # type: ignore[arg-type]
    assert any("must be a mapping" in e for e in errs)


def test_validate_rejects_relative_path() -> None:
    pub = InfisicalPublisher(_BASE_CONFIG)
    errs = pub.validate(
        slug="x",
        section={"dev": {"k": "relative"}},
    )
    assert any("must be a string starting with '/'" in e for e in errs)


def test_validate_silently_ignores_underscore_meta_keys() -> None:
    """Reserved (`_`-prefixed) keys are stripped silently — no schema error."""
    pub = InfisicalPublisher(_BASE_CONFIG)
    section: Mapping = {
        "dev": {"k": "/jwt/account/private_key"},
        "_meta": "anything",
    }
    assert pub.validate(slug="x", section=section) == []


def test_validate_reports_a_local_name_that_is_not_in_secrets() -> None:
    """F-181 S-1785: an entry must name a secret of its manifest; a glob key
    may match none, and no `secrets` given skips the check."""
    pub = InfisicalPublisher(_BASE_CONFIG)
    section: Mapping = {"dev": {"k": "/a", "gone": "/a", "j*": "/a"}}
    assert pub.validate(slug="x", section=section, secrets={"k": "v"}) == [
        "['dev']['gone']: names no secret in `secrets:`"
    ]
    assert pub.validate(slug="x", section=section) == []


# --- publish ---


def test_publish_writes_each_declared_secret(pub_and_adapters) -> None:
    pub, adapters = pub_and_adapters
    result = pub.publish(
        slug="g",
        env="dev",
        secrets={"client_id": "CID", "client_secret": "SEC"},
        section={
            "dev": {
                "client_id": "/oauth/g/client_id",
                "client_secret": "/oauth/g/client_secret",
            }
        },
        dry_run=False,
    )
    assert result.written == 2
    assert result.skipped == 0
    assert result.failed == 0
    assert adapters["dev"].store == {
        ("/oauth/g", "client_id"): "CID",
        ("/oauth/g", "client_secret"): "SEC",
    }


def test_publish_writes_only_the_selected_names(pub_and_adapters) -> None:
    pub, adapters = pub_and_adapters
    result = pub.publish(
        slug="g",
        env="dev",
        secrets={"client_id": "CID", "client_secret": "SEC", "jwt_a": "A", "jwt_b": "B"},
        section={
            "dev": {
                "client_id": "/oauth/g/client_id",
                "client_secret": "/oauth/g/client_secret",
                "jwt_*": "/jwt",
            }
        },
        dry_run=False,
        names={"client_secret", "jwt_b"},
    )
    assert (result.written, result.skipped) == (2, 0)
    assert adapters["dev"].store == {
        ("/oauth/g", "client_secret"): "SEC",
        ("/jwt", "jwt_b"): "B",
    }


def test_publish_dry_run_does_not_write(pub_and_adapters) -> None:
    pub, adapters = pub_and_adapters
    result = pub.publish(
        slug="g",
        env="dev",
        secrets={"k": "v"},
        section={"dev": {"k": "/x/k"}},
        dry_run=True,
    )
    assert result.written == 1  # counted as "would have written"
    assert "dev" not in adapters or adapters["dev"].store == {}


def test_publish_skips_missing_or_empty_secrets(pub_and_adapters) -> None:
    pub, _ = pub_and_adapters
    result = pub.publish(
        slug="g",
        env="dev",
        secrets={"k": ""},  # empty
        section={"dev": {"k": "/x/k", "missing": "/x/missing"}},
        dry_run=False,
    )
    assert result.written == 0
    assert result.skipped == 2  # one empty, one not in secrets


def test_publish_no_section_for_env(pub_and_adapters) -> None:
    """If the section has no entry for the requested env, publish is a no-op."""
    pub, _ = pub_and_adapters
    result = pub.publish(
        slug="g",
        env="prod",
        secrets={"k": "v"},
        section={"dev": {"k": "/x/k"}},
        dry_run=False,
    )
    assert result.written == 0
    assert result.skipped == 0


# --- collect ---


def _ref(slug: str, secrets: dict[str, str], section: dict) -> ManifestRef:
    return ManifestRef(slug=slug, secrets=secrets, section=section)


def test_collect_reports_same_when_values_match(pub_and_adapters) -> None:
    pub, adapters = pub_and_adapters
    pub._client_for("dev").store[("/oauth/g", "client_id")] = "CID"

    refs = [
        _ref(
            "g",
            secrets={"client_id": "CID"},
            section={"dev": {"client_id": "/oauth/g/client_id"}},
        )
    ]
    result = pub.collect(env="dev", manifests=refs)
    assert len(result.entries) == 1
    assert result.entries[0].state == "same"


def test_collect_reports_differs_when_values_diverge(pub_and_adapters) -> None:
    pub, _ = pub_and_adapters
    pub._client_for("dev").store[("/oauth/g", "client_id")] = "STORE_VALUE"

    refs = [
        _ref(
            "g",
            secrets={"client_id": "YAML_VALUE"},
            section={"dev": {"client_id": "/oauth/g/client_id"}},
        )
    ]
    result = pub.collect(env="dev", manifests=refs)
    assert [e.state for e in result.entries] == ["differs"]
    diff = result.entries[0]
    assert diff.value == "STORE_VALUE"
    assert diff.manifest_value == "YAML_VALUE"


def test_collect_reports_manifest_only(pub_and_adapters) -> None:
    pub, _ = pub_and_adapters
    refs = [
        _ref(
            "g",
            secrets={"client_id": "CID"},
            section={"dev": {"client_id": "/oauth/g/client_id"}},
        )
    ]
    result = pub.collect(env="dev", manifests=refs)
    assert [e.state for e in result.entries] == ["manifest_only"]


def test_collect_reports_store_only(pub_and_adapters) -> None:
    pub, _ = pub_and_adapters
    pub._client_for("dev").store[("/strays", "x")] = "v"

    refs: list[ManifestRef] = []
    result = pub.collect(env="dev", manifests=refs)
    assert [e.state for e in result.entries] == ["store_only"]
    assert result.entries[0].store_address == "/strays/x"


def test_collect_with_null_manifest_value_is_same(pub_and_adapters) -> None:
    """A system-style manifest declares the address but `secrets:` is
    empty (rotation producer owns the value). Treat as `same` when the
    address exists in the store."""
    pub, _ = pub_and_adapters
    pub._client_for("dev").store[("/jwt/account", "private_key")] = "REAL"

    refs = [
        _ref(
            "jwt",
            secrets={"account_private_key": None},  # type: ignore[dict-item]
            section={"dev": {"account_private_key": "/jwt/account/private_key"}},
        )
    ]
    result = pub.collect(env="dev", manifests=refs)
    assert [e.state for e in result.entries] == ["same"]


# --- ensure ---


class _FolderAdapter(_FakeAdapter):
    def __init__(self, env: str, folders: set[str]) -> None:
        super().__init__(env)
        self.folders = set(folders)
        self.created: list[str] = []

    def list_folders(self, path: str) -> list[dict[str, str]]:
        prefix = "" if path == "/" else path
        return [
            {"id": f, "name": f.rsplit("/", 1)[1]}
            for f in sorted(self.folders)
            if f.rsplit("/", 1)[0] == prefix
        ]

    def create_folder(self, path: str) -> None:
        self.created.append(path)
        self.folders.add(path)


_ENSURE_CONFIG = {
    "host": "http://x",
    "admin_email": "admin@example.com",
    "org_name": "Roost",
    "project_name": "roost",
    "credentials": CREDENTIALS,
}
_HOST_ONLY = {"host": "http://x", "credentials": CREDENTIALS}

_REFS = [
    ManifestRef(
        slug="m",
        secrets={"k": "v"},
        section={"dev": {"k": "/jwt/account/k"}, "test": {"k": "/jwt/account/k"}},
    )
]


def _ensure_pub(
    project: Path,
    admin: FakeAdmin,
    folders: dict[str, _FolderAdapter] | None = None,
    config: Mapping | None = None,
) -> InfisicalPublisher:
    """A publisher for target ``t`` over a fake instance, bound to the
    project at ``project`` the way the loader does."""
    pub = InfisicalPublisher(config or _ENSURE_CONFIG)
    pub.target_name = "t"
    bind(pub, project)
    pub._admin = lambda token: admin  # type: ignore[method-assign]
    adapters = folders if folders is not None else {}

    def _client_for(env: str) -> _FolderAdapter:
        pub._credentials()  # the real client needs km's credentials too
        return adapters.setdefault(env, _FolderAdapter(env, set()))

    pub._client_for = _client_for  # type: ignore[method-assign]
    return pub


def _failing_write(monkeypatch, fails_on: list[str], error: Exception) -> list[set[str]]:
    """Make the first write of a key in ``fails_on`` raise ``error``
    before it changes the file; return the keys of every write."""
    real_write = refs.File.write
    writes: list[set[str]] = []

    def write(self, changes, **kw):
        keys = {pointer.rsplit("/", 1)[1] for pointer in changes}
        writes.append(keys)
        if fails_on and fails_on[0] in keys:
            fails_on.pop()
            raise error
        return real_write(self, changes, **kw)

    monkeypatch.setattr(refs.File, "write", write)
    return writes


def test_ensure_from_an_empty_instance_records_everything_under_credentials(
    tmp_path: Path,
) -> None:
    manifest = credentials_manifest(tmp_path)
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin)
    dev = pub.ensure(env="dev", manifests=_REFS, dry_run=False)
    test = pub.ensure(env="test", manifests=_REFS, dry_run=False)

    assert admin.calls == [
        "bootstrap admin@example.com Roost",
        "project roost",
        "identity km",
        "token-auth id-km",
        "member id-km admin",
        "token id-km",
        "identity services",
        "token-auth id-services",
        "member id-services viewer",
        "token id-services",
        "env test",  # dev comes with every new project
    ]
    assert admin.projects["proj-1"] >= {"dev", "test"}
    assert dev.failed == 0 and test.failed == 0
    assert "env=dev folder /jwt/account" in dev.created
    assert "environment test" in test.created

    secrets = recorded(manifest)
    assert set(secrets) == {
        "admin_password",
        "admin_token",
        "org_id",
        "project_id",
        "token",
        "services_token",
    }
    assert secrets["project_id"] == "proj-1"
    assert admin.tokens[secrets["token"]] == "id-km"
    assert admin.tokens[secrets["admin_token"]] == "admin-id"
    assert admin.tokens[secrets["services_token"]] == "id-services"
    assert secrets["org_id"] == "org-1" and len(secrets["admin_password"]) == 32
    assert yaml.safe_load(manifest.read_text())["service"] == "infisical"


def test_ensure_keeps_the_other_keys_and_comments_of_the_manifest(tmp_path: Path) -> None:
    manifest = tmp_path / "manifests" / "infisical" / "t.yaml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(
        "# the local Infisical\nservice: infisical\nsecrets:\n"
        "  encryption_key: KEY  # rotated by km infisical\n"
    )
    _ensure_pub(tmp_path, FakeAdmin()).ensure(env="dev", manifests=[], dry_run=False)
    text = manifest.read_text()
    assert text.startswith("# the local Infisical\n")
    assert "encryption_key: KEY  # rotated by km infisical\n" in text
    assert recorded(manifest)["project_id"] == "proj-1"


@pytest.mark.parametrize(
    ("fails_on", "instance_calls", "kept", "message"),
    [
        # Recording before the instance changes: nothing is created.
        ("admin_password", [], set(), "disk full"),
        # After bootstrap: the password km recorded first still opens it.
        ("admin_token", ["bootstrap admin@example.com Roost"], {"admin_password"}, "disk full"),
        # After the project: the error names its id.
        (
            "project_id",
            ["bootstrap admin@example.com Roost", "project roost"],
            {"admin_password", "admin_token", "org_id"},
            "proj-1",
        ),
    ],
)
def test_ensure_keeps_a_way_back_when_recording_fails_after_the_instance_changed(
    tmp_path: Path, monkeypatch, fails_on, instance_calls, kept, message
) -> None:
    manifest = credentials_manifest(tmp_path)
    _failing_write(monkeypatch, [fails_on], OSError("disk full"))
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin)
    with pytest.raises(Exception, match=message):
        pub.ensure(env="dev", manifests=_REFS, dry_run=False)
    assert admin.calls == instance_calls
    assert set(recorded(manifest)) == kept


@pytest.mark.parametrize("failure", YAML_FILE_FAILURES)
@pytest.mark.parametrize("site", ["create_project", "rotate_encryption_key"])
def test_a_manifest_that_stops_loading_after_a_create_still_names_what_was_not_recorded(
    tmp_path: Path, capsys, failure, site
) -> None:
    """The manifest loaded once, then fails to load when km reads it again
    to record what the instance just created: km reports what it created,
    names the node, and quotes no value of the file."""
    manifest = credentials_manifest(tmp_path)
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin)
    if site == "create_project":
        real_create = admin.create_project

        def create_project(name: str) -> str:
            break_yaml_file(manifest, failure)
            return real_create(name)

        admin.create_project = create_project  # type: ignore[method-assign]
        with pytest.raises(RuntimeError) as caught:
            pub.ensure(env="dev", manifests=_REFS, dry_run=False)
        expected = "created project 'roost' (proj-1) on http://x but could not record it in"
    else:
        pub._state()  # the run read the node before
        break_yaml_file(manifest, failure)
        with pytest.raises(RuntimeError) as caught:
            pub.rotate_encryption_key(admin)
        expected = "Infisical staged root key"
    message = describe_error(caught.value)
    assert expected in message and "could not record it in" in message
    assert "`manifests/infisical/t.yaml#/secrets`" in message
    assert SECRET not in message
    assert "error:" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "fails_on",
    ["admin_password", "admin_token", "project_id", "token", "services_token"],
)
def test_ensure_retry_after_a_failed_record_uses_only_recorded_credentials(
    tmp_path: Path, monkeypatch, fails_on
) -> None:
    """A credential km failed to record is not in what km reads next, so
    the next ensure of the run never goes on with it."""
    manifest = credentials_manifest(tmp_path)
    _failing_write(monkeypatch, [fails_on], OSError("disk full"))
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin)

    with pytest.raises(Exception):  # noqa: B017
        pub.ensure(env="dev", manifests=_REFS, dry_run=False)
    assert pub._state() == recorded(manifest)
    assert fails_on not in recorded(manifest)

    pub._instance_ensured = False
    try:
        pub.ensure(env="dev", manifests=_REFS, dry_run=False)
    except RuntimeError as err:
        # Without the admin token on record, km cannot reach the instance.
        assert fails_on == "admin_token" and "admin_token" in str(err)
    assert pub._state() == recorded(manifest)
    secrets = recorded(manifest)
    if secrets.get("token"):
        assert admin.tokens[secrets["token"]] == "id-km"


def test_concurrent_ensure_of_one_instance_creates_and_records_everything_once(
    tmp_path: Path,
) -> None:
    """Two runs ensure one empty instance at once, each with its own
    loader as two km processes have: one bootstraps and creates; the other
    waits for the lock, finds it all recorded and uses the same
    credentials."""
    import contextlib
    import threading

    both_checked = threading.Barrier(2)

    class _Admin(FakeAdmin):
        def is_initialized(self) -> bool:
            with contextlib.suppress(threading.BrokenBarrierError):
                both_checked.wait(timeout=0.5)
            return super().is_initialized()

    manifest = credentials_manifest(tmp_path)
    admin = _Admin()
    pubs = [_ensure_pub(tmp_path, admin) for _ in range(2)]
    for pub in pubs:
        pub._state()  # each run read the empty node before the ensure
    errors: list[BaseException] = []

    def run(pub: InfisicalPublisher) -> None:
        try:
            pub.ensure(env="dev", manifests=_REFS, dry_run=False)
        except BaseException as err:  # noqa: BLE001
            errors.append(err)

    threads = [threading.Thread(target=run, args=(p,)) for p in pubs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert [c for c in admin.calls if c.startswith(("bootstrap", "project", "identity"))] == [
        "bootstrap admin@example.com Roost",
        "project roost",
        "identity km",
        "identity services",
    ]
    assert len(admin.tokens) == 3  # admin, km, services
    for pub in pubs:
        assert pub._state() == recorded(manifest)


def test_a_second_ensure_creates_nothing_and_leaves_the_file_byte_identical(
    tmp_path: Path,
) -> None:
    manifest = credentials_manifest(tmp_path)
    admin = FakeAdmin()
    folders: dict[str, _FolderAdapter] = {}
    first = _ensure_pub(tmp_path, admin, folders)
    for env in ("dev", "test"):
        first.ensure(env=env, manifests=_REFS, dry_run=False)
    before = manifest.read_bytes()
    calls = list(admin.calls)

    again = _ensure_pub(tmp_path, admin, folders)
    results = [again.ensure(env=env, manifests=_REFS, dry_run=False) for env in ("dev", "test")]

    assert [r.created for r in results] == [(), ()]
    assert admin.calls == calls
    assert manifest.read_bytes() == before


def test_ensure_half_done_creates_only_the_missing_identity(tmp_path: Path) -> None:
    """Project and km's identity exist; the services identity was never made."""
    manifest = credentials_manifest(
        tmp_path,
        {"project_id": "proj-1", "token": "km-tok", "admin_token": "admin-tok", "org_id": "org-1"},
    )
    admin = FakeAdmin(initialized=True)
    admin.projects["proj-1"] = {"dev", "test"}
    admin.identities["id-km"] = Identity(id="id-km", name="km", auth_methods=["token-auth"])
    admin.roles[("proj-1", "id-km")] = ["admin"]
    folders = {"dev": _FolderAdapter("dev", {"/jwt", "/jwt/account"})}
    pub = _ensure_pub(tmp_path, admin, folders)
    pub.ensure(env="dev", manifests=_REFS, dry_run=False)

    assert admin.calls == [
        "identity services",
        "token-auth id-services",
        "member id-services viewer",
        "token id-services",
    ]
    secrets = recorded(manifest)
    assert secrets["token"] == "km-tok" and secrets["project_id"] == "proj-1"
    assert secrets["services_token"] == "tok-id-services-0"


def test_ensure_reuses_an_identity_whose_token_was_lost(tmp_path: Path) -> None:
    manifest = credentials_manifest(
        tmp_path, {"project_id": "proj-1", "token": "km-tok", "admin_token": "a", "org_id": "o"}
    )
    admin = FakeAdmin(initialized=True)
    admin.projects["proj-1"] = {"dev"}
    for name, role in (("km", "admin"), ("services", "viewer")):
        admin.identities[f"id-{name}"] = Identity(
            id=f"id-{name}", name=name, auth_methods=["token-auth"]
        )
        admin.roles[("proj-1", f"id-{name}")] = [role]
    pub = _ensure_pub(tmp_path, admin, config=_HOST_ONLY)
    pub.ensure(env="dev", manifests=[], dry_run=False)
    assert admin.calls == ["token id-services"]
    assert recorded(manifest)["services_token"] == "tok-id-services-0"


def test_ensure_on_a_bootstrapped_instance_without_recorded_credentials_fails(
    tmp_path: Path,
) -> None:
    manifest = credentials_manifest(tmp_path)
    before = manifest.read_bytes()
    admin = FakeAdmin(initialized=True)
    pub = _ensure_pub(tmp_path, admin)
    with pytest.raises(RuntimeError) as err:
        pub.ensure(env="dev", manifests=_REFS, dry_run=False)
    assert "'t'" in str(err.value) and "`manifests/infisical/t.yaml#/secrets`" in str(err.value)
    assert "already has an admin" in str(err.value) and "admin_token" in str(err.value)
    assert admin.calls == []
    assert manifest.read_bytes() == before


def test_ensure_on_an_empty_instance_with_old_credentials_fails(tmp_path: Path) -> None:
    """The instance was rebuilt: the recorded tokens belong to the old one."""
    manifest = credentials_manifest(
        tmp_path, {"project_id": "proj-1", "token": "km-tok", "services_token": "s"}
    )
    before = manifest.read_bytes()
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin, config=_HOST_ONLY)
    with pytest.raises(RuntimeError, match="belong to an earlier instance") as err:
        pub.ensure(env="dev", manifests=_REFS, dry_run=False)
    assert "remove project_id, token, services_token" in str(err.value)
    assert admin.calls == [] and manifest.read_bytes() == before


def test_ensure_without_bootstrap_config_names_the_missing_keys(tmp_path: Path) -> None:
    credentials_manifest(tmp_path)
    pub = _ensure_pub(tmp_path, FakeAdmin(), config=_HOST_ONLY)
    with pytest.raises(RuntimeError, match="config.admin_email and config.org_name"):
        pub.ensure(env="dev", manifests=_REFS, dry_run=False)


def test_ensure_dry_run_on_an_empty_instance_creates_and_writes_nothing(tmp_path: Path) -> None:
    manifest = credentials_manifest(tmp_path)
    before = manifest.read_bytes()
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin)
    dev = pub.ensure(env="dev", manifests=_REFS, dry_run=True)
    test = pub.ensure(env="test", manifests=_REFS, dry_run=True)
    assert admin.calls == [] and not admin.initialized
    assert manifest.read_bytes() == before
    assert dev.created[0].startswith("bootstrap instance admin admin@example.com")
    assert "project roost" in dev.created
    assert "env=dev folder /jwt/account" in dev.created
    assert "environment test" in test.created


_COMPLETE = {"project_id": "proj-1", "token": "km-tok", "services_token": "s"}


def test_ensure_creates_missing_environments_and_folders_top_down(tmp_path: Path) -> None:
    """A complete credentials node: no instance-level calls, only env and folders."""
    credentials_manifest(tmp_path, _COMPLETE)
    admin = FakeAdmin(initialized=True)
    admin.projects["proj-1"] = {"dev"}
    adapter = _FolderAdapter("dev", {"/jwt"})
    pub = _ensure_pub(tmp_path, admin, {"dev": adapter, "test": adapter}, _HOST_ONLY)
    refs_ = [
        ManifestRef(
            slug="m",
            secrets={"k": "v", "pub_a": "x"},
            section={
                "dev": {"k": "/jwt/account/private_key", "pub_*": "/oauth/google/"},
                "test": {"k": "/only/test/k"},
            },
        )
    ]
    result = pub.ensure(env="dev", manifests=refs_, dry_run=False)
    assert adapter.created == ["/oauth", "/jwt/account", "/oauth/google"]
    assert result.failed == 0 and len(result.created) == 3
    assert admin.calls == []
    again = pub.ensure(env="dev", manifests=refs_, dry_run=False)
    assert again.created == () and adapter.created == ["/oauth", "/jwt/account", "/oauth/google"]

    dry = pub.ensure(env="test", manifests=refs_, dry_run=True)
    assert dry.created == (
        "environment test",
        "env=test folder /only",
        "env=test folder /only/test",
    )
    assert admin.calls == []
    pub.ensure(env="test", manifests=refs_, dry_run=False)
    assert admin.calls == ["env test"]


def test_ensure_dry_run_of_a_new_environment_does_not_read_its_folders(tmp_path: Path) -> None:
    """Infisical answers 404 for folders of an env the project lacks: a dry
    run that would create the env plans every folder instead of listing."""
    credentials_manifest(tmp_path, _COMPLETE)
    admin = FakeAdmin(initialized=True)
    admin.projects["proj-1"] = {"dev"}

    class _NoEnv(_FolderAdapter):
        def list_folders(self, path: str) -> list[dict[str, str]]:
            raise RuntimeError("Failed to list folders: 404 environment not found")

    pub = _ensure_pub(tmp_path, admin, {"test": _NoEnv("test", set())}, _HOST_ONLY)
    dry = pub.ensure(env="test", manifests=_REFS, dry_run=True)
    assert dry.failed == 0
    assert dry.created == (
        "environment test",
        "env=test folder /jwt",
        "env=test folder /jwt/account",
    )
    assert admin.calls == []


def test_ensure_with_root_paths_only_creates_no_folders(tmp_path: Path) -> None:
    credentials_manifest(tmp_path, _COMPLETE)
    admin = FakeAdmin(initialized=True)
    admin.projects["proj-1"] = {"dev"}
    pub = _ensure_pub(tmp_path, admin, config=_HOST_ONLY)
    refs_ = [ManifestRef(slug="m", secrets={"k": "v"}, section={"dev": {"k": "/k"}})]
    assert pub.ensure(env="dev", manifests=refs_, dry_run=False).created == ()


def test_provides_names_what_ensure_records_and_leaves_out_the_master_keys(
    tmp_path: Path,
) -> None:
    """Only ensure's values may be empty before a publish: an empty master
    key still fails `km publish`."""
    manifest = credentials_manifest(tmp_path).resolve()
    pub = InfisicalPublisher(_ENSURE_CONFIG)
    bind(pub, tmp_path)
    assert pub.provides() == {
        (manifest, f"/secrets/{k}")
        for k in ("admin_password", "admin_token", "org_id", "project_id", "token")
    } | {(manifest, "/secrets/services_token")}


@pytest.mark.parametrize("dry_run", [True, False])
def test_ensure_refuses_a_ref_under_credentials_before_the_instance_changes(
    tmp_path: Path, dry_run: bool
) -> None:
    # Bootstrap would succeed and the write of admin_token be refused:
    # the instance would then hold a credential km never recorded.
    manifest = tmp_path / "manifests" / "infisical" / "t.yaml"
    manifest.parent.mkdir(parents=True)
    text = "secrets:\n  admin_token: {$ref: 'other.yaml#/token'}\n"
    manifest.write_text(text)
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin)
    with pytest.raises(RuntimeError) as err:
        pub.ensure(env="dev", manifests=_REFS, dry_run=dry_run)
    assert "`manifests/infisical/t.yaml#/secrets/admin_token` is a reference" in str(err.value)
    assert admin.calls == []
    assert manifest.read_text() == text


@pytest.mark.parametrize(
    ("written", "problems"),
    [
        ({"secrets": {"token": "t"}}, []),
        ({"secrets": None}, []),
        (
            {"secrets": {"token": {"$ref": "other.yaml#/token"}}},
            [
                "`manifests/infisical/t.yaml#/secrets/token` is a reference ($ref: other.yaml#/token)"
            ],
        ),
        (
            {"secrets": {"$ref": "other.yaml#/secrets"}},
            ["`manifests/infisical/t.yaml#/secrets` is a reference ($ref: other.yaml#/secrets)"]
            * 10,
        ),
    ],
)
def test_destination_problems_name_a_ref_at_or_above_a_key_under_credentials(
    tmp_path: Path, written, problems
) -> None:
    """F-177 D3: km writes each key under the node, and a write never
    follows a `$ref`."""
    manifest = tmp_path / "manifests" / "infisical" / "t.yaml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(yaml.safe_dump(written))
    pub = InfisicalPublisher(_ENSURE_CONFIG)
    bind(pub, tmp_path)
    found = pub.destination_problems()
    assert len(found) == len(problems)
    for message, problem in zip(found, problems, strict=True):
        assert problem in message


@pytest.mark.parametrize(
    "text",
    [
        "secrets: {a: b}\nnotes: {}\nnotes: {}\n",
        "secrets:\n  token: a\n  token: b\n",
        "x: &x {a: 1}\ny: &y {b: 1}\nnotes:\n  <<: *x\n  <<: *y\n",
    ],
    ids=["duplicate-key", "duplicate-secret", "duplicate-merge"],
)
def test_destination_problems_name_a_manifest_the_write_cannot_load(
    tmp_path: Path, text: str
) -> None:
    """F-178: PyYAML loads a duplicate key and the write's ruamel load
    refuses it, so the check loads the file as the write does."""
    manifest = tmp_path / "manifests" / "infisical" / "t.yaml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(text)
    pub = InfisicalPublisher(_ENSURE_CONFIG)
    bind(pub, tmp_path)
    [problem] = pub.destination_problems()
    assert problem.startswith("cannot load `manifests/infisical/t.yaml`: DuplicateKeyError: line ")
    with pytest.raises(RuntimeError, match="DuplicateKeyError"):
        pub.check_writable()


_OPERATIONS = {"ensure": infisical._ENSURED, "rotate": infisical._ROTATED}


@pytest.mark.parametrize(
    ("operation", "key"),
    [(op, key) for op in sorted(_OPERATIONS) for key in (*infisical._RECORDED, "new_key")],
)
def test_a_write_under_credentials_records_only_its_operations_keys(
    tmp_path: Path, operation: str, key: str
) -> None:
    """Each key an operation records is one that `provides` (ensure's keys)
    or `destination_problems` (every key) covers; any other key is refused
    and nothing is written."""
    manifest = credentials_manifest(tmp_path)
    before = manifest.read_text()
    pub = InfisicalPublisher(_ENSURE_CONFIG)
    bind(pub, tmp_path)
    owned = _OPERATIONS[operation]
    covered = {p for _f, p in pub.provides()} if operation == "ensure" else set()
    if key not in owned:
        with pytest.raises(RuntimeError, match=f"{key} is not a key that this operation"):
            pub._set(owned, {key: "v"})
        assert manifest.read_text() == before
        return
    pub._set(owned, {key: "v"})
    assert recorded(manifest)[key] == "v"
    assert operation == "rotate" or f"/secrets/{key}" in covered
    manifest.write_text(f"secrets:\n  {key}: {{$ref: 'other.yaml#/x'}}\n")
    assert len(pub.destination_problems()) == 1


@pytest.mark.parametrize(
    ("config", "state", "missing"),
    [
        (_HOST_ONLY, {"admin_password": "pw", "org_id": "org-1"}, ["config.admin_email"]),
        (
            _ENSURE_CONFIG,
            {"org_id": "org-1"},
            ["`manifests/infisical/t.yaml#/secrets/admin_password`"],
        ),
        (
            _ENSURE_CONFIG,
            {"admin_password": "pw"},
            ["`manifests/infisical/t.yaml#/secrets/org_id`"],
        ),
        (
            _HOST_ONLY,
            {},
            [
                "config.admin_email",
                "`manifests/infisical/t.yaml#/secrets/admin_password`",
                "`manifests/infisical/t.yaml#/secrets/org_id`",
            ],
        ),
    ],
)
def test_admin_login_names_each_missing_piece(tmp_path: Path, config, state, missing) -> None:
    credentials_manifest(tmp_path, state)
    admin = FakeAdmin(initialized=True)
    pub = _ensure_pub(tmp_path, admin, config=config)
    with pytest.raises(RuntimeError) as err:
        pub.admin_login()
    for piece in missing:
        assert piece in str(err.value)
    assert admin.user_tokens == set()


def test_reissue_tokens_records_each_token_right_after_it_is_minted(
    tmp_path: Path, monkeypatch
) -> None:
    manifest = credentials_manifest(tmp_path)
    admin = FakeAdmin()
    pub = _ensure_pub(tmp_path, admin)
    pub.ensure(env="dev", manifests=_REFS, dry_run=False)
    events: list[str] = []
    real_write, real_create = refs.File.write, admin.create_token

    def write(self, changes, **kw):
        keys = sorted(pointer.rsplit("/", 1)[1] for pointer in changes)
        events.append(f"record {','.join(keys)}")
        return real_write(self, changes, **kw)

    def create_token(identity_id, name):
        events.append(f"mint {identity_id}")
        return real_create(identity_id, name)

    monkeypatch.setattr(refs.File, "write", write)
    monkeypatch.setattr(admin, "create_token", create_token)
    pub.reissue_tokens(admin, pub.token_plan(admin))

    assert events == [
        "mint admin-id",
        "record admin_token",
        "mint id-km",
        "record token",
        "mint id-services",
        "record services_token",
    ]
    secrets = recorded(manifest)
    assert {admin.tokens[secrets[k]] for k in ("admin_token", "token")} == {"admin-id", "id-km"}
    assert admin.tokens[secrets["services_token"]] == "id-services"
