"""Protocol-level tests for the publisher seam.

A trivial in-memory FakePublisher exercises every km command path
(`_publish.run`, `_validate.run`) via monkeypatched destinations —
proving the commands are publisher-agnostic and a second backing store
can be plugged in without touching command code.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml
from _codec_errors import encode_error
from _malformed_yaml import (
    PYYAML_FAILURES,
    SECRET,
    break_yaml_file,
    text_and_ending,
)
from _mappings import write_mapping

from km import fileio, refs
from km.commands import _publish, _validate
from km.publishers import (
    CollectedEntry,
    CollectResult,
    EnsureResult,
    ManifestRef,
    Publisher,
    PublishResult,
)
from km.publishers._discovery import LoadedDestination


class _FakePublisher(Publisher):
    """Minimal Publisher implementation backed by an in-memory dict."""

    name = "fake"

    def __init__(self) -> None:
        # Skip Publisher.__init__'s config arg — instances are
        # constructed by the test, not by km.loader.
        # store[(env, address)] = value
        self.store: dict[tuple[str, str], str] = {}
        self.publish_calls: list[tuple[str, str, dict]] = []
        # Every ensure/publish/apply call, in order: (label:step, env, dry_run).
        self.calls: list[tuple[str, ...]] = []
        self.label = "fake"

    def validate(
        self,
        *,
        slug: str,
        section: Mapping[str, Any],
        secrets: Mapping[str, Any] | None = None,
    ) -> list[str]:
        if not isinstance(section, Mapping):
            return ["section must be a mapping"]
        return []

    def publish(
        self,
        *,
        slug: str,
        env: str,
        secrets: Mapping[str, str],
        section: Mapping[str, Any],
        dry_run: bool,
        names: Collection[str] | None = None,
    ) -> PublishResult:
        self.calls.append((f"{self.label}:publish", env, dry_run))
        env_map = section.get(env)
        if not isinstance(env_map, Mapping):
            return PublishResult(written=0, skipped=0, failed=0)
        ok = 0
        for local_name, address in env_map.items():
            if local_name not in secrets:
                continue
            if names is not None and local_name not in names:
                continue
            self.publish_calls.append((env, address, {"value": secrets[local_name], "dry_run": dry_run}))
            if not dry_run:
                self.store[(env, address)] = str(secrets[local_name])
            ok += 1
        return PublishResult(written=ok, skipped=0, failed=0)

    def collect(
        self,
        *,
        env: str,
        manifests: list[ManifestRef],
    ) -> CollectResult:
        entries: list[CollectedEntry] = []
        claimed_addresses: set[str] = set()
        for ref in manifests:
            env_map = ref.section.get(env)
            if not isinstance(env_map, Mapping):
                continue
            for local_name, address in env_map.items():
                claimed_addresses.add(address)
                key = (env, address)
                manifest_value = ref.secrets.get(local_name)
                manifest_str = None if manifest_value is None else str(manifest_value)
                if key in self.store:
                    runtime = self.store[key]
                    if manifest_str is None or manifest_str == runtime:
                        entries.append(
                            CollectedEntry(
                                state="same",
                                slug=ref.slug,
                                local_name=local_name,
                                store_address=address,
                                value=runtime,
                            )
                        )
                    else:
                        entries.append(
                            CollectedEntry(
                                state="differs",
                                slug=ref.slug,
                                local_name=local_name,
                                store_address=address,
                                value=runtime,
                                manifest_value=manifest_str,
                            )
                        )
                else:
                    entries.append(
                        CollectedEntry(
                            state="manifest_only",
                            slug=ref.slug,
                            local_name=local_name,
                            store_address=address,
                            value=manifest_str or "",
                        )
                    )
        for (e, address), value in self.store.items():
            if e != env:
                continue
            if address in claimed_addresses:
                continue
            entries.append(
                CollectedEntry(
                    state="store_only",
                    slug=None,
                    local_name=None,
                    store_address=address,
                    value=value,
                )
            )
        return CollectResult(entries=entries)

    def declared_envs(self, section: Any) -> set[str]:
        if not isinstance(section, Mapping):
            return set()
        return {k for k, v in section.items() if isinstance(k, str) and isinstance(v, Mapping)}

    def ensure(
        self,
        *,
        env: str,
        manifests: list[ManifestRef],
        dry_run: bool,
    ) -> EnsureResult:
        self.calls.append((f"{self.label}:ensure", env, dry_run))
        return EnsureResult()

    def apply(self, *, env: str, dry_run: bool) -> None:
        self.calls.append((f"{self.label}:apply", env, dry_run))


CONFIG = """environments: [dev, test]
targets:
  t:
    manifests: SLUGS
    destinations:
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev, test]
"""


def _make_project(tmp_path: Path, config: str = CONFIG, slugs: tuple[str, ...] = ("g",)) -> Path:
    """Create a project directory with config.yaml (``schema: 2`` and
    ``config``), an empty manifests/ dir and empty mapping files for the
    publishers ``fake`` and ``other``; target ``t`` lists ``slugs``."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "config.yaml").write_text("schema: 2\n" + config.replace("SLUGS", f"[{', '.join(slugs)}]"))
    (proj / refs.MARKER).touch()
    (proj / "manifests").mkdir()
    (proj / "mappings").mkdir()
    for publisher in ("fake", "other"):
        (proj / "mappings" / f"{publisher}.yaml").write_text("{}\n")
    (proj / "runbooks").mkdir()
    (proj / "runbooks" / "r.md").write_text("# stub\n")
    return proj


def _write_manifest(proj: Path, name: str, body: str, sections: Mapping[str, Any] | None = None) -> Path:
    """Write manifest ``name`` and, for each ``publisher → section`` of
    ``sections``, its entry in ``mappings/<publisher>.yaml``."""
    p = proj / "manifests" / name
    p.write_text(body)
    write_mapping(proj, name.removesuffix(".yaml"), sections or {})
    return p


def _patch_destinations(monkeypatch, module, *fakes: _FakePublisher) -> None:
    """Route the target's destinations, in order, to the given fakes."""

    def fake_build(cfg, project, target):
        return [
            LoadedDestination(destination=d, publisher=fakes[i]) for i, d in enumerate(cfg.target(target).destinations)
        ]

    monkeypatch.setattr(module, "build_destinations", fake_build)


def _publish_args(
    proj: Path,
    *envs: str,
    execute: bool = True,
    target: str = "t",
    only: list[str] | None = None,
):
    return argparse.Namespace(
        config=str(proj / "config.yaml"),
        target=target,
        envs=list(envs),
        all=only is None,
        only=only,
        execute=execute,
        yes=False,
    )


def _validate_args(proj: Path, *envs: str, schema_only: bool = False, target: str = "t"):
    return argparse.Namespace(
        config=str(proj / "config.yaml"),
        target=target,
        envs=list(envs),
        json=True,
        schema_only=schema_only,
        verbose=False,
    )


G_MANIFEST = """service: g
secrets:
  client_id: CID
rotation:
  runbook: r.md
  groups:
    g:
      max_age_days: 30
      producer: interactive
      secrets:
        - name: client_id
"""
G_SECTIONS = {
    "fake": {
        "dev": {"client_id": "/oauth/g/client_id"},
        "test": {"client_id": "/oauth/g/client_id"},
    }
}


# --- protocol-level dataclass smoke tests ---


def test_collected_entry_is_frozen() -> None:
    e = CollectedEntry(
        state="same",
        slug="x",
        local_name="k",
        store_address="/a/k",
        value="v",
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        e.state = "differs"  # type: ignore[misc]


def test_publish_result_carries_counts() -> None:
    r = PublishResult(written=1, skipped=2, failed=3)
    assert (r.written, r.skipped, r.failed) == (1, 2, 3)


def test_collect_result_holds_entries_only() -> None:
    """`CollectResult` is a single-field carrier — it has no `suppressed`."""
    r = CollectResult(entries=[])
    assert r.entries == []
    assert not hasattr(r, "suppressed")


def test_base_ensure_and_apply_do_nothing() -> None:
    class _Bare(Publisher):
        name = "bare"

        def validate(self, **_kw):
            return []

        def publish(self, **_kw):
            return PublishResult(0, 0, 0)

        def collect(self, **_kw):
            return CollectResult(entries=[])

    bare = _Bare({})
    assert bare.ensure(env="dev", manifests=[], dry_run=False) == EnsureResult()
    assert bare.apply(env="dev", dry_run=False) is None


# --- _publish.run with a fake publisher ---


def test_publish_drives_fake_publisher_end_to_end(tmp_path, monkeypatch):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)

    rc = _publish.run(_publish_args(proj, "dev"))
    assert rc == 0
    assert fake.publish_calls == [("dev", "/oauth/g/client_id", {"value": "CID", "dry_run": False})]
    assert fake.store == {("dev", "/oauth/g/client_id"): "CID"}


def test_publish_runs_with_a_producer_entry_it_cannot_read(tmp_path, monkeypatch):
    """km reads a producer entry when its producer loads, so a
    `$ref` into a project km cannot read, or an unset variable, in one
    does not stop `km publish` of its target."""
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(
        tmp_path,
        "projects:\n  'https://example.test/other/': ./absent\n" + CONFIG + "      - producer: cloudflare\n"
        "        account_id: $KM_TEST_UNSET\n"
        "        api_token: {$ref: 'https://example.test/other/admin.yaml#/secrets/api_token'}\n",
    )
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)

    assert _publish.run(_publish_args(proj, "dev")) == 0
    assert fake.store == {("dev", "/oauth/g/client_id"): "CID"}


def test_publish_runs_ensure_publish_apply_per_destination_in_order(tmp_path, monkeypatch):
    first, second = _FakePublisher(), _FakePublisher()
    _patch_destinations(monkeypatch, _publish, first, second)
    proj = _make_project(
        tmp_path,
        """environments: [dev, test]
targets:
  t:
    manifests: SLUGS
    destinations:
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev, test]
""",
    )
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    log: list[tuple[str, ...]] = []
    first.calls = log
    second.calls = log
    first.label, second.label = "first", "second"

    rc = _publish.run(_publish_args(proj))  # no envs: every env the target accepts
    assert rc == 0
    assert log == [
        ("first:ensure", "dev", False),
        ("first:publish", "dev", False),
        ("first:apply", "dev", False),
        ("second:ensure", "dev", False),
        ("second:publish", "dev", False),
        ("second:apply", "dev", False),
        ("second:ensure", "test", False),
        ("second:publish", "test", False),
        ("second:apply", "test", False),
    ]


def test_a_publish_that_raises_fails_its_destination_and_the_rest_still_run(tmp_path, monkeypatch, capsys):
    class _Raising(_FakePublisher):
        def publish(self, **kw):
            self.calls.append((f"{self.label}:publish", kw["env"], kw["dry_run"]))
            raise KeyError("envv")

    first, second = _Raising(), _FakePublisher()
    _patch_destinations(monkeypatch, _publish, first, second)
    proj = _make_project(
        tmp_path,
        """environments: [dev, test]
targets:
  t:
    manifests: SLUGS
    destinations:
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
""",
    )
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    log: list[tuple[str, ...]] = []
    first.calls = log
    second.calls = log
    first.label, second.label = "first", "second"

    assert _publish.run(_publish_args(proj, "dev")) == 1
    assert log == [
        ("first:ensure", "dev", False),
        ("first:publish", "dev", False),
        ("second:ensure", "dev", False),
        ("second:publish", "dev", False),
        ("second:apply", "dev", False),
    ]
    assert "ERROR publish failed" in capsys.readouterr().err


@pytest.mark.parametrize(
    "outcomes, applied",
    [
        # manifest slug → what its publish does
        ({"g": PublishResult(1, 0, 1)}, False),  # mixed success and failure
        ({"g": PublishResult(1, 0, 0), "h": KeyError("x")}, False),  # later raises
        ({"g": PublishResult(1, 0, 0), "h": PublishResult(0, 0, 1)}, False),
        ({"g": PublishResult(0, 0, 1), "h": PublishResult(1, 0, 0)}, False),
        ({"g": PublishResult(1, 0, 0), "h": PublishResult(1, 0, 0)}, True),
    ],
)
def test_apply_is_skipped_when_any_publish_for_the_destination_env_fails(
    tmp_path, monkeypatch, capsys, outcomes, applied
):
    class _Scripted(_FakePublisher):
        def publish(self, **kw):
            outcome = outcomes[kw["slug"]]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

    fake = _Scripted()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path, slugs=tuple(outcomes))
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    if "h" in outcomes:
        _write_manifest(proj, "h.yaml", G_MANIFEST.replace("service: g", "service: h"), G_SECTIONS)

    assert _publish.run(_publish_args(proj, "dev")) == (0 if applied else 1)
    assert (("fake:apply", "dev", False) in fake.calls) is applied
    if not applied:
        assert "apply skipped" in capsys.readouterr().err


class _ValueMintingFake(_FakePublisher):
    """Stands in for Infisical: its ensure records a value in manifest
    `c` (as a fresh project's services token) the first time it runs,
    through the project's loader, as the infisical publisher does."""

    cfg: Any = None

    def _file(self) -> refs.File:
        return self.cfg.loader.file("manifests/c.yaml")

    def provides(self) -> set[tuple[Path, str]]:
        return {(self._file().path, "/secrets/tok")}

    def ensure(self, *, env, manifests, dry_run):
        super().ensure(env=env, manifests=manifests, dry_run=dry_run)
        if dry_run or self._file().read("/secrets/tok"):
            return EnsureResult()
        self._file().write({"/secrets/tok": "minted-by-ensure"})
        return EnsureResult(created=("identity",))


C_MANIFEST = """service: c
secrets:
  other: O
  tok: ''
rotation:
  runbook: r.md
  groups:
    clients:
      max_age_days: 0
      producer: static
      secrets:
        - name: tok
"""
C_SECTIONS = {"fake": {"dev": {"tok": "/c/tok", "other": "/c/other"}}}


def test_publish_republishes_earlier_destinations_with_values_ensure_recorded(tmp_path, monkeypatch):
    renderer, store = _FakePublisher(), _ValueMintingFake()
    log: list[tuple[str, ...]] = []
    renderer.calls = store.calls = log
    renderer.label, store.label = "files", "store"

    def fake_build(cfg, project, target):
        store.cfg = cfg
        return [
            LoadedDestination(destination=d, publisher=p)
            for d, p in zip(cfg.target(target).destinations, (renderer, store), strict=True)
        ]

    monkeypatch.setattr(_publish, "build_destinations", fake_build)
    proj = _make_project(
        tmp_path,
        """environments: [dev]
targets:
  t:
    manifests: SLUGS
    destinations:
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
""",
        slugs=("c",),
    )
    manifest = _write_manifest(proj, "c.yaml", C_MANIFEST, C_SECTIONS)

    # The empty static `tok` is not a mint error: the store's ensure provides it.
    assert _publish.run(_publish_args(proj)) == 0
    assert log == [
        ("files:ensure", "dev", False),
        ("files:publish", "dev", False),
        ("files:apply", "dev", False),
        ("store:ensure", "dev", False),
        ("store:publish", "dev", False),
        ("store:apply", "dev", False),
        # Only the destination before the store, only the new name.
        ("files:publish", "dev", False),
        ("files:apply", "dev", False),
    ]
    assert renderer.publish_calls[-1] == (
        "dev",
        "/c/tok",
        {"value": "minted-by-ensure", "dry_run": False},
    )
    assert store.store[("dev", "/c/tok")] == "minted-by-ensure"
    assert yaml.safe_load(manifest.read_text())["secrets"]["tok"] == "minted-by-ensure"

    # Second run: the value comes from the manifest, nothing is re-published.
    log.clear()
    assert _publish.run(_publish_args(proj)) == 0
    assert [c[0] for c in log].count("files:publish") == 1


def test_concurrent_ensure_creates_and_records_each_external_resource_once(tmp_path, monkeypatch):
    """Two `km publish` runs on one target, each with its own loader and a
    stale view of the manifest: their ensures take turns on the manifest's
    lock, so the second finds what the first created and recorded instead
    of creating another, and publishes it after reading the manifest again."""
    import contextlib
    import threading

    instance: list[str] = []  # what the external store holds
    both_checked = threading.Barrier(2)

    class _CheckThenCreate(_ValueMintingFake):
        def ensure(self, *, env, manifests, dry_run):
            with self._file().locked():
                if self._file().read("/secrets/tok"):
                    return EnsureResult()
                # Without the lock the other run reaches this point too: wait for it.
                with contextlib.suppress(threading.BrokenBarrierError):
                    both_checked.wait(timeout=0.5)
                tok = f"created-{len(instance) + 1}"
                instance.append(tok)
                self._file().write({"/secrets/tok": tok})
                return EnsureResult(created=("resource",))

    stores: list[_FakePublisher] = []

    def fake_build(cfg, project, target):
        store = _CheckThenCreate()
        store.cfg = cfg
        stores.append(store)
        return [LoadedDestination(destination=cfg.target(target).destinations[0], publisher=store)]

    monkeypatch.setattr(_publish, "build_destinations", fake_build)
    proj = _make_project(tmp_path, slugs=("c",))
    manifest = _write_manifest(proj, "c.yaml", C_MANIFEST, C_SECTIONS)
    codes: list[int] = []
    runs = [threading.Thread(target=lambda: codes.append(_publish.run(_publish_args(proj, "dev")))) for _ in range(2)]
    for t in runs:
        t.start()
    for t in runs:
        t.join()

    assert codes == [0, 0]
    assert instance == ["created-1"]
    assert yaml.safe_load(manifest.read_text())["secrets"]["tok"] == "created-1"
    # Each run published the one recorded value, the waiting one included.
    assert [s.store[("dev", "/c/tok")] for s in stores] == ["created-1", "created-1"]


def test_publish_reloads_a_reference_after_another_loader_writes_its_file(tmp_path, monkeypatch):
    """An ensure that records a value through another loader, in a file the
    run's manifest reads through a `$ref`: the reload after ensure sees the
    new value, and publish sends it."""
    proj = _make_project(tmp_path, config=CONFIG.replace("dev, test", "dev"), slugs=("c",))
    source = _write_manifest(proj, "source.yaml", "secrets:\n  token: old\n")
    _write_manifest(
        proj,
        "c.yaml",
        "secrets:\n  tok: {$ref: 'source.yaml#/secrets/token'}\n",
        {"fake": {"dev": {"tok": "/c/tok"}}},
    )
    fake = _FakePublisher()

    def ensure(*, env, manifests, dry_run):
        refs.Loader(proj).file(source).write({"/secrets/token": "new"})
        return EnsureResult()

    fake.ensure = ensure
    _patch_destinations(monkeypatch, _publish, fake)
    assert _publish.run(_publish_args(proj, "dev")) == 0
    assert fake.store[("dev", "/c/tok")] == "new"


@pytest.mark.parametrize("failure", [*PYYAML_FAILURES, "unreadable"])
def test_publish_reports_a_failed_ensure_when_the_manifest_stops_loading(tmp_path, monkeypatch, capsys, failure):
    """An ensure reads the manifest it records in again, under its lock;
    when that read fails, the run reports a failed ensure and its counts,
    and quotes no value of the file."""

    class _Rereads(_ValueMintingFake):
        def ensure(self, *, env, manifests, dry_run):
            break_yaml_file(self._file().path, failure)
            with self._file().locked():
                self._file().read("/secrets/tok")
            return EnsureResult()

    fake = _Rereads()

    def fake_build(cfg, project, target):
        fake.cfg = cfg
        return [LoadedDestination(destination=cfg.target(target).destinations[0], publisher=fake)]

    monkeypatch.setattr(_publish, "build_destinations", fake_build)
    proj = _make_project(tmp_path, slugs=("c",))
    _write_manifest(proj, "c.yaml", C_MANIFEST.replace("  tok: ''\n", "  tok: T\n"), C_SECTIONS)

    assert _publish.run(_publish_args(proj, "dev")) == 1
    err = capsys.readouterr().err
    assert "  ERROR ensure failed: RefError: cannot read `manifests/c.yaml#/secrets/tok`" in err
    assert "failed: 1" in err
    assert SECRET not in err
    assert fake.calls == []


def test_publish_dry_run_writes_nothing(tmp_path, monkeypatch):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)

    rc = _publish.run(_publish_args(proj, execute=False))
    assert rc == 0
    assert fake.store == {}
    assert {c[2]["dry_run"] for c in fake.publish_calls} == {True}


def test_publish_and_validate_read_no_targets_file(tmp_path, monkeypatch, capsys):
    """km keeps no target values file: a leftover
    `targets/<target>.yaml` is neither read nor laid over a manifest, and
    validate reports the directory as retired, before the manifests."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    _patch_destinations(monkeypatch, _validate, fake)
    proj = _make_project(tmp_path)
    _write_manifest(
        proj,
        "g.yaml",
        G_MANIFEST.replace(
            "      producer: interactive\n",
            "      producer: interactive\n      last_rotated: 2099-01-01\n",
        ),
        G_SECTIONS,
    )
    (proj / "targets").mkdir()
    (proj / "targets" / "t.yaml").write_text("g:\n  client_id: PER-TARGET\n  [broken\n")

    assert _publish.run(_publish_args(proj, "dev")) == 0
    assert fake.store == {("dev", "/oauth/g/client_id"): "CID"}
    capsys.readouterr()
    assert _validate.run(_validate_args(proj, "dev")) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["publication"]["missing"] == [] and out["publication"]["differs"] == []
    [error] = out["schema"]["errors"]
    assert error["manifest"] == "targets/"
    [message] = error["errors"]
    assert message == (
        "targets/: the targets directory is retired (km keeps no target values file and lays "
        "nothing over a manifest; what km creates on a system is a credential in that instance's "
        "manifest, and the infisical destination names it with `credentials:`); move each value "
        "under its infisical destination's `credentials:` node in a manifest under manifests/ "
        "and delete targets/"
    )
    assert "PER-TARGET" not in message
    assert (proj / "targets" / "t.yaml").read_text().startswith("g:\n  client_id: PER-TARGET")


MINT_MANIFEST = """service: m
secrets:
  token: ''
  key: ''
rotation:
  runbook: r.md
  groups:
    tokens:
      max_age_days: 30
      last_rotated: null
      producer: passphrase
      secrets:
        - name: token
    keys:
      max_age_days: 30
      last_rotated: null
      producer: ed25519
      secrets:
        - name: key
"""
MINT_SECTION = {"dev": {"token": "/m/token", "key": "/m/key"}}


def test_publish_mints_empty_generated_secrets_into_the_manifest(tmp_path, monkeypatch):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path, slugs=("m",))
    path = _write_manifest(proj, "m.yaml", MINT_MANIFEST, {"fake": MINT_SECTION})

    rc = _publish.run(_publish_args(proj, "dev"))
    assert rc == 0
    data = yaml.safe_load(path.read_text())
    assert len(data["secrets"]["token"]) == 32
    assert data["secrets"]["key"].startswith("-----BEGIN PRIVATE KEY-----")
    assert data["rotation"]["groups"]["tokens"]["last_rotated"] is not None
    assert fake.store[("dev", "/m/token")] == data["secrets"]["token"]
    assert fake.store[("dev", "/m/key")] == data["secrets"]["key"]


def test_publish_dry_run_mints_nothing_into_the_manifest(tmp_path, monkeypatch):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path, slugs=("m",))
    path = _write_manifest(proj, "m.yaml", MINT_MANIFEST, {"fake": MINT_SECTION})

    rc = _publish.run(_publish_args(proj, "dev", execute=False))
    assert rc == 0
    assert path.read_text() == MINT_MANIFEST
    assert len(fake.publish_calls) == 2  # still lists what it would write


@pytest.mark.parametrize("producer", ["static", "interactive", "sendgrid"])
def test_publish_fails_on_empty_third_party_secret_before_any_write(tmp_path, monkeypatch, capsys, producer):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path, slugs=("g", "m", "v"))
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)  # publishable, sorts first
    mint_path = _write_manifest(proj, "m.yaml", MINT_MANIFEST, {"fake": MINT_SECTION})
    _write_manifest(
        proj,
        "v.yaml",
        f"""service: v
secrets:
  api_key: ''
rotation:
  runbook: r.md
  groups:
    v:
      max_age_days: 30
      producer: {producer}
      secrets:
        - name: api_key
""",
        {"fake": {"dev": {"api_key": "/v/api_key"}}},
    )

    rc = _publish.run(_publish_args(proj, "dev"))
    assert rc == 1
    err = capsys.readouterr().err
    assert "manifests/v.yaml: secret 'api_key' is empty" in err
    assert fake.calls == [] and fake.store == {}
    # Not even the generated secrets are minted.
    assert mint_path.read_text() == MINT_MANIFEST


def test_publish_ignores_manifests_the_target_does_not_publish(tmp_path, monkeypatch):
    """An empty secret only matters where the target would write it."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path, slugs=("o",))
    _write_manifest(
        proj,
        "o.yaml",
        MINT_MANIFEST.replace("producer: passphrase", "producer: static"),
        {"other": MINT_SECTION},
    )
    assert _publish.run(_publish_args(proj, "dev")) == 0


# --- km publish --only: selection, minting and apply-only-when-touched ---

TWO_DEST_CONFIG = """environments: [dev, test]
targets:
  t:
    manifests: SLUGS
    destinations:
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
      - publisher: other
        mapping: mappings/other.yaml
        envs: [dev]
"""

# Two groups; `jwt` goes to the first destination only, `db` to both.
S_MANIFEST = """service: s
secrets:
  jwt_key: JWT
  db_password: DB
rotation:
  runbook: r.md
  groups:
    jwt:
      max_age_days: 30
      producer: interactive
      secrets:
        - name: jwt_key
    db:
      max_age_days: 30
      producer: interactive
      secrets:
        - name: db_password
"""
S_SECTIONS = {
    "fake": {"dev": {"jwt_key": "/s/jwt_key", "db_password": "/s/db_password"}},
    "other": {"dev": {"db_password": "/pg/s"}},
}


def _two_destinations(tmp_path, monkeypatch):
    first, second = _FakePublisher(), _FakePublisher()
    first.label, second.label = "fake", "other"
    log: list[tuple[str, ...]] = []
    first.calls = second.calls = log
    _patch_destinations(monkeypatch, _publish, first, second)
    proj = _make_project(tmp_path, TWO_DEST_CONFIG, slugs=("s", "g"))
    _write_manifest(proj, "s.yaml", S_MANIFEST, S_SECTIONS)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    return proj, first, second, log


def test_only_group_writes_its_addresses_and_applies_only_where_it_wrote(tmp_path, monkeypatch):
    proj, first, second, log = _two_destinations(tmp_path, monkeypatch)

    assert _publish.run(_publish_args(proj, "dev", only=["s:jwt"])) == 0
    assert first.store == {("dev", "/s/jwt_key"): "JWT"}
    assert second.store == {}
    # The second destination publishes `s` but none of the selection: no apply.
    assert ("fake:apply", "dev", False) in log
    assert ("other:apply", "dev", False) not in log
    assert log.count(("fake:apply", "dev", False)) == 1


def test_only_secret_name_and_bare_slug(tmp_path, monkeypatch):
    proj, first, second, log = _two_destinations(tmp_path, monkeypatch)

    assert _publish.run(_publish_args(proj, "dev", only=["s:db_password"])) == 0
    assert first.store == {("dev", "/s/db_password"): "DB"}
    assert second.store == {("dev", "/pg/s"): "DB"}
    assert {c[0] for c in log if c[0].endswith(":apply")} == {"fake:apply", "other:apply"}

    first.store.clear()
    second.store.clear()
    assert _publish.run(_publish_args(proj, "dev", only=["s"])) == 0
    assert set(first.store) == {("dev", "/s/jwt_key"), ("dev", "/s/db_password")}
    # `g` was not selected.
    assert ("dev", "/oauth/g/client_id") not in first.store


def test_only_repeats(tmp_path, monkeypatch):
    proj, first, _second, _log = _two_destinations(tmp_path, monkeypatch)

    assert _publish.run(_publish_args(proj, "dev", only=["s:jwt", "g"])) == 0
    assert set(first.store) == {("dev", "/s/jwt_key"), ("dev", "/oauth/g/client_id")}


def test_all_applies_every_destination_with_secrets(tmp_path, monkeypatch):
    proj, _first, _second, log = _two_destinations(tmp_path, monkeypatch)

    assert _publish.run(_publish_args(proj, "dev")) == 0
    assert [c[0] for c in log if c[0].endswith(":apply")] == ["fake:apply", "other:apply"]


def test_no_apply_when_nothing_was_written(tmp_path, monkeypatch):
    """A destination whose secrets are all skipped (empty) is not applied."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    fake.publish = lambda **_kw: PublishResult(written=0, skipped=1, failed=0)  # type: ignore[method-assign]

    assert _publish.run(_publish_args(proj, "dev")) == 0
    assert [c for c in fake.calls if c[0].endswith(":apply")] == []


def test_dry_run_lists_the_applies_that_would_run(tmp_path, monkeypatch, capsys):
    proj, first, second, log = _two_destinations(tmp_path, monkeypatch)

    assert _publish.run(_publish_args(proj, "dev", execute=False, only=["s:jwt"])) == 0
    err = capsys.readouterr().err
    assert "[dry-run] would apply [" in err
    assert err.count("would apply") == 1
    assert first.store == {} and second.store == {}
    assert ("fake:apply", "dev", True) in log


@pytest.mark.parametrize(
    ("selector", "message"),
    [
        ("nope", "no manifest 'nope' (have: g, s)"),
        ("s:nope", "'nope' is neither a rotation group nor a secret of 's'"),
        ("s:", "expected <slug> or <slug>:<group-or-secret>"),
    ],
)
def test_unknown_selection_is_a_usage_error(tmp_path, monkeypatch, capsys, selector, message):
    proj, first, _second, log = _two_destinations(tmp_path, monkeypatch)

    assert _publish.run(_publish_args(proj, "dev", only=[selector])) == 2
    err = capsys.readouterr().err
    assert message in err
    if selector == "s:nope":
        assert "groups: db, jwt; secrets: db_password, jwt_key" in err
    assert log == [] and first.store == {}


def test_minting_considers_only_the_selection(tmp_path, monkeypatch):
    """`--only m:tokens` with an empty `v:api_key` (unmintable) and an empty
    `m:key` (mintable, unselected) neither fails nor mints them."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path, slugs=("m", "v"))
    path = _write_manifest(proj, "m.yaml", MINT_MANIFEST, {"fake": MINT_SECTION})
    _write_manifest(
        proj,
        "v.yaml",
        """service: v
secrets:
  api_key: ''
rotation:
  runbook: r.md
  groups:
    v:
      max_age_days: 30
      producer: static
      secrets:
        - name: api_key
""",
        {"fake": {"dev": {"api_key": "/v/api_key"}}},
    )

    assert _publish.run(_publish_args(proj, "dev", only=["m:tokens"])) == 0
    data = yaml.safe_load(path.read_text())
    assert len(data["secrets"]["token"]) == 32
    assert data["secrets"]["key"] == ""
    assert set(fake.store) == {("dev", "/m/token")}


def test_minting_still_fails_on_a_selected_unmintable_secret(tmp_path, monkeypatch, capsys):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST.replace("client_id: CID", "client_id: ''"), G_SECTIONS)

    assert _publish.run(_publish_args(proj, "dev", only=["g:g"])) == 1
    assert "manifests/g.yaml: secret 'client_id' is empty" in capsys.readouterr().err
    assert fake.calls == []


# --- _validate.run with a fake publisher ---


def test_validate_drives_fake_publisher_end_to_end(tmp_path, monkeypatch, capsys):
    """Plug the inline `_FakePublisher` into ``_validate.run`` and confirm
    publication classification:

    - one manifest declaration matching the in-memory store value → no issue
    - one manifest declaration with no store-side row → ``missing``
    """
    fake = _FakePublisher()
    fake.store[("dev", "/oauth/g/client_id")] = "CID"  # matches manifest → same
    _patch_destinations(monkeypatch, _validate, fake)

    proj = _make_project(tmp_path)
    _write_manifest(
        proj,
        "g.yaml",
        """service: g
secrets:
  client_id: CID
  client_secret: SECRET_NOT_PUSHED_YET
rotation:
  runbook: r.md
  groups:
    g:
      max_age_days: 30
      producer: interactive
      last_rotated: 2099-01-01
      secrets:
        - name: client_id
        - name: client_secret
""",
        {
            "fake": {
                "dev": {
                    "client_id": "/oauth/g/client_id",
                    "client_secret": "/oauth/g/client_secret",
                }
            }
        },
    )

    rc = _validate.run(_validate_args(proj, "dev"))
    # `missing` invalidates the system → rc 1.
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is False
    assert (payload["target"], payload["envs"]) == ("t", ["dev"])
    pub = payload["publication"]
    assert pub["ok"] is False
    assert len(pub["missing"]) == 1
    assert pub["missing"][0]["store_address"] == "/oauth/g/client_secret"
    assert pub["missing"][0]["publisher"] == "fake"
    assert pub["differs"] == []
    assert pub["store_only"] == []
    assert pub["reach_errors"] == []


def test_validate_store_only_is_red(tmp_path, monkeypatch, capsys):
    """A secret added to the store by hand fails validate as `store_only`."""
    fake = _FakePublisher()
    fake.store[("dev", "/oauth/g/client_id")] = "CID"
    fake.store[("test", "/oauth/g/client_id")] = "CID"
    _patch_destinations(monkeypatch, _validate, fake)
    proj = _make_project(tmp_path)
    _write_manifest(
        proj,
        "g.yaml",
        G_MANIFEST.replace(
            "      producer: interactive\n",
            "      producer: interactive\n      last_rotated: 2099-01-01\n",
        ),
        G_SECTIONS,
    )

    assert _validate.run(_validate_args(proj)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True

    fake.store[("test", "/by/hand")] = "stray"
    assert _validate.run(_validate_args(proj)) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["publication"]["store_only"] == [{"env": "test", "publisher": "fake", "store_address": "/by/hand"}]
    assert payload["valid"] is False


def test_publish_and_validate_name_each_manifest_by_its_slug(tmp_path, monkeypatch, capsys):
    """A publisher gets the manifest's slug, so `a/local` and
    `b/local`, two manifests with one file name, are told apart in what
    the publisher prints and returns. km puts the location in front of
    each `validate` message."""

    class _Naming(_FakePublisher):
        def __init__(self) -> None:
            super().__init__()
            self.slugs: list[str] = []

        def publish(self, *, slug: str, **kw: Any) -> PublishResult:
            self.slugs.append(slug)
            print(f"  {slug}: published", file=sys.stderr)
            return super().publish(slug=slug, **kw)

        def validate(self, *, slug: str, section: Any, secrets: Any = None) -> list[str]:
            self.slugs.append(slug)
            return ["no address"]

    proj = _make_project(tmp_path, slugs=("a/local", "b/local"))
    for slug in ("a/local", "b/local"):
        (proj / "manifests" / slug).parent.mkdir()
        _write_manifest(proj, f"{slug}.yaml", G_MANIFEST, G_SECTIONS)

    publishing = _Naming()
    _patch_destinations(monkeypatch, _publish, publishing)
    assert _publish.run(_publish_args(proj, "dev")) == 0
    assert publishing.slugs == ["a/local", "b/local"]
    err = capsys.readouterr().err
    assert "  a/local: published\n" in err and "  b/local: published\n" in err

    validating = _Naming()
    _patch_destinations(monkeypatch, _validate, validating)
    assert _validate.run(_validate_args(proj, "dev")) == 1
    payload = json.loads(capsys.readouterr().out)
    assert validating.slugs == ["a/local", "b/local"]
    assert payload["schema"]["errors"] == [
        {
            "manifest": "mappings/fake.yaml",
            "errors": [f"mappings/fake.yaml: {slug}: no address" for slug in ("a/local", "b/local")],
        }
    ]

    # The collect rows name the manifest by its slug too.
    validating.validate = lambda **_kw: []  # type: ignore[method-assign]
    assert _validate.run(_validate_args(proj, "dev")) == 1
    missing = json.loads(capsys.readouterr().out)["publication"]["missing"]
    assert sorted(m["manifest"] for m in missing) == ["a/local", "b/local"]


# --- a destination's mapping file says where secrets go ---

TWO_TARGETS = """environments: [dev, test]
targets:
  t:
    manifests: [g]
    destinations:
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
  u:
    manifests: [h]
    destinations:
      - publisher: fake
        mapping: mappings/fake.yaml
        envs: [dev]
"""


def test_two_targets_that_name_one_mapping_file_each_apply_only_their_own_slugs(tmp_path, monkeypatch, capsys):
    """`t` lists `g` and `u` lists `h`; both name `mappings/fake.yaml`, which
    has an entry for each. Each target publishes and validates only the
    entry of its own manifest, and validate reports an entry whose slug
    names no manifest of the project."""
    proj = _make_project(tmp_path, TWO_TARGETS)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    _write_manifest(
        proj,
        "h.yaml",
        G_MANIFEST.replace("service: g", "service: h"),
        {"fake": {"dev": {"client_id": "/oauth/h/client_id"}}},
    )

    for target, address in (("t", "/oauth/g/client_id"), ("u", "/oauth/h/client_id")):
        fake = _FakePublisher()
        _patch_destinations(monkeypatch, _publish, fake)
        assert _publish.run(_publish_args(proj, "dev", target=target)) == 0
        assert fake.store == {("dev", address): "CID"}

    seen: list[str] = []
    validating = _FakePublisher()
    validating.validate = lambda *, slug, **_kw: seen.append(slug) or []  # type: ignore[method-assign]
    _patch_destinations(monkeypatch, _validate, validating)
    assert _validate.run(_validate_args(proj, "dev", schema_only=True)) == 0
    assert seen == ["g"]
    capsys.readouterr()

    write_mapping(proj, "gone", {"fake": {"dev": {"client_id": "/gone"}}})
    assert _validate.run(_validate_args(proj, "dev", schema_only=True)) == 1
    assert json.loads(capsys.readouterr().out)["schema"]["errors"] == [
        {
            "manifest": "mappings/fake.yaml",
            "errors": ["mappings/fake.yaml: gone: names no manifest"],
        }
    ]


def test_a_manifest_with_publishers_is_reported_by_validate_and_refused_by_publish(tmp_path, monkeypatch, capsys):
    """km reads no `publishers:` in a manifest: the error names
    the mapping file that replaces each section."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    _patch_destinations(monkeypatch, _validate, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST + "publishers:\n  fake:\n    dev: {}\n", G_SECTIONS)
    moved = (
        "`publishers:` is no longer read from a manifest: move each section to "
        "`mappings/fake.yaml` under the manifest's slug"
    )

    assert _publish.run(_publish_args(proj, "dev")) == 1
    err = capsys.readouterr().err
    assert f"error: manifests/g.yaml: ValueError: {moved}" in err
    assert "nothing written" in err and fake.calls == [] and fake.store == {}

    assert _validate.run(_validate_args(proj, "dev", schema_only=True)) == 1
    [error] = json.loads(capsys.readouterr().out)["schema"]["errors"]
    assert error["manifest"] == "manifests/g.yaml"
    [message] = error["errors"]
    assert message.startswith(f"manifests/g.yaml: ValueError: {moved}")


def test_publish_refuses_a_manifest_it_cannot_read(tmp_path, monkeypatch, capsys):
    """A manifest of mode 000 is a manifest error: an `error:`
    line that names the file, no traceback, no value, and no publisher call."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    path = _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    break_yaml_file(path, "unreadable")

    assert _publish.run(_publish_args(proj, "dev")) == 1
    err = capsys.readouterr().err
    assert "error: manifests/g.yaml: PermissionError: " in err
    assert "nothing written" in err
    assert fake.calls == [] and fake.publish_calls == [] and fake.store == {}
    assert "y: z" not in err


def test_publish_refuses_a_manifest_that_is_not_utf8(tmp_path, monkeypatch, capsys):
    """A manifest km cannot decode is a manifest error, like
    one it cannot open: an `error:` line, no traceback, no publisher call."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    path = _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    path.write_bytes(b"service: g\nsecrets:\n  client_id: \xff\n")

    assert _publish.run(_publish_args(proj, "dev")) == 1
    err = capsys.readouterr().err
    assert "error: manifests/g.yaml: UnicodeDecodeError: " in err
    assert "nothing written" in err
    assert fake.calls == [] and fake.publish_calls == [] and fake.store == {}


def test_validate_reports_a_manifest_it_cannot_read(tmp_path, monkeypatch, capsys):
    """A manifest of mode 000 is one schema row that names the file,
    with no traceback."""
    _patch_destinations(monkeypatch, _validate, _FakePublisher())
    proj = _make_project(tmp_path)
    path = _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    break_yaml_file(path, "unreadable")

    assert _validate.run(_validate_args(proj, "dev", schema_only=True)) == 1
    [error] = json.loads(capsys.readouterr().out)["schema"]["errors"]
    assert error["manifest"] == "manifests/g.yaml"
    [message] = error["errors"]
    assert message.startswith("manifests/g.yaml: PermissionError: ")


@pytest.mark.parametrize(("value", "kind"), [("{a: CID}", "dict"), ("[CID]", "list"), ("2026-01-02", "date")])
@pytest.mark.parametrize("execute", [False, True])
def test_publish_refuses_a_secret_that_is_not_a_scalar(tmp_path, monkeypatch, capsys, execute, value, kind):
    """A secret that is not a scalar is a manifest error: km
    publish names it, writes nothing and calls no publisher, in a dry run
    too."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST.replace("CID", value), G_SECTIONS)

    assert _publish.run(_publish_args(proj, "dev", execute=execute)) == 1
    err = capsys.readouterr().err
    assert f"error: manifests/g.yaml: secrets['client_id']: value must be a scalar (got {kind})" in err
    assert "nothing written" in err
    assert fake.calls == [] and fake.store == {}


def test_validate_schema_only_skips_publication(tmp_path, monkeypatch, capsys):
    """`--schema-only` never collects from a destination."""

    class _NoCollect(_FakePublisher):
        def collect(self, **_kw):
            raise AssertionError("publication gate should not run under --schema-only")

    _patch_destinations(monkeypatch, _validate, _NoCollect())
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)

    rc = _validate.run(_validate_args(proj, schema_only=True))
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"]["ok"] is True


# --- a target publishes and validates only the manifests it lists ---

UNLISTED_MANIFEST = """service: u
secrets:
  api_key: ''
rotation:
  runbook: r.md
  groups:
    u:
      max_age_days: 30
      producer: static
      secrets:
        - name: api_key
"""


def test_publish_loads_only_the_listed_manifests(tmp_path, monkeypatch):
    """An unlisted manifest is neither loaded nor published, even one that
    would fail the run (an empty secret only a human can fill)."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    _write_manifest(proj, "u.yaml", UNLISTED_MANIFEST, {"fake": {"dev": {"api_key": "/u/api_key"}}})
    _write_manifest(proj, "broken.yaml", "secrets: [not, a, mapping]\n")

    assert _publish.run(_publish_args(proj, "dev")) == 0
    assert fake.store == {("dev", "/oauth/g/client_id"): "CID"}


def test_only_an_unlisted_slug_is_a_usage_error(tmp_path, monkeypatch, capsys):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    _write_manifest(proj, "u.yaml", UNLISTED_MANIFEST, {"fake": {"dev": {"api_key": "/u/api_key"}}})

    assert _publish.run(_publish_args(proj, "dev", only=["u:api_key"])) == 2
    err = capsys.readouterr().err
    assert "target 't' does not publish manifest 'u' (its `manifests:` lists: g)" in err
    assert fake.calls == []


def test_validate_checks_only_the_listed_manifests(tmp_path, monkeypatch, capsys):
    fake = _FakePublisher()
    fake.store[("dev", "/oauth/g/client_id")] = "CID"
    _patch_destinations(monkeypatch, _validate, fake)
    proj = _make_project(tmp_path)
    _write_manifest(
        proj,
        "g.yaml",
        G_MANIFEST.replace(
            "      producer: interactive\n",
            "      producer: interactive\n      last_rotated: 2099-01-01\n",
        ),
        G_SECTIONS,
    )
    _write_manifest(
        proj, "u.yaml", UNLISTED_MANIFEST, {"fake": {"dev": {"api_key": "/u/api_key"}}}
    )  # never rotated, never published
    _write_manifest(proj, "broken.yaml", "secrets: [not, a, mapping]\n")

    assert _validate.run(_validate_args(proj, "dev")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True and payload["files_checked"] == 1


def test_a_nested_manifest_is_named_by_its_path(tmp_path, monkeypatch, capsys):
    """manifests/infisical/local.yaml has the slug
    infisical/local in a target's `manifests:` and in `--only`, and
    validate reports no manifest for sitting in a subdirectory. A file that
    is not yaml is not a manifest."""
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    _patch_destinations(monkeypatch, _validate, fake)
    proj = _make_project(tmp_path, slugs=("g", "infisical/local"))
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    (proj / "manifests" / "infisical").mkdir()
    (proj / "manifests" / "accounts" / "deep").mkdir(parents=True)
    _write_manifest(
        proj,
        "infisical/local.yaml",
        G_MANIFEST,
        {"fake": {"dev": {"client_id": "/local/client_id"}}},
    )
    _write_manifest(proj, "accounts/deep/aws.yaml", "service: aws\nlogin: {url: u, id: me}\n")
    _write_manifest(proj, "accounts/notes.md", "not yaml\n")

    assert _validate.run(_validate_args(proj, schema_only=True)) == 0
    result = json.loads(capsys.readouterr().out)["schema"]
    assert result["errors"] == []

    assert _publish.run(_publish_args(proj, "dev", only=["infisical/local"])) == 0
    assert fake.store == {("dev", "/local/client_id"): "CID"}
    assert _publish.run(_publish_args(proj, "dev", only=["accounts/deep/aws"])) == 2
    assert "does not publish manifest 'accounts/deep/aws'" in capsys.readouterr().err


def test_validate_fails_while_accounts_dir_exists(tmp_path, monkeypatch, capsys):
    """accounts/ is retired; a leftover one fails validate,
    reported before the per-manifest checks."""
    _patch_destinations(monkeypatch, _validate, _FakePublisher())
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    assert _validate.run(_validate_args(proj, schema_only=True)) == 0
    capsys.readouterr()

    (proj / "accounts").mkdir()
    assert _validate.run(_validate_args(proj, schema_only=True)) == 1
    errors = json.loads(capsys.readouterr().out)["schema"]["errors"]
    assert errors[0]["manifest"] == "accounts/"
    assert errors[0]["errors"] == [
        "accounts/: the accounts directory is retired (a login is its manifest's `login:` block); "
        "move each login into its manifest's `login:` block (manifests/<slug>.yaml) and delete accounts/"
    ]


def test_a_target_naming_km_account_fails_to_load_it(tmp_path, capsys):
    proj = _make_project(
        tmp_path,
        "environments: [dev]\n"
        "targets:\n"
        "  t:\n"
        "    manifests: SLUGS\n"
        "    destinations:\n"
        "      - publisher: km_account\n"
        "        envs: [dev]\n"
        "        mapping: mappings/fake.yaml\n",
    )
    _write_manifest(proj, "g.yaml", "service: g\n")
    assert _validate.run(_validate_args(proj, "dev")) == 2
    out = json.loads(capsys.readouterr().out)
    assert any("no publisher 'km_account' found" in e for e in out["publication"]["reach_errors"])


# --- a publisher's exception on stderr ---


@pytest.mark.parametrize("step", ["ensure", "publish", "apply"])
def test_a_publisher_exception_prints_its_type_and_not_the_secret_it_quotes(tmp_path, monkeypatch, capsys, step):
    class _Raising(_FakePublisher):
        def ensure(self, **kw):
            if step == "ensure":
                raise encode_error()
            return super().ensure(**kw)

        def publish(self, **kw):
            if step == "publish":
                raise encode_error()
            return super().publish(**kw)

        def apply(self, **kw):
            if step == "apply":
                raise encode_error()
            return super().apply(**kw)

    _patch_destinations(monkeypatch, _publish, _Raising())
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)

    assert _publish.run(_publish_args(proj, "dev")) == 1
    err = capsys.readouterr().err
    assert "=== t [0:fake] env=dev" in err
    assert f"ERROR {step} failed" in err
    assert "UnicodeEncodeError: surrogates not allowed" in err
    assert "PRE-secret" not in err
    assert "POST" not in err


# --- a file that does not parse, and an exception's notes ---


@pytest.mark.parametrize("shape", PYYAML_FAILURES)
def test_publish_of_a_manifest_that_does_not_parse_prints_no_secret(tmp_path, monkeypatch, capsys, shape):
    fake = _FakePublisher()
    _patch_destinations(monkeypatch, _publish, fake)
    proj = _make_project(tmp_path)
    text, ending = text_and_ending(shape)
    _write_manifest(proj, "g.yaml", text)

    assert _publish.run(_publish_args(proj, "dev")) == 1
    err = capsys.readouterr().err
    assert "error: manifests/g.yaml: YAML parse error: " in err
    assert ending in err
    assert SECRET not in err
    assert fake.calls == []


def test_publish_prints_the_note_that_names_a_staging_file_km_could_not_remove(tmp_path, monkeypatch, capsys):
    """A publisher's write fails at the replace, and removing its staging
    file fails too: fileio.discard adds a note, and the error line holds it."""
    live = tmp_path / "live.env"
    live.write_text("old\n")

    class _Writing(_FakePublisher):
        def publish(self, **kw):
            fileio.write_replacing(live, "new\n", mode=None)
            return super().publish(**kw)

    def _no_replace(src, dst):
        raise OSError("replace failed")

    def _no_unlink(self, missing_ok=False):
        raise PermissionError(13, "Permission denied", str(self))

    _patch_destinations(monkeypatch, _publish, _Writing())
    proj = _make_project(tmp_path)
    _write_manifest(proj, "g.yaml", G_MANIFEST, G_SECTIONS)
    monkeypatch.setattr(fileio.os, "replace", _no_replace)
    monkeypatch.setattr(Path, "unlink", _no_unlink)

    assert _publish.run(_publish_args(proj, "dev")) == 1
    err = capsys.readouterr().err
    (staging,) = (p for p in tmp_path.iterdir() if p.name.startswith(".live.env."))
    assert (
        f"ERROR publish failed for g: OSError: replace failed; "
        f"removing the staging file {staging} also failed: "
        f"PermissionError: [Errno 13] Permission denied: '{staging}'\n"
    ) in err


# --- the infisical destination records under its credentials node ---

INFISICAL_CONFIG = """schema: 2
environments: [dev]
targets:
  local:
    manifests: [infisical/local]
    destinations:
      - publisher: template_file
        mapping: mappings/template_file.yaml
        envs: [dev]
        root: ./out
      - publisher: infisical
        mapping: mappings/infisical.yaml
        envs: [dev]
        host: http://x
        admin_email: admin@example.com
        org_name: Roost
        project_name: roost
        credentials: manifests/infisical/local.yaml#/secrets
"""

INFISICAL_MANIFEST = """# the local Infisical instance
service: infisical
secrets:
  project_id: ''
  services_token: ''
rotation:
  runbook: r.md
  groups:
    services:
      max_age_days: 0
      producer: static
      secrets:
        - name: project_id
        - name: services_token
"""


def test_publish_records_what_ensure_creates_and_renders_it_in_the_same_run(tmp_path, monkeypatch, capsys):
    """`km publish local --execute` against an empty Infisical: ensure
    records every value under the `credentials:` node, and the
    `template_file` destination listed before it renders the client env
    file from those values in the same run."""
    from _fake_infisical import FakeAdmin

    from km.publishers.infisical import InfisicalPublisher

    admin = FakeAdmin()
    monkeypatch.setattr(InfisicalPublisher, "_admin", lambda self, token: admin)
    proj = tmp_path / "proj"
    (proj / "manifests" / "infisical").mkdir(parents=True)
    (proj / "runbooks").mkdir()
    (proj / "runbooks" / "r.md").write_text("# r\n")
    (proj / "templates").mkdir()
    (proj / "templates" / "client.env.tmpl").write_text(
        "INFISICAL_PROJECT_ID=${PROJECT_ID}\nINFISICAL_TOKEN=${TOKEN}\n"
    )
    (proj / refs.MARKER).touch()
    (proj / "config.yaml").write_text(INFISICAL_CONFIG)
    manifest = proj / "manifests" / "infisical" / "local.yaml"
    manifest.write_text(INFISICAL_MANIFEST)
    write_mapping(
        proj,
        "infisical/local",
        {
            "template_file": [
                {
                    "template": "client.env.tmpl",
                    "output": "client.{env}.env",
                    "envs": {"dev": {"project_id": "PROJECT_ID", "services_token": "TOKEN"}},
                }
            ],
            "infisical": {"dev": {}},
        },
    )

    args = _publish_args(proj, target="local")
    assert _publish.run(args) == 0, capsys.readouterr().err

    secrets = yaml.safe_load(manifest.read_text())["secrets"]
    assert set(secrets) == {
        "project_id",
        "services_token",
        "admin_password",
        "admin_token",
        "org_id",
        "token",
    }
    assert secrets["project_id"] == "proj-1"
    assert admin.tokens[secrets["services_token"]] == "id-services"
    assert manifest.read_text().startswith("# the local Infisical instance\n")
    assert (proj / "out" / "client.dev.env").read_text() == (
        f"INFISICAL_PROJECT_ID=proj-1\nINFISICAL_TOKEN={secrets['services_token']}\n"
    )
    assert "(new recorded values)" in capsys.readouterr().err
    assert not (proj / "targets").exists()

    # A second run creates nothing and renders the recorded values at once.
    admin.calls.clear()
    assert _publish.run(args) == 0
    assert admin.calls == []
    assert "(new recorded values)" not in capsys.readouterr().err
