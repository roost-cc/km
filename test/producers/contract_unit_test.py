"""Unit tests for km.producers.contract."""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from pathlib import Path

import pytest

from km.producers.contract import ManifestEntry, Producer, ProducerContractError, group_entries


def test_manifest_entry_is_frozen() -> None:
    e = ManifestEntry(
        name="api_key",
        format=None,
        group_name="acme",
        manifest_path=Path("/tmp/acme.yaml"),
    )
    with pytest.raises((AttributeError, Exception)):
        e.name = "other"  # type: ignore[misc]


def test_manifest_entry_fields() -> None:
    e = ManifestEntry(
        name="private_key",
        format="ed25519",
        group_name="account-private-key",
        manifest_path=Path("/projects/proj/jwt-keypairs.yaml"),
    )
    assert e.name == "private_key"
    assert e.format == "ed25519"
    assert e.group_name == "account-private-key"
    assert e.manifest_path == Path("/projects/proj/jwt-keypairs.yaml")


def test_manifest_entry_equality() -> None:
    a = ManifestEntry(name="x", format=None, group_name="g", manifest_path=Path("/m.yaml"))
    b = ManifestEntry(name="x", format=None, group_name="g", manifest_path=Path("/m.yaml"))
    assert a == b


def test_group_problems_is_a_class_method_that_finds_none_by_default() -> None:
    """F-207 A8: a producer that does not override it reports no problem,
    and the schema gate calls it on the class."""

    class Plain(Producer):
        def produce(self, entries, ctx):
            return []

    assert Plain.group_problems({"producer": "plain", "anything": 1}) == []


def test_check_finds_no_problem_by_default() -> None:
    """F-207 A8: the base check reports nothing and reads neither argument."""

    class Plain(Producer):
        def produce(self, entries, ctx):
            return []

    assert Plain({}).check(None, None) == []  # type: ignore[arg-type]


def test_group_entries_reads_names_and_mappings() -> None:
    """F-207 D6: a string entry has no format, a mapping keeps its format,
    and an entry with no string name is left out."""
    group = {
        "secrets": [
            "plain",
            {"name": "key", "format": "ed25519"},
            {"name": "bare"},
            {"format": "x"},
            7,
        ]
    }
    path = Path("/m.yaml")
    assert group_entries(group, group_name="g", manifest_path=path) == [
        ManifestEntry(name="plain", format=None, group_name="g", manifest_path=path),
        ManifestEntry(name="key", format="ed25519", group_name="g", manifest_path=path),
        ManifestEntry(name="bare", format=None, group_name="g", manifest_path=path),
    ]


def test_group_entries_of_a_group_with_no_secrets() -> None:
    assert group_entries({}, group_name="g", manifest_path=Path("/m.yaml")) == []


def test_only_the_cloudflare_producer_overrides_group_problems() -> None:
    import km.producers

    overriding = set()
    for info in pkgutil.iter_modules(km.producers.__path__):
        module = importlib.import_module(f"km.producers.{info.name}")
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if issubclass(cls, Producer) and "group_problems" in vars(cls):
                overriding.add(cls.__qualname__)
    assert overriding == {"Producer", "Cloudflare"}


def test_producer_contract_error_is_exception() -> None:
    err = ProducerContractError("bad return")
    assert isinstance(err, Exception)
    assert str(err) == "bad return"
