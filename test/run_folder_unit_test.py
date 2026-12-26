"""Each run of an Infisical integration test writes under a folder of its own.

The teardown of each integration test deletes everything under its
folder, so a folder that two runs share lets one run delete the other's
secrets. These tests load each integration test module twice, as two runs
started in the same second, and check that the folders differ, and that
a teardown deletes nothing outside its own run's folder.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from _run_folder import run_folder

_TEST_DIR = Path(__file__).parent
_MODULES = ["bootstrap_int_test", "infisical_int_test", "publishers_infisical_int_test"]


def _load(name: str, run: int) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_run{run}", _TEST_DIR / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def _infisical_env(monkeypatch):
    monkeypatch.setenv("INFISICAL_HOST", "http://infisical.invalid")
    monkeypatch.setenv("INFISICAL_TEST_TOKEN", "token")
    monkeypatch.setenv("INFISICAL_TEST_PROJECT_ID", "project")


class _Store:
    """The list and delete surface of ``InfisicalClient`` over a dict of records."""

    def __init__(self, paths: list[str]) -> None:
        self.records = {(f"s{i}", path) for i, path in enumerate(paths)}

    def list(self, path: str, recursive: bool = False) -> list:
        found = [SimpleNamespace(name=n, path=p) for n, p in self.records if p == path or p.startswith(path + "/")]
        if not found:
            raise RuntimeError("Failed to list secrets: 404 SecretPathNotFound")
        return found

    def delete(self, name: str, path: str) -> None:
        self.records.discard((name, path))


def test_run_folder_differs_per_call() -> None:
    assert run_folder("x") != run_folder("x")
    assert run_folder("x").startswith("/x-")


@pytest.mark.usefixtures("_infisical_env")
@pytest.mark.parametrize("name", _MODULES)
def test_two_runs_of_a_module_use_different_folders(name: str) -> None:
    assert _load(name, 1).TEST_PATH != _load(name, 2).TEST_PATH


@pytest.mark.usefixtures("_infisical_env")
@pytest.mark.parametrize("name", ["bootstrap_int_test", "infisical_int_test"])
def test_teardown_deletes_only_its_own_runs_folder(name: str) -> None:
    mine, other = _load(name, 1), _load(name, 2)
    store = _Store([f"{mine.TEST_PATH}/a", f"{other.TEST_PATH}/a", "/km-bootstrap-test", "/"])
    args = (store,) if name == "bootstrap_int_test" else (store, store)
    teardown = mine._cleanup.__wrapped__(*args)
    next(teardown)
    next(teardown, None)
    assert store.records == {("s1", f"{other.TEST_PATH}/a"), ("s2", "/km-bootstrap-test"), ("s3", "/")}


@pytest.mark.usefixtures("_infisical_env")
def test_bootstrap_teardown_after_a_failed_run_keeps_other_runs_secrets() -> None:
    mine, other = _load("bootstrap_int_test", 1), _load("bootstrap_int_test", 2)
    store = _Store([f"{other.TEST_PATH}/a"])
    teardown = mine._cleanup.__wrapped__(store)
    next(teardown)
    # The run's own folder does not exist: the run failed before it wrote.
    next(teardown, None)
    assert store.records == {("s0", f"{other.TEST_PATH}/a")}
