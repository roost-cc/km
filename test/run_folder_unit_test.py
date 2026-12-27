"""Each run of an Infisical integration test writes under a folder of its own.

The teardown of each integration test deletes its run's folder with all
it holds, so a folder that two runs share lets one run delete the
other's secrets. These tests load each integration test module twice,
as two runs started in the same second, and check that the folders
differ, that a teardown deletes nothing outside its own run's folder,
and that a failed teardown raises an error that names the folder.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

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


class _Project:
    """An Infisical project as folders that hold secrets.

    ``delete_folder`` deletes the folder and all under it, as Infisical
    does. A teardown that lists or deletes secrets one by one trusts the
    paths that the list returns, so ``list`` and ``delete`` fail the test.
    """

    def __init__(self, secrets: list[str], *, fail: bool = False) -> None:
        self.secrets = {(f"s{i}", path) for i, path in enumerate(secrets)}
        self.fail = fail
        self.deleted: list[str] = []

    def delete_folder(self, path: str) -> None:
        self.deleted.append(path)
        if self.fail:
            raise RuntimeError(f'Failed to delete folder "{path}": 503 Service Unavailable')
        self.secrets = {(n, p) for n, p in self.secrets if p != path and not p.startswith(path + "/")}

    def list(self, path: str, recursive: bool = False) -> list:
        raise AssertionError("a teardown deletes its run's folder, not the secrets that a list returns")

    def delete(self, name: str, path: str) -> None:
        raise AssertionError("a teardown deletes its run's folder, not the secrets that a list returns")

    def close(self) -> None:
        pass


def _teardown(module: ModuleType, project: _Project, tmp_path: Path, monkeypatch) -> Iterator:
    """Start the fixture that holds ``module``'s teardown, up to its ``yield``."""
    if module.__name__.startswith("bootstrap_int_test"):
        fixture = module._cleanup.__wrapped__(project)
    elif module.__name__.startswith("infisical_int_test"):
        fixture = module._cleanup.__wrapped__(project, project)
    else:
        monkeypatch.setattr(module, "InfisicalClient", lambda **_: project)
        fixture = module.publisher.__wrapped__(tmp_path)
    next(fixture)
    return fixture


def _others(mine: str, other: str) -> list[str]:
    """Secrets outside the folder ``mine``: another run's, a sibling folder
    whose name starts with ``mine``, the root, an unrelated folder and the
    fixed folder that an older version of the bootstrap test used."""
    return [f"{other}/a", f"{mine}2", f"{mine}2/a", "/", "/other", "/km-bootstrap-test"]


def test_run_folder_differs_per_call() -> None:
    assert run_folder("x") != run_folder("x")
    assert run_folder("x").startswith("/x-")


@pytest.mark.usefixtures("_infisical_env")
@pytest.mark.parametrize("name", _MODULES)
def test_two_runs_of_a_module_use_different_folders(name: str) -> None:
    assert _load(name, 1).TEST_PATH != _load(name, 2).TEST_PATH


@pytest.mark.usefixtures("_infisical_env")
@pytest.mark.parametrize("name", _MODULES)
def test_teardown_deletes_only_its_own_runs_folder(name: str, tmp_path: Path, monkeypatch) -> None:
    run, other = _load(name, 1), _load(name, 2).TEST_PATH
    mine = run.TEST_PATH
    kept = _others(mine, other)
    project = _Project([*kept, mine, f"{mine}/b", f"{mine}/sub/c"])
    next(_teardown(run, project, tmp_path, monkeypatch), None)
    assert project.deleted == [mine]
    assert {p for _, p in project.secrets} == set(kept)


@pytest.mark.usefixtures("_infisical_env")
@pytest.mark.parametrize("name", _MODULES)
def test_teardown_of_a_run_that_wrote_nothing_keeps_other_secrets(name: str, tmp_path: Path, monkeypatch) -> None:
    run, other = _load(name, 1), _load(name, 2).TEST_PATH
    kept = _others(run.TEST_PATH, other)
    project = _Project(kept)
    next(_teardown(run, project, tmp_path, monkeypatch), None)
    assert project.deleted == [run.TEST_PATH]
    assert {p for _, p in project.secrets} == set(kept)


@pytest.mark.usefixtures("_infisical_env")
@pytest.mark.parametrize("name", _MODULES)
def test_a_failed_teardown_names_the_folder_and_a_retry_uses_a_new_one(name: str, tmp_path: Path, monkeypatch) -> None:
    first, retry = _load(name, 1), _load(name, 2)
    project = _Project([f"{first.TEST_PATH}/a", f"{first.TEST_PATH}/b"], fail=True)
    with pytest.raises(RuntimeError, match=f'Failed to delete folder "{first.TEST_PATH}"'):
        next(_teardown(first, project, tmp_path, monkeypatch), None)
    project.fail = False
    next(_teardown(retry, project, tmp_path / "retry", monkeypatch), None)
    assert project.deleted == [first.TEST_PATH, retry.TEST_PATH]
    assert {p for _, p in project.secrets} == {f"{first.TEST_PATH}/a", f"{first.TEST_PATH}/b"}
