"""Shared test fixtures and integration-marker wiring."""

from __future__ import annotations

import base64
import os
import secrets
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

TEST_DIR = Path(__file__).resolve().parent
CHECKOUT = TEST_DIR.parent
DOTENV_PATH = TEST_DIR / ".env"


def _load_dotenv(path: Path) -> None:
    """Populate ``os.environ`` from a ``KEY=VALUE`` file.

    Tiny KEY=VALUE parser — no shell expansion, no multi-line values.
    Lines beginning with ``#`` (after optional whitespace) and blank lines
    are skipped; surrounding single or double quotes on the value are
    stripped. Existing env vars are **not** overridden, so an explicit
    ``export FOO=...`` in the caller's shell (or a CI secret) always wins
    over the local file.
    """
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
            value = value[1:-1]
        os.environ.setdefault(key, value)


# Load before any test module is imported — module-level skip gates
# (e.g. `pytest.skip("INFISICAL_TEST_TOKEN not set", allow_module_level=True)`)
# evaluate at import time, so the file has to be in os.environ before
# collection runs.
_load_dotenv(DOTENV_PATH)


INFISICAL_COMPOSE = TEST_DIR / "infisical-empty.compose.yml"
INFISICAL_STARTUP_TIMEOUT_S = 300


@dataclass
class ThrowawayInfisical:
    """An empty Infisical from ``infisical-empty.compose.yml``."""

    host: str
    # `docker compose -p <name> -f <file>` with the instance's variables set
    # by `env`, so it runs the same from a test and from an `apply:`.
    compose: list[str]
    # The server env file (ENCRYPTION_KEY, AUTH_SECRET) the instance reads.
    server_env: Path


@pytest.fixture(scope="module")
def infisical_instance(request, tmp_path_factory):
    """A throwaway Infisical per test module; removed with its volumes afterwards.

    Needs Docker with the compose plugin; there is no env gate (an
    integration test that cannot run fails, it does not skip).
    """
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    name = f"km-{request.module.__name__.replace('_', '-')}-{os.getpid()}"
    server_env = tmp_path_factory.mktemp("infisical") / "infisical-server.env"
    server_env.write_text(
        f"ENCRYPTION_KEY={secrets.token_hex(16)}\nAUTH_SECRET={base64.b64encode(secrets.token_bytes(32)).decode()}\n"
    )
    compose = [
        "env",
        f"KM_ENSURE_PORT={port}",
        f"KM_ENSURE_SERVER_ENV={server_env}",
        "docker",
        "compose",
        "-p",
        name,
        "-f",
        str(INFISICAL_COMPOSE),
    ]
    host = f"http://127.0.0.1:{port}"
    try:
        subprocess.run([*compose, "up", "-d", "--quiet-pull"], check=True)
        deadline = time.monotonic() + INFISICAL_STARTUP_TIMEOUT_S
        while True:
            try:
                if httpx.get(f"{host}/api/status", timeout=3).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                logs = subprocess.run([*compose, "logs", "--tail", "60", "infisical"], capture_output=True, text=True)
                pytest.fail(f"Infisical did not start in {INFISICAL_STARTUP_TIMEOUT_S}s:\n{logs.stdout}")
            time.sleep(2)
        yield ThrowawayInfisical(host=host, compose=compose, server_env=server_env)
    finally:
        subprocess.run([*compose, "down", "-v", "--remove-orphans"], check=False)


def pytest_collection_modifyitems(config, items):
    """Auto-mark *_int_test.py files as integration so `-m 'not integration'` skips them."""
    for item in items:
        filename = Path(item.fspath).name
        if filename.endswith("_int_test.py"):
            item.add_marker(pytest.mark.integration)


@pytest.fixture(autouse=True)
def _isolate_project_location(monkeypatch, tmp_path):
    """Keep every test independent of the developer's $KM_PROJECT_DIR and -C/--dir, and stop the
    project search below the directory that holds the checkout and below the one that holds the
    test's temporary directory, so no test finds a real project (F-230 D8). Each test starts in
    the checkout, whatever directory pytest runs from, so a search from the cwd stays inside it."""
    from km import location

    ceilings = [str(CHECKOUT.parent), str(tmp_path.parent)]
    split = [c for c in ceilings if os.pathsep in c]
    if split:  # the list would split it in two, and the search would move up past it
        pytest.fail(
            f"{location.CEILING_VAR} cannot hold {', '.join(split)}: the path holds {os.pathsep!r}, which "
            "separates its entries; run pytest from a checkout, and with a --basetemp, whose path does not",
            pytrace=False,
        )
    monkeypatch.delenv(location.ENV_VAR, raising=False)
    monkeypatch.setenv(location.CEILING_VAR, os.pathsep.join(ceilings))
    monkeypatch.chdir(CHECKOUT)
    location.set_cli_dir(None)
    yield
    location.set_cli_dir(None)


@pytest.fixture(autouse=True)
def exit_hooks(monkeypatch: pytest.MonkeyPatch) -> list:
    """Record the login menu's exit hook instead of clearing the real clipboard at exit."""
    from km import login_menu

    registered: list = []
    monkeypatch.setattr(login_menu, "_exit_clear_registered", False)
    monkeypatch.setattr(login_menu, "_at_exit", registered.append)
    return registered
