"""Integration test for `km key` against a real uhid device (S-1146).

It needs read and write access to `/dev/uhid`, which the udev rule in the
README's "Security key" section gives. Without that access it skips, so a
developer who works on another part of km does not need the rule
(operator decision, 2026-12-09).
"""

from __future__ import annotations

import argparse
import contextlib
import os
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from fido2.client import DefaultClientDataCollector, Fido2Client
from fido2.cose import ES256
from fido2.hid import CtapHidDevice, list_descriptors, open_connection

from km import refs
from km.commands import _key

SITE = "example.com"
_DEVICE_WAIT = 5


def _uhid_opens() -> bool:
    try:
        fd = os.open("/dev/uhid", os.O_RDWR)
    except OSError:
        return False
    os.close(fd)
    return True


pytestmark = pytest.mark.skipif(
    not _uhid_opens(),
    reason='/dev/uhid cannot be opened for read and write; see the "Security key" section of km\'s README',
)


class _Approve:
    """The keyboard of an operator who approves every question."""

    def __enter__(self) -> _Approve:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    @contextlib.contextmanager
    def approval(self) -> Iterator[None]:
        yield

    def ready(self) -> str:
        return " "


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / refs.MARKER).touch()
    (tmp_path / "config.yaml").write_text("schema: 2\nkey:\n  timeout_seconds: 30\n")
    manifests = tmp_path / "manifests"
    manifests.mkdir()
    (manifests / "site.yaml").write_text(f"service: site\nlogin:\n  url: https://{SITE}/\n")
    monkeypatch.chdir(tmp_path)
    return manifests / "site.yaml"


@contextlib.contextmanager
def _km_key() -> Iterator[CtapHidDevice]:
    """Run `km key site` in a thread; yield python-fido2's device for it.
    The block must make the one request; km's exit status must be 0."""
    status: list[int] = []
    args = argparse.Namespace(config=None, slug="site", timeout=None)
    thread = threading.Thread(target=lambda: status.append(_key.run(args, keys=_Approve)))
    thread.start()
    try:
        yield _find_device()
    finally:
        thread.join(_DEVICE_WAIT + 30)
    assert status == [0]
    assert not [d for d in list_descriptors() if d.product_name == "km security key"]


def _find_device() -> CtapHidDevice:
    """The device named `km security key`, once udev has made its node."""
    deadline = time.monotonic() + _DEVICE_WAIT
    while True:
        found = [d for d in list_descriptors() if d.product_name == "km security key"]
        if found:
            with contextlib.suppress(OSError):
                return CtapHidDevice(found[0], open_connection(found[0]))
        assert time.monotonic() < deadline, "km security key did not appear"
        time.sleep(0.05)


def test_register_then_sign_with_the_stored_passkey(project: Path) -> None:
    client_data = DefaultClientDataCollector(f"https://{SITE}")
    with _km_key() as device:
        registration = Fido2Client(device, client_data).make_credential(
            {
                "rp": {"id": SITE, "name": "Example"},
                "user": {"id": b"user-1", "name": "operator"},
                "challenge": os.urandom(32),
                "pubKeyCredParams": [{"type": "public-key", "alg": ES256.ALGORITHM}],
                # webauthn.io's default register settings
                "authenticatorSelection": {
                    "residentKey": "preferred",
                    "userVerification": "preferred",
                },
            }
        )
    passkey = yaml.safe_load(project.read_text())["login"]["passkey"]
    assert passkey["rp_id"] == SITE
    credential_id = registration.raw_id
    assert registration.response.attestation_object.fmt == "none"

    with _km_key() as device:
        selection = Fido2Client(device, client_data).get_assertion(
            {
                "rpId": SITE,
                "challenge": os.urandom(32),
                "allowCredentials": [{"type": "public-key", "id": credential_id}],
                "userVerification": "preferred",
            }
        )
    [assertion] = selection.get_assertions()
    public_key = serialization.load_pem_private_key(passkey["private_key"].encode(), password=None).public_key()
    response = selection.get_response(0).response
    assertion.verify(response.client_data.hash, ES256.from_cryptography_key(public_key))
    assert assertion.auth_data.is_user_present()
    assert yaml.safe_load(project.read_text())["login"]["passkey"] == passkey
