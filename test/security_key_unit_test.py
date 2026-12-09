"""Unit tests for the CTAP2 handler (`km/security_key.py`), driven through the
framer by python-fido2's `Ctap2` client over an in-memory link."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
from collections.abc import Iterator

import _ctap_pair as pair
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.webauthn import Aaguid, AuthenticatorData

from km import ctaphid
from km.manifest_io import PASSKEY_KEYS, _passkey_errors
from km.security_key import Answer, Passkey, PasskeyError, Result, SecurityKey

ERR = CtapError.ERR
FLAG = AuthenticatorData.FLAG
SITE = "example.com"
CLIENT_DATA_HASH = hashlib.sha256(b"client data").digest()
ES256_PARAMS = [{"type": "public-key", "alg": ES256.ALGORITHM}]


def _passkey(rp_id: str = SITE) -> Passkey:
    return Passkey(rp_id, os.urandom(32), b"user-1", ec.generate_private_key(ec.SECP256R1()))


class _Operator:
    """The callbacks of :class:`SecurityKey`, recording what they get."""

    def __init__(self, answer: Answer = Answer.APPROVE, refusal: str | None = None) -> None:
        self.answer = answer
        self.refusal = refusal
        self.asked: list[tuple[str, str]] = []
        self.stored: list[Passkey] = []
        self.store_error: Exception | None = None

    def confirm(self, site: str, note: str) -> Answer:
        self.asked.append((site, note))
        return self.answer

    def store(self, passkey: Passkey) -> None:
        if self.store_error is not None:
            raise self.store_error
        self.stored.append(passkey)

    def check_store(self) -> str | None:
        return self.refusal


@contextlib.contextmanager
def _client(
    passkey: Passkey | None, operator: _Operator
) -> Iterator[tuple[Ctap2, list[Result | None]]]:
    """A `Ctap2` client of a handler; the list gets each request's result."""
    key = SecurityKey(
        passkey, confirm=operator.confirm, store=operator.store, check_store=operator.check_store
    )
    results: list[Result | None] = []

    def handle(payload: bytes) -> bytes:
        response, result = key.handle(payload)
        results.append(result)
        return response

    pipe = pair.Pipe()
    with pair.serving(ctaphid.Framer(pair.DeviceTransport(pipe)), handle):
        yield pair.ctap2(pipe), results


def _register(client: Ctap2, **kwargs):
    kwargs.setdefault("key_params", ES256_PARAMS)
    return client.make_credential(
        CLIENT_DATA_HASH, {"id": SITE, "name": "Example"}, {"id": b"user-2", "name": "u"}, **kwargs
    )


def _verify(assertion, passkey: Passkey) -> None:
    assertion.verify(
        CLIENT_DATA_HASH, ES256.from_cryptography_key(passkey.private_key.public_key())
    )


def test_get_info_offers_up_and_no_rk_uv_or_pin() -> None:
    operator = _Operator()
    with _client(None, operator) as (client, results):
        info = client.get_info()
    assert info.versions == ["FIDO_2_0"]
    assert info.aaguid == Aaguid.NONE
    assert info.options == {"rk": False, "up": True, "plat": False}
    assert results == [None, None]  # getInfo never counts


def test_register_makes_and_stores_a_passkey_then_answers_attestation_none() -> None:
    operator = _Operator()
    with _client(None, operator) as (client, results):
        attestation = _register(client)
    [stored] = operator.stored
    assert (stored.rp_id, stored.user_handle) == (SITE, b"user-2")
    assert attestation.fmt == "none" and attestation.att_stmt == {}
    auth_data = attestation.auth_data
    assert auth_data.rp_id_hash == hashlib.sha256(SITE.encode()).digest()
    assert auth_data.flags == FLAG.UP | FLAG.AT
    assert auth_data.counter == 0
    assert auth_data.credential_data.credential_id == stored.credential_id
    assert auth_data.credential_data.public_key == ES256.from_cryptography_key(
        stored.private_key.public_key()
    )
    assert operator.asked == [(SITE, "register a new passkey")]
    assert results[-1] == Result(True, f"stored a new passkey for {SITE}")
    assert _passkey_errors(stored.to_login()) == []


TOUCH_CHECK_LINE = (
    "the browser sent a touch check (site .dummy), not a request to register or sign in: "
    "the site's request needs what km key does not offer, such as user verification or a "
    "discoverable passkey; nothing stored"
)


@pytest.mark.parametrize("stored", [None, _passkey()], ids=["no passkey", "stored passkey"])
def test_a_touch_check_answers_without_asking_or_storing(stored: Passkey | None) -> None:
    # The request of Chromium's GetTouchRequest: site `.dummy`, user id 1, the
    # SHA-256 of empty client data, ES256 only.
    operator = _Operator(refusal="never consulted")
    with _client(stored, operator) as (client, results):
        attestation = client.make_credential(
            hashlib.sha256(b"").digest(),
            {"id": ".dummy"},
            {"id": b"\x01", "name": "dummy"},
            ES256_PARAMS,
        )
    assert attestation.fmt == "none"
    assert attestation.auth_data.rp_id_hash == hashlib.sha256(b".dummy").digest()
    assert attestation.auth_data.flags == FLAG.UP | FLAG.AT
    assert operator.asked == [] and operator.stored == []
    assert results[-1] == Result(False, TOUCH_CHECK_LINE)


_STORED = _passkey()


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({4: [{"type": "public-key", "alg": -257}]}, ERR.UNSUPPORTED_ALGORITHM),
        ({7: {"uv": True}}, ERR.UNSUPPORTED_OPTION),
        ({8: b"pin"}, ERR.UNSUPPORTED_OPTION),
        ({7: "invalid"}, ERR.INVALID_CBOR),
        ({5: [{"type": "public-key", "id": _STORED.credential_id}]}, ERR.CREDENTIAL_EXCLUDED),
        ({5: "invalid"}, ERR.INVALID_CBOR),
    ],
    ids=[
        "unsupported algorithm",
        "required UV",
        "PIN authentication",
        "malformed options",
        "matching exclude list",
        "malformed exclude list",
    ],
)
def test_touch_check_rejects_invalid_requests(change: dict, code: int) -> None:
    # A touch check gets the error that another site gets for the same request.
    operator = _Operator(refusal="never consulted")
    key = SecurityKey(
        _STORED, confirm=operator.confirm, store=operator.store, check_store=operator.check_store
    )
    body = {
        1: hashlib.sha256(b"").digest(),
        3: {"id": b"\x01"},
        4: ES256_PARAMS,
        **change,
    }
    for site in (".dummy", SITE):
        response, result = key.handle(
            bytes([Ctap2.CMD.MAKE_CREDENTIAL]) + cbor.encode({**body, 2: {"id": site}})
        )
        assert response == bytes([code]), site
        assert result is not None and not result.ok
    assert operator.asked == [] and operator.stored == []


def test_register_with_option_rk_still_stores_the_passkey() -> None:
    operator = _Operator()
    with _client(None, operator) as (client, results):
        _register(client, options={"rk": True})
    assert [p.rp_id for p in operator.stored] == [SITE]
    assert results[-1] == Result(True, f"stored a new passkey for {SITE}")


_MC_BODY = {
    1: CLIENT_DATA_HASH,
    2: {"id": SITE},
    3: {"id": b"user-2"},
    4: ES256_PARAMS,
}
_GA_BODY = {1: SITE, 2: CLIENT_DATA_HASH}


@pytest.mark.parametrize(
    ("cmd", "body"),
    [
        (Ctap2.CMD.MAKE_CREDENTIAL, {**_MC_BODY, 2: {"id": ""}}),
        (Ctap2.CMD.MAKE_CREDENTIAL, {**_MC_BODY, 2: {"id": "  "}}),
        (Ctap2.CMD.MAKE_CREDENTIAL, {**_MC_BODY, 3: {"id": b""}}),
        (Ctap2.CMD.MAKE_CREDENTIAL, {**_MC_BODY, 2: {"id": ""}, 3: {"id": b""}}),
        (Ctap2.CMD.GET_ASSERTION, {**_GA_BODY, 1: ""}),
    ],
    ids=[
        "register: empty rp.id",
        "register: blank rp.id",
        "register: empty user.id",
        "register: both empty",
        "sign: empty rpId",
    ],
)
def test_register_rejects_empty_identity_without_store(cmd: int, body: dict) -> None:
    operator = _Operator()
    key = SecurityKey(
        _passkey(), confirm=operator.confirm, store=operator.store, check_store=operator.check_store
    )
    response, result = key.handle(bytes([cmd]) + cbor.encode(body))
    assert response == bytes([ERR.INVALID_PARAMETER])
    assert result == Result(False, "the browser's request is malformed (INVALID_PARAMETER)")
    assert operator.asked == [] and operator.stored == []


@pytest.mark.parametrize(
    ("cmd", "body", "key"),
    [(Ctap2.CMD.MAKE_CREDENTIAL, _MC_BODY, 1), (Ctap2.CMD.GET_ASSERTION, _GA_BODY, 2)],
    ids=["register", "sign"],
)
@pytest.mark.parametrize("length", [0, 1, 31, 33, 64])
def test_client_data_hash_requires_32_bytes_for_both_commands(
    cmd: int, body: dict, key: int, length: int
) -> None:
    operator = _Operator()
    passkey = _passkey()
    security_key = SecurityKey(
        passkey, confirm=operator.confirm, store=operator.store, check_store=operator.check_store
    )
    response, result = security_key.handle(bytes([cmd]) + cbor.encode({**body, key: b"h" * length}))
    assert response == bytes([ERR.INVALID_LENGTH])
    assert result == Result(False, "the browser's request is malformed (INVALID_LENGTH)")
    assert operator.asked == [] and operator.stored == []
    # The same request with a 32-byte hash succeeds: only the length is wrong.
    response, result = security_key.handle(bytes([cmd]) + cbor.encode({**body, key: b"h" * 32}))
    assert response[0] == 0 and result is not None and result.ok


def test_register_replaces_the_stored_passkey_and_names_its_site() -> None:
    old = _passkey("old.example")
    operator = _Operator()
    with _client(old, operator) as (client, results):
        _register(client)
    note = "register a new passkey, replacing the stored passkey for old.example"
    assert operator.asked == [(SITE, note)]
    assert operator.stored[0].credential_id != old.credential_id
    assert results[-1] == Result(
        True, f"stored a new passkey for {SITE}, replacing the stored passkey for old.example"
    )


def test_register_refused_by_check_store_denies_without_asking() -> None:
    operator = _Operator(refusal="refused before asking: RefError: x")
    with _client(None, operator) as (client, results), pytest.raises(CtapError) as err:
        _register(client)
    assert err.value.code == ERR.OPERATION_DENIED
    assert operator.asked == [] and operator.stored == []
    assert results[-1] == Result(False, "refused before asking: RefError: x")


def test_register_whose_store_fails_denies() -> None:
    operator = _Operator()
    operator.store_error = OSError("disk full")
    with _client(None, operator) as (client, results), pytest.raises(CtapError) as err:
        _register(client)
    assert err.value.code == ERR.OPERATION_DENIED
    assert results[-1] == Result(False, "cannot store the passkey: OSError: disk full")


def test_register_with_the_stored_credential_excluded_is_refused() -> None:
    stored = _passkey()
    operator = _Operator()
    exclude = [{"type": "public-key", "id": stored.credential_id}]
    with _client(stored, operator) as (client, results), pytest.raises(CtapError) as err:
        _register(client, exclude_list=exclude)
    assert err.value.code == ERR.CREDENTIAL_EXCLUDED
    assert operator.asked == []
    assert results[-1] == Result(False, f"{SITE} already has this login's passkey")


def test_register_without_es256_is_refused() -> None:
    operator = _Operator()
    params = [{"type": "public-key", "alg": -8}]
    with _client(None, operator) as (client, results), pytest.raises(CtapError) as err:
        _register(client, key_params=params)
    assert err.value.code == ERR.UNSUPPORTED_ALGORITHM
    assert results[-1] == Result(False, f"{SITE} accepts no ES256 key, the one kind km makes")


def test_sign_by_allow_list_signs_with_the_stored_key() -> None:
    stored = _passkey()
    operator = _Operator()
    allow = [
        {"type": "public-key", "id": os.urandom(16)},
        {"type": "public-key", "id": stored.credential_id},
    ]
    with _client(stored, operator) as (client, results):
        assertion = client.get_assertion(SITE, CLIENT_DATA_HASH, allow)
    _verify(assertion, stored)
    assert assertion.credential["id"] == stored.credential_id
    assert assertion.auth_data.flags == FLAG.UP and assertion.auth_data.counter == 0
    assert assertion.user is None
    assert operator.asked == [(SITE, "sign in with the stored passkey, which is for this site")]
    assert operator.stored == []
    assert results[-1] == Result(True, f"signed in to {SITE}")


def test_discoverable_sign_returns_the_user_handle() -> None:
    stored = _passkey()
    with _client(stored, _Operator()) as (client, results):
        assertion = client.get_assertion(SITE, CLIENT_DATA_HASH)
    _verify(assertion, stored)
    assert assertion.user == {"id": b"user-1"}
    assert results[-1] == Result(True, f"signed in to {SITE}")


@pytest.mark.parametrize(
    ("stored_site", "allow_other", "line"),
    [
        (None, False, f"{SITE} asked for a passkey; this login has none"),
        (
            "other.example",
            False,
            f"{SITE} asked for a passkey; the stored one is for other.example, not this site",
        ),
        (SITE, True, f"{SITE} asked for another passkey; the stored one is for this site"),
    ],
)
def test_sign_for_another_site_or_credential_gets_no_credentials(
    stored_site: str | None, allow_other: bool, line: str
) -> None:
    stored = _passkey(stored_site) if stored_site else None
    operator = _Operator()
    allow = [{"type": "public-key", "id": os.urandom(32)}] if allow_other else None
    with _client(stored, operator) as (client, results), pytest.raises(CtapError) as err:
        client.get_assertion(SITE, CLIENT_DATA_HASH, allow)
    assert err.value.code == ERR.NO_CREDENTIALS
    assert operator.asked == []
    assert results[-1] == Result(False, line)


@pytest.mark.parametrize(
    ("answer", "code", "line"),
    [
        (Answer.DENY, ERR.OPERATION_DENIED, "denied"),
        (Answer.TIMEOUT, ERR.USER_ACTION_TIMEOUT, "timed out waiting for approval"),
        (Answer.CANCEL, ERR.KEEPALIVE_CANCEL, "the browser cancelled the request"),
    ],
)
@pytest.mark.parametrize("register", [True, False])
def test_an_answer_other_than_approve_refuses(
    answer: Answer, code: int, line: str, register: bool
) -> None:
    stored = _passkey()
    operator = _Operator(answer)
    with _client(stored, operator) as (client, results), pytest.raises(CtapError) as err:
        if register:
            _register(client)
        else:
            client.get_assertion(SITE, CLIENT_DATA_HASH)
    assert err.value.code == code
    assert operator.stored == []
    assert results[-1] == Result(False, line)


@pytest.mark.parametrize(
    "kwargs", [{"options": {"uv": True}}, {"pin_uv_param": b"\0" * 16, "pin_uv_protocol": 1}]
)
@pytest.mark.parametrize("register", [True, False])
def test_user_verification_is_unsupported(kwargs: dict, register: bool) -> None:
    operator = _Operator()
    with _client(_passkey(), operator) as (client, results), pytest.raises(CtapError) as err:
        if register:
            _register(client, **kwargs)
        else:
            client.get_assertion(SITE, CLIENT_DATA_HASH, **kwargs)
    assert err.value.code == ERR.UNSUPPORTED_OPTION
    assert operator.asked == []
    assert results[-1] == Result(
        False,
        f"{SITE} requires user verification (a PIN or biometric), which km key does not offer",
    )


def test_an_up_false_probe_signs_without_asking_and_does_not_count() -> None:
    stored = _passkey()
    operator = _Operator()
    with _client(stored, operator) as (client, results):
        assertion = client.get_assertion(SITE, CLIENT_DATA_HASH, options={"up": False})
        with pytest.raises(CtapError) as err:
            client.get_assertion("other.example", CLIENT_DATA_HASH, options={"up": False})
    _verify(assertion, stored)
    assert assertion.auth_data.flags == 0
    assert err.value.code == ERR.NO_CREDENTIALS
    assert operator.asked == []
    assert results[-2:] == [None, None]


def test_other_commands_get_invalid_command_and_do_not_count() -> None:
    with _client(None, _Operator()) as (client, results), pytest.raises(CtapError) as err:
        client.send_cbor(Ctap2.CMD.CLIENT_PIN, {1: 1, 2: 1})
    assert err.value.code == ERR.INVALID_COMMAND
    assert results[-1] is None


@pytest.mark.parametrize("cmd", [Ctap2.CMD.MAKE_CREDENTIAL, Ctap2.CMD.GET_ASSERTION])
def test_a_request_without_a_required_parameter_is_refused_and_counts(cmd: int) -> None:
    with _client(None, _Operator()) as (client, results), pytest.raises(CtapError) as err:
        client.send_cbor(cmd, {1: SITE} if cmd == Ctap2.CMD.GET_ASSERTION else {2: {"id": SITE}})
    assert err.value.code == ERR.MISSING_PARAMETER
    assert results[-1] == Result(False, "the browser's request is malformed (MISSING_PARAMETER)")


@pytest.mark.parametrize("cmd", [Ctap2.CMD.MAKE_CREDENTIAL, Ctap2.CMD.GET_ASSERTION])
@pytest.mark.parametrize(
    "body",
    [
        b"\xff\xff",
        b"\xa2\x01",
        b"\x82\x01\x02",
        b"\x81" * 5000 + b"\x00",
        b"\xa1\x81\x01\x02",
        b"\xa1\xa1\x01\x02\x03",
        b"\xa1\x61\xff\x01",
    ],
    ids=[
        "garbage",
        "truncated",
        "not a map",
        "nested past the recursion limit",
        "array key",
        "map key",
        "invalid UTF-8 key",
    ],
)
def test_a_body_that_is_not_a_cbor_map_gets_invalid_cbor_and_counts(cmd: int, body: bytes) -> None:
    operator = _Operator()
    key = SecurityKey(
        None, confirm=operator.confirm, store=operator.store, check_store=operator.check_store
    )
    assert key.handle(bytes([cmd]) + body) == (
        bytes([ERR.INVALID_CBOR]),
        Result(False, "the browser's request is malformed (INVALID_CBOR)"),
    )


@pytest.mark.parametrize("cmd", [Ctap2.CMD.MAKE_CREDENTIAL, Ctap2.CMD.GET_ASSERTION])
@pytest.mark.parametrize("error", [TypeError, OverflowError, AttributeError, Exception])
def test_any_cbor_decoder_error_gets_invalid_cbor_and_counts(
    cmd: int, error: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any error of the CBOR decoder, not only the ones seen so far, is a
    malformed request: the array and map key cases above raise TypeError."""

    def decode(body: bytes) -> object:
        raise error("decoder")

    body = cbor.encode(_MC_BODY)
    monkeypatch.setattr(cbor, "decode", decode)
    operator = _Operator()
    key = SecurityKey(
        None, confirm=operator.confirm, store=operator.store, check_store=operator.check_store
    )
    assert key.handle(bytes([cmd]) + body) == (
        bytes([ERR.INVALID_CBOR]),
        Result(False, "the browser's request is malformed (INVALID_CBOR)"),
    )


def test_passkey_round_trips_through_its_login_mapping() -> None:
    passkey = _passkey()
    login = passkey.to_login()
    assert tuple(login) == PASSKEY_KEYS
    assert all(isinstance(v, str) and "=" not in v for k, v in login.items() if k != "private_key")
    assert login["private_key"].startswith("-----BEGIN PRIVATE KEY-----")
    again = Passkey.from_login(login)
    assert (again.rp_id, again.credential_id, again.user_handle) == (
        passkey.rp_id,
        passkey.credential_id,
        passkey.user_handle,
    )
    assert again.private_key.private_numbers() == passkey.private_key.private_numbers()


def _ed25519_pem() -> str:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return (
        ed25519.Ed25519PrivateKey.generate()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("private_key", "not a pem", "`login.passkey.private_key` is not a PEM P-256 private key"),
        ("private_key", "ed25519", "`login.passkey.private_key` is not a PEM P-256 private key"),
        ("credential_id", "a", "`login.passkey.credential_id` is not base64url"),
        ("user_handle", "é", "`login.passkey.user_handle` is not base64url"),
    ],
)
def test_a_passkey_km_cannot_use_names_the_key_and_not_the_value(
    key: str, value: str, message: str
) -> None:
    login = _passkey().to_login()
    login[key] = _ed25519_pem() if value == "ed25519" else value
    with pytest.raises(PasskeyError) as err:
        Passkey.from_login(login)
    assert str(err.value) == message


def _pkcs8_pem(algorithm: bytes, key: bytes) -> str:
    """A PKCS#8 PEM of ``algorithm`` (a DER AlgorithmIdentifier) and ``key``."""

    der = _tlv(0x30, _tlv(0x02, b"\0") + _tlv(0x30, algorithm) + _tlv(0x04, key))
    body = base64.encodebytes(der).decode()
    label = "PRIVATE KEY"  # a PEM label inline in the text trips the gitleaks hook
    return f"-----BEGIN {label}-----\n{body}-----END {label}-----\n"


def _tlv(tag: int, body: bytes) -> bytes:
    """A DER value of ``tag``; every ``body`` here is under 128 bytes."""
    return bytes([tag, len(body)]) + body


@pytest.mark.parametrize(
    ("algorithm", "key"),
    [
        # id-ecPublicKey on secp112r1, a curve that cryptography does not load.
        (
            bytes.fromhex("06072a8648ce3d0201" + "06052b81040006"),
            _tlv(0x30, _tlv(0x02, b"\1") + _tlv(0x04, b"\1" * 14)),
        ),
        # An object identifier that names no key algorithm.
        (bytes.fromhex("06032a0304"), b"\1" * 8),
    ],
    ids=["unsupported curve", "unknown key algorithm"],
)
def test_passkey_with_an_unsupported_private_key_is_refused(algorithm: bytes, key: bytes) -> None:
    login = _passkey().to_login()
    login["private_key"] = _pkcs8_pem(algorithm, key)
    with pytest.raises(PasskeyError) as err:
        Passkey.from_login(login)
    assert str(err.value) == "`login.passkey.private_key` is not a PEM P-256 private key"


@pytest.mark.parametrize("key", ["credential_id", "user_handle"])
@pytest.mark.parametrize(
    "value",
    ["!!!!", "!", "YQ==", "YQ=", "a/b", "a+b", "YR", "Y Q", "é"],
    ids=[
        "outside the alphabet",
        "decodes to no bytes",
        "padding",
        "short padding",
        "standard base64 slash",
        "standard base64 plus",
        "non-zero unused bits",
        "space",
        "non-ASCII",
    ],
)
def test_passkey_rejects_noncanonical_base64url_fields(key: str, value: str) -> None:
    login = _passkey().to_login()
    login[key] = value
    with pytest.raises(PasskeyError) as err:
        Passkey.from_login(login)
    assert str(err.value) == f"`login.passkey.{key}` is not base64url"


@pytest.mark.parametrize("key", ["credential_id", "user_handle"])
def test_passkey_accepts_canonical_base64url_fields(key: str) -> None:
    login = _passkey().to_login()
    login[key] = "YQ"  # b"a", unpadded
    assert getattr(Passkey.from_login(login), key) == b"a"
