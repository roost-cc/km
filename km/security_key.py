"""The CTAP2 side of ``km key``: a security key that holds one passkey.

:class:`SecurityKey` answers CTAP2 requests (CTAP 2.0 §5) with the passkey of
one login, or makes that passkey. It does no I/O of its own: the caller
gives it a ``confirm`` callback that asks the operator, and ``store`` and
``check_store`` callbacks that write the passkey to the manifest. It
reports user presence (UP) and never user verification (UV), offers no PIN,
and keeps the signature counter at 0, so signing never writes. It reports no
discoverable passkeys (``rk: false``) and answers Chrome's touch check without
storing (:data:`_TOUCH_CHECK_RP_ID`).

:class:`Passkey` is ``login.passkey`` (:data:`km.manifest_io.PASSKEY_KEYS`):
``credential_id`` and ``user_handle`` are base64url without padding (the
WebAuthn encoding) and ``private_key`` is a PKCS#8 PEM P-256 key. No message
here holds a value of it.
"""

from __future__ import annotations

import enum
import hashlib
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import Aaguid, AttestedCredentialData, AuthenticatorData

from km.errors import describe_error
from km.manifest_io import PASSKEY_KEYS

ERR = CtapError.ERR
FLAG = AuthenticatorData.FLAG

# CTAP 2.0 §5.4: versions (1), aaguid (3) and options (4) of getInfo. `rk` is
# false so that Chrome sends km a request it can serve: for `residentKey:
# preferred` Chrome asks a security key with `rk: true` for a discoverable
# passkey, raises the request to `userVerification: required`, and then finds
# that km, with no UV and no PIN, cannot serve it (Chromium's
# device/fido/make_credential_request_handler.cc,
# SpecializeRequestForAuthenticator and IsCandidateAuthenticatorPostTouch).
# km still accepts `rk: true` and an empty allow list from a client that sends
# them.
_INFO = {1: ["FIDO_2_0"], 3: bytes(Aaguid.NONE), 4: {"rk": False, "up": True, "plat": False}}

# The site of Chrome's touch check: a makeCredential that Chrome sends only to
# collect a touch when it finds that the authenticator cannot serve the site's
# request (Chromium's device/fido/make_credential_task.cc, GetTouchRequest,
# kDummyRpID). A site id never starts with a dot, so no site can be it.
_TOUCH_CHECK_RP_ID = ".dummy"

# The parameter numbers of the requests (CTAP 2.0 §5.1, §5.2).
_MC_CLIENT_DATA_HASH, _MC_RP, _MC_USER, _MC_PARAMS, _MC_EXCLUDE = 1, 2, 3, 4, 5
_MC_OPTIONS, _MC_PIN_AUTH = 7, 8
_GA_RP_ID, _GA_CLIENT_DATA_HASH, _GA_ALLOW, _GA_OPTIONS, _GA_PIN_AUTH = 1, 2, 3, 5, 6

_CREDENTIAL_ID_BYTES = 32
_CLIENT_DATA_HASH_BYTES = 32


class PasskeyError(ValueError):
    """A ``login.passkey`` value km cannot use. ``message`` names the key,
    never its value."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass(frozen=True)
class Passkey:
    rp_id: str
    credential_id: bytes
    user_handle: bytes
    private_key: ec.EllipticCurvePrivateKey

    @classmethod
    def from_login(cls, value: Mapping[str, str]) -> Passkey:
        """The passkey of a ``login.passkey`` that the login schema check
        passed (four non-empty strings). ``credential_id`` and
        ``user_handle`` must be the base64url text, without padding, of
        non-empty bytes: the text :meth:`to_login` writes for them."""
        decoded = {}
        for key in ("credential_id", "user_handle"):
            try:
                decoded[key] = websafe_decode(value[key])
            except ValueError:
                decoded[key] = b""
            # websafe_decode skips characters outside the alphabet and
            # accepts padding: only the text it encodes back is canonical.
            if not decoded[key] or websafe_encode(decoded[key]) != value[key]:
                raise PasskeyError(f"`login.passkey.{key}` is not base64url")
        try:
            private_key = serialization.load_pem_private_key(
                value["private_key"].encode("utf-8"), password=None
            )
        except (ValueError, TypeError, UnicodeEncodeError, UnsupportedAlgorithm):
            private_key = None
        if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
            private_key.curve, ec.SECP256R1
        ):
            raise PasskeyError("`login.passkey.private_key` is not a PEM P-256 private key")
        return cls(value["rp_id"], decoded["credential_id"], decoded["user_handle"], private_key)

    def to_login(self) -> dict[str, str]:
        """The ``login.passkey`` mapping, in :data:`PASSKEY_KEYS` order."""
        pem = self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        values = {
            "rp_id": self.rp_id,
            "credential_id": websafe_encode(self.credential_id),
            "user_handle": websafe_encode(self.user_handle),
            "private_key": pem,
        }
        return {key: values[key] for key in PASSKEY_KEYS}


class Answer(enum.Enum):
    """The operator's answer to a request, as ``confirm`` returns it."""

    APPROVE = "approve"
    DENY = "deny"
    TIMEOUT = "timeout"
    CANCEL = "cancel"


# The CTAP2 error and the result line of each answer that is not an approval.
_REFUSALS = {
    Answer.DENY: (ERR.OPERATION_DENIED, "denied"),
    Answer.TIMEOUT: (ERR.USER_ACTION_TIMEOUT, "timed out waiting for approval"),
    Answer.CANCEL: (ERR.KEEPALIVE_CANCEL, "the browser cancelled the request"),
}


@dataclass(frozen=True)
class Result:
    """The end of the one request ``km key`` handles: whether it succeeded,
    and the line km prints about it."""

    ok: bool
    line: str


class _BadRequest(Exception):
    def __init__(self, code: CtapError.ERR) -> None:
        super().__init__(code)
        self.code = code


Response = tuple[bytes, Result | None]


class SecurityKey:
    """Answers CTAP2 requests with ``passkey`` (None: the login has none).

    ``confirm(site, note)`` asks the operator about a request from ``site``;
    ``note`` says what the request does. ``check_store()`` returns why a new
    passkey cannot be stored, or None; ``store(passkey)`` stores it and
    raises when it cannot, which denies the request."""

    def __init__(
        self,
        passkey: Passkey | None,
        *,
        confirm: Callable[[str, str], Answer],
        store: Callable[[Passkey], None],
        check_store: Callable[[], str | None],
    ) -> None:
        self._passkey = passkey
        self._confirm = confirm
        self._store = store
        self._check_store = check_store

    def handle(self, request: bytes) -> Response:
        """The CTAP2 response to ``request`` (a command byte, then CBOR), and
        a :class:`Result` when it was the one request: a ``makeCredential``
        or a ``getAssertion`` that is not an ``up: false`` probe. A malformed
        ``makeCredential`` or ``getAssertion`` is the one request too."""
        if not request:
            return _error(ERR.INVALID_LENGTH), None
        cmd = request[0]
        if cmd == Ctap2.CMD.GET_INFO:
            return _ok(_INFO), None
        if cmd not in (Ctap2.CMD.MAKE_CREDENTIAL, Ctap2.CMD.GET_ASSERTION):
            return _error(ERR.INVALID_COMMAND), None
        try:
            params = _decode(request[1:])
            if cmd == Ctap2.CMD.MAKE_CREDENTIAL:
                return self._register(params)
            return self._sign(params)
        except _BadRequest as bad:
            return _error(bad.code), Result(
                False, f"the browser's request is malformed ({bad.code.name})"
            )

    def _register(self, params: dict) -> Response:
        _client_data_hash(params, _MC_CLIENT_DATA_HASH)  # attestation `none` signs nothing
        rp_id = _required(_param(params, _MC_RP, dict), "id", str)
        user_handle = _required(_param(params, _MC_USER, dict), "id", bytes)
        algorithms = _param(params, _MC_PARAMS, list)
        if _wants_uv(params, _MC_OPTIONS, _MC_PIN_AUTH):
            return _uv_required(rp_id)
        if not any(
            isinstance(a, dict)
            and a.get("type") == "public-key"
            and a.get("alg") == ES256.ALGORITHM
            for a in algorithms
        ):
            return _error(ERR.UNSUPPORTED_ALGORITHM), Result(
                False, f"{rp_id} accepts no ES256 key, the one kind km makes"
            )
        old = self._passkey
        if old is not None and _names(_optional(params, _MC_EXCLUDE, list), old.credential_id):
            return _error(ERR.CREDENTIAL_EXCLUDED), Result(
                False, f"{rp_id} already has this login's passkey"
            )
        if rp_id == _TOUCH_CHECK_RP_ID:
            # Checked after every check of the request, so a touch check that
            # another site would get an error for gets the same error. Chrome
            # counts a success as the touch; km stores nothing and asks nothing.
            key = ec.generate_private_key(ec.SECP256R1())
            return _attestation(rp_id, os.urandom(_CREDENTIAL_ID_BYTES), key), Result(
                False,
                "the browser sent a touch check (site .dummy), not a request to register or "
                "sign in: the site's request needs what km key does not offer, such as user "
                "verification or a discoverable passkey; nothing stored",
            )
        refusal = self._check_store()
        if refusal is not None:
            return _error(ERR.OPERATION_DENIED), Result(False, refusal)
        replaces = f", replacing the stored passkey for {old.rp_id}" if old else ""
        answer = self._confirm(rp_id, f"register a new passkey{replaces}")
        if answer is not Answer.APPROVE:
            return _refused(answer)
        private_key = ec.generate_private_key(ec.SECP256R1())
        passkey = Passkey(rp_id, os.urandom(_CREDENTIAL_ID_BYTES), user_handle, private_key)
        try:
            self._store(passkey)
        except Exception as err:  # noqa: BLE001 -- the site never gets a passkey km did not store
            return _error(ERR.OPERATION_DENIED), Result(
                False, f"cannot store the passkey: {describe_error(err)}"
            )
        return _attestation(rp_id, passkey.credential_id, private_key), Result(
            True, f"stored a new passkey for {rp_id}{replaces}"
        )

    def _sign(self, params: dict) -> Response:
        rp_id = _required(params, _GA_RP_ID, str)
        client_data_hash = _client_data_hash(params, _GA_CLIENT_DATA_HASH)
        allow = _optional(params, _GA_ALLOW, list)
        options = _optional(params, _GA_OPTIONS, dict)
        probe = options.get("up") is False

        def counted(response: Response) -> Response:
            return (response[0], None) if probe else response

        if _wants_uv(params, _GA_OPTIONS, _GA_PIN_AUTH):
            return counted(_uv_required(rp_id))
        stored = self._passkey
        if stored is None:
            return counted(_no_credentials(f"{rp_id} asked for a passkey; this login has none"))
        if stored.rp_id != rp_id:
            return counted(
                _no_credentials(
                    f"{rp_id} asked for a passkey; the stored one is for {stored.rp_id}, "
                    "not this site"
                )
            )
        if allow and not _names(allow, stored.credential_id):
            return counted(
                _no_credentials(
                    f"{rp_id} asked for another passkey; the stored one is for this site"
                )
            )
        if not probe:
            answer = self._confirm(rp_id, "sign in with the stored passkey, which is for this site")
            if answer is not Answer.APPROVE:
                return _refused(answer)
        auth_data = AuthenticatorData.create(_rp_id_hash(rp_id), FLAG(0) if probe else FLAG.UP, 0)
        signature = stored.private_key.sign(auth_data + client_data_hash, ec.ECDSA(hashes.SHA256()))
        response = {
            1: {"type": "public-key", "id": stored.credential_id},
            2: auth_data,
            3: signature,
        }
        if not allow:
            response[4] = {"id": stored.user_handle}
        return counted((_ok(response), Result(True, f"signed in to {rp_id}")))


def _decode(body: bytes) -> dict:
    try:
        params = cbor.decode(body)
    except Exception:  # noqa: BLE001 -- fido2.cbor names no errors; each one is the browser's bytes
        raise _BadRequest(ERR.INVALID_CBOR) from None
    if not isinstance(params, dict):
        raise _BadRequest(ERR.INVALID_CBOR)
    return params


def _param(params: dict, key: Any, kind: type) -> Any:
    if key not in params:
        raise _BadRequest(ERR.MISSING_PARAMETER)
    if not isinstance(params[key], kind):
        raise _BadRequest(ERR.INVALID_CBOR)
    return params[key]


def _required(params: dict, key: Any, kind: type) -> Any:
    """A parameter that names something (a site, a user) and so must not
    be empty: an empty site or user would make a passkey that
    ``login.passkey``'s schema refuses."""
    value = _param(params, key, kind)
    if not (value.strip() if isinstance(value, str) else value):
        raise _BadRequest(ERR.INVALID_PARAMETER)
    return value


def _client_data_hash(params: dict, key: int) -> bytes:
    """The ``clientDataHash`` parameter: a SHA-256, so exactly 32 bytes."""
    value = _param(params, key, bytes)
    if len(value) != _CLIENT_DATA_HASH_BYTES:
        raise _BadRequest(ERR.INVALID_LENGTH)
    return value


def _optional(params: dict, key: int, kind: type) -> Any:
    return _param(params, key, kind) if key in params else kind()


def _wants_uv(params: dict, options_key: int, pin_auth_key: int) -> bool:
    return _optional(params, options_key, dict).get("uv") is True or pin_auth_key in params


def _names(descriptors: list, credential_id: bytes) -> bool:
    return any(isinstance(d, dict) and d.get("id") == credential_id for d in descriptors)


def _rp_id_hash(rp_id: str) -> bytes:
    return hashlib.sha256(rp_id.encode("utf-8")).digest()


def _attestation(
    rp_id: str, credential_id: bytes, private_key: ec.EllipticCurvePrivateKey
) -> bytes:
    """The makeCredential response for a new key: attestation `none`, flags
    UP and AT, counter 0."""
    credential = AttestedCredentialData.create(
        bytes(Aaguid.NONE), credential_id, ES256.from_cryptography_key(private_key.public_key())
    )
    auth_data = AuthenticatorData.create(_rp_id_hash(rp_id), FLAG.UP | FLAG.AT, 0, credential)
    return _ok({1: "none", 2: auth_data, 3: {}})


def _ok(response: Mapping) -> bytes:
    return b"\0" + cbor.encode(response)


def _error(code: int) -> bytes:
    return bytes([code])


def _uv_required(rp_id: str) -> Response:
    return _error(ERR.UNSUPPORTED_OPTION), Result(
        False,
        f"{rp_id} requires user verification (a PIN or biometric), which km key does not offer",
    )


def _no_credentials(line: str) -> Response:
    return _error(ERR.NO_CREDENTIALS), Result(False, line)


def _refused(answer: Answer) -> Response:
    code, line = _REFUSALS[answer]
    return _error(code), Result(False, line)
