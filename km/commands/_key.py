"""`km key` implementation.

Resolves ``<project>/<directories.manifests>/<slug>.yaml``'s effective login
(F-56 D2) the way ``km login`` does, makes km a USB security key
(:mod:`km.uhid_device`, :mod:`km.ctaphid`) and answers one register or
sign-in request with the login's ``passkey`` (:mod:`km.security_key`), after
the operator approves it on the terminal. Then km removes the device and
exits. Status lines go to stderr and never hold a passkey value.
"""

from __future__ import annotations

import argparse
import contextlib
import select
import sys
import termios
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from typing import Protocol

from fido2.ctap import STATUS
from fido2.hid import CTAPHID

from km import ctaphid, login_menu, logins
from km.config import load as load_config
from km.config import resolve_config_path
from km.errors import describe_error
from km.manifest import manifest_path
from km.project import resolve_project
from km.security_key import Answer, Passkey, PasskeyError, SecurityKey

_POINTER = "/login/passkey"
_APPROVE_KEYS = (" ", "y")
# How long one step of the approval wait lasts: a keepalive per step.
_STEP = 0.1


class Keys(Protocol):
    """The operator's keyboard while ``km key`` runs."""

    def approval(self) -> AbstractContextManager[None]:
        """Hold the keyboard for one approval question."""

    def ready(self) -> str | None:
        """A key the operator pressed, or None when none is waiting."""


class TerminalKeys:
    """km's terminal while ``km key`` runs, in cbreak mode
    (:class:`km.login_menu.TerminalMode`). The signal keys are off only
    during an approval question, so Ctrl-C there reads as a key that
    denies, and Ctrl-C at any other time stops km. Raises
    :class:`km.login_menu.NotATTY` when stdin is not a terminal."""

    def __enter__(self) -> TerminalKeys:
        if not sys.stdin.isatty():
            raise login_menu.NotATTY("stdin is not a terminal")
        self._fd = sys.stdin.fileno()
        self._mode = login_menu.TerminalMode(self._fd)
        return self

    def __exit__(self, *exc: object) -> None:
        self._mode.restore()

    @contextlib.contextmanager
    def approval(self) -> Iterator[None]:
        # A key typed before the question does not answer it.
        termios.tcflush(self._fd, termios.TCIFLUSH)
        self._mode.typing(True)
        try:
            yield
        finally:
            self._mode.typing(False)

    def ready(self) -> str | None:
        if not select.select([self._fd], [], [], 0)[0]:
            return None
        return login_menu.read_key(self._fd)


def _error(msg: str) -> int:
    sys.stderr.write(f"error: {msg}\n")
    return 1


def _say(line: str, end: str = "\n") -> None:
    sys.stderr.write(f"{line}{end}")
    sys.stderr.flush()


def _uhid_device() -> AbstractContextManager[ctaphid.Transport]:
    from km.uhid_device import open_device

    return open_device()


def run(
    args: argparse.Namespace,
    *,
    open_device: Callable[[], AbstractContextManager[ctaphid.Transport]] = _uhid_device,
    keys: Callable[[], AbstractContextManager[Keys]] = TerminalKeys,
    now: Callable[[], float] = time.monotonic,
) -> int:
    cfg = load_config(resolve_config_path(args.config))
    project = resolve_project()
    manifests_dir = logins.manifests_dir(cfg, project)

    slug = args.slug
    try:
        login = logins.load(cfg.loader, manifests_dir, slug)
    except logins.LoginError as err:
        return _error(err.message)
    if login is None:
        return _error(logins.unknown_message(cfg.loader, slug, manifests_dir, None, "logins"))
    timeout = args.timeout or cfg.key_timeout_seconds
    if timeout is None:
        return _error(
            "config.yaml: key.timeout_seconds is required by km key (a positive number of seconds)"
        )
    path = manifest_path(manifests_dir, slug)
    try:
        with keys() as terminal:
            try:
                passkey = Passkey.from_login(login["passkey"]) if "passkey" in login else None
            except PasskeyError as err:
                return _error(f"{path}: {err.message}")
            return _serve(slug, cfg.loader.file(path), passkey, timeout, open_device, terminal, now)
    except login_menu.NotATTY:
        return _error("km key needs an interactive terminal")
    except OSError as err:
        return _error(describe_error(err))


def _serve(slug, file, passkey, timeout, open_device, terminal: Keys, now) -> int:
    """Run the device until the one request is answered or ``timeout``
    seconds pass."""
    with open_device() as transport:
        deadline = now() + timeout
        framer = ctaphid.Framer(transport)
        channel = 0  # the channel of the request in progress

        def confirm(site: str, note: str) -> Answer:
            _say(f"site: {site}")
            _say(note)
            _say("approve? [space/y] ", end="")
            with terminal.approval():
                answer = _wait(framer, channel, terminal, deadline, now)
            _say(answer.value)
            return answer

        def check_store() -> str | None:
            try:
                file.check_write(_POINTER)
            except Exception as err:  # noqa: BLE001 -- what the store would fail on
                return f"refused before asking: {describe_error(err)}"
            return None

        def store(new: Passkey) -> None:
            file.write({_POINTER: new.to_login()})

        key = SecurityKey(passkey, confirm=confirm, store=store, check_store=check_store)
        _say(f"{slug}: security key ready; waiting {timeout}s for a request")
        while True:
            left = deadline - now()
            if left <= 0:
                _say(f"{slug}: no request within {timeout}s")
                return 1
            request = framer.receive(min(left, _STEP))
            if request is None or request.cmd != CTAPHID.CBOR:
                continue
            channel = request.cid
            response, result = key.handle(request.payload)
            framer.send(request.cid, CTAPHID.CBOR, response)
            if result is not None:
                _say(f"{slug}: {result.line}")
                return 0 if result.ok else 1


def _wait(framer: ctaphid.Framer, channel: int, terminal: Keys, deadline: float, now) -> Answer:
    """Wait in steps of ``_STEP`` for the operator's key, the browser's
    ``CANCEL`` or the deadline. Each step sends a keepalive."""
    while True:
        if now() >= deadline:
            return Answer.TIMEOUT
        framer.send_keepalive(channel, STATUS.UPNEEDED)
        request = framer.receive(_STEP)
        if request is not None and request.cmd == CTAPHID.CANCEL:
            return Answer.CANCEL
        key = terminal.ready()
        if key is not None:
            return Answer.APPROVE if key in _APPROVE_KEYS else Answer.DENY
