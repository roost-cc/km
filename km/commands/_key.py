"""`km key` implementation.

Resolves ``<project>/<directories.manifests>/<slug>.yaml``'s effective login
(F-56 D2) the way ``km login`` does, makes km a USB security key
(:mod:`km.uhid_device`, :mod:`km.ctaphid`) and answers one register or
sign-in request with the login's ``passkey`` (:mod:`km.security_key`), after
the operator approves it on the terminal. Then km removes the device and
exits. Status lines go to stderr and never hold a passkey value.

:func:`exchange` is that one exchange. The ``k`` entry of ``km login``'s
menu and of the rotation menu runs it too (:func:`menu_exchange`), with
its lines on the menu's status line.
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
from pathlib import Path
from typing import Protocol

from fido2.ctap import STATUS
from fido2.hid import CTAPHID

from km import ctaphid, login_menu, logins
from km.config import LoadedConfig
from km.config import load as load_config
from km.errors import describe_error
from km.location import find_project
from km.manifest import manifest_path
from km.project import load_project
from km.security_key import Answer, Passkey, PasskeyError, SecurityKey

_POINTER = "/login/passkey"
_APPROVE_KEYS = (" ", "y")
# Why the rotation menu's exchange refuses a register: a rotation writes the
# manifest after the menu, so it never stores a passkey in the middle of one.
_NO_REGISTER = "the rotation menu does not register a passkey"
# How long one step of the approval wait lasts: a keepalive per step.
_STEP = 0.1


class Keys(Protocol):
    """The operator's keyboard while ``km key``, or a menu's ``k``, runs."""

    def approval(self) -> AbstractContextManager[None]:
        """Hold the keyboard for one approval question."""

    def ready(self) -> str | None:
        """A key the operator pressed, or None when none is waiting."""


class TerminalKeys:
    """km's terminal while ``km key``, or a menu's ``k``, runs, in cbreak mode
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
    cfg = load_config(find_project(args.config).config)
    project = load_project(cfg.project_dir)
    return exchange(
        cfg,
        logins.manifests_dir(cfg, project),
        args.slug,
        args.timeout,
        say=login_menu.say_line,
        open_device=open_device,
        keys=keys,
        now=now,
    )


def exchange(
    cfg: LoadedConfig,
    manifests_dir: Path,
    slug: str,
    timeout: int | None,
    *,
    say: Callable[[str], None],
    register: bool = True,
    open_device: Callable[[], AbstractContextManager[ctaphid.Transport]] = _uhid_device,
    keys: Callable[[], AbstractContextManager[Keys]] = TerminalKeys,
    now: Callable[[], float] = time.monotonic,
) -> int:
    """The one ``km key`` exchange, which ``km key`` and both login menus
    run: load ``slug``'s effective login, make the device, answer one
    register or sign-in request and remove the device. Each line, an error
    too, is one whole line through ``say``. ``timeout`` None uses
    ``key.timeout_seconds``. ``register`` False refuses a register before
    asking, so the exchange never writes the manifest. Returns 0 when the
    request succeeded, else 1."""

    def error(message: str) -> int:
        say(f"error: {message}")
        return 1

    try:
        login = logins.load(cfg.loader, manifests_dir, slug)
    except logins.LoginError as err:
        return error(err.message)
    if login is None:
        return error(logins.unknown_message(cfg.loader, slug, manifests_dir, None, "logins"))
    timeout = timeout or cfg.key_timeout_seconds
    if timeout is None:
        return error("config.yaml: key.timeout_seconds is required by km key (a positive number of seconds)")
    path = manifest_path(manifests_dir, slug)
    try:
        with keys() as terminal:
            try:
                passkey = Passkey.from_login(login["passkey"]) if "passkey" in login else None
            except PasskeyError as err:
                return error(f"{path}: {err.message}")
            file = cfg.loader.file(path)
            return _serve(slug, file, passkey, timeout, open_device, terminal, now, say, register)
    except login_menu.NotATTY:
        return error("km key needs an interactive terminal")
    except OSError as err:
        return error(describe_error(err))


def menu_exchange(
    cfg: LoadedConfig, manifests_dir: Path, slug: str, *, register: bool
) -> Callable[[Callable[[str], None]], bool]:
    """The login menu's ``k`` entry for ``slug``: given the menu's ``say``,
    it runs one :func:`exchange` and returns True when it succeeded.
    ``km login`` and ``km rotate`` both build theirs here."""
    return lambda say: exchange(cfg, manifests_dir, slug, None, say=say, register=register) == 0


def _serve(slug, file, passkey, timeout, open_device, terminal: Keys, now, say, register) -> int:
    """Run the device until the one request is answered or ``timeout``
    seconds pass."""
    with open_device() as transport:
        deadline = now() + timeout
        framer = ctaphid.Framer(transport)
        channel = 0  # the channel of the request in progress

        def confirm(site: str, note: str) -> Answer:
            say(f"{site}: {note}; approve? [space/y]")
            with terminal.approval():
                return _wait(framer, channel, terminal, deadline, now)

        def check_store() -> str | None:
            if not register:
                return f"refused before asking: {_NO_REGISTER}"
            try:
                file.check_write(_POINTER)
            except Exception as err:  # noqa: BLE001 -- what the store would fail on
                return f"refused before asking: {describe_error(err)}"
            return None

        def store(new: Passkey) -> None:
            file.write({_POINTER: new.to_login()})

        key = SecurityKey(passkey, confirm=confirm, store=store, check_store=check_store)
        say(f"{slug}: security key ready; waiting {timeout}s for a request")
        while True:
            left = deadline - now()
            if left <= 0:
                say(f"{slug}: no request within {timeout}s")
                return 1
            request = framer.receive(min(left, _STEP))
            if request is None or request.cmd != CTAPHID.CBOR:
                continue
            channel = request.cid
            response, result = key.handle(request.payload)
            framer.send(request.cid, CTAPHID.CBOR, response)
            if result is not None:
                say(f"{slug}: {result.line}")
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
