"""Interactive producer — login menu + paste-back.

Operator-driven rotation. For each rotation-group invocation:

1. **Login menu** (only when the manifest's effective login has a
   ``url``; ``ctx.login``, F-56 D2): the ``km login`` menu
   (``km.login_menu``) opens the URL and copies its ``id``, ``password``
   or a fresh TOTP from its ``mfa`` on keypress until the operator
   continues. When the login has a ``passkey``, its ``k`` answers one
   security key sign-in (``ctx.security_key``, set by `km rotate`); it
   never registers a passkey. Ctrl-C or
   Ctrl-D in the menu aborts the group (``ProducerContractError``).
2. **Paste-back**: prompt ``Enter new <name>:`` once per secret in the
   group; collect new values. A ``multiline: true`` entry reads lines
   until a line holding only ``.`` (S-961). A secret that
   ``ctx.from_files`` names (`km rotate --from-file`) is read from its
   file instead of a prompt. Empty input on any secret aborts the
   group (``ProducerContractError``).
3. **Return** a list of Secrets for the rotate command to write into
   the manifest's ``secrets:`` block.
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import sys
import termios
import tty
from collections.abc import Iterator, Mapping
from pathlib import Path

from km.errors import describe_error
from km.login_menu import MenuExit, NotATTY, run_login_menu
from km.producers.contract import ManifestEntry, Producer, ProducerContractError, Secret

_END = "."


def _empty(name: str) -> ProducerContractError:
    return ProducerContractError(
        f"interactive producer: empty value for {name!r} — aborting group (no partial-rotate writes)"
    )


def _closed(name: str) -> ProducerContractError:
    return ProducerContractError(f"interactive producer: stdin closed before {name!r} entered")


def _trim_blank(lines: list[str]) -> list[str]:
    """``lines`` without its leading and trailing blank lines."""
    start = next((i for i, line in enumerate(lines) if line.strip()), len(lines))
    end = next((i for i in range(len(lines), start, -1) if lines[i - 1].strip()), start)
    return lines[start:end]


@contextlib.contextmanager
def _no_echo() -> Iterator[None]:
    """Turn off the echo of the terminal on stdin, if stdin is one, so a
    pasted value stays out of the terminal's transcript. The terminal's
    earlier settings come back on every exit. Set with TCSANOW, as
    :mod:`km.login_menu` does, so a line typed ahead is kept."""
    try:
        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
    except (OSError, ValueError, termios.error):
        yield
        return
    quiet = list(saved)
    quiet[tty.LFLAG] &= ~termios.ECHO
    termios.tcsetattr(fd, termios.TCSANOW, quiet)
    try:
        yield
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def _read_multiline(name: str) -> str:
    """Read lines until one that is exactly ``.``, with the terminal's
    echo off (:func:`_no_echo`); the value is the lines between the outer
    blank lines, each without its trailing ``\\r``, joined with ``\\n``
    and ended with one ``\\n``."""
    lines: list[str] = []
    with _no_echo():
        sys.stdout.write(f'  Enter new {name} (end with a line holding only "{_END}"):\n')
        while True:
            try:
                line = input("").rstrip("\r")
            except EOFError as exc:
                raise _closed(name) from exc
            if line == _END:
                break
            lines.append(line)
    lines = _trim_blank(lines)
    if not lines:
        raise _empty(name)
    return "\n".join(lines) + "\n"


def _read_regular_file(path: Path) -> bytes:
    """The bytes of ``path``. `km rotate` checked it before the login
    menu, but it may have changed since. The open does not wait for a
    writer, as it would for a FIFO, and a file that is not a regular
    file is refused before the read. ``open`` owns the descriptor from
    its ``opener`` on, so it closes it also when it refuses a directory."""
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        return f.read()


def _read_file_value(entry: ManifestEntry, path: Path) -> str:
    """The value of ``entry`` from ``path``, read as UTF-8: verbatim with
    a final ``\\n`` for a multi-line entry, stripped for a single-line
    one. Each ``\\r\\n`` becomes ``\\n``; any other ``\\r`` stays."""
    sys.stdout.write(f"  {entry.name}: read from {path}\n")
    try:
        text = _read_regular_file(path).decode("utf-8").replace("\r\n", "\n")
    except (OSError, UnicodeDecodeError) as err:
        raise ProducerContractError(
            f"interactive producer: cannot read {path} for {entry.name!r}: {describe_error(err)}"
        ) from err
    if not text.strip():
        raise _empty(entry.name)
    if not entry.multiline:
        return text.strip()
    return text if text.endswith("\n") else text + "\n"


def _read_single(name: str) -> str:
    try:
        value = input(f"  Enter new {name}: ").strip()
    except EOFError as exc:
        raise _closed(name) from exc
    if not value:
        raise _empty(name)
    return value


def _extract_anchor_section(text: str, anchor: str) -> str | None:
    target = anchor.strip().lower()
    lines = text.splitlines()
    out: list[str] = []
    in_section = False
    for line in lines:
        stripped = line.strip()
        if stripped.lower().startswith("### ") and stripped[4:].strip().lower() == target:
            in_section = True
            out.append(line)
            continue
        if in_section:
            if line.startswith(("### ", "## ", "# ")):
                break
            out.append(line)
    return "\n".join(out) if out else None


def _print_runbook(manifest_path: Path, runbook_ref: str) -> None:
    rb_path, _, anchor = runbook_ref.partition("#")
    project_dir: Path | None = None
    for d in (manifest_path.parent, *manifest_path.parents):
        if (d / "config.yaml").is_file():
            project_dir = d
            break
    candidates: list[Path] = []
    if project_dir is not None:
        candidates.append(project_dir / rb_path)
        candidates.append(project_dir.parent / rb_path)
    candidates.append(manifest_path.parent / rb_path)
    rb_file = next((p for p in candidates if p.is_file()), None)
    if rb_file is None:
        sys.stderr.write(f"warn: runbook not found: {runbook_ref}\n")
        return
    text = rb_file.read_text(encoding="utf-8")
    if anchor:
        section = _extract_anchor_section(text, anchor)
        if section:
            sys.stdout.write(f"\n--- runbook section #{anchor} ({rb_path}) ---\n{section}\n\n")
            return
        sys.stderr.write(f"warn: anchor '#{anchor}' not found in {rb_path}; printing whole file\n")
    sys.stdout.write(f"\n--- runbook {rb_path} ---\n{text}\n")


class Interactive(Producer):
    def produce(self, entries, ctx):
        if not entries:
            return []
        manifest_path = entries[0].manifest_path

        runbook = (ctx.manifest.get("rotation") or {}).get("runbook")
        if isinstance(runbook, str) and runbook:
            _print_runbook(manifest_path, runbook)

        login = ctx.login
        url = login.get("url") if isinstance(login, Mapping) else None
        if isinstance(url, str) and url.strip():
            # The menu clears the clipboard when km exits, after paste-back.
            try:
                result = run_login_menu(
                    dict(login),
                    manifest_path.stem,
                    open_login=True,
                    exit_label="continue to new values",
                    security_key=ctx.security_key,
                )
            except NotATTY:
                raise ProducerContractError(
                    "interactive producer: the login step needs an interactive terminal"
                ) from None
            if result is MenuExit.ABORT:
                raise ProducerContractError("interactive producer: login aborted")

        results: list[Secret] = []
        sys.stdout.write(f"\nPaste new values for group '{entries[0].group_name}' ({manifest_path.name}):\n")
        for e in entries:
            path = ctx.from_files.get(e.name)
            if path is not None:
                value = _read_file_value(e, path)
            elif e.multiline:
                value = _read_multiline(e.name)
            else:
                value = _read_single(e.name)
            results.append(Secret(name=e.name, value=value))
        return results
