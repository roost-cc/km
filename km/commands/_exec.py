"""`km exec` implementation.

Runs a command with secrets of ``<project>/<directories.manifests>/<slug>.yaml``
in its environment (S-1876). Each ``--env NAME=<secret>`` sets the
variable ``NAME`` to the value of ``secrets.<secret>``; the command gets
the rest of km's environment too. km replaces itself with the command
(:func:`os.execvpe`), so the command's exit code, signals and output are
its own. km writes nothing when the command starts, puts no secret in an
argument, and no message names a value.
"""

from __future__ import annotations

import argparse
import os
import re
import signal
from collections.abc import Callable
from typing import NoReturn

from km.commands._manifests import is_scalar, load_or_report, manifest_secrets, resolve_slug
from km.config import load as load_config
from km.config import resolve_config_path
from km.errors import describe_error
from km.errors import report_error as _error
from km.project import load_project

# A POSIX environment variable name.
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# env(1)'s exit codes when the command cannot run: not found, and found
# but not started.
_NOT_FOUND = 127
_CANNOT_RUN = 126


def _execvpe(file: str, argv: list[str], env: dict[str, str]) -> NoReturn:
    """:func:`os.execvpe` with ``SIGPIPE`` and ``SIGXFSZ`` at their default
    action. Python ignores both at startup, and an exec keeps an ignored
    signal ignored. Unlike ``env(1)``, km also sets the default action
    when km's caller ignored the signal. If the exec fails, km's own
    actions come back."""
    old = {s: signal.signal(s, signal.SIG_DFL) for s in (signal.SIGPIPE, signal.SIGXFSZ)}
    try:
        os.execvpe(file, argv, env)
    finally:
        for s, action in old.items():
            signal.signal(s, action)


def _variables(flags: list[str]) -> dict[str, str] | None:
    """``--env`` flags as variable name → secret name, or None after
    printing the error for the first bad flag."""
    out: dict[str, str] = {}
    for flag in flags:
        name, sep, secret = flag.partition("=")
        if not sep or not secret:
            problem = f"--env {flag!r}: expected NAME=<secret>"
        elif not _NAME.fullmatch(name):
            problem = f"--env {flag!r}: {name!r} is not a variable name"
        elif name in out:
            problem = f"--env sets {name!r} twice"
        else:
            out[name] = secret
            continue
        _error(problem)
        return None
    return out


def _unfit_for_env(value: str) -> str | None:
    """Why ``value`` cannot be an environment variable's value, or None.
    The text never quotes the value."""
    if "\0" in value:
        return "holds a NUL byte, which no environment variable can hold"
    try:
        os.fsencode(value)
    except UnicodeEncodeError:
        return "holds a character that the environment cannot encode"
    return None


def run(
    args: argparse.Namespace,
    *,
    execvpe: Callable[[str, list[str], dict[str, str]], NoReturn] = _execvpe,
) -> int:
    variables = _variables(args.env)
    if variables is None:
        return 2
    if not args.command[0]:
        _error("the command name is empty")
        return 2

    cfg = load_config(resolve_config_path(args.config))
    project = load_project(cfg.project_dir)
    path = resolve_slug(project, cfg, args.slug)
    loaded, parsed = load_or_report(cfg.loader, path)
    if not loaded:
        return 2
    secrets = manifest_secrets(parsed or {})

    problems = []
    for secret in dict.fromkeys(variables.values()):
        if secret not in secrets:
            have = ", ".join(sorted(secrets)) or "(none)"
            problems.append(f"{path}: no secret {secret!r} in `secrets:` (have: {have})")
        elif not is_scalar(raw := parsed["secrets"][secret]):
            problems.append(
                f"{path}: secret {secret!r} must be a scalar (got {type(raw).__name__})"
            )
        elif secrets[secret] == "":
            problems.append(f"{path}: secret {secret!r} is empty")
        elif unfit := _unfit_for_env(secrets[secret]):
            problems.append(f"{path}: secret {secret!r} {unfit}")
    for p in problems:
        _error(p)
    if problems:
        return 2

    env = {**os.environ, **{name: secrets[s] for name, s in variables.items()}}
    try:
        execvpe(args.command[0], args.command, env)
    except OSError as e:
        # Only errno and strerror: the filename can be built from a
        # secret, for example a PATH that `--env` set.
        _error(f"cannot run {args.command[0]!r}: {describe_error(OSError(e.errno, e.strerror))}")
        return _NOT_FOUND if isinstance(e, FileNotFoundError) else _CANNOT_RUN
