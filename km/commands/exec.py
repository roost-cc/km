"""km exec — run a command with secrets of a manifest in its environment."""

from __future__ import annotations

import argparse


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "exec",
        usage="%(prog)s [-h] --env NAME=SECRET [--env NAME=SECRET ...] slug -- COMMAND [ARG ...]",
        help=(
            "run COMMAND with secrets of manifest <slug> in its environment; "
            "km exits with the command's exit code"
        ),
    )
    p.add_argument(
        "slug",
        help="slug of the manifest that holds the secrets (manifests/<slug>.yaml)",
    )
    p.add_argument(
        "--env",
        action="append",
        required=True,
        metavar="NAME=SECRET",
        help="set the variable NAME to the manifest's secret SECRET (repeatable)",
    )
    # PARSER (``A...``), not "+": argparse removes a "--" from inside a
    # "+" positional's arguments, but from a PARSER positional only the
    # leading "--". The command's own "--" and options (for example
    # `--env`) then reach it unchanged, with or without the separator.
    p.add_argument(
        "command",
        nargs=argparse.PARSER,
        metavar="COMMAND",
        help="the command and its arguments, after `--`",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._exec import run as impl

    return impl(args)
