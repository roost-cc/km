"""km exec — run a command with secrets of a manifest in its environment."""

from __future__ import annotations

import argparse


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "exec",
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
    p.add_argument(
        "command",
        nargs="+",
        metavar="COMMAND",
        help="the command and its arguments, after `--`",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._exec import run as impl

    return impl(args)
