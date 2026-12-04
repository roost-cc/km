"""km init — write a new credentials project (F-180 D4)."""

from __future__ import annotations

import argparse


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "init",
        help=(
            "write a new credentials project: config.yaml of the newest schema and its "
            "directories; refuses a directory that has a config.yaml"
        ),
    )
    p.add_argument(
        "dir",
        nargs="?",
        default=".",
        metavar="DIR",
        help="the project directory (default: the current directory)",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._scaffold import init

    return init(args)
