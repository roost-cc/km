"""km init — write a new credentials project in a new git repo (F-180 D4)."""

from __future__ import annotations

import argparse

SUMMARY = (
    "write a new credentials project in a missing or empty directory: config.yaml of the "
    "newest schema and its directories, in a new git repo with git-crypt, with the first commit"
)


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    # The same text in `km --help` and in `km init --help`.
    p = subparsers.add_parser("init", help=SUMMARY, description=SUMMARY)
    p.add_argument(
        "dir",
        nargs="?",
        default=".",
        metavar="DIR",
        help="the project directory (default: the current directory)",
    )
    p.add_argument(
        "--gpg",
        action="append",
        default=[],
        metavar="ID",
        help="also give the repo's key to this GPG user (git-crypt add-gpg-user); may be repeated",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._scaffold import init

    return init(args)
