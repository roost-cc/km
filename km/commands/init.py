"""km init — write a new credentials project in a new git repo (F-180 D4),
or mark an existing one with the marker file (F-230 D4)."""

from __future__ import annotations

import argparse

from km.refs import CONFIG_FILENAME, MARKER

SUMMARY = (
    f"set up the credentials project in DIR, by what DIR holds. With {MARKER}: do nothing. "
    f"With {CONFIG_FILENAME} and no {MARKER}: write {MARKER} and commit only it, if DIR is the top "
    f"of a git repo with nothing staged (staged changes: refuse; no repo there: write {MARKER}, "
    "no commit). Missing or empty: write a new credentials project "
    f"({CONFIG_FILENAME} of the newest schema, its directories and {MARKER}) in a new git repo "
    "with git-crypt, with the first commit"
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
        help=(
            "when km init creates the project, also give the repo's key to this GPG user "
            "(git-crypt add-gpg-user); may be repeated; not used for a project that exists"
        ),
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._scaffold import init

    return init(args)
