"""km new — write one manifest from a template of km (F-180 D4)."""

from __future__ import annotations

import argparse

from km.commands import add_yes_option


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "new",
        help=(
            "write manifests/<slug>.yaml from km's template of a kind, for the project's "
            "schema; refuses an existing file"
        ),
    )
    p.add_argument(
        "kind",
        choices=("login", "vendor"),
        help="`login`: one login and its password; `vendor`: secrets and their rotation",
    )
    p.add_argument("slug", help="the new manifest's slug, such as `example-user` or `a/b`")
    add_yes_option(p)
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._scaffold import new

    return new(args)
