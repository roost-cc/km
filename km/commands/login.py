"""km login — open a login's page or start its command, and copy its fields on keypress
or answer a security key request."""

from __future__ import annotations

import argparse


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "login",
        help=(
            "open the login url or start the login command of manifest <slug>, "
            "then copy username, password or MFA token on keypress, "
            "or answer a security key request"
        ),
    )
    p.add_argument(
        "slug",
        help="slug of a manifest with a `login:` block (manifests/<slug>.yaml)",
    )
    p.add_argument(
        "--no-open",
        action="store_true",
        help="do not open the login url or start the login command",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._login import run as impl

    return impl(args)
