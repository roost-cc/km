"""km infisical — rotate one of a target's Infisical master keys."""

from __future__ import annotations

import argparse

from km.commands import add_yes_option


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "infisical",
        help="rotate a target's Infisical ENCRYPTION_KEY or AUTH_SECRET",
    )
    commands = p.add_subparsers(dest="infisical_command", required=True, metavar="<command>")
    for name, help_text in (
        (
            "rotate-encryption-key",
            "create a new ENCRYPTION_KEY on the instance, record it, render and restart",
        ),
        (
            "rotate-auth-secret",
            "record a new AUTH_SECRET, render and restart, then mint and record new tokens",
        ),
    ):
        c = commands.add_parser(name, help=help_text)
        c.add_argument("target", help="a target declared under `targets:` in config.yaml")
        c.add_argument(
            "--execute",
            action="store_true",
            help="actually rotate (default: dry-run)",
        )
        add_yes_option(c)
        c.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._infisical import run as impl

    return impl(args)
