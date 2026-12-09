"""km key — act as a USB security key for one request of a login's site."""

from __future__ import annotations

import argparse


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value <= 0:
        raise argparse.ArgumentTypeError(f"not a positive integer: {text!r}")
    return value


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "key",
        help=(
            "act as a USB security key for one register or sign-in request, with the "
            "passkey of manifest <slug>'s login"
        ),
    )
    p.add_argument(
        "slug",
        help="slug of a manifest with a `login:` block (manifests/<slug>.yaml)",
    )
    p.add_argument(
        "--timeout",
        type=_positive_int,
        default=None,
        metavar="SECONDS",
        help="how long to wait for an approved request (overrides key.timeout_seconds)",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._key import run as impl

    return impl(args)
