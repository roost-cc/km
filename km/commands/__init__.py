"""The subcommands of `km`, and the options that several of them share."""

from __future__ import annotations

import argparse


def add_yes_option(parser: argparse.ArgumentParser) -> None:
    """``-y/--yes`` of each command that writes to the project (F-230 D7)."""
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help=(
            "do not ask before a write to a project that km found by its search; without -y, km asks "
            "on the terminal, and with no terminal on stdin it writes nothing and exits 2"
        ),
    )
