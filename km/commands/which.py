"""km which — print the directory of the project that km uses (F-230 D9)."""

from __future__ import annotations

import argparse
import sys


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("which", help="print the directory of the project that km uses")
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands import write_paths
    from km.location import find_project

    write_paths(sys.stdout, f"{find_project(args.config).dir}\n")
    return 0
