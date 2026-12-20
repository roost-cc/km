"""km which — print the directory of the project that km uses (F-230 D9)."""

from __future__ import annotations

import argparse
import os
import sys


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("which", help="print the directory of the project that km uses")
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.location import find_project

    # The bytes as the file system holds them: a name that is not UTF-8 cannot pass the text stream
    sys.stdout.flush()
    sys.stdout.buffer.write(os.fsencode(find_project(args.config).dir) + b"\n")
    sys.stdout.buffer.flush()
    return 0
