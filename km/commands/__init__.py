"""The subcommands of `km`, the options that several of them share, and how they print a path."""

from __future__ import annotations

import argparse
import os
from typing import TextIO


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


def write_paths(stream: TextIO, text: str) -> None:
    """Write ``text``, which holds paths, to ``stream`` as the bytes that the file system holds
    (:func:`os.fsencode`). A name that is not UTF-8 reaches Python as surrogate escapes, which a
    strict text stream refuses; the bytes always pass."""
    stream.flush()
    stream.buffer.write(os.fsencode(text))
    stream.buffer.flush()
