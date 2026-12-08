"""km exec — run a command with secrets of a manifest in its environment."""

from __future__ import annotations

import argparse


class _Command(argparse.Action):
    """Stores the command without km's leading ``--``. Python 3.12.7 and
    3.13.1 remove that ``--`` from a PARSER positional; 3.12.0-3.12.6 and
    3.13.0 keep it. No command is named ``--``, so removing every leading
    ``--`` gives the same command on every release."""

    def __call__(self, parser, namespace, values, option_string=None) -> None:
        while values[:1] == ["--"]:
            values = values[1:]
        if not values:
            parser.error("the following arguments are required: COMMAND")
        setattr(namespace, self.dest, values)


def add_parser(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "exec",
        usage="%(prog)s [-h] --env NAME=SECRET [--env NAME=SECRET ...] slug -- COMMAND [ARG ...]",
        help=(
            "run COMMAND with secrets of manifest <slug> in its environment; "
            "km exits with the command's exit code"
        ),
    )
    p.add_argument(
        "slug",
        help="slug of the manifest that holds the secrets (manifests/<slug>.yaml)",
    )
    p.add_argument(
        "--env",
        action="append",
        required=True,
        metavar="NAME=SECRET",
        help="set the variable NAME to the manifest's secret SECRET (repeatable)",
    )
    # PARSER (``A...``), not "+": argparse removes a "--" from inside a
    # "+" positional's arguments, but from a PARSER positional's at most
    # the leading "--", and only on some releases (see _Command).
    # The command's own "--" and options (for example `--env`) then reach
    # it unchanged, with or without the separator. _Command removes km's
    # leading "--".
    p.add_argument(
        "command",
        nargs=argparse.PARSER,
        action=_Command,
        metavar="COMMAND",
        help="the command and its arguments, after `--`",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from km.commands._exec import run as impl

    return impl(args)
