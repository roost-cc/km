"""argparse dispatcher for the `km` CLI."""

from __future__ import annotations

import argparse
import sys

from km import __version__
from km.errors import describe_error
from km.errors import report_error as _error
from km.location import ENV_VAR
from km.refs import CONFIG_FILENAME, MARKER


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="km",
        description="Manifest-driven key-management CLI: rotate secrets and publish them to their stores.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help=(
            f"path to the project's {CONFIG_FILENAME}; its directory must hold {MARKER}, and km does not "
            "search (default: search for the project)"
        ),
    )
    parser.add_argument(
        "-C",
        "--dir",
        dest="project_dir",
        default=None,
        metavar="DIR",
        help=(
            f"directory to search from for the project: DIR or a directory above it holds {MARKER}, "
            f"or has one subdirectory that holds it; overrides ${ENV_VAR} and the cwd"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True, metavar="<command>")

    from km.commands import (
        exec,
        infisical,
        init,
        key,
        login,
        mfa,
        new,
        publish,
        rotate,
        validate,
        which,
    )

    init.add_parser(subparsers)
    new.add_parser(subparsers)
    which.add_parser(subparsers)
    validate.add_parser(subparsers)
    publish.add_parser(subparsers)
    rotate.add_parser(subparsers)
    infisical.add_parser(subparsers)
    mfa.add_parser(subparsers)
    login.add_parser(subparsers)
    key.add_parser(subparsers)
    exec.add_parser(subparsers)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    from km.location import set_cli_dir

    set_cli_dir(getattr(args, "project_dir", None))
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help(sys.stderr)
        return 2
    try:
        return int(func(args) or 0)
    except NotImplementedError as e:
        _error(describe_error(e))
        return 2
    except KeyboardInterrupt:
        sys.stderr.write("\naborted\n")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
