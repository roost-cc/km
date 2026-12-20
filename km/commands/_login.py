"""`km login` implementation.

Resolves ``<project>/<directories.manifests>/<slug>.yaml``'s effective
login (F-56 D2) the way ``km mfa`` does, then hands it to the login menu,
whose ``k`` runs ``km key``'s exchange for the same slug. No field's value
is ever printed.
"""

from __future__ import annotations

import argparse

from km import login_menu, logins
from km.commands import _key
from km.config import load as load_config
from km.errors import report_error as _error
from km.location import find_project
from km.manifest import manifest_path
from km.project import load_project


def run(args: argparse.Namespace, **menu_io) -> int:
    """Run ``km login``. ``menu_io`` overrides the menu's injected I/O (tests)."""
    cfg = load_config(find_project(args.config).config)
    project = load_project(cfg.project_dir)
    manifests_dir = logins.manifests_dir(cfg, project)

    slug = args.slug
    try:
        login = logins.load(cfg.loader, manifests_dir, slug)
    except logins.LoginError as err:
        return _error(err.message)
    if login is None:
        return _error(logins.unknown_message(cfg.loader, slug, manifests_dir, None, "logins"))
    # A login's command is worth running with nothing to copy, and so is a
    # passkey for `k`; a url alone is not.
    starts_command = "command" in login and not args.no_open
    if not (login_menu.usable_fields(login) or starts_command or "passkey" in login):
        return _error(
            f"{manifest_path(manifests_dir, slug)}: no non-empty string "
            "`login.id`, `login.password` or `login.mfa`, and no `login.passkey`"
        )

    try:
        login_menu.run_login_menu(
            login,
            slug,
            open_login=not args.no_open,
            security_key=_key.menu_exchange(cfg, manifests_dir, slug, register=True),
            **menu_io,
        )
    except login_menu.NotATTY:
        return _error("km login needs an interactive terminal")
    return 0
