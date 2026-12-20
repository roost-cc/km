"""A km project: a directory that holds the marker ``.km`` (F-230 D1) and
its ``config.yaml``.

:func:`km.location.find_project` finds the project; each command loads
the config that it names and binds the project with :func:`load_project`
from that loaded config's directory. This module does not load the config
itself (see :mod:`km.config`). Publisher- and producer-specific
configuration (e.g. Infisical workspace id, AWS profile) lives inside
the loaded config — the ``Project`` itself carries no publisher state.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from km.refs import CONFIG_FILENAME


@dataclass(frozen=True)
class Project:
    """A project directory: it holds ``.km`` and ``config.yaml``."""

    dir: Path

    @property
    def name(self) -> str:
        return self.dir.name


def load_project(dir_path: Path) -> Project:
    """Bind a Project to a directory known to contain ``config.yaml``."""
    if not (dir_path / CONFIG_FILENAME).is_file():
        sys.stderr.write(f"{dir_path}: missing {CONFIG_FILENAME}\n")
        raise SystemExit(2)
    return Project(dir=dir_path.resolve())
