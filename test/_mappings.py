"""Write a project's mapping files in a test (F-181 D3)."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml


def write_mapping(proj: Path, slug: str, sections: Mapping[str, Any]) -> None:
    """Set the entry ``slug`` of ``mappings/<publisher>.yaml`` in ``proj``
    to the section, for each ``publisher → section`` of ``sections``. The
    other entries of each file stay."""
    for publisher, section in sections.items():
        path = proj / "mappings" / f"{publisher}.yaml"
        path.parent.mkdir(exist_ok=True)
        entries = (yaml.safe_load(path.read_text()) if path.exists() else None) or {}
        entries[slug] = section
        path.write_text(yaml.safe_dump(entries, sort_keys=False))
