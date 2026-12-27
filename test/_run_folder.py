"""The Infisical folder of one integration test run.

Each Infisical integration test writes under its own folder and its
teardown deletes that folder with all it holds, in one call that names
the folder. The folder name holds a random part, so two runs never
share a folder: a teardown deletes only what its own run wrote, also
when runs overlap or a run stops early. If the delete fails, the error
names the folder that stays.
"""

from __future__ import annotations

import uuid


def run_folder(prefix: str) -> str:
    """Return ``/<prefix>-<32 hex digits>``, a folder that no other run uses."""
    return f"/{prefix}-{uuid.uuid4().hex}"
