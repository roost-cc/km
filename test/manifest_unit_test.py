"""Unit tests for km.manifest: manifest files and their slugs."""

from __future__ import annotations

from pathlib import Path

import pytest

from km.manifest import (
    is_slug,
    manifest_files,
    manifest_path,
)

# ---------- slugs (F-177 D14) ----------


@pytest.mark.parametrize("slug", ["apple-user", "infisical/local", "a/b/c.d", "_private"])
def test_is_slug(slug: str) -> None:
    assert is_slug(slug)


@pytest.mark.parametrize(
    "slug",
    [
        "",
        "/",
        "a//b",
        "/a",
        "a/",
        "..",
        "../a",
        "a/../b",
        "a/..",
        ".hidden",
        "a/.hidden",
        "a\\b",
        "_template",
        "a/_template",
        None,
        42,
    ],
)
def test_a_bad_slug_names_no_manifest(tmp_path: Path, slug: object) -> None:
    """An empty segment, a segment that starts with `.` (so `..`), a `\\`
    or the template's name is not a slug, even where a file matches."""
    manifests = tmp_path / "manifests"
    for rel in (
        "manifests/a.yaml",
        "manifests/b.yaml",
        "manifests/a/b.yaml",
        "manifests/.hidden.yaml",
        "manifests/a/.hidden.yaml",
        "manifests/_template.yaml",
        "manifests/a/_template.yaml",
        "a.yaml",
    ):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("service: x\n")
    assert not is_slug(slug)
    assert manifest_path(manifests, slug) is None
    assert slug not in manifest_files(manifests)


def test_manifest_files_maps_every_manifest_to_its_path_slug(tmp_path: Path) -> None:
    files = {
        "apple-user.yaml": "flat",
        "infisical/local.yaml": "nested",
        "infisical/deep/stage.yaml": "deeper",
        "_template.yaml": "template",
        "infisical/_template.yaml": "nested template",
        ".hidden.yaml": "dot file",
        ".git/config.yaml": "dot directory",
        "notes.md": "not yaml",
    }
    for rel, body in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(f"service: {body}\n")
    found = manifest_files(tmp_path)
    assert found == {
        "apple-user": tmp_path / "apple-user.yaml",
        "infisical/deep/stage": tmp_path / "infisical/deep/stage.yaml",
        "infisical/local": tmp_path / "infisical/local.yaml",
    }
    for slug, path in found.items():
        assert manifest_path(tmp_path, slug) == path
    assert manifest_path(tmp_path, "infisical/missing") is None


def test_manifest_files_of_a_missing_directory_is_empty(tmp_path: Path) -> None:
    assert manifest_files(tmp_path / "nope") == {}
