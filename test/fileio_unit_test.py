"""Unit tests for km.fileio."""

from __future__ import annotations

import fcntl
import os
import stat
from pathlib import Path

import pytest

from km import fileio


def test_each_stage_has_its_own_path(tmp_path: Path) -> None:
    target = tmp_path / "f.yaml"
    one = fileio.stage_beside(target, "1", mode=None)
    two = fileio.stage_beside(target, "2", mode=None)
    assert one != two
    assert {one.parent, two.parent} == {tmp_path}
    assert (one.read_text(), two.read_text()) == ("1", "2")


def test_stage_mode_is_plain_open_or_exact(tmp_path: Path) -> None:
    old = os.umask(0o022)
    try:
        plain = fileio.stage_beside(tmp_path / "a", "x", mode=None)
        exact = fileio.stage_beside(tmp_path / "b", "x", mode=0o640)
    finally:
        os.umask(old)
    assert stat.S_IMODE(plain.stat().st_mode) == 0o644
    assert stat.S_IMODE(exact.stat().st_mode) == 0o640


@pytest.mark.parametrize("mode", [0o600, 0o640, 0o1755, 0o2755, 0o4755, 0o6755])
@pytest.mark.parametrize("writer", ["stage_beside", "write_replacing"])
def test_integer_mode_survives_the_write(tmp_path: Path, writer: str, mode: int) -> None:
    target = tmp_path / "f.yaml"
    if writer == "stage_beside":
        written = fileio.stage_beside(target, "x" * 100_000, mode=mode)
    else:
        fileio.write_replacing(target, "x" * 100_000, mode=mode)
        written = target
    assert stat.S_IMODE(written.stat().st_mode) == mode


def test_locked_is_reentrant_within_a_thread(tmp_path: Path) -> None:
    with fileio.locked([tmp_path / "d"]), fileio.locked([tmp_path / "d", tmp_path / "e"]):
        assert (tmp_path / "e").is_dir()


def test_locked_holds_one_directory_by_two_paths_until_the_outer_exit(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)

    def free() -> bool:
        fd = os.open(real, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
        finally:
            os.close(fd)

    with fileio.locked([real]):
        with fileio.locked([link]):
            assert not free()
        assert not free()
    assert free()
