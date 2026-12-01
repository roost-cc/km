"""Unit tests for km.fileio."""

from __future__ import annotations

import fcntl
import os
import stat
from pathlib import Path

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
