"""Unit tests for km.fileio."""

from __future__ import annotations

import errno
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


def _write_manifest(path: Path) -> str:
    from km.manifest_io import write_secrets
    from km.refs import Loader

    path.write_text('secrets:\n  key: ""\nrotation:\n  groups:\n    g: {}\n')
    write_secrets(Loader(path.parent), path, "g", {"key": "new"})
    return 'key: "new"'


def _write_target(path: Path) -> str:
    from km import targets

    targets._replace(targets.TargetValues(name="t", path=path, manifests={"m": {"k": "new"}}))
    return "k: new"


def _write_yaml_file(path: Path) -> str:
    from km.publishers.yaml_file import YamlFilePublisher

    path.write_text("value: old\n")
    pub = YamlFilePublisher({"files": {"one": str(path)}})
    pub.publish(
        manifest_path=Path("m.yaml"),
        env="dev",
        secrets={"a": "new"},
        section={"dev": {"a": "one:$.value"}},
        dry_run=False,
    )
    pub.apply(env="dev", dry_run=False)
    return "value: new"


def _write_template_output(path: Path) -> str:
    from km.publishers.template_file import TemplateFilePublisher

    (path.parent / "t.tmpl").write_text("V=${v}\n")
    pub = TemplateFilePublisher({"root": str(path.parent)})
    pub.templates_root = path.parent.resolve()
    section = [{"template": "t.tmpl", "output": path.name, "envs": {"dev": {"a": "v"}}}]
    result = pub.publish(
        manifest_path=Path("m.yaml"),
        env="dev",
        secrets={"a": "new"},
        section=section,
        dry_run=False,
    )
    assert result.failed == 0
    return "V=new"


@pytest.mark.parametrize(
    "writer", [_write_manifest, _write_target, _write_yaml_file, _write_template_output]
)
@pytest.mark.parametrize(
    ("name_max", "name_bytes"),
    [(255, n) for n in (233, 234, 241, 251, 255)] + [(143, n) for n in (120, 121, 140, 143)],
)
def test_writers_accept_valid_long_basenames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, writer, name_max: int, name_bytes: int
) -> None:
    """Every valid name stays writable on a file system with this limit."""
    real_open = os.open

    def open_(path, flags, *args, **kwargs):
        if len(os.fsencode(Path(path).name)) > name_max:
            raise OSError(errno.ENAMETOOLONG, "File name too long", str(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(fileio.os, "pathconf", lambda *_a: name_max)
    monkeypatch.setattr(fileio.os, "open", open_)
    path = tmp_path / ("a" * (name_bytes - 5) + ".yaml")
    assert writer(path) in path.read_text()
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith(".")) == []


@pytest.mark.parametrize(
    "name", ["f.yaml", "a" * 135 + ".yaml", "a" * 250 + ".yaml", "é" * 125 + ".yaml"]
)
@pytest.mark.parametrize("name_max", [143, 255, None])
def test_stage_name_fits_destination_name_limit(name: str, name_max: int | None) -> None:
    """None is the remote stage's case: the limit is unknown, the name fits."""
    limit = len(os.fsencode(name)) if name_max is None else name_max
    staged = fileio.stage_name(name, name_max)
    assert len(os.fsencode(staged)) <= max(limit, 22)
    assert staged.startswith(".") and staged.endswith(".tmp")
    if len(os.fsencode(name)) + 22 <= limit:
        assert staged.startswith(f".{name}.")
    assert staged != fileio.stage_name(name, name_max)


def test_stage_beside_closes_fd_when_fdopen_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[int] = []

    def fdopen(fd: int, *_a, **_k):
        seen.append(fd)
        raise OSError("fdopen failed")

    monkeypatch.setattr(fileio.os, "fdopen", fdopen)
    with pytest.raises(OSError, match="fdopen failed"):
        fileio.stage_beside(tmp_path / "f.yaml", "x", mode=None)
    with pytest.raises(OSError):
        os.fstat(seen[0])
    assert list(tmp_path.iterdir()) == []


_real_close = os.close


def _close_then_fail(fd: int) -> None:
    _real_close(fd)
    raise OSError("close failed")


class _StagingFile:
    """A staging file whose close fails after it closes the descriptor;
    its write fails too when ``fail_write`` is set."""

    def __init__(self, fd: int, *, fail_write: bool) -> None:
        self.fd, self.fail_write = fd, fail_write

    def write(self, _text: str) -> None:
        if self.fail_write:
            raise OSError("write failed")

    def flush(self) -> None:
        pass

    def fileno(self) -> int:
        return self.fd

    def close(self) -> None:
        _close_then_fail(self.fd)

    def __enter__(self) -> _StagingFile:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _fail_fdopen(*_a, **_k) -> None:
    raise OSError("fdopen failed")


def _fail_fchmod(*_a, **_k) -> None:
    raise OSError("fchmod failed")


@pytest.mark.parametrize(
    ("fails", "patches", "mode"),
    [
        ("fdopen", {"fdopen": _fail_fdopen, "close": _close_then_fail}, None),
        ("write", {"fdopen": lambda fd, *_a, **_k: _StagingFile(fd, fail_write=True)}, None),
        (
            "fchmod",
            {
                "fdopen": lambda fd, *_a, **_k: _StagingFile(fd, fail_write=False),
                "fchmod": _fail_fchmod,
            },
            0o600,
        ),
    ],
)
def test_stage_beside_keeps_primary_error_when_close_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails: str, patches: dict, mode: int | None
) -> None:
    with monkeypatch.context() as m:
        for name, fake in patches.items():
            m.setattr(fileio.os, name, fake)
        with pytest.raises(OSError, match=f"{fails} failed") as ei:
            fileio.stage_beside(tmp_path / "f.yaml", "x", mode=mode)
    assert any("close failed" in note for note in ei.value.__notes__)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("fails", ["flock", "body"])
def test_locked_keeps_flock_error_when_close_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails: str
) -> None:
    def flock(*_a, **_k) -> None:
        raise OSError("flock failed")

    with monkeypatch.context() as m:
        m.setattr(fileio.os, "close", _close_then_fail)
        if fails == "flock":
            m.setattr(fileio.fcntl, "flock", flock)
        with pytest.raises(OSError, match=f"{fails} failed") as ei:
            with fileio.locked([tmp_path]):
                raise OSError("body failed")
    assert any("close failed" in note for note in ei.value.__notes__)
    with fileio.locked([tmp_path]):  # the descriptor was closed: the lock is free
        pass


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
