"""`km init` and `km new` (F-180 D4): a project and manifests from km's templates.

The `km init` tests run the real `git`, `git-crypt` and `gpg` (S-2173), each
test with its own git configuration and GPG home, and fail without them.
"""

from __future__ import annotations

import email.message
import io
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from importlib.metadata import PackageNotFoundError
from pathlib import Path

import pytest
import yaml

from km import fileio, refs
from km.cli import main
from km.commands import _scaffold
from km.commands._validate import _validate_file
from km.config import DEFAULT_DIRECTORIES
from km.config import load as load_config
from km.project import load_project

_GITKEEPS_IN_ORDER = [f"{name}/.gitkeep" for name in DEFAULT_DIRECTORIES.values()]
_GITKEEPS = sorted(_GITKEEPS_IN_ORDER)


@pytest.fixture(autouse=True)
def git_config(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Each test's own git configuration, home and GPG home, and git's own
    template (no `GIT_TEMPLATE_DIR`), so no test reads the developer's.
    The first branch it names is `trunk`, so a test sees that `km init`
    picks `main`. Returns the `gitconfig` file. A test that injects a
    failure scopes it with `monkeypatch.context()`: `monkeypatch.undo()`
    would undo this fixture too."""
    base = tmp_path_factory.mktemp("git-config")
    gitconfig = base / "gitconfig"
    gitconfig.write_text("[user]\n\tname = Test\n\temail = test@example.com\n[init]\n\tdefaultBranch = trunk\n")
    (base / "home").mkdir()
    (base / "gnupg").mkdir(mode=0o700)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(gitconfig))
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    monkeypatch.setenv("HOME", str(base / "home"))
    monkeypatch.setenv("GNUPGHOME", str(base / "gnupg"))
    # git also reads `$XDG_CONFIG_HOME/git/` (config, attributes, ignore)
    # and takes an identity and dates from the environment.
    monkeypatch.setenv("XDG_CONFIG_HOME", str(base / "xdg"))
    for name in (*_IDENTITY_VARIABLES, "GIT_TEMPLATE_DIR"):
        monkeypatch.delenv(name, raising=False)
    return gitconfig


_IDENTITY_VARIABLES = tuple(
    f"GIT_{who}_{what}" for who in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL", "DATE")
) + ("EMAIL",)


def test_git_config_isolates_git_inputs(git_config: Path) -> None:
    """The fixture leaves no git input of the caller's: no identity or
    date variable, no template, and its own XDG and global configuration."""
    assert not {*_IDENTITY_VARIABLES, "GIT_TEMPLATE_DIR"} & set(os.environ)
    assert os.environ["XDG_CONFIG_HOME"] == str(git_config.parent / "xdg")
    assert os.environ["GIT_CONFIG_GLOBAL"] == str(git_config)


def _gpg_home() -> str:
    """A new GPG home. `mkdtemp` gives a short path: GPG's agent socket
    has a path-length limit that pytest's `tmp_path` can pass on macOS."""
    home = tempfile.mkdtemp()
    os.chmod(home, 0o700)
    return home


def _gpg(home: str, *args: str) -> bytes:
    env = {**os.environ, "GNUPGHOME": home}
    return subprocess.run(["gpg", "--batch", *args], env=env, check=True, capture_output=True).stdout


def _new_key(home: str, name: str) -> str:
    """A new key without a passphrase in ``home``; returns its fingerprint."""
    email = f"{name}@example.com"
    _gpg(home, "--passphrase", "", "--quick-generate-key", f"{name} <{email}>", "default", "default", "never")
    listing = _gpg(home, "--with-colons", "--list-keys", email).decode()
    return next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))


def _drop_gpg_home(home: str) -> None:
    """Stop the GPG agent of ``home`` and remove ``home``, also when
    `gpgconf` cannot start (its error is raised after the removal). A
    file that it cannot remove, such as a private test key, raises an
    :class:`OSError` that names it, also when `gpgconf` failed too."""
    left: list[str] = []
    try:
        subprocess.run(["gpgconf", "--kill", "all"], env={**os.environ, "GNUPGHOME": home}, check=False)
    finally:
        shutil.rmtree(home, onexc=lambda _function, path, err: left.append(f"{path}: {err}"))
        if left:
            raise OSError(f"cannot remove the GPG home {home}: {'; '.join(left)}")


def test_drop_gpg_home_removes_it_without_gpgconf(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _gpg_home()
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(FileNotFoundError):
        _drop_gpg_home(home)
    assert not Path(home).exists()


@pytest.mark.parametrize("gpgconf", [True, False])
def test_drop_gpg_home_names_a_key_it_cannot_remove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gpgconf: bool
) -> None:
    """A private key file that the teardown cannot remove is an error that
    names it, with `gpgconf` and without it."""
    home = _gpg_home()
    _new_key(home, "alice")
    unlink = os.unlink

    def denied(path, *a, **k) -> None:
        if str(path).endswith(".key"):
            raise PermissionError(13, "Permission denied", str(path))
        unlink(path, *a, **k)

    try:
        with monkeypatch.context() as m:
            m.setattr(os, "unlink", denied)
            if not gpgconf:
                m.setenv("PATH", str(tmp_path))
            with pytest.raises(OSError, match=r"cannot remove the GPG home .*\.key: ") as raised:
                _drop_gpg_home(home)
        assert gpgconf or isinstance(raised.value.__context__, FileNotFoundError)
    finally:
        _drop_gpg_home(home)


@pytest.fixture
def gpg_key(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str], str]]:
    """A GPG home as `GNUPGHOME`; the fixture's value makes a key that GPG
    trusts there (its own) and returns the key's fingerprint."""
    home = _gpg_home()
    monkeypatch.setenv("GNUPGHOME", home)
    yield lambda name: _new_key(home, name)
    _drop_gpg_home(home)


@pytest.fixture
def untrusted_key(gpg_key: Callable[[str], str]) -> Iterator[str]:
    """The fingerprint of a key that `GNUPGHOME` has, but does not trust:
    made in a second GPG home and imported."""
    gpg_key("owner")
    other = _gpg_home()
    try:
        fingerprint = _new_key(other, "stranger")
        _gpg(os.environ["GNUPGHOME"], "--import", _export(other, fingerprint))
        yield fingerprint
    finally:
        _drop_gpg_home(other)


def _export(home: str, fingerprint: str) -> str:
    """The armored public key ``fingerprint`` of ``home``, in a file in ``home``."""
    path = Path(home) / "public.asc"
    path.write_bytes(_gpg(home, "--armor", "--export", fingerprint))
    return str(path)


def _git(root: Path, *args: str) -> bytes:
    """``git -C root args``, without git's repo variables (a test sets
    `GIT_DIR`); returns the stdout."""
    return subprocess.run(
        ["git", "-C", str(root), *args], env=_scaffold._git_env(), check=True, capture_output=True
    ).stdout


def _lines(out: bytes) -> list[str]:
    return out.decode().splitlines()


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty directory after `km init`, as the cwd."""
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0
    return tmp_path


def _manifest(project: Path, slug: str) -> dict:
    return yaml.safe_load((project / "manifests" / f"{slug}.yaml").read_text())


def _validate(project: Path, slug: str) -> list[str]:
    cfg = load_config(project / "config.yaml")
    errors, data = _validate_file(project / "manifests" / f"{slug}.yaml", load_project(project), cfg)
    assert data is not None
    return errors


def test_render_substitutes_and_writes_a_literal_ref() -> None:
    text = _scaffold.render(2, "login", group='"x"', runbook='"runbooks/x.md"')
    assert '    "x":\n' in text
    assert "password: { $ref: '#/secrets/password' }" in text
    assert "$$" not in text


def test_write_new_refuses_an_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "a" / "b.yaml"
    _scaffold.write_new(path, "one\n", tmp_path)
    with pytest.raises(FileExistsError):
        _scaffold.write_new(path, "two\n", tmp_path)
    assert path.read_text() == "one\n"
    assert list(path.parent.iterdir()) == [path]


class _ShortWrite:
    """A file whose write writes five characters, then fails."""

    def __init__(self, f) -> None:
        self.f = f

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.f.close()

    def close(self) -> None:
        self.f.close()

    def write(self, text: str) -> None:
        self.f.write(text[:5])
        self.f.flush()
        raise OSError(28, "No space left on device")


def _fail_write(monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    """Make the next write of :func:`_scaffold.write_new` fail at ``where``:
    the text (``write``) or the name (``link``)."""
    if where == "write":
        fdopen = os.fdopen
        monkeypatch.setattr(os, "fdopen", lambda *a, **k: _ShortWrite(fdopen(*a, **k)))
    else:

        def link(*_a, **_k) -> None:
            raise OSError(5, "Input/output error")

        monkeypatch.setattr(os, "link", link)


@pytest.mark.parametrize("where", ["write", "link"])
def test_write_new_failure_leaves_no_final_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    path = tmp_path / "a" / "b.yaml"
    _fail_write(monkeypatch, where)
    with pytest.raises(OSError):
        _scaffold.write_new(path, "complete yaml\n", tmp_path)
    assert list(path.parent.iterdir()) == []
    monkeypatch.undo()
    _scaffold.write_new(path, "complete yaml\n", tmp_path)
    assert path.read_text() == "complete yaml\n"
    assert list(path.parent.iterdir()) == [path]


def test_write_new_post_publish_failure_has_success_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """After the link, the file is written: a staging file km cannot
    remove is a warning. A retry is refused as for any existing file."""
    path = tmp_path / "x.yaml"
    unlink = os.unlink

    def failing(name, *a, **k) -> None:
        if str(name).endswith(".tmp"):
            raise PermissionError(13, "Permission denied", str(name))
        unlink(name, *a, **k)

    monkeypatch.setattr(os, "unlink", failing)
    _scaffold.write_new(path, "complete\n")
    monkeypatch.undo()
    assert path.read_text() == "complete\n"
    out, err = capsys.readouterr()
    assert out == ""
    assert "cannot remove the staging file" in err
    with pytest.raises(FileExistsError):
        _scaffold.write_new(path, "retry\n")
    assert path.read_text() == "complete\n"


def _listing(root: Path) -> list[str]:
    return sorted(p.name for p in root.iterdir())


@pytest.mark.parametrize(
    "existing",
    [
        "file",
        "directory",
        "dotfile",
        "git",
        "km-directory",
        *(f"config-{s}" for s in ("dangling", "loop", "directory", "fifo")),
    ],
)
def test_init_refuses_a_directory_that_is_not_empty(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], existing: str
) -> None:
    """Any entry in `DIR`, also a `.km` directory or a dangling or looping
    symlink named `config.yaml`, makes `km init` refuse before it writes
    anything when `DIR` has no regular file `config.yaml`."""
    config = tmp_path / "config.yaml"
    if existing == "file":
        (tmp_path / "notes.txt").write_text("x\n")
    elif existing == "directory":
        (tmp_path / "data").mkdir()
    elif existing == "dotfile":
        (tmp_path / ".env").write_text("x\n")
    elif existing == "git":
        (tmp_path / ".git").mkdir()
    elif existing == "km-directory":
        (tmp_path / refs.MARKER).mkdir()
    elif existing == "config-dangling":
        config.symlink_to(tmp_path / "absent.yaml")
    elif existing == "config-loop":
        config.symlink_to(config)
    elif existing == "config-fifo":
        os.mkfifo(config)
    else:
        config.mkdir()
    before = _listing(tmp_path)
    assert main(["init", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    if existing.startswith("config-"):
        assert f"{config} is not a regular file" in err and "has no config.yaml" not in err, err
    else:
        assert f"{tmp_path} is not empty and has no config.yaml" in err, err
    assert _listing(tmp_path) == before


@pytest.mark.parametrize("kind", ["file", "directory"])
def test_init_keeps_a_file_it_did_not_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    """A `config.yaml` made after the checks and before km's link is kept,
    and `km init` removes everything it made. Its message names what is
    there now: a config file, or an entry that is not one."""
    link = os.link
    config = tmp_path / "config.yaml"

    def config_arrives(src, dst, *a, **k) -> None:
        if str(dst) == "config.yaml":
            if kind == "file":
                config.write_text("schema: 2\n")
            else:
                config.mkdir()
        link(src, dst, *a, **k)

    monkeypatch.setattr(os, "link", config_arrives)
    assert main(["init", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    if kind == "file":
        assert err == (
            f"error: {tmp_path} has config.yaml and no .km now: it changed while km init ran; "
            "run km init again to mark it\n"
        )
        assert config.read_text() == "schema: 2\n"
    else:
        assert err.startswith(f"error: {config} is not a regular file;"), err
    assert _listing(tmp_path) == ["config.yaml"]


@pytest.mark.parametrize("arrives", [".git", ".git-crypt", "manifests"])
def test_init_keeps_a_tree_another_process_made(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    gpg_key: Callable[[str], str],
    arrives: str,
) -> None:
    """Another process makes `.git` (a repo with a commit), `.git-crypt` or
    a km directory just before km's step makes it. km keeps what the other
    process made: it removes only what it made, and names `DIR`, which it
    made but cannot remove."""
    key = gpg_key("alice")
    root = tmp_path / "d"
    mkdir = os.mkdir

    def other(path, *a, **k) -> None:
        """The other process makes `manifests` or `.git` just before km's mkdir."""
        if arrives == "manifests" and Path(path) == root / "manifests":
            mkdir(path)
        if arrives == ".git" and Path(path) == root / ".git":
            _git(tmp_path, "init", "--quiet", str(root))
            _git(root, "commit", "--quiet", "--allow-empty", "-m", "theirs")
        mkdir(path, *a, **k)

    def other_after_commit(argv: list[str], **k) -> bytes:
        """The other process makes `.git-crypt` just after km's first commit."""
        out = run(argv, **k)
        if arrives == ".git-crypt" and argv[:2] == ["git", "commit"]:
            mkdir(root / ".git-crypt")
            (root / ".git-crypt" / "theirs").write_text("x\n")
        return out

    # Its own scope: the fixtures' environment stays for `_git` below.
    with monkeypatch.context() as m:
        m.setattr(os, "mkdir", other)
        _fail_run(m, "git-crypt add-gpg-user" if arrives == ".git-crypt" else "git-crypt init")
        run = _scaffold._run
        m.setattr(_scaffold, "_run", other_after_commit)
        assert main(["init", str(root), "--gpg", key]) == 1
    assert capsys.readouterr().err.count("error:") == 1
    if arrives == ".git":
        assert _lines(_git(root, "log", "--format=%s")) == ["theirs"]
    elif arrives == ".git-crypt":
        assert _listing(root) == [".git-crypt"]
        assert _listing(root / ".git-crypt") == ["theirs"]
    else:
        assert _listing(root) == ["manifests"]
        assert _listing(root / "manifests") == []


def _fail_run(monkeypatch: pytest.MonkeyPatch, command: str, exc: BaseException | None = None) -> None:
    """Make :func:`_scaffold._run` fail for the command whose argv starts
    with ``command``: raise ``exc`` (default: its own error), or, for
    `git cat-file`, return a plain-text blob."""
    run = _scaffold._run

    def failing(argv: list[str], **k) -> bytes:
        if " ".join(argv).startswith(command):
            if command.startswith("git cat-file"):
                return b"plain"
            raise exc or _scaffold._StepError(f"`{command}` failed: boom")
        return run(argv, **k)

    monkeypatch.setattr(_scaffold, "_run", failing)


# km's files in the order `km init` links them.
_LINKED = [".gitattributes", *_GITKEEPS_IN_ORDER, "config.yaml", refs.MARKER]


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize(
    "fail",
    [
        *DEFAULT_DIRECTORIES.values(),
        *_LINKED,
        "git init",
        "git var GIT_AUTHOR_IDENT",
        "git var GIT_COMMITTER_IDENT",
        "git-crypt init",
        "git add",
        "git commit",
        "git cat-file blob HEAD:config.yaml",
        "git cat-file blob HEAD:manifests/.gitkeep",
    ],
)
def test_init_step_failure_can_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fail: str, nested: bool
) -> None:
    """A failed `km init` reports one error, with the failed step's own
    detail, and leaves the directory as it was: no file, repo or directory
    it made, also the missing parents of a nested `DIR`, also after some
    files were linked. So it can run again. Each case fails the mkdir,
    link or command that it names."""
    root = tmp_path / "a" / "b" if nested else tmp_path
    mkdir, link = os.mkdir, os.link
    linked: list[str] = []

    def failing_mkdir(path, *a, **k) -> None:
        if Path(path) == root / fail:
            raise PermissionError(13, "Permission denied", str(path))
        mkdir(path, *a, **k)

    def failing_link(src, dst, *a, **k) -> None:
        name = _LINKED[len(linked)]
        assert Path(dst).name == Path(name).name
        if name == fail:
            raise OSError(5, "Input/output error")
        link(src, dst, *a, **k)
        linked.append(name)

    # Its own scope: the fixtures' environment stays for the retry.
    with monkeypatch.context() as m:
        if fail in _LINKED:
            m.setattr(os, "link", failing_link)
            detail = "OSError: [Errno 5] Input/output error"
        elif " " in fail:
            _fail_run(m, fail)
            detail = {
                "git var GIT_AUTHOR_IDENT": "git has no identity",
                "git var GIT_COMMITTER_IDENT": "git has no identity",
                "git cat-file blob HEAD:config.yaml": "the committed config.yaml is not git-crypt ciphertext",
                "git cat-file blob HEAD:manifests/.gitkeep": (
                    "the committed manifests/.gitkeep is not git-crypt ciphertext"
                ),
            }.get(fail, f"`{fail}` failed: boom")
        else:
            m.setattr(os, "mkdir", failing_mkdir)
            detail = f"PermissionError: [Errno 13] Permission denied: '{root / fail}'"
        assert main(["init", str(root)]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert err.count("error:") == 1 and err.count("\n") == 1, err
    assert detail in err and "removed what it made" in err, err
    if fail in _LINKED:
        assert linked == _LINKED[: _LINKED.index(fail)]
    assert list(tmp_path.iterdir()) == []
    assert main(["init", str(root)]) == 0
    assert (root / "config.yaml").is_file()
    for name in DEFAULT_DIRECTORIES.values():
        assert (root / name).is_dir()


def test_init_interrupt_cleans_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "a"
    _fail_run(monkeypatch, "git commit", KeyboardInterrupt())
    assert main(["init", str(root)]) == 130
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "point", ["manifests", ".git", ".git-crypt", "link", "staging", "close", "output", ".git-raises", "link-raises"]
)
def test_init_interrupt_after_a_change_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gpg_key: Callable[[str], str], point: str
) -> None:
    """Ctrl+C just after a mkdir or the link of `config.yaml` has made its
    change, while km removes a staging file, or while km prints the next
    steps; and an `os.close` error after the link. Ctrl+C during a mkdir
    or a link that then raises its own error is still an interrupt (130).
    Each time `km init` removes what it made, and it can run again."""
    key = gpg_key("alice")
    root = tmp_path / "d"
    mkdir, link, unlink, close, say = os.mkdir, os.link, os.unlink, os.close, _scaffold._say
    linked = False

    def interrupt() -> None:
        signal.raise_signal(signal.SIGINT)

    def mkdir_then(path, *a, **k) -> None:
        if point == ".git-raises" and Path(path) == root / ".git":
            interrupt()
            raise OSError(5, "Input/output error")
        mkdir(path, *a, **k)
        if Path(path) == root / point:
            interrupt()

    def link_then(src, dst, *a, **k) -> None:
        nonlocal linked
        if point == "link-raises" and str(dst) == "config.yaml":
            interrupt()
            raise OSError(5, "Input/output error")
        link(src, dst, *a, **k)
        if str(dst) == "config.yaml":
            linked = True
            if point == "link":
                interrupt()

    def unlink_during(path, *a, **k) -> None:
        if linked and point == "staging" and str(path).endswith(".tmp"):
            interrupt()
        unlink(path, *a, **k)

    def close_fails(fd: int) -> None:
        nonlocal linked
        close(fd)
        if linked and point == "close":
            linked = False
            raise OSError(5, "Input/output error")

    def say_during(*a) -> None:
        if point == "output":
            interrupt()
        say(*a)

    with monkeypatch.context() as m:
        m.setattr(os, "mkdir", mkdir_then)
        m.setattr(os, "link", link_then)
        m.setattr(os, "unlink", unlink_during)
        m.setattr(os, "close", close_fails)
        m.setattr(_scaffold, "_say", say_during)
        assert main(["init", str(root), "--gpg", key]) == (1 if point == "close" else 130)
    assert list(tmp_path.iterdir()) == []
    assert main(["init", str(root), "--gpg", key]) == 0


@pytest.mark.parametrize("swap", ["config.yaml", ".git", "manifests-symlink", "symlink-before-write"])
def test_init_keeps_what_replaced_its_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], swap: str
) -> None:
    """Another process replaces a file, `.git` or a directory that km made
    (with a symlink to a sibling directory), and a later step fails. km
    keeps the replacement and the sibling's files, and writes nothing
    through the symlink."""
    root = tmp_path / "d"
    outside = tmp_path / "outside"
    sibling = tmp_path / "sibling"
    outside.mkdir()
    sibling.mkdir()
    # The sibling has its own `.gitkeep` for the cleanup to spare, and none
    # before a write, so that a write through the symlink would succeed.
    kept = "theirs.txt" if swap == "symlink-before-write" else ".gitkeep"
    (sibling / kept).write_text("sibling\n")
    run = _scaffold._run

    def to_sibling() -> None:
        (root / "manifests").rename(outside / "old")
        (root / "manifests").symlink_to(sibling, target_is_directory=True)

    def swapping(argv: list[str], **k) -> bytes:
        if swap == "symlink-before-write" and argv[:3] == ["git", "var", "GIT_AUTHOR_IDENT"]:
            to_sibling()
        if argv[:2] == ["git-crypt", "init"]:
            assert swap != "symlink-before-write", "km wrote through the symlink"
            if swap == "config.yaml":
                (outside / "theirs").write_text("theirs\n")
                (outside / "theirs").replace(root / "config.yaml")
            elif swap == ".git":
                (root / ".git").rename(outside / "old")
                _git(tmp_path, "init", "--quiet", str(root))
                _git(root, "commit", "--quiet", "--allow-empty", "-m", "theirs")
            elif swap == "manifests-symlink":
                to_sibling()
            raise _scaffold._StepError("`git-crypt init` failed: boom")
        return run(argv, **k)

    with monkeypatch.context() as m:
        m.setattr(_scaffold, "_run", swapping)
        assert main(["init", str(root)]) == 1
    assert capsys.readouterr().err.count("\n") == 1
    assert _listing(sibling) == [kept] and (sibling / kept).read_text() == "sibling\n"
    if swap == "config.yaml":
        assert _listing(root) == ["config.yaml"] and (root / "config.yaml").read_text() == "theirs\n"
    elif swap == ".git":
        assert _listing(root) == [".git"] and _lines(_git(root, "log", "--format=%s")) == ["theirs"]
    else:
        assert _listing(root) == ["manifests"] and (root / "manifests").is_symlink()


@pytest.mark.parametrize("deny", ["config", ".gitattributes", "manifests", "staging", "gpg"])
def test_init_names_what_it_cannot_remove(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    gpg_key: Callable[[str], str],
    deny: str,
) -> None:
    """A removal that fails (`.git/config` in the repo, a file, a km
    directory, a staging file, a key in `.git-crypt`) is named in the one
    error line, and `km init` does not say that it removed what it made.
    A staging file that km cannot remove fails `km init`: it is never left
    after a success."""
    key = gpg_key("alice")
    root = tmp_path / "d"
    unlink, rmdir = os.unlink, os.rmdir

    def denied(name: object) -> bool:
        name = str(name)
        if deny == "staging":
            return name.startswith(".config.yaml.") and name.endswith(".tmp")
        return name.endswith(".gpg") if deny == "gpg" else name == deny

    def unlink_denied(name, *a, **k) -> None:
        if denied(name):
            raise PermissionError(13, "Permission denied", str(name))
        unlink(name, *a, **k)

    def rmdir_denied(name, *a, **k) -> None:
        if denied(name):
            raise PermissionError(13, "Permission denied", str(name))
        rmdir(name, *a, **k)

    with monkeypatch.context() as m:
        if deny != "staging":
            _fail_run(m, "git cat-file")
        m.setattr(os, "unlink", unlink_denied)
        m.setattr(os, "rmdir", rmdir_denied)
        assert main(["init", str(root), "--gpg", key]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1, err
    assert "removed what it made" not in err and "km init could not remove" in err, err
    left = {
        "config": root / ".git" / "config",
        ".gitattributes": root / ".gitattributes",
        "manifests": root / "manifests",
        "gpg": root / ".git-crypt" / "keys" / "default" / "0",
    }
    if deny == "staging":
        assert f"could not remove {root}/.config.yaml." in err, err
    else:
        assert f"{left[deny]}: PermissionError" in err or f"{left[deny]}/" in err, err


@pytest.mark.parametrize("case", ["lstat", "stat", "stage"])
def test_init_accounts_for_a_change_it_cannot_identify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str
) -> None:
    """km's mkdir of `manifests` or its staging file of `config.yaml`
    succeeds, and reading its identity fails: cleanup still removes it,
    and a retry succeeds. A staging file that fails and cannot be removed
    either is named, and `km init` does not say that it removed all."""
    root = tmp_path / "d"
    root.mkdir()
    lstat, stat, fdopen, unlink = os.lstat, os.stat, os.fdopen, os.unlink
    failed: list[str] = []

    def lstat_fails(path, *a, **k):
        if case == "lstat" and Path(path) == root / "manifests" and not failed:
            failed.append("lstat")
            raise OSError(5, "Input/output error")
        return lstat(path, *a, **k)

    def stat_fails(path, *a, **k):
        if case == "stat" and str(path).startswith(".config.yaml.") and not failed:
            failed.append("stat")
            raise OSError(5, "Input/output error")
        return stat(path, *a, **k)

    def fdopen_fails(fd, *a, **k):
        if case == "stage" and not failed:
            failed.append("fdopen")
            raise OSError(5, "Input/output error")
        return fdopen(fd, *a, **k)

    def unlink_denied(path, *a, **k) -> None:
        if case == "stage" and str(path).endswith(".tmp"):
            raise PermissionError(13, "Permission denied", str(path))
        unlink(path, *a, **k)

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", lstat_fails)
        m.setattr(os, "stat", stat_fails)
        m.setattr(os, "fdopen", fdopen_fails)
        m.setattr(os, "unlink", unlink_denied)
        assert main(["init", str(root)]) == 1
    err = capsys.readouterr().err
    assert failed and err.count("\n") == 1 and "Input/output error" in err, err
    if case == "stage":
        assert "removing the staging file" in err and "removed the rest of what it made" in err, err
        assert [p.name.startswith(".") and p.name.endswith(".tmp") for p in root.iterdir()] == [True]
        return
    assert "km init removed what it made" in err, err
    assert list(root.iterdir()) == []
    assert main(["init", str(root)]) == 0


@pytest.mark.parametrize("other_at", ["checks", "git"])
def test_init_two_runs_on_one_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], other_at: str
) -> None:
    """Two `km init` runs on one missing `DIR`. Run B starts and finishes
    while run A waits after its checks, or after A made `DIR` and before
    it makes `.git`. B succeeds; A finds B's project, says that `.km` is
    present and exits 0, and removes nothing that B needs."""
    root = tmp_path / "d"
    results: dict[str, int] = {}

    def run_b() -> None:
        with monkeypatch.context() as m:
            m.setattr(_scaffold, "_git_env", git_env)
            m.setattr(os, "mkdir", mkdir)
            results["b"] = main(["init", str(root)])

    git_env, mkdir = _scaffold._git_env, os.mkdir

    def env_then_b() -> dict[str, str]:
        if other_at == "checks":
            run_b()
        return git_env()

    def mkdir_then_b(path, *a, **k) -> None:
        if other_at == "git" and Path(path) == root / ".git":
            run_b()
        mkdir(path, *a, **k)

    with monkeypatch.context() as m:
        m.setattr(_scaffold, "_git_env", env_then_b)
        m.setattr(os, "mkdir", mkdir_then_b)
        results["a"] = main(["init", str(root)])
    assert results == {"a": 0, "b": 0}
    out, err = capsys.readouterr()
    assert out.endswith(f".km already present in {root}\n") and err == "", (out, err)
    assert _git(root, "status", "--short") == b""
    assert sorted(_lines(_git(root, "ls-files"))) == sorted([".gitattributes", "config.yaml", refs.MARKER, *_GITKEEPS])
    _git(root, "fsck", "--strict")


def test_init_makes_a_git_repo_on_main(project: Path) -> None:
    """The branch is `main` though the git configuration names `trunk`."""
    assert _git(project, "symbolic-ref", "--short", "HEAD") == b"main\n"
    assert _lines(_git(project, "log", "--format=%s")) == ["km init"]
    assert sorted(_lines(_git(project, "ls-files"))) == sorted(
        [".gitattributes", "config.yaml", refs.MARKER, *_GITKEEPS]
    )
    assert _git(project, "status", "--short") == b""
    assert [n for n in _listing(project) if n != ".git"] == sorted(
        [".gitattributes", "config.yaml", refs.MARKER, *DEFAULT_DIRECTORIES.values()]
    )


@pytest.mark.parametrize("gpg", [False, True])
def test_init_runs_only_its_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gpg_key: Callable[[str], str], gpg: bool
) -> None:
    """Every command that `km init` runs, with the real tools: no
    `git-crypt export-key` or any other command that is not in this list,
    so the key stays in `.git` only."""
    extra = ["--gpg", gpg_key("alice")] if gpg else []
    run = _scaffold._run
    ran: list[str] = []

    def recording(argv: list[str], **k) -> bytes:
        ran.append(" ".join([Path(argv[0]).name, argv[1]]))
        return run(argv, **k)

    monkeypatch.setattr(_scaffold, "_run", recording)
    assert main(["init", str(tmp_path), *extra]) == 0
    check_gpg = ["git config", "gpg --batch"] if gpg else []
    assert ran == [
        "git rev-parse",
        "git init",
        "git var",
        "git var",
        *check_gpg,
        "git-crypt init",
        "git rev-parse",
        "git rev-parse",
        "git add",
        "git commit",
        "git rev-parse",
        *(["git-crypt add-gpg-user"] if gpg else []),
        "git symbolic-ref",
        "git rev-list",
        "git ls-tree",
        "git diff",
        "git ls-tree",
        *["git cat-file"] * 6,
        "git check-attr",
        "git cat-file",
        "git cat-file",
        "git status",
    ]


def test_init_branch_has_one_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`git init -b` and the printed steps take the branch from one name."""
    monkeypatch.setattr(_scaffold, "_BRANCH", "stem")
    assert main(["init", str(tmp_path)]) == 0
    assert _git(tmp_path, "symbolic-ref", "--short", "HEAD") == b"stem\n"
    out = capsys.readouterr().out
    assert "on branch stem." in out and "`git push -u origin stem`" in out


def test_init_writes_and_checks_one_layout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The writer and the checks take the placeholder's name from one
    definition: another name gives a project that passes the checks, with
    that name in each km directory and the manifests one encrypted."""
    monkeypatch.setattr(_scaffold, "_PLACEHOLDER", ".keep")
    assert main(["init", str(tmp_path)]) == 0
    keeps = sorted(f"{name}/.keep" for name in DEFAULT_DIRECTORIES.values())
    assert sorted(_lines(_git(tmp_path, "ls-files"))) == sorted([".gitattributes", "config.yaml", refs.MARKER, *keeps])
    assert _git(tmp_path, "cat-file", "blob", "HEAD:manifests/.keep").startswith(refs.GIT_CRYPT_HEADER)
    assert _git(tmp_path, "cat-file", "blob", "HEAD:runbooks/.keep") == b""


def test_init_config_takes_the_marker_name_from_refs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The comments of the new `config.yaml` name the marker by `refs.MARKER`."""
    monkeypatch.setattr(refs, "MARKER", ".other")
    assert main(["init", str(tmp_path)]) == 0
    text = (tmp_path / "config.yaml").read_text()
    assert text.count("`.other`") == 4 and ".km" not in text


def test_init_encrypts_config_and_manifests_only(project: Path) -> None:
    assert _git(project, "cat-file", "blob", "HEAD:config.yaml").startswith(refs.GIT_CRYPT_HEADER)
    assert yaml.safe_load((project / "config.yaml").read_text())["schema"] == max(refs.SUPPORTED_SCHEMAS)
    (project / "manifests" / "a").mkdir()
    (project / "manifests" / "a" / "b.yaml").write_text("secrets: {}\n")
    (project / "runbooks" / "x.md").write_text("# x\n")
    _git(project, "add", "manifests/a/b.yaml", "runbooks/x.md")
    _git(project, "commit", "--quiet", "-m", "add")
    assert _git(project, "cat-file", "blob", "HEAD:manifests/a/b.yaml").startswith(refs.GIT_CRYPT_HEADER)
    assert _git(project, "cat-file", "blob", "HEAD:runbooks/x.md") == b"# x\n"
    encrypted = ["config.yaml", "manifests/x.yaml", "manifests/a/b.yaml"]
    plain = ["runbooks/config.yaml", *(f"{n}/x.yaml" for k, n in DEFAULT_DIRECTORIES.items() if k != "manifests")]
    out = _lines(_git(project, "check-attr", "filter", "--", *encrypted, *plain))
    assert out == [f"{p}: filter: git-crypt" for p in encrypted] + [f"{p}: filter: unspecified" for p in plain]


_HOOK_STAGES = "#!/bin/sh\necho notes > notes.txt\ngit add notes.txt\n"


@pytest.mark.parametrize(
    ("case", "detail"),
    [
        ("manifests-plain", "git's filter for manifests/.gitkeep is `unspecified`, not `git-crypt`"),
        ("runbooks-encrypted", "the committed runbooks/.gitkeep is not the one km wrote"),
        ("manifests-yaml-plain", "git's filter for manifests/x.yaml is `unspecified`, not `git-crypt`"),
        ("runbooks-md-encrypted", "git's filter for runbooks/x.md is `git-crypt`, not `unspecified`"),
        ("runbooks-config-encrypted", "git's filter for runbooks/config.yaml is `git-crypt`, not `unspecified`"),
        ("templates-yaml-encrypted", "git's filter for templates/x.yaml is `git-crypt`, not `unspecified`"),
        ("attributes-file", "the committed runbooks/.gitkeep is not the one km wrote"),
        ("hook-rewrites-attributes", ".gitattributes is not the text km wrote"),
        ("staged-before", "the first commit differs from km's files in other.txt"),
        ("hook-stages", "the first commit differs from km's files in notes.txt"),
        ("hook-stages-later", "a commit after the first changes notes.txt"),
        ("post-commit-changes", "config.yaml is not the text km wrote"),
        ("hook-resets-key-commit", "the history is not the first commit and, after it, one commit for each"),
        ("hook-adds-a-commit", "the history is not the first commit and, after it, one commit for each"),
        ("hook-renames-branch", "HEAD is not on the branch main after the commits"),
        ("hook-stages-bad-config", "config.yaml is not the text km wrote"),
        ("hook-adds-ignored-file", "git status is not clean after the commits: !! extra.txt"),
    ],
)
def test_init_checks_what_git_committed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    git_config: Path,
    gpg_key: Callable[[str], str],
    case: str,
    detail: str,
) -> None:
    """A git template (`info/attributes`, hooks) or another process can
    change what git encrypts and commits. `km init` checks the result: the
    first commit holds only km's files, a collaborator commit changes only
    `.git-crypt`, the committed and the effective attributes are km's, and
    `git status` is clean. Else it fails, and a file it did not write stays."""
    key = gpg_key("alice")
    template = tmp_path / "template"
    (template / "info").mkdir(parents=True)
    (template / "hooks").mkdir()
    git_config.write_text(git_config.read_text() + f"[init]\n\ttemplateDir = {template}\n")
    hooks = {
        "hook-rewrites-attributes": (
            "pre-commit",
            "#!/bin/sh\necho '/config.yaml filter=git-crypt diff=git-crypt' > .gitattributes\ngit add .gitattributes\n",
        ),
        "hook-stages": ("pre-commit", _HOOK_STAGES),
        "hook-stages-later": ("pre-commit", f"#!/bin/sh\n[ -d .git-crypt ] || exit 0\n{_HOOK_STAGES[10:]}"),
        "post-commit-changes": ("post-commit", "#!/bin/sh\necho changed >> config.yaml\n"),
        "hook-resets-key-commit": (
            "post-commit",
            "#!/bin/sh\nif test -d .git-crypt; then git reset -q --hard HEAD^; fi\n",
        ),
        "hook-adds-a-commit": (
            "post-commit",
            "#!/bin/sh\n[ -f .git/extra ] && exit 0\ntouch .git/extra\ngit commit -q --allow-empty -m extra\n",
        ),
        "hook-renames-branch": ("post-commit", "#!/bin/sh\ngit branch -m other\n"),
        "hook-stages-bad-config": ("pre-commit", "#!/bin/sh\necho invalid > config.yaml\ngit add config.yaml\n"),
        "hook-adds-ignored-file": (
            "post-commit",
            "#!/bin/sh\necho extra.txt >> .git/info/exclude\necho x > extra.txt\n",
        ),
    }
    if case in hooks:
        name, text = hooks[case]
        (template / "hooks" / name).write_text(text)
        (template / "hooks" / name).chmod(0o755)
    elif case == "manifests-plain":
        (template / "info" / "attributes").write_text("manifests/** !filter\n")
    elif case == "runbooks-encrypted":
        (template / "info" / "attributes").write_text("runbooks/** filter=git-crypt\n")
    elif case == "attributes-file":
        (tmp_path / "attributes").write_text("runbooks/** filter=git-crypt\n")
        git_config.write_text(git_config.read_text() + f"[core]\n\tattributesFile = {tmp_path / 'attributes'}\n")
    elif case.endswith(("-plain", "-encrypted")):
        rule = {
            "manifests-yaml-plain": "manifests/**/*.yaml !filter",
            "runbooks-md-encrypted": "runbooks/*.md filter=git-crypt",
            "runbooks-config-encrypted": "runbooks/config.yaml filter=git-crypt",
            "templates-yaml-encrypted": "templates/*.yaml filter=git-crypt",
        }[case]
        (template / "info" / "attributes").write_text(f"{rule}\n")
    root = tmp_path / "d"
    run = _scaffold._run

    def stage_other(argv: list[str], **k) -> bytes:
        if case == "staged-before" and argv[:2] == ["git-crypt", "init"]:
            (root / "other.txt").write_text("other\n")
            _git(root, "add", "other.txt")
        return run(argv, **k)

    with monkeypatch.context() as m:
        m.setattr(_scaffold, "_run", stage_other)
        assert main(["init", str(root), "--gpg", key]) == 1
    out, err = capsys.readouterr()
    assert out == "" and err.count("\n") == 1 and detail in err, err
    kept = {
        "staged-before": ["other.txt"],
        "hook-stages": ["notes.txt"],
        "hook-stages-later": ["notes.txt"],
        "hook-adds-ignored-file": ["extra.txt"],
    }
    if case == "hook-resets-key-commit":
        # `git reset --hard` can write km's files again: a new file is not
        # km's, so it stays, and the error names its directory.
        assert "could not remove" in err or not root.exists(), err
        return
    assert (_listing(root) if root.exists() else []) == kept.get(case, [])


@pytest.mark.parametrize(
    ("case", "detail"),
    [
        ("check-attr-short", "`git check-attr` printed output that km cannot read"),
        ("check-attr-empty", "`git check-attr` printed output that km cannot read"),
        ("check-attr-empty-value", "git's filter for config.yaml is ``, not `git-crypt`"),
        ("rev-parse-not-utf8", "`git rev-parse HEAD` printed no commit id"),
    ],
)
def test_init_refuses_git_output_it_cannot_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    git_config: Path,
    case: str,
    detail: str,
) -> None:
    """Output of `git check-attr` or `git rev-parse HEAD` of a shape that
    km does not expect (a record cut short, no record, a value that is
    empty, bytes that are no commit id) fails `km init` with one error
    line and cleanup, not a traceback or a success."""
    root = tmp_path / "d"
    if case == "check-attr-empty-value":
        template = tmp_path / "template"
        (template / "info").mkdir(parents=True)
        (template / "info" / "attributes").write_text("config.yaml filter=\n")
        git_config.write_text(git_config.read_text() + f"[init]\n\ttemplateDir = {template}\n")
    fake = {
        "check-attr-short": ("git check-attr", b"config.yaml\0filter\0"),
        "check-attr-empty": ("git check-attr", b""),
        "rev-parse-not-utf8": ("git rev-parse HEAD", b"\xff\n"),
    }
    run = _scaffold._run

    def faking(argv: list[str], **k) -> bytes:
        out = run(argv, **k)
        if case in fake and " ".join(argv).startswith(fake[case][0]):
            return fake[case][1]
        return out

    with monkeypatch.context() as m:
        m.setattr(_scaffold, "_run", faking)
        assert main(["init", str(root)]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and detail in err and "removed what it made" in err, err
    assert not root.exists()


@pytest.mark.parametrize("tool", ["git", "git-crypt"])
def test_init_missing_tool_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tool: str
) -> None:
    which = shutil.which
    monkeypatch.setattr(_scaffold.shutil, "which", lambda name, *a, **k: None if name == tool else which(name, *a, **k))
    assert main(["init", str(tmp_path / "a")]) == 1
    assert f"`{tool}` is not on the PATH" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("case", ["interpreter", "not-utf8", "id-newline", "dir-newline"])
def test_init_check_failure_is_one_line_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], git_config: Path, case: str
) -> None:
    """A GPG program that cannot start, a `gpg.program` that is not UTF-8,
    and a line break in an id or in `DIR` each give one error line, and
    `km init` writes nothing."""
    root = tmp_path / "d"
    gpg = ["--gpg", "x"]
    if case == "interpreter":
        program = tmp_path / "gpg-script"
        program.write_text("#!/no/such/interpreter\n")
        program.chmod(0o755)
        git_config.write_text(git_config.read_text() + f"[gpg]\n\tprogram = {program}\n")
        detail = "cannot start: FileNotFoundError"
    elif case == "not-utf8":
        git_config.write_bytes(git_config.read_bytes() + b"[gpg]\n\tprogram = x\xfe\n")
        detail = "`x\\udcfe` is not on the PATH"
    elif case == "id-newline":
        gpg = ["--gpg", "a\nb"]
        detail = "GPG has no public key for `a b`"
    else:
        root = tmp_path / "line\nbreak"
        root.mkdir()
        (root / "x").write_text("x\n")
        gpg = []
        detail = "line break is not empty"
    before = sorted(p.name for p in tmp_path.rglob("*"))
    assert main(["init", str(root), *gpg]) == 1
    out, err = capsys.readouterr()
    assert out == "" and err.count("\n") == 1 and err.startswith("error: "), err
    assert detail in err, err
    assert sorted(p.name for p in tmp_path.rglob("*")) == before


def _sample_metadata(monkeypatch: pytest.MonkeyPatch, *urls: str) -> None:
    """km's package metadata, with a `Project-URL` entry for each of ``urls``."""
    meta = email.message.Message()
    for url in urls:
        meta["Project-URL"] = url
    monkeypatch.setattr(_scaffold, "metadata", lambda _name: meta)


@pytest.mark.parametrize(
    ("case", "detail"),
    [
        ("missing", "km has no package metadata"),
        ("unreadable", "cannot read km's package metadata: PermissionError"),
        ("Homepage, https://example.com", "no Repository URL"),
        ("Repository", "no Repository URL"),
        ("Repository, ", "no Repository URL"),
        ("Repository, not a url", "no Repository URL"),
        ("Repository, https://[", "no Repository URL"),
        ("Repository, https://:123", "no Repository URL"),
        ("Repository, https://example.org:port/km", "no Repository URL"),
        ("Repository, https://bad host/km", "no Repository URL"),
        ("Repository, https://example.org/km\n folded", "no Repository URL"),
        ("Repository, https://example.org/km#readme", "no Repository URL"),
        ("not-utf8", "cannot read km's package metadata: UnicodeDecodeError"),
    ],
)
def test_init_without_package_metadata_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], case: str, detail: str
) -> None:
    """km run from a source tree that is not installed has no package
    metadata; an install can have metadata that km cannot read, or with no
    usable `Repository` URL. Each gives one error line, not a traceback,
    and `km init` writes nothing."""

    def metadata(name: str) -> email.message.Message:
        if case == "missing":
            raise PackageNotFoundError(name)
        if case == "not-utf8":
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        raise PermissionError(13, "Permission denied", "METADATA")

    if case in ("missing", "unreadable", "not-utf8"):
        monkeypatch.setattr(_scaffold, "metadata", metadata)
    else:
        _sample_metadata(monkeypatch, case)
    assert main(["init", str(tmp_path / "a")]) == 1
    err = capsys.readouterr().err
    assert err.count("error:") == 1 and err.count("\n") == 1, err
    assert detail in err and err.endswith("; install km again\n"), err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("missing", ["both", "committer"])
def test_init_without_identity_cleans_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    git_config: Path,
    missing: str,
) -> None:
    """With `user.useConfigOnly`, git does not guess an identity from the
    host name. An author identity from the environment, and no committer
    identity, fails too: km's own text, not git's, before any commit."""
    git_config.write_text("[user]\n\tuseConfigOnly = true\n")
    if missing == "committer":
        monkeypatch.setenv("GIT_AUTHOR_NAME", "Author")
        monkeypatch.setenv("GIT_AUTHOR_EMAIL", "author@example.com")
    assert main(["init", str(tmp_path / "a" / "b")]) == 1
    err = capsys.readouterr().err
    assert "git has no identity for a commit" in err and "Please tell me who you are" not in err, err
    assert "`git config --global user.name <name>`" in err, err
    assert "`git config --global user.email <email>`" in err, err
    assert list(tmp_path.iterdir()) == []


def test_init_ignores_git_dir_of_another_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    other = tmp_path / "other"
    _git(tmp_path, "init", "--quiet", str(other))
    _git(other, "commit", "--quiet", "--allow-empty", "-m", "one")
    config = (other / ".git" / "config").read_text()
    index = (other / ".git" / "index").read_bytes()
    # git's repo variables, each naming a part of the other repo.
    variables = {
        "GIT_DIR": other / ".git",
        "GIT_WORK_TREE": other,
        "GIT_INDEX_FILE": other / ".git" / "index",
        "GIT_OBJECT_DIRECTORY": other / ".git" / "objects",
        "GIT_COMMON_DIR": other / ".git",
    }
    for name, path in variables.items():
        monkeypatch.setenv(name, str(path))
    assert main(["init", str(tmp_path / "new")]) == 0
    assert (tmp_path / "new" / ".git").is_dir()
    assert _lines(_git(tmp_path / "new", "log", "--format=%s")) == ["km init"]
    assert _git(other, "rev-list", "--count", "HEAD") == b"1\n"
    assert (other / ".git" / "config").read_text() == config
    assert (other / ".git" / "index").read_bytes() == index


def test_init_gpg_adds_each_user(tmp_path: Path, gpg_key: Callable[[str], str]) -> None:
    a, b = gpg_key("alice"), gpg_key("bob")
    assert main(["init", str(tmp_path), "--gpg", a, "--gpg", b]) == 0
    assert _lines(_git(tmp_path, "log", "--format=%s")) == ["Add 1 git-crypt collaborator"] * 2 + ["km init"]
    keys = sorted(Path(p).name for p in _lines(_git(tmp_path, "ls-files", ".git-crypt")) if p.endswith(".gpg"))
    assert keys == sorted([f"{a}.gpg", f"{b}.gpg"])
    assert _git(tmp_path, "status", "--short") == b""


@pytest.mark.parametrize("second", ["fingerprint", "email"])
def test_init_gpg_same_key_twice_adds_it_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gpg_key: Callable[[str], str], second: str
) -> None:
    """Two ids that name one key (the same id twice, or its fingerprint and
    its email) give the repo that key once: km runs `add-gpg-user` for each
    id, and git-crypt makes one collaborator commit."""
    key = gpg_key("alice")
    other = key if second == "fingerprint" else "alice@example.com"
    run = _scaffold._run
    added: list[list[str]] = []

    def recording(argv: list[str], **k) -> bytes:
        if argv[:2] == ["git-crypt", "add-gpg-user"]:
            added.append(argv[2:])
        return run(argv, **k)

    monkeypatch.setattr(_scaffold, "_run", recording)
    assert main(["init", str(tmp_path), "--gpg", key, "--gpg", other]) == 0
    assert added == [["--", key], ["--", other]]
    assert _lines(_git(tmp_path, "log", "--format=%s")) == ["Add 1 git-crypt collaborator", "km init"]
    assert _git(tmp_path, "status", "--short") == b""


def test_init_gpg_unknown_id_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], gpg_key: Callable[[str], str]
) -> None:
    gpg_key("alice")
    assert main(["init", str(tmp_path / "a"), "--gpg", "nobody@example.com"]) == 1
    assert "nobody@example.com" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("after_a_good_one", [False, True])
def test_init_gpg_untrusted_key_cleans_up(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    gpg_key: Callable[[str], str],
    untrusted_key: str,
    after_a_good_one: bool,
) -> None:
    """A key that GPG does not trust fails `git-crypt add-gpg-user`, also
    after a collaborator commit for a good key. The error holds GPG's own
    message, and `km init` can run again without the key."""
    good = ["--gpg", gpg_key("alice")] if after_a_good_one else []
    assert main(["init", str(tmp_path), *good, "--gpg", untrusted_key]) == 1
    err = capsys.readouterr().err
    assert f"`git-crypt add-gpg-user -- {untrusted_key}` failed: gpg: " in err, err
    assert list(tmp_path.iterdir()) == []
    assert main(["init", str(tmp_path), *good]) == 0


def test_init_gpg_program_comes_from_git_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], git_config: Path
) -> None:
    program = str(tmp_path / "no-such-gpg")
    with git_config.open("a") as f:
        f.write(f"[gpg]\n\tprogram = {program}\n")
    root = tmp_path / "a"
    assert main(["init", str(root), "--gpg", "x"]) == 1
    assert program in capsys.readouterr().err
    assert not root.exists()


@pytest.mark.parametrize("bad", ["outer", "global"])
def test_init_gpg_program_is_the_new_repos(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    git_config: Path,
    gpg_key: Callable[[str], str],
    bad: str,
) -> None:
    """The cwd is in another repo with its own `gpg.program`. `km init`
    checks the program that the new repo sees, the global one, as
    git-crypt does: a missing one in the outer repo does not stop it, and
    a good one there does not hide a missing global one."""
    key = gpg_key("alice")
    missing = str(tmp_path / "no-such-gpg")
    outer = tmp_path / "outer"
    _git(tmp_path, "init", "--quiet", str(outer))
    _git(outer, "config", "gpg.program", missing if bad == "outer" else shutil.which("gpg") or "gpg")
    if bad == "global":
        with git_config.open("a") as f:
            f.write(f"[gpg]\n\tprogram = {missing}\n")
    monkeypatch.chdir(outer)
    root = tmp_path / "d"
    if bad == "outer":
        assert main(["init", str(root), "--gpg", key]) == 0
        assert _git(root, "cat-file", "blob", "HEAD:config.yaml").startswith(refs.GIT_CRYPT_HEADER)
    else:
        assert main(["init", str(root), "--gpg", key]) == 1
        assert f"`{missing}` is not on the PATH" in capsys.readouterr().err
        assert not root.exists()


_FIRST_STEP = {
    False: (
        "  1. Save the key: `git-crypt export-key <file>`. Keep <file> safe and outside the repo.\n"
        "     The key is only in this checkout until you do. A new clone needs it:\n"
        "     `git-crypt unlock <file>`.\n"
    ),
    True: (
        "  1. Each GPG user that you named unlocks a new clone with `git-crypt unlock`.\n"
        "     To add a user: `git-crypt add-gpg-user <id>`, then push.\n"
    ),
}


@pytest.mark.parametrize("case", ["gitdir", "onbranch", "relative", "config-error"])
def test_init_gpg_program_is_checked_where_git_crypt_runs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    git_config: Path,
    gpg_key: Callable[[str], str],
    case: str,
) -> None:
    """An `includeIf` on the new repo's path or branch applies only once
    the repo exists: `km init` checks the program after `git init`, and
    fails before it writes a file or runs git-crypt. A relative
    `gpg.program` is relative to `DIR`, not to the cwd. A `git config`
    that fails (not exit status 1, "not set") stops `km init` too."""
    key = gpg_key("alice")
    missing = tmp_path / "no-such-gpg"
    include = tmp_path / "include"
    include.write_text(f"[gpg]\n\tprogram = {missing}\n")
    root = tmp_path / "d"
    if case == "gitdir":
        git_config.write_text(git_config.read_text() + f'[includeIf "gitdir:{tmp_path}/"]\n\tpath = {include}\n')
    elif case == "onbranch":
        git_config.write_text(git_config.read_text() + f'[includeIf "onbranch:main"]\n\tpath = {include}\n')
    elif case == "relative":
        cwd = tmp_path / "cwd"
        cwd.mkdir()
        (cwd / "gprogram").symlink_to(shutil.which("gpg") or "gpg")
        monkeypatch.chdir(cwd)
        git_config.write_text(git_config.read_text() + "[gpg]\n\tprogram = ./gprogram\n")
    else:
        _fail_run(monkeypatch, "git config --get gpg.program")
    run = _scaffold._run
    ran: list[str] = []
    monkeypatch.setattr(_scaffold, "_run", lambda argv, **k: ran.append(" ".join(argv[:2])) or run(argv, **k))
    monkeypatch.setattr(_scaffold, "write_new", lambda *a, **k: pytest.fail("km init wrote a file"))
    before = sorted(p.name for p in tmp_path.iterdir())
    assert main(["init", str(root), "--gpg", key]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1, err
    if case in ("gitdir", "onbranch"):
        assert f"`{missing}` is not on the PATH" in err and "removed what it made" in err, err
        assert "git init" in ran
    elif case == "relative":
        assert "`./gprogram` is not on the PATH" in err, err
    else:
        assert "`git config --get gpg.program` failed" in err, err
    assert "git-crypt init" not in ran
    assert sorted(p.name for p in tmp_path.iterdir()) == before


@pytest.mark.parametrize("case", ["gitdir", "onbranch", "template", "keyring-in-dir"])
def test_init_gpg_program_of_the_new_repo_is_the_one_checked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    git_config: Path,
    gpg_key: Callable[[str], str],
    case: str,
) -> None:
    """The global `gpg.program` is missing, and the new repo gets a working
    one from an `includeIf` on its path or branch, or from a template's
    `config`: `km init --gpg` succeeds, as git-crypt does in such a repo.
    A program that finds its keyring only with `DIR` as its working
    directory works too, because km runs it there, as git-crypt does."""
    key = gpg_key("alice")
    gpg = shutil.which("gpg") or "gpg"
    good = f"[gpg]\n\tprogram = {gpg}\n"
    include = tmp_path / "include"
    include.write_text(good)
    root = tmp_path / "d"
    if case != "keyring-in-dir":
        git_config.write_text(git_config.read_text() + f"[gpg]\n\tprogram = {tmp_path / 'missing-global'}\n")
    if case == "gitdir":
        git_config.write_text(git_config.read_text() + f'[includeIf "gitdir:{root}/"]\n\tpath = {include}\n')
    elif case == "onbranch":
        git_config.write_text(git_config.read_text() + f'[includeIf "onbranch:main"]\n\tpath = {include}\n')
    elif case == "template":
        template = tmp_path / "template"
        template.mkdir()
        (template / "config").write_text(good)
        monkeypatch.setenv("GIT_TEMPLATE_DIR", str(template))
    else:
        # The cwd is not `DIR`, and has no `.git`.
        program = tmp_path / "gpg-in-dir"
        program.write_text(f'#!/bin/sh\ntest -d .git || exit 2\nexec {gpg} "$@"\n')
        program.chmod(0o755)
        git_config.write_text(git_config.read_text() + f"[gpg]\n\tprogram = {program}\n")
        monkeypatch.chdir(tmp_path)
    assert main(["init", str(root), "--gpg", key]) == 0
    assert _lines(_git(root, "log", "--format=%s")) == ["Add 1 git-crypt collaborator", "km init"]
    assert _git(root, "cat-file", "blob", "HEAD:config.yaml").startswith(refs.GIT_CRYPT_HEADER)


def test_init_never_uses_a_repo_above_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`DIR` is inside another repo, and its `.git` goes away during the
    run. git looks no higher than `DIR`, so the step fails, and the other
    repo gets no commit, no git-crypt setting and no change of its index."""
    outer = tmp_path / "outer"
    _git(tmp_path, "init", "--quiet", str(outer))
    _git(outer, "commit", "--quiet", "--allow-empty", "-m", "one")
    config = (outer / ".git" / "config").read_text()
    index = (outer / ".git" / "index").read_bytes() if (outer / ".git" / "index").exists() else None
    root = outer / "inner"
    run = _scaffold._run

    def moving(argv: list[str], **k) -> bytes:
        if argv[:2] == ["git-crypt", "init"]:
            (root / ".git").rename(tmp_path / "moved")
        return run(argv, **k)

    monkeypatch.setattr(_scaffold, "_run", moving)
    assert main(["init", str(root)]) == 1
    assert _git(outer, "rev-list", "--count", "HEAD") == b"1\n"
    assert (outer / ".git" / "config").read_text() == config
    assert not (outer / ".git" / "git-crypt").exists()
    after = (outer / ".git" / "index").read_bytes() if (outer / ".git" / "index").exists() else None
    assert after == index


@pytest.mark.parametrize("gpg", [False, True])
def test_init_prints_next_steps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    gpg_key: Callable[[str], str],
    gpg: bool,
) -> None:
    """The whole text of the next steps, with the link built from the
    `Repository` URL of km's metadata."""
    _sample_metadata(monkeypatch, "Homepage, https://example.com", "Repository, https://example.org/km")
    extra = ["--gpg", gpg_key("alice")] if gpg else []
    assert main(["init", str(tmp_path), *extra]) == 0
    assert capsys.readouterr().out == (
        f"km init made a git repo with git-crypt in {tmp_path}, on branch main.\n"
        "\n"
        f"Next steps, in {tmp_path}:\n"
        f"{_FIRST_STEP[gpg]}"
        "  2. Create an empty remote repo. It must be private: git-crypt does not encrypt file names.\n"
        "  3. `git remote add origin <url>`\n"
        "  4. `git push -u origin main`\n"
        'The "New projects" section of km\'s README has the full text:\n'
        "https://example.org/km#new-projects\n"
    )


def test_init_writes_config_and_every_directory(project: Path) -> None:
    config = yaml.safe_load((project / "config.yaml").read_text())
    assert config["schema"] == max(refs.SUPPORTED_SCHEMAS)
    assert config["directories"] == DEFAULT_DIRECTORIES
    assert config["environments"] == []
    assert config["targets"] == {}
    for name in DEFAULT_DIRECTORIES.values():
        assert (project / name).is_dir()
    cfg = load_config(project / "config.yaml")
    assert cfg.targets == {} and cfg.unresolved == {}
    assert cfg.key_timeout_seconds == 120


def test_init_help_describes_the_new_repo(capsys: pytest.CaptureFixture[str]) -> None:
    """`km init --help` itself says what `km init` makes, as `km --help` does."""
    with pytest.raises(SystemExit) as ei:
        main(["init", "--help"])
    assert ei.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "Missing or empty: write a new credentials project (" in out, out
    assert "in a new git repo with git-crypt, with the first commit" in out, out
    # The three states (F-230 D4), the refusal, the case with no repo, and `--gpg`.
    assert "With .km: do nothing." in out, out
    assert "With config.yaml and no .km: write .km and commit only it" in out, out
    assert "staged changes: refuse; no repo there: write .km, no commit" in out, out
    assert "when km init creates the project" in out and "not used for a project that exists" in out, out


def test_init_in_a_named_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["init", "creds"]) == 0
    assert (tmp_path / "creds" / "config.yaml").is_file()
    assert (tmp_path / "creds" / "manifests").is_dir()


# --- `.km`: a marked project, marking an existing one, running again (F-230 D4) ---


def test_init_commits_an_empty_marker(project: Path) -> None:
    """The first commit holds `.km`, an empty regular file. `km init`
    links it last: see `_LINKED` in `test_init_step_failure_can_retry`."""
    assert (project / refs.MARKER).read_bytes() == b""
    assert _git(project, "cat-file", "blob", f"HEAD:{refs.MARKER}") == b""
    assert refs.is_project(project)


def _unmarked(root: Path, *, repo: str = "commit", config: bytes = b"schema: 2\n") -> Path:
    """A project as km made it before `.km`: `config.yaml` in `root`. With
    ``repo`` "commit", `root` is a git repo whose one commit holds it; with
    "unborn", a git repo with no commit; with "none", no repo."""
    root.mkdir(parents=True, exist_ok=True)
    (root / refs.CONFIG_FILENAME).write_bytes(config)
    if repo != "none":
        _git(root.parent, "init", "--quiet", str(root))
    if repo == "commit":
        _git(root, "add", refs.CONFIG_FILENAME)
        _git(root, "commit", "--quiet", "-m", "old")
    return root


def _repo_state(repo: Path) -> tuple[bytes, bytes, bytes]:
    """HEAD (empty for no commit), the index and the working tree of ``repo``."""
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "-q", "--verify", "HEAD"], capture_output=True).stdout
    return head, _git(repo, "ls-files", "--stage"), _git(repo, "status", "--porcelain", "--untracked-files=all")


def _runs_again(root: Path, capsys: pytest.CaptureFixture[str], repo: Path | None, *extra: str) -> None:
    """`km init` on ``root``, a marked project, changes nothing in ``root``
    or in ``repo``, prints that `.km` is there, and exits 0."""
    capsys.readouterr()
    before = (_listing(root), (root / refs.MARKER).lstat(), repo and _repo_state(repo))
    assert main(["init", str(root), *extra]) == 0
    assert capsys.readouterr() == (f".km already present in {root}\n", "")
    assert (_listing(root), (root / refs.MARKER).lstat(), repo and _repo_state(repo)) == before


@pytest.mark.parametrize("gpg", [False, True])
def test_init_on_a_marked_project_does_nothing(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], gpg: bool
) -> None:
    """A second `km init`, also with `--gpg`, changes nothing and makes no
    commit. It checks no tool first: it succeeds with an empty `PATH`."""
    _runs_again(project, capsys, project, *(["--gpg", "x"] if gpg else []))
    with monkeypatch.context() as m:
        m.setenv("PATH", "")
        assert main(["init", str(project)]) == 0
    assert capsys.readouterr().out == f".km already present in {project}\n"


@pytest.mark.parametrize("repo", ["commit", "unborn"])
@pytest.mark.parametrize("config", ["plain", "ciphertext"])
def test_init_marks_a_project_in_its_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], repo: str, config: str
) -> None:
    """In the top of a repo with nothing staged, `km init` writes `.km` and
    makes one commit that holds only `.km`. It does not read `config.yaml`
    (also git-crypt ciphertext), and a modified or untracked file stays as
    it was."""
    text = b"schema: 2\n" if config == "plain" else refs.GIT_CRYPT_HEADER + b"\x00\xff"
    root = _unmarked(tmp_path / "creds", repo=repo, config=text)
    if repo == "commit":
        (root / refs.CONFIG_FILENAME).write_bytes(text + b"# changed\n")
    (root / "notes.txt").write_text("x\n")
    status = _git(root, "status", "--porcelain")
    head, _, _ = _repo_state(root)
    assert main(["init", str(root)]) == 0
    assert capsys.readouterr() == (f"km init wrote .km in {root} and committed it\n", "")
    assert (root / refs.MARKER).read_bytes() == b""
    assert _git(root, "show", "--name-only", "--format=", "HEAD") == b".km\n"
    assert _lines(_git(root, "log", "--format=%s")) == ["km init: add .km", *(["old"] if repo == "commit" else [])]
    if head:
        assert _git(root, "rev-parse", "HEAD~1") == head
    assert _git(root, "status", "--porcelain") == status
    _runs_again(root, capsys, root, "--gpg", "x")


def test_init_refuses_staged_changes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Changes already staged: `km init` exits non-zero, names them as the
    reason, and writes and commits nothing."""
    root = _unmarked(tmp_path / "creds")
    (root / "notes.txt").write_text("x\n")
    _git(root, "add", "notes.txt")
    before = _repo_state(root)
    assert main(["init", str(root)]) == 1
    out, err = capsys.readouterr()
    assert out == "" and f"{root} has staged changes; commit or unstage them" in err, err
    assert not (root / refs.MARKER).exists()
    assert _repo_state(root) == before


def _git_on_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: str) -> None:
    """Put first on the PATH a `git` that runs ``script`` (sh, in the
    command's working directory, with ``$real`` the real git and the
    arguments in ``$@``) and then the real git. It stands in for the
    external program, so km's own code runs unchanged."""
    real = shutil.which("git")
    assert real is not None
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    git = bin_dir / "git"
    git.write_text(f'#!/bin/sh\nreal={shlex.quote(real)}\n{script}\nexec "$real" "$@"\n')
    git.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")


# Ctrl+C while git runs: SIGINT to km, whose wait for git then raises
# KeyboardInterrupt.
_INTERRUPT = 'kill -INT "$PPID"; sleep 2'


@pytest.mark.parametrize("repo", ["commit", "unborn"])
@pytest.mark.parametrize("fail", ["identity", "update-ref", "interrupt"])
def test_init_mark_failure_leaves_the_project_as_it_was(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    git_config: Path,
    repo: str,
    fail: str,
) -> None:
    """The commit cannot be made (no identity), `git update-ref` fails, or
    Ctrl+C comes before HEAD moves: `km init` exits non-zero, with git's
    error text for a failed command, `.km` is gone, and HEAD, the index and
    the working tree are as they were. With the cause gone, a new run marks
    the project."""
    root = _unmarked(tmp_path / "creds", repo=repo)
    before = _repo_state(root)
    identity = git_config.read_text()
    with monkeypatch.context() as m:
        if fail == "identity":
            git_config.write_text("[user]\n\tuseConfigOnly = true\n")
        elif fail == "update-ref":
            _git_on_path(tmp_path, m, 'if [ "$1" = update-ref ]; then echo "fatal: boom" >&2; exit 1; fi')
        else:
            _git_on_path(tmp_path, m, f'if [ "$1" = commit-tree ]; then {_INTERRUPT}; fi')
        assert main(["init", str(root)]) == (130 if fail == "interrupt" else 1)
    err = capsys.readouterr().err
    if fail != "interrupt":
        assert f"cannot mark the project in {root}: " in err and "km init removed what it made" in err, err
    assert {"identity": "Please tell me who you are", "update-ref": "fatal: boom", "interrupt": ""}[fail] in err, err
    assert not (root / refs.MARKER).exists()
    assert _repo_state(root) == before
    git_config.write_text(identity)
    assert main(["init", str(root)]) == 0
    assert _git(root, "show", "--name-only", "--format=", "HEAD") == b".km\n"


@pytest.mark.parametrize("stop", ["interrupt", "error"])
@pytest.mark.parametrize("probe", ["works", "fails"])
def test_init_mark_keeps_a_commit_that_landed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], stop: str, probe: str
) -> None:
    """`git update-ref` moved HEAD to km's commit, and then Ctrl+C comes or
    git exits non-zero. If git then says that HEAD is km's commit, `km init`
    keeps `.km` and the commit and adds `.km` to the index. If git cannot
    say where HEAD is, `km init` keeps `.km` too, exits non-zero, and says
    how to check. It never removes a marker that HEAD may hold."""
    root = _unmarked(tmp_path / "creds")
    landed = tmp_path / "landed"
    script = (
        f'if [ "$1" = update-ref ]; then "$real" "$@" && touch {landed}; '
        f"{_INTERRUPT if stop == 'interrupt' else 'exit 1'}; fi\n"
    )
    if probe == "fails":
        script += f'if [ -e {landed} ] && [ "$1" = rev-parse ]; then echo "fatal: probe" >&2; exit 128; fi\n'
    with monkeypatch.context() as m:
        _git_on_path(tmp_path, m, script)
        status = main(["init", str(root)])
    out, err = capsys.readouterr()
    assert (root / refs.MARKER).read_bytes() == b""
    assert _lines(_git(root, "log", "--format=%s")) == ["km init: add .km", "old"]
    if probe == "works":
        assert status == (130 if stop == "interrupt" else 0)
        assert err == ("\naborted\n" if stop == "interrupt" else ""), err
        assert _git(root, "status", "--porcelain") == b""
        _runs_again(root, capsys, root)
    else:
        assert status == (130 if stop == "interrupt" else 1)
        assert f"cannot tell whether HEAD in {root} holds km's commit" in err, err
        assert "fatal: probe" in err and f"remove {root / refs.MARKER} and run km init again" in err, err


def test_init_mark_adds_the_marker_to_the_index_before_an_interrupt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ctrl+C comes while git adds the committed `.km` to the repo's index:
    `km init` waits until git ends, then exits 130. HEAD and the index both
    hold `.km`, so `git status` shows nothing and a new run finds `.km`."""
    root = _unmarked(tmp_path / "creds")
    with monkeypatch.context() as m:
        _git_on_path(tmp_path, m, f'if [ "$1" = update-index ] && [ -z "$GIT_INDEX_FILE" ]; then {_INTERRUPT}; fi')
        assert main(["init", str(root)]) == 130
    assert capsys.readouterr().err == "\naborted\n"
    assert _lines(_git(root, "log", "--format=%s")) == ["km init: add .km", "old"]
    assert _git(root, "status", "--porcelain") == b""
    _runs_again(root, capsys, root)


def test_init_mark_does_not_take_another_commit_for_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Another commit lands after km read HEAD and before its `git
    update-ref`: git refuses to move HEAD, and `km init` removes `.km`,
    keeps the other commit, stages nothing and exits 1. A new run marks
    the project on top of the other commit."""
    root = _unmarked(tmp_path / "creds")
    (root / "notes").write_text("x\n")
    with monkeypatch.context() as m:
        _git_on_path(tmp_path, m, 'if [ "$1" = update-ref ]; then "$real" add notes && "$real" commit -qm other; fi')
        assert main(["init", str(root)]) == 1
    err = capsys.readouterr().err
    assert f"cannot mark the project in {root}: " in err and "km init removed what it made" in err, err
    assert not (root / refs.MARKER).exists()
    assert _lines(_git(root, "log", "--format=%s")) == ["other", "old"]
    assert _git(root, "status", "--porcelain") == b""
    assert main(["init", str(root)]) == 0
    assert _lines(_git(root, "log", "--format=%s")) == ["km init: add .km", "other", "old"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores the permissions of a directory")
def test_init_mark_names_a_marker_it_cannot_remove(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`git update-ref` fails and km cannot remove `.km`: the error names
    `.km` and says to remove it before the next run, and nothing is
    staged. After that, a new run marks the project."""
    root = _unmarked(tmp_path / "creds")
    head, index, _ = _repo_state(root)
    with monkeypatch.context() as m:
        _git_on_path(tmp_path, m, 'if [ "$1" = update-ref ]; then chmod a-w .; echo "fatal: boom" >&2; exit 1; fi')
        try:
            assert main(["init", str(root)]) == 1
        finally:
            root.chmod(0o755)
    err = capsys.readouterr().err
    assert f"could not remove {root / refs.MARKER}: PermissionError" in err, err
    assert "remove it before you run km init again" in err and "fatal: boom" in err, err
    assert _repo_state(root) == (head, index, b"?? .km\n")
    (root / refs.MARKER).unlink()
    assert main(["init", str(root)]) == 0
    assert _git(root, "show", "--name-only", "--format=", "HEAD") == b".km\n"


def test_init_mark_says_how_to_fix_an_index_it_could_not_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """HEAD holds km's commit, and git fails to add `.km` to the index:
    `km init` keeps both, exits 1, and names the command that puts the
    index right."""
    root = _unmarked(tmp_path / "creds")
    with monkeypatch.context() as m:
        _git_on_path(
            tmp_path,
            m,
            'if [ "$1" = update-index ] && [ -z "$GIT_INDEX_FILE" ]; then echo "fatal: boom" >&2; exit 1; fi',
        )
        assert main(["init", str(root)]) == 1
    err = capsys.readouterr().err
    assert f"km init committed .km in {root}, but cannot add it to the index" in err, err
    assert "fatal: boom" in err and "`git reset -- .km`" in err, err
    assert _lines(_git(root, "log", "--format=%s")) == ["km init: add .km", "old"]
    _git(root, "reset", "--quiet", "--", refs.MARKER)
    assert _git(root, "status", "--porcelain") == b""


@pytest.mark.parametrize("hook", ["git add notes", "git rm --cached --quiet -f .km"])
def test_init_mark_commits_only_the_marker_whatever_a_hook_does(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], hook: str
) -> None:
    """The repo's commit hooks stage another file, or unstage `.km`: km's
    commit adds `.km` and nothing else, the index holds `.km` as HEAD does,
    and the untracked file stays untracked."""
    root = _unmarked(tmp_path / "creds")
    (root / "notes").write_text("x\n")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    for name in ("pre-commit", "prepare-commit-msg", "commit-msg", "post-commit"):
        (hooks / name).write_text(f"#!/bin/sh\n{hook}\n")
        (hooks / name).chmod(0o755)
    _git(root, "config", "core.hooksPath", str(hooks))
    assert main(["init", str(root)]) == 0
    assert _git(root, "diff-tree", "--no-commit-id", "--name-status", "-r", "HEAD") == b"A\t.km\n"
    assert _lines(_git(root, "ls-files")) == [".km", "config.yaml"]
    assert _git(root, "status", "--porcelain") == b"?? notes\n"


def test_init_mark_refuses_to_replace_a_tracked_directory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """HEAD tracks files under a directory `.km`, and the directory is gone
    from the working tree, its removal not staged: a commit of the file
    `.km` would also delete those files, so `km init` exits 1 and the
    repo stays as it was."""
    root = _unmarked(tmp_path / "creds")
    (root / refs.MARKER).mkdir()
    (root / refs.MARKER / "prior").write_text("p\n")
    _git(root, "add", refs.MARKER)
    _git(root, "commit", "--quiet", "-m", "prior")
    shutil.rmtree(root / refs.MARKER)
    before = _repo_state(root)
    assert main(["init", str(root)]) == 1
    assert f"cannot mark the project in {root}: " in capsys.readouterr().err
    assert not (root / refs.MARKER).exists()
    assert _repo_state(root) == before


def test_init_mark_commits_in_no_repo_above_a_path_with_the_path_separator(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`DIR` is an untracked subdirectory of a repo whose path holds
    `os.pathsep`, which git's ceiling list cannot hold: `km init` asks git
    for the top of the repo, makes no commit in the outer repo, and says
    why (Decision A8.1)."""
    outer = tmp_path / f"outer{os.pathsep}colon"
    _git(tmp_path, "init", "--quiet", str(outer))
    _git(outer, "commit", "--quiet", "--allow-empty", "-m", "one")
    root = _unmarked(outer / "sub", repo="none")
    head, index, _ = _repo_state(outer)
    assert main(["init", str(root)]) == 0
    assert capsys.readouterr().out == (
        f"km init wrote .km in {root}; {root} is not the top of a git repo, so km made no commit. "
        "If a repo tracks this directory, commit .km there.\n"
    )
    assert _repo_state(outer)[:2] == (head, index)


@pytest.mark.parametrize("held", [b"", b"x\n"])
def test_init_marks_a_project_whose_head_holds_the_marker(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], held: bytes
) -> None:
    """HEAD holds `.km` and the working tree lacks it: `km init` writes
    `.km`, and commits it only if HEAD's `.km` differs (not empty)."""
    root = _unmarked(tmp_path / "creds")
    (root / refs.MARKER).write_bytes(held)
    _git(root, "add", refs.MARKER)
    _git(root, "commit", "--quiet", "-m", "marked")
    (root / refs.MARKER).unlink()
    head, _, _ = _repo_state(root)
    assert main(["init", str(root)]) == 0
    out, err = capsys.readouterr()
    assert err == "", err
    assert (root / refs.MARKER).read_bytes() == b""
    if held:
        assert out == f"km init wrote .km in {root} and committed it\n"
        assert _git(root, "rev-parse", "HEAD~1") == head
    else:
        assert out == f"km init wrote .km in {root}; HEAD already holds it, so km made no commit\n"
        assert _repo_state(root)[0] == head
    assert _git(root, "status", "--porcelain") == b""
    _runs_again(root, capsys, root)


@pytest.mark.parametrize("where", ["no-repo", "no-git", "subdirectory"])
def test_init_marks_a_project_outside_the_top_of_a_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], where: str
) -> None:
    """No repo, no `git` on the PATH, or a project in a subdirectory of a
    larger repo: `km init` writes `.km`, commits in no repo, says why, and
    exits 0 (Decision A4)."""
    outer = tmp_path / "outer"
    outer.mkdir()
    if where == "subdirectory":
        _git(tmp_path, "init", "--quiet", str(outer))
        _git(outer, "commit", "--quiet", "--allow-empty", "-m", "one")
    root = _unmarked(outer / "creds", repo="none")
    before = _repo_state(outer) if where == "subdirectory" else None
    with monkeypatch.context() as m:
        if where == "no-git":
            m.setenv("PATH", "")
        assert main(["init", str(root)]) == 0
    reason = "`git` is not on the PATH" if where == "no-git" else f"{root} is not the top of a git repo"
    assert capsys.readouterr() == (
        f"km init wrote .km in {root}; {reason}, so km made no commit. "
        "If a repo tracks this directory, commit .km there.\n",
        "",
    )
    assert (root / refs.MARKER).read_bytes() == b""
    if where == "subdirectory":
        head, index, _ = before
        assert _repo_state(outer)[:2] == (head, index)
    _runs_again(root, capsys, outer if where == "subdirectory" else None)


_UNCLEAR = {
    "dubious-owner": "",
    "local-env-vars": 'if [ "$2" = --local-env-vars ]; then echo "fatal: not a git repository (boom)" >&2; exit 128; fi',
    "malformed": 'if [ "$2" = --is-inside-work-tree ]; then echo broken; exit 0; fi',
}


@pytest.mark.parametrize("fail", _UNCLEAR)
def test_init_mark_stops_when_git_cannot_say_whether_it_is_a_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fail: str
) -> None:
    """git does not give a clean answer to whether `DIR` is the top of a
    repo: "detected dubious ownership" in a directory whose name holds "not
    a git repository", a failure of `git rev-parse --local-env-vars` (also
    with that phrase), or output that is not `true` or `false`. `km init`
    exits non-zero with git's text, writes nothing and commits nothing.
    With the cause gone, a new run commits `.km` (Decision R1-2)."""
    root = _unmarked(tmp_path / "not a git repository")
    before = (_listing(root), _repo_state(root))
    with monkeypatch.context() as m:
        if fail == "dubious-owner":
            m.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
        else:
            _git_on_path(tmp_path, m, _UNCLEAR[fail])
        assert main(["init", str(root)]) == 1
    out, err = capsys.readouterr()
    text = {"dubious-owner": "detected dubious ownership", "local-env-vars": "(boom)", "malformed": "b'broken\\n'"}
    assert out == "" and f"cannot mark the project in {root}: " in err and text[fail] in err, err
    assert not (root / refs.MARKER).exists()
    assert (_listing(root), _repo_state(root)) == before
    assert main(["init", str(root)]) == 0
    assert _git(root, "show", "--name-only", "--format=", "HEAD") == b".km\n"


@pytest.mark.parametrize("repo", ["commit", "none"])
@pytest.mark.parametrize("kind", ["directory", "broken-symlink"])
def test_init_refuses_a_marker_that_is_not_a_regular_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], repo: str, kind: str
) -> None:
    """A `.km` that is not a regular file, beside `config.yaml`: an error
    that names it, and nothing written or committed."""
    root = _unmarked(tmp_path / "creds", repo=repo)
    marker = root / refs.MARKER
    if kind == "directory":
        marker.mkdir()
    else:
        marker.symlink_to(tmp_path / "absent")
    before = (_listing(root), repo != "none" and _repo_state(root))
    assert main(["init", str(root)]) == 1
    err = capsys.readouterr().err
    assert f"{marker} exists and is not a regular file" in err, err
    assert (_listing(root), repo != "none" and _repo_state(root)) == before


@pytest.mark.parametrize("repo", ["commit", "none"])
def test_init_mark_reports_a_marker_that_appeared_after_its_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], repo: str
) -> None:
    """Another writer puts `.km`, a regular file, in `DIR` after `km init`
    checked it: `km init` reports the project as marked, exits 0, and
    keeps the other writer's file."""
    root = _unmarked(tmp_path / "creds", repo=repo)
    marker = root / refs.MARKER
    with monkeypatch.context() as m:
        # git runs after km's check of `DIR` and before km writes `.km`.
        _git_on_path(
            tmp_path, m, f'if [ "$2" = --is-inside-work-tree ]; then printf theirs > {shlex.quote(str(marker))}; fi'
        )
        assert main(["init", str(root)]) == 0
    assert capsys.readouterr() == (f".km already present in {root}\n", "")
    assert marker.read_text() == "theirs"


@pytest.mark.parametrize("first", ["succeeds", "fails"])
@pytest.mark.parametrize("state", ["new", "existing"])
def test_init_runs_on_one_directory_take_turns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], first: str, state: str
) -> None:
    """Run B, a `km` process, starts while run A works on the same `DIR`
    (A runs in this test, inside the lock that A takes on the parent of
    `DIR`). B waits, and looks at `DIR` only after A ended: after A's
    success it finds A's project and changes nothing; after A's failure,
    which removed what A made, it makes the project itself. Either way,
    the end is the project that a successful run promised."""
    root = tmp_path / "creds"
    if state == "existing":
        _unmarked(root)
    with fileio.locked([tmp_path], create=False):
        b = subprocess.Popen(
            [sys.executable, "-m", "km", "init", str(root)],
            cwd=Path(__file__).resolve().parents[1],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            with pytest.raises(subprocess.TimeoutExpired):
                b.wait(timeout=2)  # B waits for A's turn to end
            with monkeypatch.context() as m:
                if first == "fails":
                    _git_on_path(tmp_path, m, 'case "$1" in commit|update-ref) echo "fatal: boom" >&2; exit 1;; esac')
                assert main(["init", str(root)]) == (1 if first == "fails" else 0)
        except BaseException:
            b.kill()
            raise
    out, err = b.communicate(timeout=120)
    assert b.returncode == 0, err
    if first == "succeeds":
        assert out == os.fsencode(f".km already present in {root.resolve()}\n"), out
    else:
        assert b"already present" not in out, out
    assert _git(root, "status", "--porcelain", "--untracked-files=all") == b""
    assert {refs.MARKER, refs.CONFIG_FILENAME} <= set(_lines(_git(root, "ls-files")))


@pytest.mark.parametrize("parent", ["exists", "made by the first run"])
def test_init_waits_for_a_failed_run_to_remove_what_it_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], parent: str
) -> None:
    """Run A, a `km` process, makes a new project and fails its commit; its
    `.git` holds many files, so its rollback takes a while. Run B starts
    while A holds the lock, so B finds `DIR` (and the parent that A made)
    there. B looks at `DIR` only after A removed what it made, also that
    parent, and then makes the project itself."""
    root = tmp_path / "new" / "creds" if parent != "exists" else tmp_path / "creds"
    started = tmp_path / "started"
    _git_on_path(
        tmp_path,
        monkeypatch,
        f'if [ "$1" = commit ] && [ -n "$KM_TEST_FAIL" ]; then i=0; while [ $i -lt 3000 ]; do : > .git/junk$i; '
        f'i=$((i+1)); done; touch {started}; sleep 2; echo "fatal: boom" >&2; exit 1; fi',
    )
    a = subprocess.Popen(
        [sys.executable, "-m", "km", "init", str(root)],
        cwd=Path(__file__).resolve().parents[1],
        env={**os.environ, "KM_TEST_FAIL": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 60
        while not started.exists():
            assert a.poll() is None and time.monotonic() < deadline, a.communicate()
            time.sleep(0.05)
        assert main(["init", str(root)]) == 0  # B waits for A's lock
    finally:
        _, a_err = a.communicate(timeout=120)
    assert a.returncode == 1 and b"fatal: boom" in a_err, a_err
    assert "already present" not in capsys.readouterr().out
    assert _git(root, "status", "--porcelain", "--untracked-files=all") == b""
    assert {refs.MARKER, refs.CONFIG_FILENAME} <= set(_lines(_git(root, "ls-files")))


@pytest.mark.parametrize("case", ["no repo", "commit", "head holds it"])
def test_init_reports_a_directory_whose_name_is_not_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """A strict UTF-8 stdout and a `DIR` whose name is not UTF-8: `km init`
    marks the project, exits 0 and prints the name's bytes, and a second
    run says that `.km` is present, also with those bytes."""
    root = _unmarked(tmp_path / os.fsdecode(b"caf\xe9"), repo="none" if case == "no repo" else "commit")
    if case == "head holds it":
        (root / refs.MARKER).touch()
        _git(root, "add", refs.MARKER)
        _git(root, "commit", "--quiet", "-m", "marked")
        (root / refs.MARKER).unlink()
    out = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out, encoding="utf-8", errors="strict"))
    assert main(["init", str(root)]) == 0
    assert main(["init", str(root)]) == 0
    name = os.fsencode(root)
    assert out.getvalue().startswith(b"km init wrote .km in " + name), out.getvalue()
    assert out.getvalue().endswith(b".km already present in " + name + b"\n"), out.getvalue()
    if case != "no repo":
        assert _git(root, "status", "--porcelain") == b""


def test_new_login(project: Path) -> None:
    assert main(["new", "login", "x"]) == 0
    m = _manifest(project, "x")
    assert m["login"] == {"password": {"$ref": "#/secrets/password"}}
    assert m["secrets"] == {"password": ""}
    assert list(m["rotation"]["groups"]) == ["x"]
    assert m["rotation"]["groups"]["x"]["producer"] == "interactive"


def test_new_vendor(project: Path) -> None:
    assert main(["new", "vendor", "y"]) == 0
    m = _manifest(project, "y")
    assert "login" not in m and "publishers" not in m
    text = (project / "manifests" / "y.yaml").read_text()
    assert '# login: { $ref: "<login manifest>.yaml#/login" }' in text
    assert m["secrets"]
    assert list(m["rotation"]["groups"]) == ["y"]


class _ClosedPipe(io.RawIOBase):
    """The write end of a pipe whose reader is gone, until the test sets
    ``closed_reader`` false."""

    closed_reader = True

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        if self.closed_reader:
            raise BrokenPipeError(32, "Broken pipe")
        return len(data)


@pytest.mark.parametrize("closed", [False, True])
def test_new_reports_the_write(
    project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], closed: bool
) -> None:
    """`km new` reports its file once it is written. A closed stdout does
    not fail the write."""
    capsys.readouterr()
    pipe = _ClosedPipe()
    if closed:
        monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(io.BufferedWriter(pipe)))
    assert main(["new", "login", "x"]) == 0
    pipe.closed_reader = False
    monkeypatch.undo()
    path = project / "manifests" / "x.yaml"
    assert path.is_file()
    assert capsys.readouterr().out == ("" if closed else f"wrote {path}\n")


def test_new_accepts_a_nested_slug(project: Path) -> None:
    assert main(["new", "login", "a/b"]) == 0
    m = _manifest(project, "a/b")
    assert list(m["rotation"]["groups"]) == ["a/b"]
    assert m["rotation"]["runbook"] == "runbooks/a/b.md"


def test_new_quotes_a_slug_that_yaml_would_read_otherwise(project: Path) -> None:
    assert main(["new", "vendor", "x: #y"]) == 0
    assert list(_manifest(project, "x: #y")["rotation"]["groups"]) == ["x: #y"]


@pytest.mark.parametrize("slug", ["../x", "a//b", ".hidden", "a\\b"])
def test_new_refuses_a_text_that_is_not_a_slug(project: Path, slug: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["new", "login", slug]) == 1
    assert "is not a slug" in capsys.readouterr().err
    assert _listing(project / "manifests") == [".gitkeep"]


@pytest.mark.parametrize(
    ("manifests", "slug"),
    [
        ("../escape", "x"),
        ("{outside}", "x"),
        ("{outside}", "a/b"),
        ("manifests/../../escape", "x"),
    ],
)
def test_new_refuses_manifest_paths_outside_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    manifests: str,
    slug: str,
) -> None:
    project = tmp_path / "project"
    outside = tmp_path / "escape"
    project.mkdir()
    manifests = manifests.format(outside=outside)
    (project / "config.yaml").write_text(f"schema: 2\ndirectories: {{manifests: '{manifests}'}}\n")
    (project / refs.MARKER).touch()
    monkeypatch.chdir(project)
    assert main(["new", "login", slug]) == 1
    assert "is outside the project directory" in capsys.readouterr().err
    assert not outside.exists() or list(outside.rglob("*.yaml")) == []


@pytest.mark.parametrize(("link", "slug"), [("manifests", "x"), ("manifests/link", "link/x")])
def test_new_rejects_symlinked_manifest_parent(
    project: Path, capsys: pytest.CaptureFixture[str], link: str, slug: str
) -> None:
    outside = project.parent / f"{project.name}-outside"
    outside.mkdir()
    if link == "manifests":
        (project / "manifests" / ".gitkeep").unlink()
        (project / "manifests").rmdir()
    (project / link).symlink_to(outside, target_is_directory=True)
    assert main(["new", "login", slug]) == 1
    assert "is outside the project directory" in capsys.readouterr().err
    assert list(outside.iterdir()) == []


def test_new_reports_symlink_loop_without_traceback(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (project / "manifests" / "loop").symlink_to(project / "manifests" / "loop")
    assert main(["new", "login", "loop/x"]) == 1
    assert "Too many levels of symbolic links" in capsys.readouterr().err


def test_new_reports_a_config_symlink_loop_as_a_config_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    loop = tmp_path / "config.yaml"
    loop.symlink_to(loop)
    (tmp_path / refs.MARKER).touch()
    with pytest.raises(SystemExit) as ei:
        main(["--config", str(loop), "new", "login", "x"])
    assert ei.value.code == 2
    assert (
        f"Failed to read config from {loop}: OSError: [Errno 40] Too many levels of symbolic links"
        in capsys.readouterr().err
    )


def test_init_reports_root_symlink_loop(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    assert main(["init", str(tmp_path / "loop")]) == 1
    err = capsys.readouterr().err
    assert "cannot resolve" in err and "Too many levels of symbolic links" in err


@pytest.mark.parametrize(
    ("swapped", "slug"),
    [("manifests", "x"), ("manifests/a", "a/x"), ("manifests/a", "a/b/x")],
)
def test_new_rejects_parent_swap_after_containment_check(
    project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    swapped: str,
    slug: str,
) -> None:
    """A manifest directory, or a directory of a nested slug, that becomes
    a symlink to outside the project after the containment check stops
    the write with one error line; nothing is written outside."""
    outside = project.parent / f"{project.name}-outside"
    outside.mkdir()
    (project / swapped).mkdir(exist_ok=True)
    render = _scaffold.render

    def swap(*a, **k) -> str:
        shutil.rmtree(project / swapped)
        (project / swapped).symlink_to(outside, target_is_directory=True)
        return render(*a, **k)

    monkeypatch.setattr(_scaffold, "render", swap)
    assert main(["new", "login", slug]) == 1
    assert "cannot write" in capsys.readouterr().err
    assert list(outside.rglob("*")) == []


def test_new_follows_a_symlink_that_stays_in_the_project(project: Path) -> None:
    (project / "shared").mkdir()
    (project / "manifests" / "link").symlink_to(project / "shared", target_is_directory=True)
    assert main(["new", "login", "link/x"]) == 0
    assert (project / "shared" / "x.yaml").is_file()


def test_new_refuses_an_existing_file(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = project / "manifests" / "x.yaml"
    path.write_text("kept\n")
    assert main(["new", "vendor", "x"]) == 1
    assert "never overwrites" in capsys.readouterr().err
    assert path.read_text() == "kept\n"


def test_new_uses_the_template_set_of_the_project_schema(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int] = []
    render = _scaffold.render
    monkeypatch.setattr(_scaffold, "render", lambda schema, *a, **k: seen.append(schema) or render(schema, *a, **k))
    assert main(["new", "login", "x"]) == 0
    assert seen == [yaml.safe_load((project / "config.yaml").read_text())["schema"]]


def test_every_template_manifest_passes_validate(project: Path) -> None:
    """A new login keeps `url` and `command` commented out, so it fails
    `km validate` until the operator gives one of them (S-1835)."""
    assert main(["new", "login", "x"]) == 0
    assert main(["new", "vendor", "y"]) == 0
    errors = _validate(project, "x")
    assert len(errors) == 1, errors
    assert "`login:` needs exactly one of `url` and `command`" in errors[0]
    assert _validate(project, "y") == []
