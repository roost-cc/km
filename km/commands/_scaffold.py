"""`km init` and `km new` implementation (F-180 D4).

Both write a file from a template inside km: ``km/templates/<schema>/``
holds one set per schema number. A template is a ``string.Template``, the
template language of the ``template_file`` publisher, so a literal ``$``
(as in ``$ref``) is written ``$$``. Neither command overwrites a file.
The template of ``config.yaml`` is ``project.yaml``: km's ``.gitignore``
ignores every ``config.yaml``, so that no project's config is committed here.

``km init`` also makes the new project a git repo on branch ``main``, with
git-crypt set up to encrypt ``config.yaml`` and the manifests, and makes the
first commit (S-2173). It is the only code here that runs ``git``,
``git-crypt`` or GPG, each through :func:`_run`.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import itertools
import json
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from importlib.metadata import PackageNotFoundError, metadata
from importlib.resources import files
from pathlib import Path
from string import Template
from typing import TextIO
from urllib.parse import urlsplit

from km import fileio, location, refs
from km.commands import write_paths
from km.config import DEFAULT_DIRECTORIES
from km.config import load as load_config
from km.errors import describe_error, one_line, report_error
from km.location import confirm_write, find_project
from km.manifest import slug_path

TEMPLATES = files("km") / "templates"


def _scalar(text: str) -> str:
    """``text`` as a YAML scalar: a JSON string is a YAML double-quoted one,
    so a slug with ``:`` or ``#`` in it stays one value."""
    return json.dumps(text)


def render(schema: int, name: str, /, **values: str) -> str:
    """The template ``name`` of the set for ``schema``, with ``values``
    substituted."""
    text = (TEMPLATES / str(schema) / f"{name}.yaml").read_text(encoding="utf-8")
    return Template(text).substitute(values)


def write_new(path: Path, text: str, root: Path | None = None, *, made: _Made | None = None) -> None:
    """Write ``text`` to ``path``, a file under the directory ``root``
    (default: ``path``'s parent), creating the directories between them.
    km opens each of those directories without following a symlink and
    writes through the last one. So a directory that became a symlink
    after the caller's containment check stops the write with an
    :class:`OSError`, and nothing is written outside ``root``.

    The text goes to a staging file beside ``path`` first, and ``os.link``
    gives it its name, so ``path`` exists only with the whole text. Raises
    :class:`FileExistsError`, and writes nothing, when ``path`` exists.
    After the link, nothing fails the write: a staging file km cannot
    remove is a warning. The caller reports the write, once it is final.

    With ``made``, each directory, staging file and file that km makes is
    recorded there as it is made, and a staging file that km cannot remove
    is an error: the caller removes it with the rest."""
    root = path.parent if root is None else root
    fd = _open_dirs(root, path.parent.relative_to(root).parts, made)
    try:
        name = Path(path.name)
        tmp = fileio.stage_beside(name, text, mode=None, dir_fd=fd)
        if made:
            staged = made.add(path.parent / tmp, lambda: os.stat(tmp, dir_fd=fd, follow_symlinks=False))
        try:
            os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException as err:
            fileio.discard(tmp, err, dir_fd=fd)
            raise
        if made:
            made.add(path, lambda: staged)
        try:
            os.unlink(tmp, dir_fd=fd)
        except OSError as err:
            if made:
                raise
            _say(
                sys.stderr,
                f"warning: wrote {path}, but cannot remove the staging file "
                f"{path.parent / tmp}: {describe_error(err)}\n",
            )
        else:
            if made:
                made.drop(path.parent / tmp)
    finally:
        os.close(fd)


def _open_dirs(root: Path, parts: tuple[str, ...], made: _Made | None = None) -> int:
    """An open descriptor of the directory ``root``/``parts``. km creates
    each part that is missing, and records it in ``made``, and opens it
    with ``O_NOFOLLOW``, so a part that is a symlink raises
    :class:`OSError`."""
    flags = os.O_RDONLY | os.O_DIRECTORY
    fd = os.open(root, flags)
    try:
        for i, part in enumerate(parts):
            with contextlib.suppress(FileExistsError):
                os.mkdir(part, dir_fd=fd)
                if made:
                    made.add(
                        root.joinpath(*parts[: i + 1]),
                        lambda part=part, fd=fd: os.stat(part, dir_fd=fd, follow_symlinks=False),
                    )
            child = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _error(msg: str) -> int:
    """:func:`report_error` on one line: a path, an id or a command's
    arguments can hold a line break. A byte of a path or of git's output
    that is not UTF-8 is printed as an escape (``\\udcfe``)."""
    return report_error(one_line(msg).encode("utf-8", "backslashreplace").decode("utf-8"))


def _say(stream: TextIO, text: str) -> None:
    """Write ``text`` to ``stream`` after a file is written, a path in it
    as the bytes that the file system holds (:func:`write_paths`, as
    ``km which`` prints it). A failed write (a closed pipe, for example)
    is ignored: the work is done."""
    with contextlib.suppress(OSError):
        write_paths(stream, text)


class _StepError(Exception):
    """A step of ``km init`` failed. ``detail`` says which, on one line,
    with the failed command's error text. ``status`` is the command's exit
    status, None when no command ran to its end; ``stderr`` is what it
    wrote there."""

    def __init__(self, detail: str, status: int | None = None, stderr: bytes = b"") -> None:
        super().__init__(detail)
        self.detail = detail
        self.status = status
        self.stderr = stderr


@contextlib.contextmanager
def _held_interrupt() -> Iterator[None]:
    """Hold back Ctrl+C (``SIGINT``) until the block ends, so that a change
    and its record in :class:`_Made` are never split. The interrupt then
    raises as usual, also when the block raised: the interrupt takes the
    place of the block's error. Only the main thread can hold it."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    got: list[int] = []
    old = signal.signal(signal.SIGINT, lambda signum, _frame: got.append(signum))
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, old)
        if got:
            signal.raise_signal(signal.SIGINT)


class _Made:
    """What ``km init`` made, so that a failure removes it and nothing else.

    Each entry is a path below ``top`` (a directory that existed before),
    the identity (``st_dev``, ``st_ino``) that km's own call gave it, and
    whether it is a tree that git fills (``.git``, ``.git-crypt``).
    :meth:`undo` removes an entry only while its path, followed from
    ``top`` through no symlink, still leads to that same file or
    directory: an entry that another process replaced or moved is not
    km's any more, and stays. An entry whose identity km could not read
    has none, and :meth:`undo` removes what is at its path.

    This does not defend against a process that moves km's paths while km
    records or removes them, or that adds to a tree of km's: Linux has no
    call that removes a path only if it is still a given inode. The
    operator accepted that limit (S-2173, settles R2-2 and R2-3)."""

    def __init__(self, top: Path) -> None:
        self.top = top
        self.entries: dict[Path, tuple[tuple[int, int] | None, bool]] = {}

    def add(self, path: Path, lookup: Callable[[], os.stat_result], *, tree: bool = False) -> os.stat_result:
        """Record ``path``, which km's own call has just made, with the
        identity that ``lookup()`` reads, and return what it read. If
        ``lookup`` fails, record ``path`` with no identity, so that cleanup
        still removes it, and raise the error."""
        try:
            st = lookup()
        except BaseException:
            self.entries[path] = (None, tree)
            raise
        self.entries[path] = ((st.st_dev, st.st_ino), tree)
        return st

    def drop(self, path: Path) -> None:
        del self.entries[path]

    def mkdir(self, path: Path, *, tree: bool = False) -> None:
        """Make the directory ``path`` and record it. Raises
        :class:`FileExistsError` for a path that exists: it is not km's."""
        with _held_interrupt():
            os.mkdir(path)
            self.add(path, lambda: os.lstat(path), tree=tree)

    def undo(self) -> list[str]:
        """Remove each entry, newest first. Returns ``<path>: <error>`` for
        each entry, or file in a tree, that km could not remove."""
        left: list[str] = []
        for path, (identity, tree) in reversed(self.entries.items()):
            try:
                self._remove(path, identity, tree, left)
            except OSError as err:
                left.append(f"{path}: {describe_error(err)}")
        return left

    def _remove(self, path: Path, identity: tuple[int, int] | None, tree: bool, left: list[str]) -> None:
        *dirs, name = path.relative_to(self.top).parts
        fd = os.open(self.top, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in dirs:
                try:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except OSError as err:
                    if err.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                        return  # moved, or replaced by a symlink or a file
                    raise
                os.close(fd)
                fd = child
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if identity is not None and (st.st_dev, st.st_ino) != identity:
                return
            if tree:
                parent = path.parent

                def failed(_function: object, inner: str, err: BaseException) -> None:
                    left.append(f"{parent / inner}: {describe_error(err)}")

                shutil.rmtree(name, dir_fd=fd, onexc=failed)
            elif stat.S_ISDIR(st.st_mode):
                os.rmdir(name, dir_fd=fd)
            else:
                os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)


def _git_env() -> dict[str, str]:
    """``os.environ`` without git's repo variables, the names that
    ``git rev-parse --local-env-vars`` lists (``GIT_DIR`` and others), so
    that a command acts on the new repo and not on one that the caller's
    environment names."""
    names = set(os.fsdecode(_run(["git", "rev-parse", "--local-env-vars"], cwd=None, env=dict(os.environ))).split())
    return {k: v for k, v in os.environ.items() if k not in names}


def _repo_env(root: Path) -> dict[str, str]:
    """The environment for git in the project ``root``: :func:`_git_env`,
    and git looks for the repo in ``root`` only, never in a repo above it,
    also if ``root/.git`` goes away during the run."""
    return {**_git_env(), "GIT_CEILING_DIRECTORIES": str(root.parent)}


def _run(argv: list[str], *, cwd: Path | None, env: dict[str, str]) -> bytes:
    """Run ``argv`` in ``cwd`` with ``env`` and no stdin; return its stdout.
    Raises :class:`_StepError` for an exit status that is not 0, and for a
    command that cannot start (a missing program or interpreter)."""
    try:
        proc = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=False)
    except OSError as err:
        raise _StepError(f"`{shlex.join(argv)}` cannot start: {describe_error(err)}") from None
    if proc.returncode != 0:
        detail = " ".join(proc.stderr.decode(errors="replace").split())
        raise _StepError(f"`{shlex.join(argv)}` failed: {detail}", proc.returncode, proc.stderr)
    return proc.stdout


_BRANCH = "main"
"""The first branch of a new project: `git init -b` and the printed steps
both name it."""

# The new project's layout. `init` writes its files and `.gitattributes`
# from these names, and `_check_repo` checks the repo against them.
_ATTRIBUTES = ".gitattributes"
_PLACEHOLDER = ".gitkeep"
"""The empty file in each km directory, so that git keeps the directory."""
_GIT_CRYPT = ".git-crypt"
"""The tree that `git-crypt add-gpg-user` commits the GPG users' keys in."""
_PLAIN_DIRECTORIES = ("runbooks", "producers", "publishers")
"""The km directories (keys of ``directories:``) whose files stay plain text."""
_SAMPLES = (_PLACEHOLDER, "x.yaml", "x.md", refs.CONFIG_FILENAME, "a/b.yaml", "a/b.md")
"""Paths at the top of the repo and below each km directory whose
effective git-crypt filter `_check_repo` checks: names, extensions and
depths that later files have."""


def _plain() -> tuple[str, ...]:
    """The allow list of km's ``.gitattributes``, in its order: git-crypt
    encrypts every path that no pattern matches. A pattern without a
    ``/``, and ``**/<name>``, match that name at any depth; ``<dir>/**``
    matches everything below that km directory."""
    return (
        _ATTRIBUTES,
        ".gitignore",
        refs.MARKER,
        f"**/{_PLACEHOLDER}",
        "README.md",
        *(f"{DEFAULT_DIRECTORIES[key]}/**" for key in _PLAIN_DIRECTORIES),
    )


def _attributes() -> str:
    """The text of km's ``.gitattributes``: encrypt everything by default,
    then the allow list (:func:`_plain`)."""
    return "".join(
        [
            "# km standard: encrypt everything by default, then allow-list what stays readable.\n",
            "* filter=git-crypt diff=git-crypt\n",
            *(f"{pattern} !filter !diff\n" for pattern in _plain()),
        ]
    )


def _encrypted(path: str) -> bool:
    """Whether km's ``.gitattributes`` makes git-crypt encrypt ``path``, a
    path relative to the top of the repo."""
    name = path.rsplit("/", 1)[-1]
    for pattern in _plain():
        if pattern.endswith("/**") and path.startswith(pattern[:-2]):
            return False
        if not pattern.endswith("/**") and pattern.removeprefix("**/") == name:
            return False
    return True


_NO_IDENTITY = (
    "git has no identity for a commit; set one with `git config --global user.name <name>` "
    "and `git config --global user.email <email>`"
)

_SAVE_KEY = """\
  1. Save the key: `git-crypt export-key <file>`. Keep <file> safe and outside the repo.
     The key is only in this checkout until you do. A new clone needs it:
     `git-crypt unlock <file>`.
"""

_GPG_USERS = """\
  1. Each GPG user that you named unlocks a new clone with `git-crypt unlock`.
     To add a user: `git-crypt add-gpg-user <id>`, then push.
"""


def _next_steps(root: Path, gpg: bool, readme: str) -> str:
    """The steps that follow a successful ``km init`` in ``root``."""
    return (
        f"km init made a git repo with git-crypt in {root}, on branch {_BRANCH}.\n"
        "\n"
        f"Next steps, in {root}:\n"
        f"{_GPG_USERS if gpg else _SAVE_KEY}"
        "  2. Create an empty remote repo. It must be private: git-crypt does not encrypt file names.\n"
        "  3. `git remote add origin <url>`\n"
        f"  4. `git push -u origin {_BRANCH}`\n"
        'The "New projects" section of km\'s README has the full text:\n'
        f"{readme}\n"
    )


def _readme_url() -> str:
    """The "New projects" section of km's README: km's ``Repository`` URL
    from the installed package's metadata (a ``Project-URL`` entry
    ``Repository, <url>``), then ``#new-projects``. Raises
    :class:`_StepError` if km cannot read its metadata (also text that is
    not UTF-8), or it has no such entry with an ``http`` or ``https`` URL
    that has a host, no fragment and no white space."""
    fix = "install km again"
    try:
        entries = metadata("km").get_all("Project-URL") or []
    except PackageNotFoundError:
        raise _StepError(f"km has no package metadata; {fix}") from None
    except (OSError, ValueError) as err:
        raise _StepError(f"cannot read km's package metadata: {describe_error(err)}; {fix}") from None
    for entry in entries:
        label, _, url = (part.strip() for part in str(entry).partition(","))
        if label == "Repository" and _usable_url(url):
            return f"{url}#new-projects"
    raise _StepError(f"km's package metadata has no Repository URL; {fix}")


def _usable_url(url: str) -> bool:
    """Whether ``url`` is an ``http`` or ``https`` URL with a host and a
    port that parse, with no fragment, and with no white space (a folded
    metadata line holds a line break)."""
    if any(c.isspace() for c in url):
        return False
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018 -- raises ValueError for a port that is not a number
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname) and not parts.fragment and "#" not in url


def _check_gpg(root: Path, ids: list[str], env: dict[str, str]) -> set[str]:
    """Raise :class:`_StepError` unless the GPG program that git-crypt runs
    in the repo ``root`` starts and has a public key for each of ``ids``.
    Returns the fingerprints of those keys.

    The program is git's ``gpg.program``, else ``gpg``; a relative path is
    relative to ``root``. git and GPG run in ``root``, as git-crypt runs
    them: some configuration applies only in the repo (an ``includeIf`` on
    its path or branch, a template's ``config``), and a program can find
    its keyring relative to its working directory. So ``km init`` calls
    this after ``git init``."""
    try:
        out = _run(["git", "config", "--get", "gpg.program"], cwd=root, env=env)
        program = os.fsdecode(out.removesuffix(b"\n"))
    except _StepError as err:
        if err.status != 1:  # 1: the setting is not there; any other is a failure
            raise
        program = "gpg"
    found = shutil.which(os.path.normpath(root / program) if os.sep in program else program)
    if found is None:
        raise _StepError(f"`{program}` is not on the PATH; km init --gpg needs GPG")
    keys: set[str] = set()
    for gpg_id in ids:
        try:
            out = _run([found, "--batch", "--with-colons", "--list-keys", "--", gpg_id], cwd=root, env=env)
        except _StepError as err:
            if err.status is None:
                raise
            raise _StepError(f"GPG has no public key for `{gpg_id}`") from None
        # GPG's colon listing: the `fpr` line right after a `pub` line holds
        # the fingerprint of that primary key in its tenth field.
        lines = os.fsdecode(out).splitlines()
        keys.update(
            n.split(":")[9] for p, n in itertools.pairwise(lines) if p.startswith("pub:") and n.startswith("fpr:")
        )
    return keys


def _check_repo(root: Path, env: dict[str, str], first: str, files: dict[str, str], keys: set[str]) -> None:
    """Raise :class:`_StepError` unless the repo ``root`` holds what
    ``km init`` made, and nothing else: a hook, a template or another
    process can change what git commits. ``first`` is the first commit,
    ``files`` km's files (path: text), ``keys`` the fingerprints of the
    GPG users' keys.

    - ``HEAD`` is on :data:`_BRANCH`, and the history is the first commit
      and, after it in a line, one commit for each of ``keys``.
    - The first commit holds exactly km's files; a later commit changes
      only files in ``.git-crypt``, which holds one ``.gpg`` file for each
      of ``keys`` and no other.
    - Each of km's files has km's text in the working tree, and in the
      commit too if git-crypt does not encrypt it. Git's effective
      ``filter`` (which also reads a template's ``info/attributes`` and
      ``core.attributesFile``) is ``git-crypt`` for km's files and the
      sample paths (:data:`_SAMPLES`, at the top and in each km directory)
      that :func:`_encrypted` names, and unspecified for the others.
    - The committed files with that filter are git-crypt ciphertext.
    - ``git status`` shows nothing, also no ignored file."""

    def git(*argv: str) -> bytes:
        return _run(["git", *argv], cwd=root, env=env)

    def names(out: bytes) -> list[str]:
        return [os.fsdecode(name) for name in out.split(b"\0") if name]

    if git("symbolic-ref", "HEAD") != f"refs/heads/{_BRANCH}\n".encode():
        raise _StepError(f"HEAD is not on the branch {_BRANCH} after the commits")
    # Newest first: `<commit> <parent>...`. The history is a line that ends
    # in the first commit, with one commit after it for each key.
    chain = [line.split() for line in os.fsdecode(git("rev-list", "--parents", "HEAD")).splitlines()]
    linear = all(c[1:] == n[:1] for c, n in zip(chain, chain[1:], strict=False)) and chain[-1:] == [[first]]
    if not linear or len(chain) != 1 + len(keys):
        raise _StepError("the history is not the first commit and, after it, one commit for each GPG user's key")
    differ = sorted(set(names(git("ls-tree", "-r", "-z", "--name-only", first))) ^ set(files))
    if differ:
        raise _StepError(f"the first commit differs from km's files in {', '.join(differ)}")
    later = [p for p in names(git("diff", "--name-only", "-z", first, "HEAD")) if not p.startswith(f"{_GIT_CRYPT}/")]
    if later:
        raise _StepError(f"a commit after the first changes {', '.join(later)}")
    committed = names(git("ls-tree", "-r", "-z", "--name-only", "HEAD", "--", _GIT_CRYPT))
    if {Path(p).name for p in committed if p.endswith(".gpg")} != {f"{key}.gpg" for key in keys}:
        raise _StepError(f"the keys in {_GIT_CRYPT} are not the keys of the GPG users")
    for path, text in files.items():
        if (root / path).read_bytes() != text.encode():
            raise _StepError(f"{path} is not the text km wrote")
        if not _encrypted(path) and git("cat-file", "blob", f"HEAD:{path}") != text.encode():
            raise _StepError(f"the committed {path} is not the one km wrote")
    samples = [*_SAMPLES, *(f"{name}/{sample}" for name in DEFAULT_DIRECTORIES.values() for sample in _SAMPLES)]
    checked = list(dict.fromkeys([*files, *samples]))
    for path, value in _filters(git("check-attr", "-z", "filter", "--", *checked), checked).items():
        wanted = "git-crypt" if _encrypted(path) else "unspecified"
        if value != wanted:
            raise _StepError(f"git's filter for {path} is `{value}`, not `{wanted}`")
    for path in filter(_encrypted, files):
        if not git("cat-file", "blob", f"HEAD:{path}").startswith(refs.GIT_CRYPT_HEADER):
            raise _StepError(f"the committed {path} is not git-crypt ciphertext")
    status = names(git("status", "--porcelain", "-z", "--ignored", "--untracked-files=all"))
    if status:
        raise _StepError(f"git status is not clean after the commits: {', '.join(status)}")


def _filters(out: bytes, paths: list[str]) -> dict[str, str]:
    """The ``filter`` value of each of ``paths`` from the output of
    ``git check-attr -z filter -- <paths>``: one ``<path> NUL filter NUL
    <value> NUL`` record for each path, in order (a value can be empty).
    Raises :class:`_StepError` for output of another shape."""
    fields = [os.fsdecode(field) for field in out.split(b"\0")]
    records = [fields[i : i + 3] for i in range(0, len(fields) - 1, 3)]
    if len(fields) != 3 * len(paths) + 1 or fields[-1] or [r[:2] for r in records] != [[p, "filter"] for p in paths]:
        raise _StepError("`git check-attr` printed output that km cannot read")
    return {path: value for path, _, value in records}


def _commit_id(out: bytes) -> str:
    """The commit id that ``git rev-parse`` printed. Raises
    :class:`_StepError` if ``out`` is not one SHA-1 or SHA-256 id."""
    text = out.removesuffix(b"\n")
    if len(text) not in (40, 64) or text.strip(b"0123456789abcdef"):
        raise _StepError("`git rev-parse HEAD` printed no commit id")
    return text.decode()


def init(args: argparse.Namespace) -> int:
    """``km init`` (F-230 D4). If ``args.dir`` holds :data:`refs.MARKER`,
    do nothing. Else, if it has ``config.yaml``, mark it (:func:`_mark`).
    Else write a new project in ``args.dir``, a missing or empty directory:
    every directory that ``config.yaml`` names, with a ``.gitkeep`` in it,
    ``config.yaml`` of the newest schema and a ``.gitattributes`` that makes
    git-crypt encrypt every file but its allow list (:func:`_plain`). The directory
    becomes a git repo on ``main`` with git-crypt, with the first commit;
    ``args.gpg`` names the GPG users that get the repo's key.

    The checks of ``DIR``, the tools and km's metadata come before the
    first write. After ``git init``, km checks git's identity for a commit
    and, with ``--gpg``, the GPG program and keys in the new repo
    (:func:`_check_gpg`); after the commits, it checks the repo
    (:func:`_check_repo`).
    With ``--gpg``, git-crypt makes one commit for each key that the repo
    does not have yet, so two ids for one key give one commit. If a step
    after the first write fails, or
    the user interrupts, ``km init`` removes what it made (see
    :class:`_Made`), so it can run again: a file that it did not write
    stays, also at a path where km wrote one. A path that km cannot remove
    is named in the error.

    Runs of ``km init`` in one parent directory take turns (a lock on that
    directory, :func:`km.fileio.locked`): a run looks at ``DIR`` only
    after another run there has ended, so it never takes the other run's
    unfinished files for a project, and the other run never removes what
    this run made. A run removes what it made before it lets the next run
    in. If that removes the parent directory itself, the next run starts
    again: it makes the parent and takes the lock on it."""
    try:
        root = refs.resolve(Path(args.dir))
    except OSError as err:
        return _error(f"cannot resolve {args.dir}: {describe_error(err)}")
    made: _Made | None = None
    while True:
        if made is None or not made.entries:
            # Again on each start, unless this run made directories: the
            # nearest directory that exists may have gone. Never `DIR`
            # itself: another run may remove it while this run waits.
            made = _Made(next(p for p in (root.parent, *root.parent.parents) if p.exists()))
        with contextlib.ExitStack() as lock:
            try:
                # The missing parents of `DIR`, one level at a time. km owns
                # only what its own mkdir made: a directory that another
                # process made first is not km's to remove. km makes nothing
                # at or above `made.top`, which existed.
                for d in reversed(root.parents):
                    if made.top in d.parents and not d.is_dir():
                        with contextlib.suppress(FileExistsError):
                            made.mkdir(d)
                try:
                    before = os.stat(root.parent)
                    lock.enter_context(fileio.locked([root.parent], create=False))
                except FileNotFoundError:
                    continue  # another run removed the parent: start again
                if not _same_directory(root.parent, before):
                    continue  # removed while this run waited for the lock
                status = _init(args, root, made)
            except BaseException as err:
                # Under the lock: the next run sees none of the rollback.
                with _held_interrupt():
                    status = _undo(made, err, f"cannot write a project in {root}", root)
                    if status is not None:
                        return status
                raise
            if status:
                # `DIR` was refused before any write: the parents km made go too.
                left = made.undo()
                if left:
                    _error(f"km init could not remove {', '.join(left)}")
            return status


def _same_directory(path: Path, before: os.stat_result) -> bool:
    """Whether ``path`` is still the directory that ``before`` describes."""
    try:
        now = os.stat(path)
    except FileNotFoundError:
        return False
    return (now.st_dev, now.st_ino) == (before.st_dev, before.st_ino)


def _init(args: argparse.Namespace, root: Path, made: _Made) -> int:
    """:func:`init` on ``root``, under the lock on its parent; ``made``
    records what this run makes."""
    if refs.is_project(root):
        _say(sys.stdout, f"{refs.MARKER} already present in {root}\n")
        return 0
    try:
        existing = (root / refs.CONFIG_FILENAME).is_file()
        if not existing and root.exists() and any(root.iterdir()):
            return _error(_not_empty(root))
    except OSError as err:
        return _error(f"cannot read {root}: {describe_error(err)}")
    if existing:
        return _mark(root)
    for tool in ("git", "git-crypt"):
        if shutil.which(tool) is None:
            return _error(f"`{tool}` is not on the PATH; km init needs `git` and `git-crypt`")
    try:
        readme = _readme_url()
        env = _repo_env(root)
    except _StepError as err:
        return _error(err.detail)

    schema = max(refs.SUPPORTED_SCHEMAS)
    directories = ", ".join(f"{key}: {name}" for key, name in DEFAULT_DIRECTORIES.items())
    text = render(
        schema,
        "project",
        schema=str(schema),
        directories=f"{{{directories}}}",
        marker=refs.MARKER,
        env_var=location.ENV_VAR,
    )
    # km's files, in the order km writes them (path relative to `DIR`: text).
    files = {
        _ATTRIBUTES: _attributes(),
        **{f"{name}/{_PLACEHOLDER}": "" for name in DEFAULT_DIRECTORIES.values()},
        refs.CONFIG_FILENAME: text,
        # Last: a run that stops half way leaves no marked directory.
        refs.MARKER: "",
    }
    if made.top in root.parents and not root.is_dir():
        with contextlib.suppress(FileExistsError):
            made.mkdir(root)
    # `.git` before anything in `DIR`: `git init` also succeeds on a
    # `.git` that exists, so the mkdir proves that this run, and not
    # another one at the same time, makes the repo. A `.git`, or a km
    # directory, that exists stops km as not empty.
    made.mkdir(root / ".git", tree=True)
    for name in DEFAULT_DIRECTORIES.values():
        made.mkdir(root / name)
    _run(["git", "init", "--quiet", "-b", _BRANCH, str(root)], cwd=root, env=env)
    try:
        _run(["git", "var", "GIT_AUTHOR_IDENT"], cwd=root, env=env)
        _run(["git", "var", "GIT_COMMITTER_IDENT"], cwd=root, env=env)
    except _StepError:
        raise _StepError(_NO_IDENTITY) from None
    keys = _check_gpg(root, args.gpg, env) if args.gpg else set()
    for rel, content in files.items():
        # Through `DIR`, no symlink followed, each file recorded as made.
        with _held_interrupt():
            write_new(root / rel, content, root, made=made)
    _run(["git-crypt", "init"], cwd=root, env=env)
    if _not_top(root, env):
        raise _StepError(f"git does not take {root} as the top of its new repo")
    _run(["git", "add", "--force", "--", *files], cwd=root, env=env)
    _run(["git", "commit", "--quiet", "-m", "km init"], cwd=root, env=env)
    first = _commit_id(_run(["git", "rev-parse", "HEAD"], cwd=root, env=env))
    if args.gpg:
        made.mkdir(root / _GIT_CRYPT, tree=True)
    for gpg_id in args.gpg:
        _run(["git-crypt", "add-gpg-user", "--", gpg_id], cwd=root, env=env)
    _check_repo(root, env, first, files, keys)
    # Inside the caller's `try`: an interrupt while km prints is an
    # interrupt of `km init` too.
    _say(sys.stdout, _next_steps(root, bool(args.gpg), readme))
    return 0


def _not_empty(root: Path) -> str:
    """Why km init refuses ``root``, which is not empty and has no regular
    file ``config.yaml``: it names an entry of that name that is not one."""
    config = root / refs.CONFIG_FILENAME
    what = (
        f"{config} is not a regular file"
        if os.path.lexists(config)
        else f"{root} is not empty and has no {refs.CONFIG_FILENAME}"
    )
    return (
        f"{what}; km init writes a new project in a missing or empty directory, and marks a "
        f"project that has {refs.CONFIG_FILENAME} as a regular file"
    )


def _undo(made: _Made, err: BaseException, failed: str, root: Path) -> int | None:
    """After ``err`` stopped ``km init`` on ``root``: remove what it made
    (:meth:`_Made.undo`) and report one line. A :class:`FileExistsError`
    means that another run, or the user, wrote in ``root`` after km's
    checks: km reports what ``root`` holds now, and if it is a project,
    says so and exits 0 (F-230 D4, state 1). ``failed`` begins the message
    for another :class:`OSError` or a :class:`_StepError`. Returns the exit
    status, or None for another error, such as an interrupt, which the
    caller raises again."""
    left = made.undo()
    if isinstance(err, FileExistsError) and refs.is_project(root):
        # What km could not remove is in the project that the other writer made.
        _say(sys.stdout, f"{refs.MARKER} already present in {root}\n")
        return 0
    if left:
        undone = f"km init could not remove {', '.join(left)}; remove it before you run km init again"
    elif getattr(err, "__notes__", None):
        # A note names a cleanup inside the failed step that failed too,
        # such as the removal of a staging file (fileio).
        undone = "km init removed the rest of what it made"
    else:
        undone = "km init removed what it made"
    if isinstance(err, FileExistsError):
        marker = root / refs.MARKER
        if os.path.lexists(marker):
            exists = f"{marker} exists and is not a regular file"
        elif (root / refs.CONFIG_FILENAME).is_file():
            exists = (
                f"{root} has {refs.CONFIG_FILENAME} and no {refs.MARKER} now: it changed while km init ran; "
                f"run km init again to mark it"
            )
        else:
            exists = _not_empty(root)
        return _error(f"{exists}; {undone}" if left else exists)
    if isinstance(err, _StepError | OSError):
        detail = err.detail if isinstance(err, _StepError) else describe_error(err)
        return _error(f"{failed}: {detail}; {undone}")
    if left:
        _error(f"km init stopped: {undone}")
    return None


def _head(root: Path, env: dict[str, str]) -> str:
    """The commit id of HEAD in the repo ``root``, "" in a repo with no
    commit yet."""
    try:
        return _run(["git", "rev-parse", "--quiet", "--verify", "HEAD"], cwd=root, env=env).decode().strip()
    except _StepError as err:
        if err.status != 1:  # 1: no commit yet
            raise
        return ""


def _not_top(root: Path, env: dict[str, str]) -> str:
    """Why ``root`` is not the top of a git repo, or "" when it is
    (Decisions A4, A8.1). Only a clean answer counts (Decision R1-2):
    ``git rev-parse --is-inside-work-tree`` prints ``true`` or ``false``,
    or fails with git's own "not a git repository" error, which
    ``LC_ALL=C`` keeps in English. With ``true``, git's top of the work
    tree must be ``root``: the ceiling in ``env`` cannot hold a parent
    whose path has ``os.pathsep`` in it. Raises :class:`_StepError` for
    any other answer, such as "detected dubious ownership"."""
    no_repo = f"{root} is not the top of a git repo"
    try:
        out = _run(["git", "rev-parse", "--is-inside-work-tree"], cwd=root, env={**env, "LC_ALL": "C"})
    except _StepError as err:
        if err.status == 128 and err.stderr.startswith(b"fatal: not a git repository"):
            return no_repo
        raise
    if out == b"false\n":
        return no_repo
    if out != b"true\n":
        raise _StepError(f"`git rev-parse --is-inside-work-tree` printed {out!r}, not true or false")
    top = _run(["git", "rev-parse", "--show-toplevel"], cwd=root, env=env).removesuffix(b"\n")
    return "" if refs.resolve(Path(os.fsdecode(top))) == root else no_repo


def _marker_commit(root: Path, env: dict[str, str], head: str) -> tuple[str, str]:
    """``(commit, blob)``: a new commit whose parent is ``head`` (none in a
    repo with no commit) and whose tree is ``head``'s tree with the empty
    :data:`refs.MARKER` (``blob``) added; commit is "" when that tree
    already holds that marker. git's plumbing builds it in an index of its
    own, so no hook runs, and no other path of the index or the working
    tree reaches the commit. HEAD and the repo's index stay as they are."""
    with tempfile.TemporaryDirectory() as tmp:
        own = {**env, "GIT_INDEX_FILE": str(Path(tmp) / "index")}

        def git(*argv: str) -> str:
            return _run(["git", *argv], cwd=root, env=own).decode().strip()

        git("read-tree", head or "--empty")
        blob = git("hash-object", "-w", "--stdin")  # stdin is empty: the marker's text
        git("update-index", "--add", "--cacheinfo", f"100644,{blob},{refs.MARKER}")
        tree = git("write-tree")
        if head and git("rev-parse", f"{head}^{{tree}}") == tree:
            return "", blob
        parent = ["-p", head] if head else []
        commit = git("commit-tree", tree, *parent, "-m", f"km init: add {refs.MARKER}")
    return _commit_id(f"{commit}\n".encode()), blob


def _index_marker(root: Path, env: dict[str, str], blob: str) -> _StepError | None:
    """Add the marker ``blob`` to the index of the repo ``root``, as the
    commit of :func:`_mark` holds it. Returns git's error, or None."""
    try:
        _run(["git", "update-index", "--add", "--cacheinfo", f"100644,{blob},{refs.MARKER}"], cwd=root, env=env)
    except _StepError as err:
        return err
    return None


def _mark(root: Path) -> int:
    """Mark the existing project ``root``, which has ``config.yaml`` and no
    :data:`refs.MARKER` (F-230 D4, state 2). km does not read
    ``config.yaml``.

    If ``root`` is the top of a git repo (:func:`_not_top`), km refuses
    when changes are staged. Else it writes the marker and makes one
    commit that adds only the marker to HEAD's tree (:func:`_marker_commit`),
    and moves HEAD to it only if HEAD has not moved meanwhile. Then it adds
    the marker to the index, as HEAD has it; a Ctrl+C waits until both
    steps end. A kill (SIGKILL) between the two leaves the index without
    the marker, which ``git reset`` of the marker fixes. If HEAD already holds that
    marker (the file was removed from the working tree), km writes it and
    makes no commit. If a step fails, or the user interrupts, before HEAD
    holds the commit, km removes the marker, and the repo is as it was;
    after that, km keeps both. If km cannot tell whether HEAD holds the
    commit, it keeps the marker and says how to check.

    If ``root`` is not the top of a git repo, or ``git`` is not on the
    PATH, km writes the marker and makes no commit (Decision A4). If git
    fails to say whether ``root`` is the top of a repo, km writes nothing
    and exits non-zero (Decision R1-2)."""
    marker = root / refs.MARKER
    env: dict[str, str] = {}
    if shutil.which("git") is None:
        no_repo = "`git` is not on the PATH"
    else:
        try:
            env = _repo_env(root)
            no_repo = _not_top(root, env)
        except _StepError as err:
            return _error(f"cannot mark the project in {root}: {err.detail}")
    head = ""
    if not no_repo:
        try:
            _run(["git", "diff", "--cached", "--quiet"], cwd=root, env=env)
        except _StepError as err:
            if err.status == 1:
                return _error(f"{root} has staged changes; commit or unstage them, then run km init again")
            return _error(f"cannot mark the project in {root}: {err.detail}")
        try:
            head = _head(root, env)
        except _StepError as err:
            return _error(f"cannot mark the project in {root}: {err.detail}")
    made = _Made(root)
    commit = blob = ""
    indexed = False
    index_error: _StepError | None = None
    interrupt: BaseException | None = None
    try:
        with _held_interrupt():
            write_new(marker, "", root, made=made)
        if not no_repo:
            commit, blob = _marker_commit(root, env, head)
            if commit:
                # Ctrl+C waits until the index holds the marker too, so
                # that HEAD never holds it while the index does not.
                with _held_interrupt():
                    # git refuses to move HEAD that is no longer at `head`.
                    _run(
                        ["git", "update-ref", "-m", f"km init: add {refs.MARKER}", "HEAD", commit, head],
                        cwd=root,
                        env=env,
                    )
                    index_error = _index_marker(root, env, blob)
                    indexed = True
    except BaseException as err:
        with _held_interrupt():
            try:
                landed = bool(commit) and _head(root, env) == commit
            except _StepError as probe:
                # HEAD may hold the marker: km keeps it.
                _error(
                    f"cannot tell whether HEAD in {root} holds km's commit {commit} of {refs.MARKER}: "
                    f"{probe.detail}; if `git log -1` there does not show it, remove {marker} and run "
                    "km init again"
                )
                if isinstance(err, Exception):
                    return 1
                raise err from None
            if not landed:
                status = _undo(made, err, f"cannot mark the project in {root}", root)
                if status is not None:
                    return status
                raise
            if not isinstance(err, Exception):
                interrupt = err  # the commit landed first: km keeps it, and stops after the index
    if commit and not indexed:
        # git moved HEAD though `git update-ref` failed.
        with _held_interrupt():
            index_error = _index_marker(root, env, blob)
    if index_error is not None:
        status = _error(
            f"km init committed {refs.MARKER} in {root}, but cannot add it to the index: {index_error.detail}; "
            f"run `git reset -- {refs.MARKER}` there"
        )
        if interrupt is None:
            return status
    if interrupt is not None:
        raise interrupt
    if no_repo:
        _say(
            sys.stdout,
            f"km init wrote {refs.MARKER} in {root}; {no_repo}, so km made no commit. "
            f"If a repo tracks this directory, commit {refs.MARKER} there.\n",
        )
    elif not commit:
        _say(sys.stdout, f"km init wrote {refs.MARKER} in {root}; HEAD already holds it, so km made no commit\n")
    else:
        _say(sys.stdout, f"km init wrote {refs.MARKER} in {root} and committed it\n")
    return 0


def new(args: argparse.Namespace) -> int:
    """Write manifest ``args.slug`` from the ``args.kind`` template of the
    project's schema."""
    located = find_project(args.config)
    confirm_write(located, "new", args.yes)
    cfg = load_config(located.config)
    schema = cfg.loader.file(cfg.path).written()["schema"]
    path = slug_path(cfg.project_dir / cfg.directories.manifests, args.slug)
    if path is None:
        return _error(
            f"`{args.slug}` is not a slug: `/`-separated segments, none empty or starting with `.`, and no `\\`"
        )
    try:
        # The loader's containment check: a manifest path that leaves the
        # project, also through a symlink, is refused as for a read.
        path = cfg.loader.file(path).path
    except refs.RefError as err:
        return _error(err.message)
    text = render(
        schema,
        args.kind,
        group=_scalar(args.slug),
        runbook=_scalar(f"{cfg.directories.runbooks}/{args.slug}.md"),
    )
    try:
        # Through the project directory, no symlink followed: a directory
        # swapped for a symlink after the check above stops the write.
        write_new(path, text, cfg.loader.root)
    except FileExistsError:
        return _error(f"{path} exists; km new never overwrites a file")
    except OSError as err:
        return _error(f"cannot write {path}: {describe_error(err)}")
    _say(sys.stdout, f"wrote {path}\n")
    return 0
