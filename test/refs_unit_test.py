"""Unit tests for km.refs: the $ref reader and the file writer (F-177 D1–D5, D8)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from km import refs
from km.manifest_io import write_secrets
from km.refs import DELETE, Loader, RefError, parse_ref

SECRET = "SENTINEL-SECRET-VALUE"


def _files(root: Path, files: dict[str, str]) -> Loader:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return Loader(root)


# --- parse_ref ---


@pytest.mark.parametrize(
    ("text", "path", "parts"),
    [
        ("#/a", "m/base.yaml", ["a"]),
        ("x.yaml#/a", "m/x.yaml", ["a"]),
        ("sub/x.yaml#/a/0", "m/sub/x.yaml", ["a", "0"]),
        ("../x.yaml#/a", "x.yaml", ["a"]),
        ("#/a~1b", "m/base.yaml", ["a/b"]),
        ("#/a~0b", "m/base.yaml", ["a~b"]),
        ("#/a%20b", "m/base.yaml", ["a b"]),
        ("x.yaml", "m/x.yaml", []),
    ],
)
def test_parse_ref(tmp_path: Path, text: str, path: str, parts: list[str]) -> None:
    got_path, pointer = parse_ref(text, tmp_path / "m" / "base.yaml")
    assert got_path == tmp_path / path
    assert pointer.parts == parts


@pytest.mark.parametrize(
    "text", ["https://example.com/x.yaml#/a", "//host/x.yaml#/a", "#a", "#/a~2", "mailto:x"]
)
def test_parse_ref_refuses(tmp_path: Path, text: str) -> None:
    with pytest.raises(RefError, match=re.escape(f"`{text}`")):
        parse_ref(text, tmp_path / "base.yaml")


def test_parse_ref_is_the_only_reference_parser() -> None:
    """No other km module splits a URI reference's fragment or uses the
    JSON Pointer library. (``infisical.py``'s ``urljoin`` builds HTTP URLs.
    The old ``<slug>:<secret>`` parser goes in S-1773.)"""
    km_dir = Path(refs.__file__).parent
    offenders = [
        str(path.relative_to(km_dir))
        for path in sorted(km_dir.rglob("*.py"))
        if path.name != "refs.py" and re.search(r"\burldefrag\b|\bjsonpointer\b", path.read_text())
    ]
    assert offenders == []


# --- Loader and File.read ---


def test_read_plain_data_without_refs(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"a.yaml": "x: {y: [1, two]}\n"})
    f = loader.file("a.yaml")
    assert f.read() == {"x": {"y": [1, "two"]}}
    assert f.read("/x/y/1") == "two"
    f.read("/x")["y"].append("changed")
    assert f.read("/x/y") == [1, "two"]


def test_loader_keeps_one_file_object_per_path(tmp_path: Path) -> None:
    loader = Loader(tmp_path)
    assert loader.file("a.yaml") is loader.file(tmp_path / "a.yaml")
    assert loader.file("sub/../a.yaml") is loader.file("a.yaml")


def test_read_follows_a_ref_at_the_node(tmp_path: Path) -> None:
    loader = _files(
        tmp_path,
        {
            "m/a.yaml": "login: {$ref: 'b.yaml#/login'}\n",
            "m/b.yaml": "login: {url: https://example.com, id: me}\n",
        },
    )
    assert loader.file("m/a.yaml").read("/login") == {"url": "https://example.com", "id": "me"}


def test_read_follows_a_ref_inside_the_node(tmp_path: Path) -> None:
    loader = _files(
        tmp_path,
        {
            "a.yaml": (
                "login:\n  id: me\n  password: {$ref: '#/secrets/pw'}\n"
                "  keys: [{$ref: '#/secrets/k'}]\nsecrets: {pw: PW, k: K}\n"
            ),
        },
    )
    assert loader.file("a.yaml").read("/login") == {"id": "me", "password": "PW", "keys": ["K"]}


def test_read_follows_a_ref_on_the_path(tmp_path: Path) -> None:
    loader = _files(
        tmp_path,
        {
            "cloudflare-dns.yaml": "login: {$ref: 'cloudflare-user.yaml#/login'}\n",
            "cloudflare-user.yaml": "login: {url: https://dash.example.com}\n",
        },
    )
    assert loader.file("cloudflare-dns.yaml").read("/login/url") == "https://dash.example.com"


def test_each_hop_resolves_against_its_own_file(tmp_path: Path) -> None:
    loader = _files(
        tmp_path,
        {
            "m/a.yaml": "v: {$ref: 'sub/b.yaml#/v'}\n",
            # `#/w` and `c.yaml` are relative to m/sub/b.yaml, not m/a.yaml.
            "m/sub/b.yaml": "v: {$ref: '#/w'}\nw: {$ref: 'c.yaml#/x'}\n",
            "m/sub/c.yaml": "x: {deep: {$ref: '../d.yaml#/y'}}\n",
            "m/d.yaml": "y: found\n",
        },
    )
    assert loader.file("m/a.yaml").read("/v") == {"deep": "found"}


def test_the_same_ref_twice_is_no_cycle(tmp_path: Path) -> None:
    loader = _files(
        tmp_path,
        {"a.yaml": "one: {$ref: '#/s'}\ntwo: {$ref: '#/s'}\nlist: [{$ref: '#/s'}]\ns: V\n"},
    )
    assert loader.file("a.yaml").read() == {"one": "V", "two": "V", "list": ["V"], "s": "V"}


def test_a_two_file_cycle_lists_the_chain(tmp_path: Path) -> None:
    loader = _files(
        tmp_path,
        {"a.yaml": "x: {$ref: 'b.yaml#/y'}\n", "b.yaml": "y: {$ref: 'a.yaml#/x'}\n"},
    )
    with pytest.raises(RefError) as ei:
        loader.file("a.yaml").read("/x")
    assert str(ei.value) == (
        "cannot read `a.yaml#/x` through `a.yaml#/x` ($ref: b.yaml#/y)"
        " → `b.yaml#/y` ($ref: a.yaml#/x) → `a.yaml#/x` ($ref: b.yaml#/y):"
        " the references form a cycle"
    )


def test_a_self_cycle(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"a.yaml": "x: {nested: {$ref: '#/x'}}\n"})
    with pytest.raises(RefError, match="the references form a cycle") as ei:
        loader.file("a.yaml").read("/x")
    assert "`a.yaml#/x/nested` ($ref: #/x)" in str(ei.value)


# Each case puts SECRET at or beside the node where the read fails.
_FAILURES = {
    "missing file": (
        {"a.yaml": f"s: {SECRET}\nv: {{$ref: 'absent.yaml#/s'}}\n"},
        "/v",
        "cannot load `absent.yaml`: FileNotFoundError",
    ),
    "missing key": (
        {"a.yaml": "v: {$ref: 'b.yaml#/s/nope'}\n", "b.yaml": f"s: {{other: {SECRET}}}\n"},
        "/v",
        "`b.yaml#/s` has no `nope`",
    ),
    "step into a scalar": (
        {"a.yaml": "v: {$ref: 'b.yaml#/s/deeper'}\n", "b.yaml": f"s: {SECRET}\n"},
        "/v",
        "`b.yaml#/s` is not a mapping or list",
    ),
    "list index out of range": (
        {"a.yaml": "v: {$ref: 'b.yaml#/s/5'}\n", "b.yaml": f"s: [{SECRET}]\n"},
        "/v",
        "`b.yaml#/s` has no item `5`",
    ),
    "list index not a number": (
        {"a.yaml": "v: {$ref: 'b.yaml#/s/x'}\n", "b.yaml": f"s: [{SECRET}]\n"},
        "/v",
        "is not a valid sequence index",
    ),
    "ref beside another key": (
        {"a.yaml": f"v: {{$ref: '#/w', password: {SECRET}}}\nw: 1\n"},
        "/v",
        "`a.yaml#/v`: a `$ref` stands alone (also has: password)",
    ),
    "ref not a string": (
        {"a.yaml": f"v: {{$ref: [{SECRET}]}}\n"},
        "/v",
        "`a.yaml#/v`: the value of `$ref` is not a string",
    ),
    "ref outside the project": (
        {"p/a.yaml": "v: {$ref: '../outside.yaml#/s'}\n", "outside.yaml": f"s: {SECRET}\n"},
        "/v",
        "outside.yaml` is outside the project directory",
    ),
    "ref with another scheme": (
        {"a.yaml": f"s: {SECRET}\nv: {{$ref: 'https://example.com/x.yaml#/s'}}\n"},
        "/v",
        "names no file on this computer",
    ),
    "unparsable file": (
        {"a.yaml": "v: {$ref: 'b.yaml#/s'}\n", "b.yaml": f"s: !!int {SECRET}\n"},
        "/v",
        "cannot load `b.yaml`: YAMLLoadError",
    ),
}


@pytest.mark.parametrize("case", _FAILURES)
def test_read_errors_name_the_reference_never_a_value(tmp_path: Path, case: str) -> None:
    files, pointer, message = _FAILURES[case]
    root = tmp_path / "p" if case == "ref outside the project" else tmp_path
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    with pytest.raises(RefError) as ei:
        Loader(root).file("a.yaml").read(pointer)
    text = str(ei.value)
    assert message in text
    assert "`a.yaml#/v` ($ref: " in text or "`a.yaml#/v`: " in text
    assert SECRET not in text


def test_read_of_a_missing_path_without_refs(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"a.yaml": f"s: {SECRET}\n"})
    with pytest.raises(RefError, match=re.escape("cannot read `a.yaml#/t`: `a.yaml#` has no `t`")):
        loader.file("a.yaml").read("/t")


def test_loader_refuses_a_file_outside_the_project(tmp_path: Path) -> None:
    with pytest.raises(RefError, match="outside the project directory"):
        Loader(tmp_path / "p").file("../x.yaml")


# --- File.write ---

_MANIFEST = """# top comment
service: acme
secrets:
  b: OLD_B  # keep me
  a: OLD_A
rotation:
  groups:
    g: {last_rotated: null}
"""


def test_write_sets_two_pointers_and_keeps_comments_and_order(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": _MANIFEST})
    loader.file("m.yaml").write(
        {"/secrets/b": "NEW_B", "/rotation/groups/g/last_rotated": "2026-12-03"}
    )
    text = (tmp_path / "m.yaml").read_text()
    assert "# top comment" in text and "# keep me" in text
    assert text.index("b: NEW_B") < text.index("a: OLD_A")
    data = yaml.safe_load(text)
    assert data["rotation"]["groups"]["g"]["last_rotated"] == "2026-12-03"


def test_write_deletes_and_creates(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": _MANIFEST})
    loader.file("m.yaml").write(
        {"/secrets/a": DELETE, "/secrets/absent": DELETE, "/new/block/k": "v", "/list": [1]}
    )
    data = yaml.safe_load((tmp_path / "m.yaml").read_text())
    assert data["secrets"] == {"b": "OLD_B"}
    assert data["new"] == {"block": {"k": "v"}}
    loader.file("m.yaml").write({"/list/0": 2})
    assert yaml.safe_load((tmp_path / "m.yaml").read_text())["list"] == [2]


@pytest.mark.parametrize("text", ["", "# only a comment\n", "~\n"])
def test_a_write_to_an_empty_file_creates_the_mapping(tmp_path: Path, text: str) -> None:
    # An operator may create the instance's manifest empty; what ensure
    # records there must not be lost.
    loader = _files(tmp_path, {"m.yaml": text})
    loader.file("m.yaml").write({"/secrets/project_id": "P1"})
    assert yaml.safe_load((tmp_path / "m.yaml").read_text()) == {"secrets": {"project_id": "P1"}}
    assert loader.file("m.yaml").read("/secrets/project_id") == "P1"


def test_a_read_after_a_write_sees_the_new_value(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": _MANIFEST})
    f = loader.file("m.yaml")
    assert f.read("/secrets/a") == "OLD_A"
    f.write({"/secrets/a": "NEW_A"})
    assert loader.file("m.yaml").read("/secrets/a") == "NEW_A"


def _refused(f: refs.File) -> str:
    try:
        f.check_write("/own/x")
    except RefError as err:
        return str(err)
    return ""


# Each way a file object reads data: (the read, its result before and after
# the writes below). `own` is a.yaml's own value, which the writes make a
# `$ref`; `far` is read through a `$ref` into b.yaml, which the writes change.
_READS = {
    "read own": (lambda f: f.read("/own"), "old", "new"),
    "read far": (lambda f: f.read("/far"), "old", "new"),
    "written": (lambda f: f.written()["own"], "old", {"$ref": "b.yaml#/v"}),
    "resolve": (lambda f: f.resolve(f.written())["far"], "old", "new"),
    "check_write": (
        lambda f: "is a reference" in _refused(f),
        False,
        True,
    ),
    "problems": (lambda f: len(f.problems()), 0, 1),
}


@pytest.mark.parametrize("how", sorted(_READS))
def test_every_read_sees_another_loaders_write(tmp_path: Path, how: str) -> None:
    """A file object that read a file before sees another loader's
    completed write to it, and to a file it reads through a `$ref`."""
    files = {"a.yaml": "own: old\nfar: {$ref: 'b.yaml#/v'}\n", "b.yaml": "v: old\n"}
    loader = _files(tmp_path, files)
    f = loader.file("a.yaml")
    read, before, after = _READS[how]
    assert read(f) == before
    other = Loader(tmp_path)
    other.file("a.yaml").write({"/own": {"$ref": "b.yaml#/v"}})
    other.file("b.yaml").write({"/v": "new", "/w": {"$ref": "#/missing"}})
    if how == "problems":
        other.file("a.yaml").write({"/bad": {"$ref": "b.yaml#/w"}})
    assert read(f) == after


@pytest.mark.parametrize(
    ("text", "changes", "named"),
    [
        (
            "secrets: {a: {$ref: 'other.yaml#/s'}}\n",
            {"/secrets/a": "NEW"},
            "`m.yaml#/secrets/a` is a reference ($ref: other.yaml#/s)",
        ),
        (
            "secrets: {$ref: 'other.yaml#/secrets'}\n",
            {"/secrets/a": "NEW"},
            "`m.yaml#/secrets` is a reference ($ref: other.yaml#/secrets)",
        ),
        (
            "secrets: {$ref: 'other.yaml#/secrets'}\n",
            {"/secrets/a": DELETE},
            "`m.yaml#/secrets` is a reference",
        ),
        (
            "rotation: {groups: {g: {$ref: 'shared.yaml#/g'}}}\nsecrets: {a: x}\n",
            {"/secrets/a": "NEW", "/rotation/groups/g/last_rotated": "today"},
            "`m.yaml#/rotation/groups/g` is a reference ($ref: shared.yaml#/g)",
        ),
        (
            f"secrets: {{a: {{$ref: [{SECRET}]}}}}\n",
            {"/secrets/a": "NEW"},
            "`m.yaml#/secrets/a` is a reference (a `$ref` that is not a string)",
        ),
        (
            f"$ref: 'other.yaml'\nsecrets: {{a: {SECRET}}}\n",
            {"/secrets/a": "NEW"},
            "`m.yaml#` is a reference ($ref: other.yaml)",
        ),
    ],
)
def test_a_write_never_follows_a_ref(tmp_path: Path, text: str, changes: dict, named: str) -> None:
    loader = _files(tmp_path, {"m.yaml": text})
    with pytest.raises(RefError) as ei:
        loader.file("m.yaml").write(changes)
    assert named in str(ei.value)
    assert SECRET not in str(ei.value)
    assert (tmp_path / "m.yaml").read_text() == text


def test_a_check_that_raises_writes_nothing(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": _MANIFEST})
    seen = []

    def check(data) -> None:
        seen.append(data["secrets"]["a"])
        raise ValueError("refused")

    with pytest.raises(ValueError, match="refused"):
        loader.file("m.yaml").write({"/secrets/a": "NEW"}, check=check)
    assert seen == ["OLD_A"]
    assert (tmp_path / "m.yaml").read_text() == _MANIFEST


def test_write_secrets_names_a_ref_on_its_path(tmp_path: Path) -> None:
    text = "secrets: {a: x}\nrotation: {$ref: 'shared.yaml#/rotation'}\n"
    path = tmp_path / "m.yaml"
    path.write_text(text)
    with pytest.raises(ValueError, match=re.escape("`m.yaml#/rotation` is a reference")):
        write_secrets(Loader(path.parent), path, "g", {"a": "NEW"})
    assert path.read_text() == text


# --- File.written and File.resolve (S-1771) ---


def test_resolve_keeps_the_callers_change_and_follows_each_ref(tmp_path: Path) -> None:
    loader = _files(
        tmp_path,
        {"a.yaml": "x: own\ny: {$ref: 'b.yaml#/v'}\nz: [{$ref: '#/x'}]\n", "b.yaml": "v: theirs\n"},
    )
    f = loader.file("a.yaml")
    data = f.written()
    assert data["y"] == {"$ref": "b.yaml#/v"}
    data["x"] = "changed"
    assert f.resolve(data) == {"x": "changed", "y": "theirs", "z": ["own"]}
    assert f.resolve(data["z"], "/z") == ["own"]
    assert f.written()["x"] == "own"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A key at the top, next to two references that name nothing.
        (
            "? {$ref: '#/x'}\n: key\na: {$ref: '#/missing'}\nb: {$ref: '#/also-missing'}\n",
            ["`m.yaml#` has a `$ref` as a key", "`m.yaml#/a`", "`m.yaml#/b`"],
        ),
        # A key nested in a mapping and one in a list; a reference into the
        # mapping that holds the key, and one through another file and back.
        (
            "n:\n  ? {$ref: '#/x'}\n  : key\n  ok: v\n"
            "l:\n  - ? {$ref: '#/x'}\n    : key\n"
            "good: {$ref: '#/n/ok'}\n"
            "far: {$ref: 'o.yaml#/back'}\n",
            ["`m.yaml#/n` has a `$ref` as a key", "`m.yaml#/l/0` has a `$ref` as a key"],
        ),
        # The value under a key is checked too.
        (
            "? {$ref: '#/x'}\n: {? {$ref: '#/y'} : v}\nc: {$ref: '#/n/missing'}\n",
            ["`m.yaml#` has a `$ref` as a key", "`m.yaml#/?` has a `$ref` as a key", "`m.yaml#/c`"],
        ),
    ],
)
def test_problems_reports_bad_key_and_other_bad_refs(
    tmp_path: Path, text: str, expected: list[str]
) -> None:
    """Each bad reference of a file is reported, even when a mapping key is
    a `$ref`; a reference that resolves is not."""
    loader = _files(tmp_path, {"m.yaml": text, "o.yaml": "back: {$ref: 'm.yaml#/n/ok'}\n"})
    problems = loader.file("m.yaml").problems()
    assert len(problems) == len(expected), problems
    for problem, start in zip(problems, expected, strict=True):
        assert start in problem, problems


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A key in the skipped mapping, one deeper under it, one in a list
        # under it, and a reference there: none is reported.
        ("secrets:\n  ? {$ref: '#/x'}\n  : y\nnotes: ok\n", []),
        ("secrets:\n  a:\n    ? {$ref: '#/x'}\n    : y\n", []),
        ("secrets:\n  l:\n    - ? {$ref: '#/x'}\n      : y\n", []),
        ("secrets: {a: {$ref: '#/missing'}}\n", []),
        # Under `notes:`, which is not skipped, each is reported.
        (
            "secrets:\n  ? {$ref: '#/x'}\n  : y\nnotes:\n  ? {$ref: '#/x'}\n  : y\n"
            "  bad: {$ref: '#/missing'}\n",
            ["`m.yaml#/notes` has a `$ref` as a key", "`m.yaml#/notes/bad`"],
        ),
        # A key at the top is not under a skipped node.
        ("? {$ref: '#/x'}\n: y\n", ["`m.yaml#` has a `$ref` as a key"]),
        # A key that only starts with the same letters is not under it.
        ("secrets2:\n  ? {$ref: '#/x'}\n  : y\n", ["`m.yaml#/secrets2` has a `$ref` as a key"]),
    ],
)
def test_problems_skips_ref_keys_under_skipped_nodes(
    tmp_path: Path, text: str, expected: list[str]
) -> None:
    """`skip` hides a `$ref` key under a skipped node like any other
    reference there, and nothing outside it."""
    problems = _files(tmp_path, {"m.yaml": text}).file("m.yaml").problems(skip=["/secrets"])
    assert len(problems) == len(expected), problems
    for problem, start in zip(problems, expected, strict=True):
        assert start in problem, problems


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Under a kept key each is reported; under another key, none.
        (
            "notes: {a: {$ref: '#/missing'}}\nsecrets: {b: {$ref: '#/missing'}}\n",
            ["`m.yaml#/notes/a`"],
        ),
        ("notes:\n  ? {$ref: '#/x'}\n  : y\n", ["`m.yaml#/notes` has a `$ref` as a key"]),
        ("secrets:\n  ? {$ref: '#/x'}\n  : y\n", []),
        # A key that is not a string is not a kept key.
        ("1: {$ref: '#/missing'}\n", []),
        # A key at the top is under no key.
        ("? {$ref: '#/x'}\n: y\n", ["`m.yaml#` has a `$ref` as a key"]),
        # A file that is not a mapping has no top-level key to leave out.
        ("- {$ref: '#/missing'}\n", ["`m.yaml#/0`"]),
    ],
)
def test_problems_checks_only_the_kept_top_level_keys(
    tmp_path: Path, text: str, expected: list[str]
) -> None:
    """`only` checks the nodes under the top-level keys it names, as a
    `skip` of every other top-level key does."""
    problems = _files(tmp_path, {"m.yaml": text}).file("m.yaml").problems(only=["notes"])
    assert len(problems) == len(expected), problems
    for problem, start in zip(problems, expected, strict=True):
        assert start in problem, problems


def test_check_write_refuses_a_ref_at_the_node_or_on_its_path(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"a.yaml": "s: {a: {$ref: '#/x'}, b: 1}\nr: {$ref: '#/s'}\nx: 2\n"})
    f = loader.file("a.yaml")
    f.check_write("/s/b")
    f.check_write("/s/new")
    for pointer, named in (("/s/a", "a.yaml#/s/a"), ("/r/b", "a.yaml#/r")):
        with pytest.raises(RefError, match=re.escape(f"`{named}` is a reference")):
            f.check_write(pointer)


# --- README ---


def test_the_readme_references_parse(tmp_path: Path) -> None:
    readme = (Path(refs.__file__).parent.parent / "README.md").read_text()
    section = readme.split("### References", 1)[1].split("\n## ", 1)[0]
    examples = re.findall(r"\$ref: ['\"]([^'\"]+)['\"]", section)
    assert len(examples) >= 3
    base = tmp_path / "manifests" / "a.yaml"
    for text in examples:
        path, _ = parse_ref(text, base)
        assert path.is_relative_to(tmp_path)
