"""Unit tests for km.refs: the $ref reader and the file writer (F-177 D1–D5, D8)."""

from __future__ import annotations

import io
import os
import re
from pathlib import Path

import pytest
import yaml

from km import refs
from km.manifest_io import check_write_secrets, write_secrets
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


def test_parse_ref_keeps_an_https_url(tmp_path: Path) -> None:
    url, pointer = parse_ref("https://example.test/p/m%20x.yaml#/a", tmp_path / "base.yaml")
    assert url == "https://example.test/p/m%20x.yaml"
    assert pointer.parts == ["a"]


@pytest.mark.parametrize(
    "text",
    [
        "http://example.com/x.yaml#/a",
        "https://example.com/x.yaml?v=1#/a",
        "https:///x.yaml#/a",
        "//host/x.yaml#/a",
        "#a",
        "#/a~2",
        "mailto:x",
    ],
)
def test_parse_ref_refuses(tmp_path: Path, text: str) -> None:
    with pytest.raises(RefError, match=re.escape(f"`{text}`")):
        parse_ref(text, tmp_path / "base.yaml")


@pytest.mark.parametrize(
    "text",
    [
        "https://[bad/x.yaml#/a",
        "file://[bad/x.yaml#/a",
        "//[bad/x.yaml#/a",
        "https://x＃y/x.yaml#/a",
    ],
)
def test_parse_ref_reports_malformed_authority(tmp_path: Path, text: str) -> None:
    with pytest.raises(RefError, match=re.escape(f"`{text}` is not a well-formed URL: ")):
        parse_ref(text, tmp_path / "base.yaml")


_AUTHORITIES = [
    ("https://@/", "names no file"),
    ("https://user@/", "names no file"),
    ("https://:443/", "names no file"),
    ("https://example.test:abc/", "is not a well-formed URL: ValueError: Port could not be cast"),
    ("https://example.test:99999/", "is not a well-formed URL: ValueError: Port out of range"),
    ("https://example.test:-1/", "is not a well-formed URL: ValueError: Port"),
]


@pytest.mark.parametrize(("authority", "problem"), _AUTHORITIES)
def test_parse_ref_rejects_missing_host_and_invalid_ports(tmp_path: Path, authority: str, problem: str) -> None:
    """A `$ref` follows the authority rule of a `projects:` key."""
    text = f"{authority}m.yaml#/a"
    with pytest.raises(RefError, match=re.escape(f"`{text}` {problem}")):
        parse_ref(text, tmp_path / "base.yaml")


@pytest.mark.parametrize("authority", ["https://example.test/", "https://example.test:8443/", "https://u@[::1]:0/"])
def test_a_host_and_a_valid_port_pass_both_url_inputs(tmp_path: Path, authority: str) -> None:
    assert parse_ref(f"{authority}m.yaml", tmp_path / "base.yaml")[0] == f"{authority}m.yaml"
    assert refs._check_projects({authority: "x"}, "config.yaml") == {authority: "x"}


@pytest.mark.parametrize("text", ["a%00b.yaml#/v", "file:///a%00b.yaml#/v", "https://example.test/other/a%00b.yaml#/v"])
def test_a_nul_in_a_reference_path_is_a_ref_error(tmp_path: Path, text: str) -> None:
    _files(tmp_path, {"other/config.yaml": "schema: 2\n", f"other/{refs.MARKER}": ""})
    _files(tmp_path, {"config.yaml": "schema: 2\nprojects: {'https://example.test/other/': other}\n"})
    loader = Loader.open(tmp_path / "config.yaml")
    with pytest.raises(RefError, match="is not a file name"):
        loader.ref(text, tmp_path / "m.yaml")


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
        {"a.yaml": f"s: {SECRET}\nv: {{$ref: 'http://example.com/x.yaml#/s'}}\n"},
        "/v",
        "names no file on this computer or of another project",
    ),
    "https ref without a projects entry": (
        {"a.yaml": f"s: {SECRET}\nv: {{$ref: 'https://example.com/x.yaml#/s'}}\n"},
        "/v",
        "`https://example.com/x.yaml` matches no `projects:` entry",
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
    loader.file("m.yaml").write({"/secrets/b": "NEW_B", "/rotation/groups/g/last_rotated": "2026-12-03"})
    text = (tmp_path / "m.yaml").read_text()
    assert "# top comment" in text and "# keep me" in text
    assert text.index("b: NEW_B") < text.index("a: OLD_A")
    data = yaml.safe_load(text)
    assert data["rotation"]["groups"]["g"]["last_rotated"] == "2026-12-03"


def test_write_deletes_and_creates(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": _MANIFEST})
    loader.file("m.yaml").write({"/secrets/a": DELETE, "/secrets/absent": DELETE, "/new/block/k": "v", "/list": [1]})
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


# Strings that YAML 1.2 (the writer, ruamel) leaves plain and YAML 1.1
# (the reader, PyYAML) reads as a boolean or a sexagesimal number.
_AMBIGUOUS = ["yes", "Yes", "YES", "on", "On", "no", "No", "off", "OFF", "12:30", "1:00:00"]


@pytest.mark.parametrize("value", _AMBIGUOUS)
def test_a_written_string_reads_back_as_the_same_string(tmp_path: Path, value: str) -> None:
    loader = _files(tmp_path, {"m.yaml": "kept: yes\n"})
    loader.file("m.yaml").write({"/secrets/a": value, "/login/passkey": {"user_handle": value}, "/list": [value]})
    data = yaml.safe_load((tmp_path / "m.yaml").read_text())
    assert data["secrets"]["a"] == value
    assert data["login"]["passkey"]["user_handle"] == value
    assert data["list"] == [value]
    assert Loader(tmp_path).file("m.yaml").read("/secrets/a") == value
    # A node the write does not change stays as written.
    assert data["kept"] is True


def _write_key_in_value(loader: Loader, key: str) -> None:
    loader.file("m.yaml").write({"/secrets": {key: "V"}})


def _write_new_leaf_key(loader: Loader, key: str) -> None:
    loader.file("m.yaml").write({f"/secrets/{key}": "V"})


def _write_new_path_key(loader: Loader, key: str) -> None:
    loader.file("m.yaml").write({f"/new/{key}/x": "V"})


def _write_through_write_secrets(loader: Loader, key: str) -> None:
    write_secrets(loader, loader.root / "m.yaml", "g", {key: "V"})


_KEY_WRITES = {
    "key in a written mapping": (_write_key_in_value, "/secrets/{key}"),
    "new leaf key": (_write_new_leaf_key, "/secrets/{key}"),
    "new key on the path": (_write_new_path_key, "/new/{key}/x"),
    "write_secrets": (_write_through_write_secrets, "/secrets/{key}"),
}


@pytest.mark.parametrize("key", _AMBIGUOUS)
@pytest.mark.parametrize("how", list(_KEY_WRITES))
def test_written_string_keys_remain_addressable(tmp_path: Path, how: str, key: str) -> None:
    loader = _files(tmp_path, {"m.yaml": "secrets: {}\nrotation: {groups: {g: {}}}\n"})
    write, pointer = _KEY_WRITES[how]
    write(loader, key)
    assert Loader(tmp_path).file("m.yaml").read(pointer.format(key=key)) == "V"
    data = yaml.safe_load((tmp_path / "m.yaml").read_text())
    assert all(isinstance(k, str) for k in data["secrets"])


_MERGED = "base: &b\n  inner:\n    url: x\nsecrets:\n  <<: *b\n"

# One row per case: the file before, the write, and the file after. A
# write changes only the nodes it sets or deletes.
_LEAVES_AS_WRITTEN = {
    "set through a merge key": (
        _MERGED,
        lambda f: f.write({"/secrets/inner/url": "y"}),
        "base: &b\n  inner:\n    url: y\nsecrets:\n  <<: *b\n",
    ),
    "write_secrets through a merged rotation group": (
        "base: &b\n  g: {last_rotated: old}\nrotation:\n  groups:\n    <<: *b\n",
        lambda f: write_secrets(f.loader, f.path, "g", {"a": "V"}, last_rotated="new"),
        "base: &b\n  g: {last_rotated: new}\nrotation:\n  groups:\n    <<: *b\nsecrets:\n  a: V\n",
    ),
    "delete of an absent key through a merge key": (
        _MERGED,
        lambda f: f.write({"/secrets/inner/nope": DELETE}),
        _MERGED,
    ),
    "double-quoted key on the path": (
        'secrets:\n  "123":\n    x: old\n',
        lambda f: f.write({"/secrets/123/x": "new"}),
        'secrets:\n  "123":\n    x: new\n',
    ),
    "double-quoted leaf key": (
        'secrets:\n  "yes": old\n',
        lambda f: f.write({"/secrets/yes": "new"}),
        'secrets:\n  "yes": new\n',
    ),
    "quoted key after a merge key": (
        "base: &b {a: 1}\nsite:\n  <<: *b\n  first: 1\n  'yes': old\n  last: 2\n",
        lambda f: f.write({"/site/yes": "V"}),
        "base: &b {a: 1}\nsite:\n  <<: *b\n  first: 1\n  'yes': V\n  last: 2\n",
    ),
    "a set of a mapping, then a pointer in it": (
        "{}\n",
        lambda f: f.write({"/a": {"yes": "1"}, "/a/yes": "2"}),
        "a:\n  'yes': '2'\n",
    ),
    "a change of a merge source, then of its referrer": (
        "base: &b\n  'yes': {a: 1, b: 2}\nsite:\n  <<: *b\n",
        lambda f: f.write({"/base/yes/a": 9, "/site/yes/c": 3}),
        "base: &b\n  'yes': {a: 9, b: 2, c: 3}\nsite:\n  <<: *b\n",
    ),
    "check_write on written() data": (
        "secrets:\n  'yes': {x: old}\n",
        lambda f: f.check_write("/secrets/yes/x", f.written()),
        "secrets:\n  'yes': {x: old}\n",
    ),
    "anchored single-quoted key": (
        "secrets:\n  &k 'on': old\n",
        lambda f: f.write({"/secrets/on": "V"}),
        "secrets:\n  &k 'on': V\n",
    ),
    "anchored double-quoted key on the path": (
        'secrets:\n  &k "on": {x: old}\n',
        lambda f: f.write({"/secrets/on/x": "V"}),
        'secrets:\n  &k "on": {x: V}\n',
    ),
    "a write that a check refuses": (
        "secrets:\n  'yes': {x: old}\n",
        lambda f: f.write({"/secrets/yes/x": "V"}, check=_refuse),
        "secrets:\n  'yes': {x: old}\n",
    ),
}


# One row per case: a file with a plain key that PyYAML misreads, and a
# write or check that reaches it (F-220 D2). km refuses and changes nothing.
_MISREAD_KEYS = {
    "set of the key": ("secrets:\n  on: old\n", lambda f: f.write({"/secrets/on": "V"})),
    "set under the key": ("secrets:\n  on: {x: old}\n", lambda f: f.write({"/secrets/on/x": "V"})),
    "delete under the key": (
        "secrets:\n  on: {x: old, y: 1}\n",
        lambda f: f.write({"/secrets/on/x": DELETE}),
    ),
    "key after a merge key": (
        "base: &b {a: 1}\nsecrets:\n  <<: *b\n  on: old\n",
        lambda f: f.write({"/secrets/on": "V"}),
    ),
    "key in a block that a merge key reuses": (
        "base: &b\n  on: {x: 1}\nsecrets:\n  <<: *b\n",
        lambda f: f.write({"/secrets/on/x": 2}),
    ),
    "check_write": ("secrets:\n  on: {x: old}\n", lambda f: f.check_write("/secrets/on/x")),
    "check before a rotation": (
        "secrets:\n  on: old\n",
        lambda f: check_write_secrets(f.loader, f.path, "g", ["on"]),
    ),
    # ruamel loads an anchored plain key as a PlainScalarString, not a str.
    "set of an anchored key": ("secrets:\n  &k on: old\n", lambda f: f.write({"/secrets/on": "V"})),
    "set of an anchored 12:30 key": (
        "secrets:\n  &k 12:30: old\n",
        lambda f: f.write({"/secrets/12:30": "V"}),
        "12:30",
    ),
    "set under an anchored key": (
        "secrets:\n  &k on: {x: old}\n",
        lambda f: f.write({"/secrets/on/x": "V"}),
    ),
    "set of an alias key of an anchored plain value": (
        "x: &k on\nsecrets:\n  *k : old\n",
        lambda f: f.write({"/secrets/on": "V"}),
    ),
    "anchored key in a block that a merge key reuses": (
        "base: &b\n  &k on: old\nsecrets:\n  <<: *b\n",
        lambda f: f.write({"/secrets/on": "V"}),
    ),
    "check before a rotation of an anchored key": (
        "secrets:\n  &k on: old\n",
        lambda f: check_write_secrets(f.loader, f.path, "g", ["on"]),
    ),
}


@pytest.mark.parametrize("case", list(_MISREAD_KEYS))
def test_a_plain_misread_key_is_refused(tmp_path: Path, case: str) -> None:
    before, call, *named = _MISREAD_KEYS[case]
    key = re.escape(named[0] if named else "on")
    loader = _files(tmp_path, {"m.yaml": before})
    with pytest.raises(RefError, match=rf"the key `{key}` of `/secrets` is plain.*quote it \(`'{key}':`\)"):
        call(loader.file("m.yaml"))
    assert (tmp_path / "m.yaml").read_text() == before


def test_a_plain_misread_top_level_key_is_named_alone(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": "on: {x: old}\n"})
    with pytest.raises(RefError, match=r"the key `on` is plain"):
        loader.file("m.yaml").write({"/on/x": "V"})


def _refuse(data: object) -> None:
    """Refuse the write, with the data that the check got as written."""
    out = io.StringIO()
    refs._round_trip_yaml().dump(data, out)
    raise RefError(out.getvalue())


@pytest.mark.parametrize("case", list(_LEAVES_AS_WRITTEN))
def test_a_write_leaves_other_nodes_as_written(tmp_path: Path, case: str) -> None:
    before, call, after = _LEAVES_AS_WRITTEN[case]
    loader = _files(tmp_path, {"m.yaml": before})
    try:
        call(loader.file("m.yaml"))
    except RefError as err:
        # The check gets the data before any change.
        assert case == "a write that a check refuses"
        assert str(err) == before
    assert (tmp_path / "m.yaml").read_text() == after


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
def test_problems_reports_bad_key_and_other_bad_refs(tmp_path: Path, text: str, expected: list[str]) -> None:
    """Each bad reference of a file is reported, even when a mapping key is
    a `$ref`; a reference that resolves is not."""
    loader = _files(tmp_path, {"m.yaml": text, "o.yaml": "back: {$ref: 'm.yaml#/n/ok'}\n"})
    problems = loader.file("m.yaml").problems()
    assert len(problems) == len(expected), problems
    for problem, start in zip(problems, expected, strict=True):
        assert start in problem.message, problems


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
            "secrets:\n  ? {$ref: '#/x'}\n  : y\nnotes:\n  ? {$ref: '#/x'}\n  : y\n  bad: {$ref: '#/missing'}\n",
            ["`m.yaml#/notes` has a `$ref` as a key", "`m.yaml#/notes/bad`"],
        ),
        # A key at the top is not under a skipped node.
        ("? {$ref: '#/x'}\n: y\n", ["`m.yaml#` has a `$ref` as a key"]),
        # A key that only starts with the same letters is not under it.
        ("secrets2:\n  ? {$ref: '#/x'}\n  : y\n", ["`m.yaml#/secrets2` has a `$ref` as a key"]),
    ],
)
def test_problems_skips_ref_keys_under_skipped_nodes(tmp_path: Path, text: str, expected: list[str]) -> None:
    """`skip` hides a `$ref` key under a skipped node like any other
    reference there, and nothing outside it."""
    problems = _files(tmp_path, {"m.yaml": text}).file("m.yaml").problems(skip=["/secrets"])
    assert len(problems) == len(expected), problems
    for problem, start in zip(problems, expected, strict=True):
        assert start in problem.message, problems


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
def test_problems_checks_only_the_kept_top_level_keys(tmp_path: Path, text: str, expected: list[str]) -> None:
    """`only` checks the nodes under the top-level keys it names, as a
    `skip` of every other top-level key does."""
    problems = _files(tmp_path, {"m.yaml": text}).file("m.yaml").problems(only=["notes"])
    assert len(problems) == len(expected), problems
    for problem, start in zip(problems, expected, strict=True):
        assert start in problem.message, problems


def test_check_write_refuses_a_ref_at_the_node_or_on_its_path(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"a.yaml": "s: {a: {$ref: '#/x'}, b: 1}\nr: {$ref: '#/s'}\nx: 2\n"})
    f = loader.file("a.yaml")
    f.check_write("/s/b")
    f.check_write("/s/new")
    for pointer, named in (("/s/a", "a.yaml#/s/a"), ("/r/b", "a.yaml#/r")):
        with pytest.raises(RefError, match=re.escape(f"`{named}` is a reference")):
            f.check_write(pointer)


# --- Another project through `projects:` (F-180 D1, D3, D6) ---

OTHER = "https://example.test/other/"


def _projects(tmp_path: Path, projects: str, files: dict[str, str]) -> Loader:
    """The home project at ``tmp_path/home``, whose config's ``projects:``
    is ``projects``, after writing ``files`` (paths under ``tmp_path``).
    ``other/config.yaml`` is ``schema: 2`` unless ``files`` names it."""
    files = {"other/config.yaml": "schema: 2\n", f"other/{refs.MARKER}": "", **files}
    files["home/config.yaml"] = f"schema: 2\nprojects: {projects}\n"
    _files(tmp_path, files)
    return Loader.open(tmp_path / "home" / "config.yaml")


def test_a_ref_reads_a_file_of_another_project(tmp_path: Path) -> None:
    home = _projects(
        tmp_path,
        f"{{'{OTHER}': ../other}}",
        {
            "home/m.yaml": f"login: {{$ref: '{OTHER}manifests/user.yaml#/login'}}\n",
            # `#/secrets/pw` and `../shared/u.yaml` resolve inside the other project.
            "other/manifests/user.yaml": (
                "login: {id: me, password: {$ref: '#/secrets/pw'}, "
                "url: {$ref: '../shared/u.yaml#/url'}}\nsecrets: {pw: PW}\n"
            ),
            "other/shared/u.yaml": "url: https://dash.example.test\n",
        },
    )
    assert home.file("m.yaml").read("/login") == {
        "id": "me",
        "password": "PW",
        "url": "https://dash.example.test",
    }


def test_a_percent_encoded_path_and_the_label_of_a_file_of_another_project(
    tmp_path: Path,
) -> None:
    home = _projects(tmp_path, f"{{'{OTHER}': ../other}}", {"other/a b.yaml": "v: 1\n"})
    file, pointer = home.ref(f"{OTHER}a%20b.yaml#/v", home.root / "m.yaml")
    assert file.path == tmp_path / "other" / "a b.yaml"
    assert file.label == f"{OTHER}a%20b.yaml"
    assert file.read(pointer.path) == 1


@pytest.mark.parametrize("rest", ["../home/m.yaml", "%2E%2E/home/m.yaml", "%2Fetc/passwd"])
def test_a_ref_cannot_leave_the_other_checkout(tmp_path: Path, rest: str) -> None:
    home = _projects(tmp_path, f"{{'{OTHER}': ../other}}", {"home/m.yaml": "v: 1\n"})
    with pytest.raises(RefError, match="outside the project directory"):
        home.ref(f"{OTHER}{rest}#/v", home.root / "m.yaml")


def test_the_longest_matching_prefix_wins(tmp_path: Path) -> None:
    home = _projects(
        tmp_path,
        "{'https://example.test/': ../short, 'https://example.test/other/': ../other}",
        {
            "short/config.yaml": "schema: 2\n",
            f"short/{refs.MARKER}": "",
            "short/other/m.yaml": "v: short\n",
            "short/x.yaml": "v: x\n",
            "other/m.yaml": "v: long\n",
        },
    )
    base = home.root / "m.yaml"
    file, _ = home.ref(f"{OTHER}m.yaml", base)
    assert file.read("/v") == "long"
    file, _ = home.ref("https://example.test/x.yaml", base)
    assert file.read("/v") == "x"


def test_a_project_opens_once_per_run(tmp_path: Path) -> None:
    home = _projects(
        tmp_path,
        f"{{'{OTHER}': ../other, 'https://alias.test/': ../other}}",
        {"other/a.yaml": "v: 1\n", "other/b.yaml": "v: 2\n"},
    )
    base = home.root / "m.yaml"
    a, _ = home.ref(f"{OTHER}a.yaml", base)
    b, _ = home.ref("https://alias.test/b.yaml", base)
    assert a.loader is b.loader
    assert a.loader.foreign and not home.foreign


def test_a_url_without_a_matching_prefix_names_the_url(tmp_path: Path) -> None:
    home = _projects(tmp_path, f"{{'{OTHER}': ../other}}", {})
    with pytest.raises(RefError) as ei:
        home.ref("https://example.test/elsewhere/m.yaml#/login", home.root / "m.yaml")
    assert str(ei.value) == (
        "`https://example.test/elsewhere/m.yaml` matches no `projects:` entry of "
        f"{tmp_path / 'home' / 'config.yaml'}; add one that maps a prefix of the URL to a "
        "checkout of that project"
    )


@pytest.mark.parametrize(
    ("schema", "problem"),
    [
        ("", "schema: is required; km supports: 2"),
        ("schema: 1\n", "schema: 1 is not supported; km supports: 2"),
        (
            "schema: {$ref: 'm.yaml#/v'}\n",
            # A file of another project is named by its URL.
            f"`{OTHER}config.yaml#/schema` is a `$ref`; km reads `schema:` before it follows "
            "any reference, so write the number (km supports: 2)",
        ),
        ("- 2\n", "top-level must be a mapping"),
    ],
)
def test_a_hop_into_an_unsupported_schema_names_the_config_file(tmp_path: Path, schema: str, problem: str) -> None:
    home = _projects(
        tmp_path,
        f"{{'{OTHER}': ../other}}",
        {
            "home/m.yaml": f"v: {{$ref: '{OTHER}m.yaml#/v'}}\n",
            "other/config.yaml": schema,
            "other/m.yaml": "v: 1\n",
        },
    )
    with pytest.raises(RefError) as ei:
        home.file("m.yaml").read("/v")
    config = tmp_path / "other" / "config.yaml"
    assert f"`{config}` of `{OTHER}`: {problem}" in str(ei.value)


def test_a_wrong_projects_in_the_other_project_fails_the_hop(tmp_path: Path) -> None:
    home = _projects(
        tmp_path,
        f"{{'{OTHER}': ../other}}",
        {"other/config.yaml": "schema: 2\nprojects: {'http://x/': y}\n", "other/m.yaml": "v: 1\n"},
    )
    with pytest.raises(RefError, match=re.escape("`projects:` key `http://x/`")):
        home.ref(f"{OTHER}m.yaml", home.root / "m.yaml")


def test_a_missing_checkout_names_its_config_file(tmp_path: Path) -> None:
    home = _projects(tmp_path, f"{{'{OTHER}': ../absent}}", {})
    with pytest.raises(RefError) as ei:
        home.ref(f"{OTHER}m.yaml", home.root / "m.yaml")
    assert str(ei.value).startswith(
        f"cannot load `{tmp_path / 'absent' / 'config.yaml'}` of `{OTHER}`: FileNotFoundError"
    )


def test_a_cycle_across_two_projects_lists_the_chain(tmp_path: Path) -> None:
    home_url = "https://example.test/home/"
    home = _projects(
        tmp_path,
        f"{{'{OTHER}': ../other}}",
        {
            "home/a.yaml": f"x: {{$ref: '{OTHER}b.yaml#/y'}}\n",
            "other/config.yaml": f"schema: 2\nprojects: {{'{home_url}': ../home}}\n",
            "other/b.yaml": f"y: {{$ref: '{home_url}a.yaml#/x'}}\n",
        },
    )
    with pytest.raises(RefError) as ei:
        home.file("a.yaml").read("/x")
    assert str(ei.value) == (
        f"cannot read `a.yaml#/x` through `a.yaml#/x` ($ref: {OTHER}b.yaml#/y)"
        f" → `{OTHER}b.yaml#/y` ($ref: {home_url}a.yaml#/x)"
        f" → `a.yaml#/x` ($ref: {OTHER}b.yaml#/y): the references form a cycle"
    )


def test_a_write_to_a_file_of_another_project_is_refused(tmp_path: Path) -> None:
    text = "secrets: {pw: OLD}\n"
    home = _projects(tmp_path, f"{{'{OTHER}': ../other}}", {"other/m.yaml": text})
    file, _ = home.ref(f"{OTHER}m.yaml", home.root / "m.yaml")
    other = file.loader.file("m.yaml")
    assert other is file
    for refused in (lambda: other.write({"/secrets/pw": "NEW"}), lambda: other.check_write("/x")):
        with pytest.raises(RefError) as ei:
            refused()
        message = str(ei.value)
        assert str(tmp_path / "other" / "m.yaml") in message
        assert OTHER in message and "km never writes to one" in message
    assert (tmp_path / "other" / "m.yaml").read_text() == text


def test_an_unset_variable_fails_only_the_refs_through_its_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KM_TEST_UNSET", raising=False)
    monkeypatch.setenv("KM_TEST_SET", str(tmp_path / "other"))
    home = _projects(
        tmp_path,
        f"{{'{OTHER}': $KM_TEST_SET, 'https://example.test/gone/': '${{KM_TEST_UNSET}}/x'}}",
        {
            "home/m.yaml": (
                f"ok: {{$ref: '{OTHER}m.yaml#/v'}}\ngone: {{$ref: 'https://example.test/gone/m.yaml#/v'}}\n"
            ),
            "other/m.yaml": "v: 1\n",
        },
    )
    file = home.file("m.yaml")
    assert file.read("/ok") == 1
    with pytest.raises(RefError, match=re.escape("needs undefined env var(s): $KM_TEST_UNSET")):
        file.read("/gone")


@pytest.mark.parametrize(
    ("projects", "named"),
    [
        ("{'http://example.test/': x}", "`projects:` key `http://example.test/`"),
        ("{'https://example.test/p': x}", "`projects:` key `https://example.test/p`"),
        ("{'https://example.test/p/?q=/': x}", "`projects:` key `https://example.test/p/?q=/`"),
        ("{'https://example.test/p/#f/': x}", "`projects:` key `https://example.test/p/#f/`"),
        ("{'/local/': x}", "`projects:` key `/local/`"),
        ("{1: x}", "`projects:` key `1`"),
        ("{'https://example.test/p/': 3}", "`projects:` entry `https://example.test/p/`"),
        ('{"https://example.test/p/": "a\\0b"}', "`projects:` entry `https://example.test/p/`"),
        (
            "{'https://example.test/p/': {$ref: 'm.yaml#/d'}}",
            "`projects:` entry `https://example.test/p/`",
        ),
        ("{$ref: 'm.yaml#/p'}", "`config.yaml#/projects` is a `$ref`"),
        ("[a]", "`projects:` must be a mapping"),
    ],
)
def test_a_wrong_projects_fails_the_open(tmp_path: Path, projects: str, named: str) -> None:
    with pytest.raises(RefError, match=re.escape(named)):
        _projects(tmp_path, projects, {})


@pytest.mark.parametrize(
    ("projects", "named"),
    [
        # A `projects:` that is present is checked, also when it is null.
        ("null", "`projects:` must be a mapping"),
        ("~", "`projects:` must be a mapping"),
        ("", "`projects:` must be a mapping"),
        ("x", "`projects:` must be a mapping"),
        ("3", "`projects:` must be a mapping"),
        # A key that urllib.parse cannot split names the key.
        (
            "{'https://[bad/': x}",
            "`projects:` key `https://[bad/` is not a well-formed URL: ValueError: Invalid IPv6 URL",
        ),
        ("{'https://x＃y/': x}", "`projects:` key `https://x＃y/` is not a well-formed"),
    ],
)
def test_projects_reject_malformed_url_and_null(tmp_path: Path, projects: str, named: str) -> None:
    with pytest.raises(RefError, match=re.escape(named)):
        _projects(tmp_path, projects, {})


@pytest.mark.parametrize(("authority", "problem"), _AUTHORITIES)
def test_projects_reject_missing_host_and_invalid_ports(tmp_path: Path, authority: str, problem: str) -> None:
    """A `projects:` key follows the authority rule of a `$ref`."""
    named = f"`projects:` key `{authority}` " + (
        "is not an absolute `https://` URL" if problem == "names no file" else problem
    )
    with pytest.raises(RefError, match=re.escape(named)):
        _projects(tmp_path, f"{{'{authority}': x}}", {})


def test_an_absent_projects_is_an_empty_map(tmp_path: Path) -> None:
    _files(tmp_path, {"config.yaml": "schema: 2\n"})
    assert Loader.open(tmp_path / "config.yaml").projects == {}


# --- A file km cannot read (F-180 D2, D5, D7) ---

# A git-crypt file: the header, then bytes that are neither UTF-8 nor YAML.
CIPHERTEXT = refs.GIT_CRYPT_HEADER + b"\x00\x8f\xff\xfe SECRET-VALUE: [\n"
REF_TEXT = f"{OTHER}manifests/user.yaml#/login"


def _unreadable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> Loader:
    """A home project whose ``m.yaml`` has ``login: {$ref: REF_TEXT}``, and
    whose ``projects:`` entry for :data:`OTHER` is ``$KM_TEST_OTHER``, set
    up so that km cannot read that file for the reason ``case``."""
    monkeypatch.setenv("KM_TEST_OTHER", str(tmp_path / "other"))
    files = {
        "home/m.yaml": f"login: {{$ref: '{REF_TEXT}'}}\nsecrets: {{pw: SECRET-VALUE}}\n",
        "other/manifests/user.yaml": "login: {id: SECRET-VALUE}\n",
    }
    home = _projects(tmp_path, f"{{'{OTHER}': $KM_TEST_OTHER}}", files)
    if case == "unset":
        monkeypatch.delenv("KM_TEST_OTHER")
    elif case == "no-checkout":
        monkeypatch.setenv("KM_TEST_OTHER", str(tmp_path / "absent"))
    elif case == "no-config":
        (tmp_path / "other" / "config.yaml").unlink()
    elif case == "unmarked":
        (tmp_path / "other" / refs.MARKER).unlink()
    elif case == "locked":
        (tmp_path / "other" / "manifests" / "user.yaml").write_bytes(CIPHERTEXT)
    elif case == "locked-config":
        (tmp_path / "other" / "config.yaml").write_bytes(CIPHERTEXT)
    elif case == "no-file":
        (tmp_path / "other" / "manifests" / "user.yaml").unlink()
    elif case == "loop-checkout":
        (tmp_path / "loop").symlink_to(tmp_path / "loop")
        monkeypatch.setenv("KM_TEST_OTHER", str(tmp_path / "loop"))
    elif case in ("loop", "loop-config"):
        looped = tmp_path / "other" / ("config.yaml" if case == "loop-config" else "manifests/user.yaml")
        looped.unlink()
        looped.symlink_to(looped)
    elif case in ("denied", "denied-config"):
        _deny(
            monkeypatch,
            tmp_path / "other" / ("config.yaml" if case == "denied-config" else "manifests/user.yaml"),
        )
    return home


def _deny(monkeypatch: pytest.MonkeyPatch, denied: Path) -> None:
    """Make every read of the file ``denied`` fail as a file without read
    permission does (a test that runs as root ignores a chmod)."""
    read_bytes = Path.read_bytes

    def blocked(self: Path) -> bytes:
        if self == denied:
            raise PermissionError(13, "Permission denied", str(self))
        return read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", blocked)


_FIXES = {
    "unset": "needs undefined env var(s): $KM_TEST_OTHER; set it to the directory of a checkout",
    "no-checkout": "FileNotFoundError",
    "no-config": "FileNotFoundError",
    # A checkout that holds no `.km` is not a project (F-230 A3).
    "unmarked": "is not a km project: it holds no `.km`; run `km init ",
    "locked": "is git-crypt ciphertext; run `git-crypt unlock` in",
    "locked-config": "is git-crypt ciphertext; run `git-crypt unlock` in",
    "no-file": "FileNotFoundError",
    "denied": "PermissionError",
    "denied-config": "PermissionError",
    # A symlink loop is a path km cannot resolve: the file, the checkout
    # directory, or the config file.
    "loop": "Too many levels of symbolic links",
    "loop-checkout": "Too many levels of symbolic links",
    "loop-config": "Too many levels of symbolic links",
}


@pytest.mark.parametrize("case", list(_FIXES))
def test_a_file_of_another_project_km_cannot_read_is_ref_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Each D7 case raises RefUnavailable. The message names the
    reference, the URL prefix and the fix, and no value."""
    home = _unreadable(tmp_path, monkeypatch, case)
    with pytest.raises(refs.RefUnavailable) as ei:
        home.file("m.yaml").read("/login")
    message = str(ei.value)
    assert message.startswith(f"cannot read `m.yaml#/login` through `m.yaml#/login` ($ref: {REF_TEXT})")
    assert f"`{OTHER}" in message and _FIXES[case] in message, message
    if case in ("no-checkout", "no-config", "denied-config", "loop-checkout", "loop-config"):
        assert "put a checkout of that project at" in message
    if case in ("no-file", "denied", "loop"):
        assert f"update the checkout of `{OTHER}` at {tmp_path / 'other'}" in message
    assert "SECRET-VALUE" not in message and "YAML" not in message


def test_an_unmarked_checkout_names_the_directory_and_km_init(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F-230 A3: a `projects:` checkout that exists and holds no `.km` is
    not a project, also when its config file is fine."""
    home = _unreadable(tmp_path, monkeypatch, "unmarked")
    with pytest.raises(refs.RefUnavailable) as ei:
        home.file("m.yaml").read("/login")
    other = tmp_path / "other"
    assert f"`{other}`, the checkout of `{OTHER}`, is not a km project" in str(ei.value)
    assert f"run `km init {other}` there" in str(ei.value)


def test_a_missing_pointer_in_a_readable_file_of_another_project_is_a_plain_ref_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _unreadable(tmp_path, monkeypatch, "ok")
    (home.root / "m.yaml").write_text(f"login: {{$ref: '{OTHER}manifests/user.yaml#/nope'}}\n")
    with pytest.raises(RefError) as ei:
        home.file("m.yaml").read("/login")
    assert type(ei.value) is RefError
    assert "has no `nope`" in str(ei.value)


def test_a_file_of_the_home_project_km_cannot_open_is_a_plain_ref_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loader = _files(
        tmp_path,
        {"m.yaml": ("a: {$ref: 'gone.yaml#/v'}\nb: {$ref: 'denied.yaml#/v'}\nc: {$ref: 'loop.yaml#/v'}\n")},
    )
    (tmp_path / "denied.yaml").write_text("v: 1\n")
    _deny(monkeypatch, tmp_path / "denied.yaml")
    (tmp_path / "loop.yaml").symlink_to(tmp_path / "loop.yaml")
    for pointer, error in (
        ("/a", "FileNotFoundError"),
        ("/b", "PermissionError"),
        ("/c", "Too many levels of symbolic links"),
    ):
        with pytest.raises(RefError) as ei:
            loader.file("m.yaml").read(pointer)
        assert type(ei.value) is RefError and error in str(ei.value)


def test_a_ciphertext_file_of_the_home_project_is_a_plain_ref_error(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": "v: {$ref: 'locked.yaml#/v'}\n"})
    (tmp_path / "locked.yaml").write_bytes(CIPHERTEXT)
    for read in (
        lambda: loader.file("m.yaml").read("/v"),
        lambda: loader.file("locked.yaml").written(),
        lambda: loader.file("locked.yaml").problems(),
        lambda: loader.file("locked.yaml").write({"/v": 1}),
    ):
        with pytest.raises(RefError) as ei:
            read()
        assert type(ei.value) is RefError
        assert "`locked.yaml` is git-crypt ciphertext; run `git-crypt unlock`" in str(ei.value)
        assert "SECRET-VALUE" not in str(ei.value)
    assert (tmp_path / "locked.yaml").read_bytes() == CIPHERTEXT


def test_a_file_that_only_contains_the_header_later_is_yaml(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": "v: ' GITCRYPT '\n"})
    assert loader.file("m.yaml").read("/v") == " GITCRYPT "


def test_problems_names_the_pointer_and_marks_an_unreadable_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _unreadable(tmp_path, monkeypatch, "unset")
    (home.root / "m.yaml").write_text(f"login: {{$ref: '{REF_TEXT}'}}\nnotes: {{a: {{$ref: '#/nope'}}}}\n")
    problems = home.file("m.yaml").problems()
    assert [(p.pointer, p.unavailable) for p in problems] == [
        ("/login", True),
        ("/notes/a", False),
    ]
    assert "needs undefined env var(s)" in problems[0].message
    assert "has no `nope`" in problems[1].message


def test_written_leaves_out_the_skipped_nodes(tmp_path: Path) -> None:
    loader = _files(tmp_path, {"m.yaml": "login: {id: me}\nl: [a, b]\nn: {1: x, y: z}\n"})
    file = loader.file("m.yaml")
    assert file.written(["/login", "/l/0", "/n/1", "/absent/x"]) == {
        "l": [None, "b"],
        "n": {"y": "z"},
    }
    assert file.written([""]) is None
    assert file.written()["login"] == {"id": "me"}


# --- README ---


def test_the_readme_references_parse(tmp_path: Path) -> None:
    readme = (Path(refs.__file__).parent.parent / "README.md").read_text()
    section = readme.split("### References", 1)[1].split("\n## ", 1)[0]
    examples = re.findall(r"\$ref: ['\"]([^'\"]+)['\"]", section)
    assert len(examples) >= 3
    base = tmp_path / "manifests" / "a.yaml"
    for text in examples:
        target, _ = parse_ref(text, base)
        if isinstance(target, str):
            assert target.startswith("https://")
        else:
            assert target.is_relative_to(tmp_path)


# --- is_project (F-230 D1) ---


@pytest.mark.parametrize(
    ("kind", "marked"),
    [
        ("empty", True),
        ("text", True),
        ("missing", False),
        ("directory", False),
        ("fifo", False),
        ("symlink", True),
        ("broken-symlink", False),
    ],
)
def test_is_project(tmp_path: Path, kind: str, marked: bool) -> None:
    """A regular file named `.km`, with any content, also through a symlink,
    marks a project; nothing else does. A FIFO answers at once: km never
    opens the file."""
    marker = tmp_path / refs.MARKER
    if kind == "empty":
        marker.write_text("")
    elif kind == "text":
        marker.write_text("anything\\n")
    elif kind == "directory":
        marker.mkdir()
    elif kind == "fifo":
        os.mkfifo(marker)
    elif kind == "symlink":
        (tmp_path / "target").write_text("")
        marker.symlink_to(tmp_path / "target")
    elif kind == "broken-symlink":
        marker.symlink_to(tmp_path / "absent")
    assert refs.is_project(tmp_path) is marked


def test_is_project_is_false_for_a_status_km_cannot_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / refs.MARKER).write_text("")

    def denied(self: Path, *a, **k) -> bool:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "is_file", denied)
    assert refs.is_project(tmp_path) is False
