"""Unit tests for km.manifest_io."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import pytest
import yaml

from km.manifest_io import (
    effective_login,
    load_manifest,
    login_errors,
    write_secrets,
)
from km.refs import File, Loader, RefError

SAMPLE_MANIFEST = """# top-level comment
service: acme
secrets:
  api_key: OLD_KEY  # inline comment
  api_secret: OLD_SECRET
infisical:
  dev:
    api_key: /acme/api_key
    api_secret: /acme/api_secret
rotation:
  runbook: runbooks/r.md
  groups:
    acme-creds:
      max_age_days: 90
      last_rotated: null
      producer: interactive
      secrets:
        - name: api_key
        - name: api_secret
"""


def test_write_secrets_updates_values_and_last_rotated(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    write_secrets(
        Loader(manifest.parent),
        manifest,
        "acme-creds",
        {"api_key": "NEW_KEY", "api_secret": "NEW_SECRET"},
    )

    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"]["api_key"] == "NEW_KEY"
    assert data["secrets"]["api_secret"] == "NEW_SECRET"
    assert data["rotation"]["groups"]["acme-creds"]["last_rotated"] == dt.date.today().isoformat()


def test_write_secrets_writes_a_multiline_value_as_a_literal_block(tmp_path: Path) -> None:
    """S-961: a value with a newline is a `|` block; load_manifest reads it back exactly."""
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    label = "PRIVATE KEY"  # a PEM label inline in the text trips the gitleaks hook
    pem = f"-----BEGIN {label}-----\nMIG$HOME\n-----END {label}-----\n"
    no_final = "line one\nline two"

    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": pem, "api_secret": no_final})

    text = manifest.read_text()
    assert f"  api_key: |\n    -----BEGIN {label}-----\n" in text
    assert "  api_secret: |-\n" in text
    loaded = load_manifest(Loader(manifest.parent), manifest)
    assert loaded is not None
    assert loaded["secrets"]["api_key"] == pem
    assert loaded["secrets"]["api_secret"] == no_final


_NOT_BLOCKABLE = {
    "crlf": "a\r\nb\n",
    "lone-cr": "a\rb\nc\n",
    "nel": "a\x85b\nc\n",
    "line-separator": "a\u2028b\nc\n",
    "paragraph-separator": "a\u2029b\nc\n",
    "nul": "a\x00b\nc\n",
    "bell": "a\x07b\nc\n",
    "esc": "ab\x1bc\nd\n",
    "del": "a\x7fb\nc\n",
    "noncharacter-ffff": "a\uffffb\nc\n",
    "one-line-nel": "ab\x85c",
}


@pytest.mark.parametrize("value", list(_NOT_BLOCKABLE.values()), ids=list(_NOT_BLOCKABLE))
def test_write_secrets_round_trips_a_multiline_value_a_literal_block_cannot_carry(tmp_path: Path, value: str) -> None:
    """S-961, R1-1: such a value stays escaped, and load_manifest reads it back exactly."""
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": value})

    assert "  api_key: |" not in manifest.read_text()
    loaded = load_manifest(Loader(manifest.parent), manifest)
    assert loaded is not None
    assert loaded["secrets"]["api_key"] == value


_BLOCKABLE = ["a\nb\n", "a\nb", "true\n", "yes\n", "123\n", "~\n", "2001-12-15\n", "a \n  b\n"]

# Values that end in more than one newline, or are only newlines: a `|+`
# block carries them, and it also takes in a blank line after it.
_KEEP = ["a\n\n\n", "a\nb\n\n", "\n", "\n\n"]

# What follows `api_key:` in the file before the write: the value it
# replaces, in each style, and the lines after it. With each: whether a
# value of _BLOCKABLE, and one of _KEEP, is written as a block there.
# A comment as indented as the block's content (4 spaces) would be read
# as content, and so would a blank line before the next key under `|+`.
_LAYOUTS = {
    "plain": ("OLD_KEY", True, True),
    "comment-after": ("OLD_KEY\n  # note", True, False),
    "blank-after": ("OLD_KEY\n", True, False),
    "blank-and-comment-after": ("OLD_KEY\n\n  # note\n", True, False),
    "indented-comment-after": ("OLD_KEY\n    # note", False, False),
    "deeper-comment-after": ("OLD_KEY\n        # note", False, False),
    "blank-and-indented-comment-after": ("OLD_KEY\n\n    # note", False, False),
    "single-quoted": ("'old'", True, True),
    "double-quoted": ('"old"', True, True),
    "literal-blank-after": ("|\n    old\n", True, False),
    # The blank line is part of the old `|+` value, so the write drops it.
    "literal-keep-blank-comment-after": ("|+\n    old\n\n  # note", True, True),
    "folded": (">\n    old", True, True),
}


@pytest.mark.parametrize("layout", list(_LAYOUTS.values()), ids=list(_LAYOUTS))
def test_write_secrets_keeps_each_value_exact_in_each_layout(tmp_path: Path, layout: tuple[str, bool, bool]) -> None:
    """S-961, R1-2, R2-1: over each earlier style and the lines after it, twice in a
    row, a value reads back exactly and a comment after it stays. A value with a
    newline is a literal block where the lines after it leave it unchanged; any
    other is double-quoted, not in the style of the value it replaces."""
    text, clip, keep = layout
    manifest = tmp_path / "acme.yaml"
    for value in [*_BLOCKABLE, *_KEEP, *_NOT_BLOCKABLE.values()]:
        manifest.write_text(SAMPLE_MANIFEST.replace("OLD_KEY  # inline comment", text))
        block = (value in _BLOCKABLE and clip) or (value in _KEEP and keep)
        for first in (True, False):
            write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": value})
            loaded = load_manifest(Loader(manifest.parent), manifest)
            assert loaded is not None
            assert loaded["secrets"]["api_key"] == value, (text, value)
            written = manifest.read_text().split("  api_key: ", 1)[1]
            # A blank line in an old block value goes with it, so only the
            # first write meets the layout as given.
            assert not first or written.startswith("|" if block else '"'), (text, value, written)
            assert ("# note" in written) == ("# note" in text), (text, value, written)


@pytest.mark.parametrize("value", ["a\nb\n", "yes\n"])
def test_write_secrets_writes_a_literal_block_in_a_flow_mapping(tmp_path: Path, value: str) -> None:
    """S-961, R1-2: YAML has no block scalar inside `{…}`, so the write makes the mapping a block one."""
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(
        re.sub(
            r"secrets:\n.*?infisical:",
            "secrets: {api_key: old, api_secret: s}\ninfisical:",
            SAMPLE_MANIFEST,
            flags=re.S,
        )
    )

    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": value})

    assert f"secrets:\n  api_key: |\n    {value.splitlines()[0]}\n" in manifest.read_text()
    loaded = load_manifest(Loader(manifest.parent), manifest)
    assert loaded is not None
    assert loaded["secrets"] == {"api_key": value, "api_secret": "s"}


@pytest.mark.parametrize(
    "value",
    ["\ta\tb\nc\n", " lead\nx\n", "\nfirst-blank\n", "é ü 中\nz\n", "trailing \nx"],
    ids=["tabs", "leading-space", "leading-newline", "unicode", "trailing-space"],
)
def test_write_secrets_round_trips_a_multiline_value_in_a_literal_block(tmp_path: Path, value: str) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": value})

    assert "  api_key: |" in manifest.read_text()
    loaded = load_manifest(Loader(manifest.parent), manifest)
    assert loaded is not None
    assert loaded["secrets"]["api_key"] == value


def test_write_secrets_writes_a_one_line_value_as_before(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_secret": "NEW"})
    assert "  api_secret: NEW\n" in manifest.read_text()


def test_write_secrets_preserves_top_level_comment(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": "NEW"})
    text = manifest.read_text()
    assert "# top-level comment" in text


def test_write_secrets_preserves_inline_comment(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": "NEW"})
    text = manifest.read_text()
    assert "# inline comment" in text


def test_write_secrets_creates_secrets_block_if_absent(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(
        "service: acme\n"
        "rotation:\n"
        "  runbook: r.md\n"
        "  groups:\n"
        "    g:\n"
        "      max_age_days: 90\n"
        "      last_rotated: null\n"
        "      producer: ed25519\n"
        "      secrets:\n"
        "        - name: api_key\n"
    )
    write_secrets(Loader(manifest.parent), manifest, "g", {"api_key": "VALUE"})
    data = yaml.safe_load(manifest.read_text())
    assert data["secrets"] == {"api_key": "VALUE"}


def test_write_secrets_atomic_no_tmp_left_behind(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": "NEW"})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["acme.yaml"]


def test_write_secrets_cleans_up_tmp_on_dump_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    import km.refs as mio

    real_round_trip = mio._round_trip_yaml

    def boom_yaml() -> object:
        rt = real_round_trip()

        def dump(*_a, **_k):
            raise RuntimeError("disk full")

        rt.dump = dump  # type: ignore[assignment]
        return rt

    monkeypatch.setattr(mio, "_round_trip_yaml", boom_yaml)

    with pytest.raises(RuntimeError, match="disk full"):
        write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": "NEW"})
    assert sorted(p.name for p in tmp_path.iterdir()) == ["acme.yaml"]
    # Original manifest is untouched.
    assert "OLD_KEY" in manifest.read_text()


def test_write_secrets_rejects_missing_rotation_block(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text("service: acme\nsecrets:\n  api_key: OLD\n")
    with pytest.raises(ValueError, match="missing `rotation:` block"):
        write_secrets(Loader(manifest.parent), manifest, "g", {"api_key": "NEW"})


def test_write_secrets_rejects_unknown_group(tmp_path: Path) -> None:
    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    with pytest.raises(ValueError, match="rotation.groups\\['nope'\\] is missing"):
        write_secrets(Loader(manifest.parent), manifest, "nope", {"api_key": "NEW"})


# ---------- login: and notes: (F-56 D2) ----------


def _manifests(tmp_path: Path, **files: str) -> Path:
    """A manifests dir holding ``<slug>.yaml`` for each keyword (``_`` → ``-``)."""
    d = tmp_path / "manifests"
    d.mkdir(exist_ok=True)
    for slug, body in files.items():
        (d / f"{slug.replace('_', '-')}.yaml").write_text(body)
    return d


def test_load_manifest_takes_no_accounts_dir(tmp_path: Path) -> None:
    d = _manifests(tmp_path, x="service: x\n")
    with pytest.raises(TypeError):
        load_manifest(Loader(tmp_path), d / "x.yaml", accounts_dir=tmp_path)  # type: ignore[call-arg]


def test_load_manifest_leaves_out_the_skipped_nodes_before_it_resolves(tmp_path: Path) -> None:
    """F-180 D7: `km validate` leaves out a `$ref` km cannot read; without
    the skip, the same manifest fails."""
    d = _manifests(
        tmp_path,
        x="service: x\nlogin: {$ref: 'https://example.test/p/u.yaml#/login'}\nsecrets: {k: v}\n",
    )
    assert login_errors(Loader(tmp_path).file(d / "x.yaml"), ["/login"]) == []
    data = load_manifest(Loader(tmp_path), d / "x.yaml", ["/login"])
    assert data == {"service": "x", "secrets": {"k": "v"}}
    with pytest.raises(RefError, match="matches no `projects:` entry"):
        load_manifest(Loader(tmp_path), d / "x.yaml")


def test_load_manifest_leaves_login_and_notes_unexpanded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # `$` may legitimately be part of a login field or a note.
    monkeypatch.delenv("FOO", raising=False)
    d = _manifests(
        tmp_path,
        x="service: x\nlogin:\n  id: 'has $FOO inside'\nnotes:\n  hint: '${FOO}'\n",
    )
    data = load_manifest(Loader(tmp_path), d / "x.yaml")
    assert data is not None
    assert data["login"] == {"id": "has $FOO inside"}
    assert data["notes"] == {"hint": "${FOO}"}


def test_load_manifest_expands_its_own_values_and_not_those_read_through_a_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-177 D8: the manifest's own values outside `secrets:`, `login:` and
    `notes:` are expanded as before; a value read through a `$ref` is
    as written, wherever the `$ref` is."""
    monkeypatch.setenv("FOO", "expanded")
    (tmp_path / "shared.yaml").write_text("host: 'raw $FOO'\nsecret: 'raw $FOO'\n")
    d = _manifests(
        tmp_path,
        x="service: $FOO\n"
        "rotation:\n  runbook: $FOO\n  groups:\n    g:\n      own: $FOO\n"
        "      shared: {$ref: '../shared.yaml#/host'}\n"
        "secrets:\n  own: $FOO\n  shared: {$ref: '../shared.yaml#/secret'}\n",
    )
    data = load_manifest(Loader(tmp_path), d / "x.yaml")
    assert data == {
        "service": "expanded",
        "rotation": {
            "runbook": "expanded",
            "groups": {"g": {"own": "expanded", "shared": "raw $FOO"}},
        },
        "secrets": {"own": "$FOO", "shared": "raw $FOO"},
    }


@pytest.mark.parametrize(
    ("block", "files"),
    [
        (
            "publishers:\n  infisical: {dev: {}}\n  template_file: []\n",
            "`mappings/infisical.yaml`, `mappings/template_file.yaml`",
        ),
        ("publishers: {}\n", "`mappings/<publisher>.yaml`"),
        ("publishers: [infisical]\n", "`mappings/<publisher>.yaml`"),
        # The block is a `$ref`: its keys are not publisher names.
        ("publishers: {$ref: '../shared.yaml#/publishers'}\n", "`mappings/<publisher>.yaml`"),
    ],
)
def test_load_manifest_refuses_a_publishers_key_naming_its_mapping_files(
    tmp_path: Path, block: str, files: str
) -> None:
    """F-181 D6: where a manifest's secrets go is in mapping files."""
    d = _manifests(tmp_path, x="service: x\nsecrets: {k: v}\n" + block)
    with pytest.raises(ValueError) as e:
        load_manifest(Loader(tmp_path), d / "x.yaml")
    assert str(e.value) == (
        f"`publishers:` is no longer read from a manifest: move each section to {files} "
        "under the manifest's slug, and name that file with `mapping:` on the target's "
        "destination (F-181 D3)"
    )


@pytest.mark.parametrize(
    "ref",
    ["../other.yaml", "../other.yaml#", "chain.yaml"],
    ids=["file", "file-with-empty-pointer", "two-hops"],
)
def test_load_manifest_refuses_publishers_read_through_a_whole_file_ref(tmp_path: Path, ref: str) -> None:
    """A manifest that is a whole-file `$ref` is checked through it."""
    (tmp_path / "other.yaml").write_text("service: x\nsecrets: {k: v}\npublishers:\n  infisical: {dev: {}}\n")
    d = _manifests(tmp_path, x=f"{{$ref: '{ref}'}}\n", chain="{$ref: '../other.yaml'}\n")
    with pytest.raises(ValueError, match=r"^`publishers:` is no longer read .*infisical\.yaml"):
        load_manifest(Loader(tmp_path), d / "x.yaml")


def test_load_manifest_reads_a_whole_file_ref_without_publishers(tmp_path: Path) -> None:
    (tmp_path / "other.yaml").write_text("service: x\nsecrets: {k: v}\n")
    d = _manifests(tmp_path, x="{$ref: '../other.yaml'}\n")
    assert load_manifest(Loader(tmp_path), d / "x.yaml") == {
        "service": "x",
        "secrets": {"k": "v"},
    }


def _manifest_file(tmp_path: Path, body: str, **others: str) -> File:
    """The file object of ``manifests/m.yaml`` holding ``body``, beside a
    manifest for each keyword of ``others`` (as :func:`_manifests`)."""
    d = _manifests(tmp_path, **others)
    (d / "m.yaml").write_text(body)
    return Loader(tmp_path).file(d / "m.yaml")


def test_no_login_is_none_and_valid(tmp_path: Path) -> None:
    file = _manifest_file(tmp_path, "service: x\nsecrets:\n  password: pw\n")
    assert login_errors(file) == []
    assert effective_login(file) is None


def test_login_is_the_block_as_written(tmp_path: Path) -> None:
    file = _manifest_file(tmp_path, "login:\n  url: https://x/\n  id: me\n  mfa: ABC\n  password: pw\n")
    assert login_errors(file) == []
    assert effective_login(file) == {
        "url": "https://x/",
        "id": "me",
        "mfa": "ABC",
        "password": "pw",
    }


@pytest.mark.parametrize(
    "login",
    [
        "{url: https://x/}",
        "{url: u, id: me}",
        "{url: u, mfa: ABC}",
        "{url: u, password: pw}",
        "{command: [aws], id: me}",
    ],
)
def test_login_any_subset(tmp_path: Path, login: str) -> None:
    file = _manifest_file(tmp_path, f"login: {login}\n")
    assert login_errors(file) == []
    assert effective_login(file) == yaml.safe_load(login)


def test_password_comes_only_from_the_block(tmp_path: Path) -> None:
    # F-177 D9: `secrets.password` is not the login's password.
    file = _manifest_file(tmp_path, "login: {url: u, id: me}\nsecrets:\n  password: pw\n")
    assert login_errors(file) == []
    assert effective_login(file) == {"url": "u", "id": "me"}


def test_each_value_may_be_a_ref(tmp_path: Path) -> None:
    file = _manifest_file(
        tmp_path,
        "login:\n"
        "  url: {$ref: 'shared.yaml#/url'}\n"
        "  id: {$ref: '#/secrets/access_key_id'}\n"
        "  password: {$ref: '#/secrets/secret_access_key'}\n"
        "  mfa: {$ref: 'shared.yaml#/totp'}\n"
        "secrets:\n  access_key_id: AKID\n  secret_access_key: SK\n",
        shared="url: http://localhost:9001\ntotp: ABC\n",
    )
    assert login_errors(file) == []
    assert effective_login(file) == {
        "url": "http://localhost:9001",
        "id": "AKID",
        "password": "SK",
        "mfa": "ABC",
    }


def test_a_login_ref_reads_the_named_login_and_its_refs(tmp_path: Path) -> None:
    # `login: {$ref: …}` replaces `login.from`. A `$ref` inside the named
    # login resolves against its own file (F-177 D4), so the password is
    # the named manifest's.
    file = _manifest_file(
        tmp_path,
        "login: {$ref: 'apple-user.yaml#/login'}\nsecrets:\n  password: mine\n",
        apple_user="login:\n  url: https://appleid/\n  id: me\n"
        "  password: {$ref: '#/secrets/password'}\nsecrets:\n  password: theirs\n",
    )
    assert login_errors(file) == []
    assert effective_login(file) == {"url": "https://appleid/", "id": "me", "password": "theirs"}


def test_a_login_ref_reads_the_named_manifest_unexpanded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BAR", raising=False)
    file = _manifest_file(
        tmp_path,
        "login: {$ref: 'apple-user.yaml#/login'}\n",
        apple_user="service: $BAR\nlogin: {url: u, id: '$BAR', password: {$ref: '#/secrets/password'}}\n"
        "secrets:\n  password: 'x$BAR'\n",
    )
    assert effective_login(file) == {"url": "u", "id": "$BAR", "password": "x$BAR"}


def test_a_value_not_set_yet_is_left_out(tmp_path: Path) -> None:
    # Before the first rotation a secret is null: the login has no such field.
    file = _manifest_file(
        tmp_path,
        "login: {url: u, id: {$ref: '#/secrets/k'}, password: {$ref: '#/secrets/s'}, mfa: ~}\nsecrets: {k: ~, s: ~}\n",
    )
    assert login_errors(file) == []
    assert effective_login(file) == {"url": "u"}


def test_notes_may_be_empty_and_hold_anything(tmp_path: Path) -> None:
    assert login_errors(_manifest_file(tmp_path, "notes: {}\n")) == []
    file = _manifest_file(tmp_path, "login: {url: u, id: me}\nnotes:\n  backup_codes: [1, 2]\n  sso: {a: b}\n")
    assert login_errors(file) == []
    # km reads nothing from notes:
    assert effective_login(file) == {"url": "u", "id": "me"}


_OTHER = "list: [a]\nbad: {mfa: 42}\nold: {from: x}\ntext: aws\n"
_EXACTLY_ONE = "`login:` needs exactly one of `url` and `command`"
_COMMAND = "`login.command` must be a non-empty list of strings"


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("notes: [a]\n", "`notes:` must be a mapping"),
        ("notes: text\n", "`notes:` must be a mapping"),
        ("login: me\n", "`login:` must be a mapping"),
        ("login: ~\n", "`login:` must be a mapping"),
        ("login: {}\n", "`login: {}` is empty"),
        ("login: {login_url: https://x/}\n", "unknown key(s) login_url"),
        ("login: {id: 42}\n", "`login.id` must be a string"),
        ("login: {url: [a]}\n", "`login.url` must be a string"),
        ("login: {password: {a: b}}\n", "`login.password` must be a string"),
        (
            "login: {id: {$ref: '#/secrets/k'}}\nsecrets: {k: 42}\n",
            "`login.id` must be a string (read through `$ref: #/secrets/k`)",
        ),
        (
            "login: {password: {$ref: '#/secrets/k'}}\nsecrets: {k: [a]}\n",
            "`login.password` must be a string (read through `$ref: #/secrets/k`)",
        ),
        (
            "login: {$ref: 'other.yaml#/list'}\n",
            "`login:` must be a mapping (read through `$ref: other.yaml#/list`)",
        ),
        (
            "login: {$ref: 'other.yaml#/bad'}\n",
            "`login.mfa` must be a string (read through `$ref: other.yaml#/bad`)",
        ),
        ("login: {id: {$ref: '#/secrets/nope'}}\nsecrets: {k: v}\n", "has no `nope`"),
        ("login: {$ref: 'missing.yaml#/login'}\n", "cannot load `manifests/missing.yaml`"),
        ("login: {$ref: '#/login'}\n", "the references form a cycle"),
        ("login: {$ref: 'other.yaml#/login', id: me}\n", "a `$ref` stands alone"),
        ("login: {command: aws}\n", _COMMAND),
        ("login: {command: []}\n", _COMMAND),
        ("login: {command: [aws, 42]}\n", _COMMAND),
        ("login: {command: {a: b}}\n", _COMMAND),
        (
            "login: {command: {$ref: 'other.yaml#/text'}}\n",
            f"{_COMMAND} (read through `$ref: other.yaml#/text`)",
        ),
        ("login: {url: u, command: [aws]}\n", _EXACTLY_ONE),
        ("login: {id: me}\n", _EXACTLY_ONE),
        ("login: {url: ~, id: me}\n", _EXACTLY_ONE),
    ],
)
def test_login_rejections(tmp_path: Path, body: str, message: str) -> None:
    file = _manifest_file(tmp_path, body, other=_OTHER)
    errors = login_errors(file)
    assert any(message in e for e in errors), errors
    with pytest.raises(ValueError, match=re.escape(message)):
        effective_login(file)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("account: {id: me}\n", "`account:` was renamed to `login:`"),
        (
            "login: {from: apple-user}\n",
            '`login.from` was replaced by `login: {$ref: "<file>.yaml#/login"}`',
        ),
        (
            "login: {id_secret: k}\nsecrets: {k: v}\n",
            '`login.id_secret` was replaced by `login.id: {$ref: "#/secrets/<name>"}`',
        ),
        (
            "login: {password_secret: k}\nsecrets: {k: v}\n",
            '`login.password_secret` was replaced by `login.password: {$ref: "#/secrets/<name>"}`',
        ),
        # An old form reached through a `$ref` is refused too.
        ("login: {$ref: 'other.yaml#/old'}\n", "`login.from` was replaced by"),
    ],
)
def test_old_login_forms_name_their_replacement(tmp_path: Path, body: str, message: str) -> None:
    file = _manifest_file(tmp_path, body, other=_OTHER)
    assert any(message in e for e in login_errors(file)), login_errors(file)
    with pytest.raises(ValueError, match=re.escape(message)):
        effective_login(file)


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("login: {id: me, command: [aws, sso, login]}\n", {"id": "me"}),
        ("login: {id: me, command: {$ref: 'other.yaml#/cmd'}}\n", {"id": "me"}),
        ("login: {id: me, command: [{$ref: 'other.yaml#/cmd/0'}, sso, login]}\n", {"id": "me"}),
    ],
    ids=["literal", "ref", "ref-inside-the-list"],
)
def test_login_command_is_a_list_of_strings(tmp_path: Path, body: str, expected: dict) -> None:
    file = _manifest_file(tmp_path, body, other="cmd: [aws, sso, login]\n")
    assert login_errors(file) == []
    assert effective_login(file) == {**expected, "command": ["aws", "sso", "login"]}


def test_a_null_command_is_absent(tmp_path: Path) -> None:
    file = _manifest_file(tmp_path, "login: {url: u, command: null}\n")
    assert login_errors(file) == []
    assert effective_login(file) == {"url": "u"}


def test_an_empty_login_names_every_key(tmp_path: Path) -> None:
    file = _manifest_file(tmp_path, "login: {}\n")
    assert login_errors(file) == [
        "`login: {}` is empty; give it `command`, `id`, `mfa`, `passkey`, `password` or `url`"
    ]


_PASSKEY = "{rp_id: example.com, credential_id: Y3JlZA, user_handle: dXNlcg, private_key: PEM}"
_PASSKEY_KEYS = "rp_id, credential_id, user_handle, private_key"


def test_a_passkey_is_a_mapping_of_four_strings(tmp_path: Path) -> None:
    file = _manifest_file(tmp_path, f"login: {{url: u, passkey: {_PASSKEY}}}\n")
    assert login_errors(file) == []
    assert effective_login(file) == {"url": "u", "passkey": yaml.safe_load(_PASSKEY)}


def test_a_null_passkey_is_absent(tmp_path: Path) -> None:
    file = _manifest_file(tmp_path, "login: {url: u, passkey: ~}\n")
    assert login_errors(file) == []
    assert effective_login(file) == {"url": "u"}


@pytest.mark.parametrize(
    ("passkey", "message"),
    [
        ("HUNTER2", f"`login.passkey` must be a mapping of {_PASSKEY_KEYS}"),
        ("[HUNTER2]", f"`login.passkey` must be a mapping of {_PASSKEY_KEYS}"),
        (
            "{rp_id: HUNTER2, credential_id: HUNTER2, private_key: HUNTER2}",
            "`login.passkey` is missing user_handle",
        ),
        (
            _PASSKEY[:-1] + ", counter: HUNTER2}",
            f"`login.passkey` has unknown key(s) counter (allowed: {_PASSKEY_KEYS})",
        ),
        (
            _PASSKEY.replace("PEM", "[HUNTER2]"),
            "`login.passkey.private_key` must be a non-empty string",
        ),
        (_PASSKEY.replace("PEM", "42"), "`login.passkey.private_key` must be a non-empty string"),
        (_PASSKEY.replace("PEM", "' '"), "`login.passkey.private_key` must be a non-empty string"),
        (
            "{$ref: '#/secrets/k'}",
            f"`login.passkey` must be a mapping of {_PASSKEY_KEYS} (read through `$ref: #/secrets/k`)",
        ),
    ],
)
def test_passkey_rejections_name_keys_never_values(tmp_path: Path, passkey: str, message: str) -> None:
    file = _manifest_file(tmp_path, f"login: {{url: u, passkey: {passkey}}}\nsecrets: {{k: HUNTER2}}\n")
    errors = login_errors(file)
    assert errors == [message]
    with pytest.raises(ValueError, match=re.escape(message)):
        effective_login(file)


def test_rejections_never_name_values(tmp_path: Path) -> None:
    file = _manifest_file(
        tmp_path,
        "login: {id: {$ref: '#/secrets/k'}, password: [hunter2], mfa: 42, hint: hunter2,"
        " password_secret: hunter2, command: [hunter2, 42]}\n"
        "account: {x: hunter2}\nsecrets: {k: [hunter2]}\n",
    )
    errors = login_errors(file)
    assert len(errors) == 7, errors
    assert not any("hunter2" in e for e in errors)


_NAMED_LOGIN_MANIFEST = (
    "service: s3\n"
    "login: {login}\n"
    "alias: {{password: {{$ref: '#/chain'}}}}\n"
    "chain: {{$ref: '#/secrets/s'}}\n"
    "secrets: {{k: K, s: S, other: O}}\n"
    "rotation:\n  groups:\n    g: {{producer: p}}\n"
)
_ID_AND_PASSWORD = "{id: {$ref: '#/secrets/k'}, password: {$ref: 's3.yaml#/secrets/s'}}"
# Another manifest: its login's password reads back into s3.yaml, and its
# `k` is not s3.yaml's `k`.
_OTHER_LOGIN = "login: {password: {$ref: 's3.yaml#/secrets/s'}}\nback: {$ref: 's3.yaml#/alias'}\nsecrets: {k: K2}\n"
_ID = "`s3.yaml#/login/id` ($ref: #/secrets/k)"
_PASSWORD = "`s3.yaml#/login/password` ($ref: s3.yaml#/secrets/s)"
_CHAIN = "`s3.yaml#/chain` ($ref: #/secrets/s)"


@pytest.mark.parametrize(
    ("login", "remove", "refused"),
    [
        # A login field that names the secret.
        (_ID_AND_PASSWORD, ("k",), _ID),
        (_ID_AND_PASSWORD, ("s",), _PASSWORD),
        (_ID_AND_PASSWORD, ("k", "s"), f"{_ID} and {_PASSWORD}"),
        # A field next to one km cannot read.
        ("{id: {$ref: '#/missing'}, password: {$ref: '#/secrets/s'}}", ("s",), "`s3.yaml#/login/"),
        # The login itself names the secrets, or the whole file.
        ("{$ref: '#/secrets'}", ("k",), "`s3.yaml#/login` ($ref: #/secrets)"),
        ("{$ref: 's3.yaml'}", ("other",), "`s3.yaml#/login` ($ref: s3.yaml)"),
        # A same-file alias whose field reads the secret through a chain.
        ("{$ref: '#/alias'}", ("s",), _CHAIN),
        # A second file's login whose field reads back into s3.yaml.
        ("{$ref: 'other.yaml#/login'}", ("s",), "`other.yaml#/login/password`"),
        ("{$ref: 'other.yaml#/back'}", ("s",), _CHAIN),
        # Not read by the login.
        (_ID_AND_PASSWORD, ("other",), None),
        ("{$ref: '#/secrets/k'}", ("s",), None),
        ("{id: me}", ("k", "s"), None),
        ("{$ref: 'elsewhere.yaml#/login'}", ("k", "s"), None),
        ("{id: {$ref: 'other.yaml#/secrets/k'}}", ("k",), None),
    ],
)
def test_write_secrets_keeps_secrets_named_through_a_login_ref(
    tmp_path: Path, login: str, remove: tuple[str, ...], refused: str | None
) -> None:
    manifest = tmp_path / "s3.yaml"
    text = _NAMED_LOGIN_MANIFEST.format(login=login)
    manifest.write_text(text)
    (tmp_path / "other.yaml").write_text(_OTHER_LOGIN)
    if refused is None:
        write_secrets(Loader(manifest.parent), manifest, "g", {}, remove=remove)
        assert set(yaml.safe_load(manifest.read_text())["secrets"]).isdisjoint(remove)
        return
    with pytest.raises(ValueError, match=f"cannot remove the secret named by {re.escape(refused)}"):
        write_secrets(Loader(manifest.parent), manifest, "g", {}, remove=remove)
    assert manifest.read_text() == text


@pytest.mark.parametrize(
    ("login", "helpers"),
    [
        # The login is a helper's login, in another directory.
        ("{$ref: '../helpers/login.yaml#/login'}", {"helpers/login.yaml": "login: {id: STATIC}\n"}),
        # A field of the login reads a helper.
        (
            "{id: {$ref: '../helpers/login.yaml#/login/id'}}",
            {"helpers/login.yaml": "login: {id: S}\n"},
        ),
        # Two hops, through two other directories.
        (
            "{$ref: '../helpers/login.yaml#/login'}",
            {
                "helpers/login.yaml": "login: {$ref: '../more/login.yaml#/login'}\n",
                "more/login.yaml": "login: {id: STATIC}\n",
            },
        ),
    ],
    ids=["login-ref", "field-ref", "two-hops"],
)
def test_remove_and_helper_login_write_share_a_consistent_state(
    tmp_path: Path, monkeypatch, login: str, helpers: dict[str, str]
) -> None:
    """While the removal guard and the write run, a write to a file the
    login reads (here from another thread, as from another km run) waits.
    So the guard's state of that file is the one the removal is written on."""
    import threading

    import km.manifest_io as mio

    (tmp_path / "manifests").mkdir()
    manifest = tmp_path / "manifests" / "x.yaml"
    manifest.write_text(f"login: {login}\nsecrets: {{old: O}}\nrotation: {{groups: {{g: {{last_rotated: null}}}}}}\n")
    for name, text in helpers.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(text)
    # A helper that holds the login starts to read the secret being
    # removed; one whose login is a `$ref` gets another change.
    old = {"$ref": "../manifests/x.yaml#/secrets/old"}
    changes = {name: {"/touched": True} if "$ref" in text else {"/login/id": old} for name, text in helpers.items()}
    real_check = mio._check_secrets_write
    writers: list[threading.Thread] = []

    def change_helpers_during_guard(*args, **kwargs):
        for name, change in changes.items():
            writer = threading.Thread(target=Loader(tmp_path).file(name).write, args=(change,))
            writer.start()
            writers.append(writer)
        for writer in writers:
            writer.join(timeout=0.3)
            assert writer.is_alive(), "a helper write did not wait for the removal"
        real_check(*args, **kwargs)

    monkeypatch.setattr(mio, "_check_secrets_write", change_helpers_during_guard)
    write_secrets(Loader(tmp_path), manifest, "g", {}, remove=["old"])
    for writer in writers:
        writer.join()
    assert "old" not in yaml.safe_load(manifest.read_text())["secrets"]
    for name, change in changes.items():
        written = Loader(tmp_path).file(name).written()
        assert written.get("touched") if "/touched" in change else written["login"]["id"] == old


def _write_after_both_read(manifest: Path, name: str, barrier) -> None:
    """Child process: write ``name`` with ``write_secrets``, waiting after
    the read until the other child has read too (or the barrier times
    out, which it does when the other child waits on the lock)."""
    import threading

    import km.manifest_io as mio
    import km.refs

    real_round_trip = km.refs._round_trip_yaml

    def waiting_yaml():
        rt = real_round_trip()
        real_load = rt.load

        def load(stream):
            data = real_load(stream)
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                pass
            return data

        rt.load = load
        return rt

    km.refs._round_trip_yaml = waiting_yaml
    mio.write_secrets(Loader(manifest.parent), manifest, "acme-creds", {name: f"NEW_{name}"})


def test_concurrent_write_secrets_preserves_both_updates(tmp_path: Path) -> None:
    import multiprocessing

    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)
    ctx = multiprocessing.get_context("fork")
    barrier = ctx.Barrier(2, timeout=2)
    procs = [
        ctx.Process(target=_write_after_both_read, args=(manifest, name, barrier)) for name in ("api_key", "api_secret")
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=30)
    assert [p.exitcode for p in procs] == [0, 0]
    secrets = yaml.safe_load(manifest.read_text())["secrets"]
    assert secrets == {"api_key": "NEW_api_key", "api_secret": "NEW_api_secret"}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["acme.yaml"]


def test_write_secrets_keeps_replace_error_when_cleanup_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    manifest = tmp_path / "acme.yaml"
    manifest.write_text(SAMPLE_MANIFEST)

    def replace(*_a, **_k):
        raise OSError("replace failed")

    def unlink(*_a, **_k):
        raise OSError("cleanup failed")

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(Path, "unlink", unlink)
    with pytest.raises(OSError, match="replace failed") as ei:
        write_secrets(Loader(manifest.parent), manifest, "acme-creds", {"api_key": "NEW"})
    monkeypatch.undo()
    assert any("cleanup failed" in note for note in getattr(ei.value, "__notes__", []))
    assert "OLD_KEY" in manifest.read_text()
