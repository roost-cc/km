"""describe_error: the one way km turns a caught exception into text (F-176 D1)."""

from __future__ import annotations

import pytest
import ruamel.yaml
import ruamel.yaml.error
import yaml

from km.errors import describe_error

_SECRET = "PRE-secret-\ud800-POST"
_YAML_SECRET = "secretsecret"

# Five malformed shapes (F-176 Premise), each with a secret on the line the
# parser quotes, and the 1-based line and column of the problem mark.
_SHAPES = {
    "unclosed quote": (f'password: "{_YAML_SECRET}\nuser: bob\n', "line 3, column 1"),
    "scan error": (f"password: @{_YAML_SECRET}\n", "line 1, column 11"),
    "duplicate key": (f"password: {_YAML_SECRET}\npassword: other\n", "line 2, column 1"),
    "undefined alias": (f"password: {_YAML_SECRET}\nother: *{_YAML_SECRET}\n", "line 2, column 8"),
    "bad indent": (f"a:\n  user: bob\n password: {_YAML_SECRET}\n", "line 3, column 2"),
}
_LOADERS = {"pyyaml": yaml.safe_load, "ruamel": lambda text: ruamel.yaml.YAML().load(text)}


def _yaml_error(lib: str, text: str) -> Exception:
    try:
        _LOADERS[lib](text)
    except (yaml.YAMLError, ruamel.yaml.error.YAMLError) as err:
        return err
    raise AssertionError(f"{lib} parses {text!r}")


def _encode_error() -> UnicodeEncodeError:
    try:
        f"key: {_SECRET}\n".encode()
    except UnicodeEncodeError as err:
        return err
    raise AssertionError("a lone surrogate encodes")


def _decode_error() -> UnicodeDecodeError:
    try:
        b"key: PRE-secret-\xff-POST\n".decode()
    except UnicodeDecodeError as err:
        return err
    raise AssertionError("a 0xff byte decodes")


@pytest.mark.parametrize(
    "err, expected",
    [
        (_encode_error(), "UnicodeEncodeError: surrogates not allowed"),
        (_decode_error(), "UnicodeDecodeError: invalid start byte"),
        (
            UnicodeTranslateError(_SECRET, 11, 12, "no mapping"),
            "UnicodeTranslateError: no mapping",
        ),
        (KeyError("envv"), "KeyError: 'envv'"),
        (RuntimeError("HTTP 500"), "RuntimeError: HTTP 500"),
    ],
)
def test_describe_error_gives_the_type_and_message_but_never_the_text_a_codec_failed_on(
    err, expected
):
    assert describe_error(err) == expected


@pytest.mark.parametrize(
    "lib, shape",
    [
        (lib, shape)
        for lib in _LOADERS
        for shape in _SHAPES
        # PyYAML takes the last of two equal keys; it raises no error.
        if (lib, shape) != ("pyyaml", "duplicate key")
    ],
)
def test_a_yaml_error_gives_its_type_line_and_column_and_never_the_text_it_quotes(lib, shape):
    text, where = _SHAPES[shape]
    err = _yaml_error(lib, text)
    assert _YAML_SECRET in str(err)  # the library's own text quotes it

    out = describe_error(err)

    assert out == f"{type(err).__name__}: {where}"
    assert _YAML_SECRET not in out
    for part in (err.problem, err.context, getattr(err, "note", None)):
        if part:
            assert part not in out


@pytest.mark.parametrize("cls", [yaml.YAMLError, ruamel.yaml.error.YAMLError])
def test_a_yaml_error_without_a_problem_mark_gives_its_type_alone(cls):
    assert describe_error(cls(f"bad value {_YAML_SECRET}")) == cls.__name__


def test_a_yaml_error_with_notes_gives_them_after_its_mark():
    err = _yaml_error("ruamel", _SHAPES["duplicate key"][0])
    err.add_note("in targets/t.yaml")
    assert describe_error(err) == "DuplicateKeyError: line 2, column 1; in targets/t.yaml"


def test_an_exception_with_two_notes_gives_each_after_its_message():
    err = RuntimeError("replace failed")
    err.add_note("could not remove /p/.f.km-staging: Permission denied")
    err.add_note("second note")
    assert describe_error(err) == (
        "RuntimeError: replace failed; "
        "could not remove /p/.f.km-staging: Permission denied; second note"
    )
