"""describe_error: the one way km turns a caught exception into text (F-176 D1)."""

from __future__ import annotations

import ast
from pathlib import Path

import jsonpath_rfc9535 as jsonpath
import pytest
import ruamel.yaml
import ruamel.yaml.error
import yaml
from _codec_errors import SECRET as _SECRET
from _codec_errors import decode_error, encode_error
from _malformed_yaml import PYYAML_SHAPES, TAGGED
from _malformed_yaml import SECRET as _YAML_SECRET
from _malformed_yaml import SHAPES as _SHAPES

import km
from km import config, manifest, manifest_io, refs, targets
from km.errors import YAMLLoadError, describe_error, load_yaml
from km.publishers import postgresql, yaml_file

_LOADERS = {"pyyaml": yaml.safe_load, "ruamel": lambda text: ruamel.yaml.YAML().load(text)}


def _yaml_error(lib: str, text: str) -> Exception:
    try:
        _LOADERS[lib](text)
    except (yaml.YAMLError, ruamel.yaml.error.YAMLError) as err:
        return err
    raise AssertionError(f"{lib} parses {text!r}")


@pytest.mark.parametrize(
    "err, expected",
    [
        (encode_error(), "UnicodeEncodeError: surrogates not allowed"),
        (decode_error(), "UnicodeDecodeError: invalid start byte"),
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
    [("pyyaml", shape) for shape in PYYAML_SHAPES] + [("ruamel", shape) for shape in _SHAPES],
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


_ALL_LOADERS = {**_LOADERS, "ruamel-safe": lambda text: ruamel.yaml.YAML(typ="safe").load(text)}


@pytest.mark.parametrize("lib", _ALL_LOADERS)
@pytest.mark.parametrize("shape", TAGGED)
def test_load_yaml_raises_a_failure_that_is_not_a_yaml_error_without_its_text(lib, shape):
    load = _ALL_LOADERS[lib]
    with pytest.raises(Exception) as raw:  # noqa: PT011
        load(TAGGED[shape])
    assert _YAML_SECRET in str(raw.value)  # the library's own text quotes it

    with pytest.raises(YAMLLoadError) as info:
        load_yaml(load, TAGGED[shape])

    err = info.value
    assert isinstance(err, yaml.YAMLError) and isinstance(err, ruamel.yaml.error.YAMLError)
    assert describe_error(err) == "YAMLLoadError"
    assert err.__cause__ is None and err.__suppress_context__


@pytest.mark.parametrize("lib", ["pyyaml", "ruamel"])
def test_load_yaml_passes_a_yaml_error_unchanged(lib):
    text = _SHAPES["scan error"][0]
    with pytest.raises(type(_yaml_error(lib, text))):
        load_yaml(_LOADERS[lib], text)


# Every function in km that loads a YAML file, called on the file `path`.
_LOAD_SITES = {
    "config.load": config.load,
    "manifest.read_manifest": lambda path: manifest.read_manifest(refs.Loader(path.parent), path),
    "manifest_io.load_manifest": lambda path: manifest_io.load_manifest(
        refs.Loader(path.parent), path
    ),
    "manifest_io.read_raw": lambda path: manifest_io.read_raw(refs.Loader(path.parent), path),
    "manifest_io.write_secrets": lambda path: manifest_io.write_secrets(
        refs.Loader(path.parent), path, "g", {"k": "v"}
    ),
    "postgresql._read_login_file": lambda path: postgresql._read_login_file("dev", str(path)),
    "refs.File.read": lambda path: refs.Loader(path.parent).file(path.name).read("/k"),
    "refs.File.problems": lambda path: refs.Loader(path.parent).file(path.name).problems(),
    "refs.File.write": lambda path: refs.Loader(path.parent).file(path.name).write({"/k": "v"}),
    "targets.load": lambda path: targets.load(path.parent, ".", path.stem),
    "yaml_file._load": yaml_file._load,
}


@pytest.mark.parametrize("site", _LOAD_SITES)
@pytest.mark.parametrize("shape", TAGGED)
def test_a_yaml_load_failure_that_is_not_a_yaml_error_prints_no_value(
    tmp_path, capsys, site, shape
):
    path = tmp_path / "f.yaml"
    path.write_text(TAGGED[shape])
    result = out = None
    try:
        result = _LOAD_SITES[site](path)
    except SystemExit:
        out = ""
    except Exception as err:  # noqa: BLE001
        out = describe_error(err)
    out = (out or "") + capsys.readouterr().err
    assert _YAML_SECRET not in out
    if site == "manifest_io.read_raw":
        assert result is None
    else:
        assert "YAMLLoadError" in out


_YAML_LOAD_FUNCS = {
    "load",
    "load_all",
    "safe_load",
    "safe_load_all",
    "full_load",
    "unsafe_load",
    "compose",
}


def _direct_yaml_loads(source: str) -> list[int]:
    """The lines that call a PyYAML or ruamel load function directly
    (``yaml.safe_load(…)``, ``yaml.load(…)``, ``YAML(…).load(…)``), not
    through load_yaml."""
    lines = set()
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        obj = node.func.value
        if node.func.attr in _YAML_LOAD_FUNCS and (
            (isinstance(obj, ast.Name) and obj.id == "yaml")
            or (isinstance(obj, ast.Call) and getattr(obj.func, "id", None) == "YAML")
        ):
            lines.add(node.lineno)
    return sorted(lines)


def test_no_km_module_loads_yaml_except_through_load_yaml():
    offenders = [
        f"{path.relative_to(_KM_DIR.parent)}:{line}"
        for path in sorted(_KM_DIR.rglob("*.py"))
        if path != _KM_DIR / "errors.py"
        for line in _direct_yaml_loads(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []


@pytest.mark.parametrize(
    "source, flagged",
    [
        ("yaml.safe_load(text)", [1]),
        ("yaml.load(f)", [1]),
        ("yaml.compose(text)", [1]),
        ('YAML(typ="safe").load(text)', [1]),
        ("load_yaml(yaml.safe_load, text)", []),
        ("load_yaml(yaml.load, text)", []),
        ("targets_mod.load(d, t, n)", []),
    ],
)
def test_the_yaml_load_guard_flags_a_direct_load(source, flagged):
    assert _direct_yaml_loads(source) == flagged


def test_a_yaml_error_with_notes_gives_them_after_its_mark():
    err = _yaml_error("ruamel", _SHAPES["duplicate key"][0])
    err.add_note("in targets/t.yaml")
    assert describe_error(err) == "DuplicateKeyError: line 2, column 1; in targets/t.yaml"


def _with_notes(err: BaseException, *notes: str) -> BaseException:
    for note in notes:
        err.add_note(note)
    return err


def _jsonpath_error(query: str) -> Exception:
    try:
        jsonpath.compile(query)
    except jsonpath.JSONPathError as err:
        return err
    raise AssertionError(f"{query!r} compiles")


@pytest.mark.parametrize(
    "err, expected",
    [
        (RuntimeError("first\nsecond"), "RuntimeError: first second"),
        (
            RuntimeError("connection failed: refused\n\tIs the server running?"),
            "RuntimeError: connection failed: refused Is the server running?",
        ),
        (RuntimeError("a\r\n\r\nb\n"), "RuntimeError: a b"),
        (
            _with_notes(RuntimeError("m"), "note one\nnote two"),
            "RuntimeError: m; note one note two",
        ),
        (
            _with_notes(RuntimeError("m1\nm2"), "n1\nn2", "n3"),
            "RuntimeError: m1 m2; n1 n2; n3",
        ),
        (_jsonpath_error("$.a["), "JSONPathSyntaxError: unexpected end of query"),
    ],
    ids=["message", "tab-indented line", "CR LF and blank lines", "note", "both", "jsonpath"],
)
def test_describe_error_gives_one_line_for_a_multi_line_message_and_note(err, expected):
    assert describe_error(err) == expected


def test_an_exception_with_two_notes_gives_each_after_its_message():
    err = RuntimeError("replace failed")
    err.add_note("could not remove /p/.f.km-staging: Permission denied")
    err.add_note("second note")
    assert describe_error(err) == (
        "RuntimeError: replace failed; "
        "could not remove /p/.f.km-staging: Permission denied; second note"
    )


# The guard (F-176 Design D3): in an `except … as <name>` handler, <name>
# must not reach text except through describe_error(…). An attribute of it
# (`e.returncode`, `e.stderr`) is another value and is not flagged.
_KM_DIR = Path(km.__file__).parent
_TEXT_FUNCS = {"str", "repr", "format", "print"}
_TEXT_METHODS = {"format", "write"}


def _text_expressions(node: ast.AST):
    """The sub-expressions of ``node`` that it turns into text."""
    if isinstance(node, ast.FormattedValue):
        yield node.value
    elif isinstance(node, ast.Call):
        func = node.func
        if (isinstance(func, ast.Name) and func.id in _TEXT_FUNCS) or (
            isinstance(func, ast.Attribute) and func.attr in _TEXT_METHODS
        ):
            yield from node.args
            yield from (kw.value for kw in node.keywords)
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        yield node.right


def _uses(expr: ast.AST, name: str) -> bool:
    """True when ``name`` appears in ``expr`` outside a describe_error call
    and not as the object of an attribute."""
    stack = [expr]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "describe_error":
            continue
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            continue
        if isinstance(node, ast.Name) and node.id == name:
            return True
        stack.extend(ast.iter_child_nodes(node))
    return False


def _offending_lines(source: str) -> list[int]:
    """The lines where a handler turns its caught name into text."""
    lines = set()
    for handler in ast.walk(ast.parse(source)):
        if not isinstance(handler, ast.ExceptHandler) or handler.name is None:
            continue
        for stmt in handler.body:
            for node in ast.walk(stmt):
                for expr in _text_expressions(node):
                    if _uses(expr, handler.name):
                        lines.add(expr.lineno)
    return sorted(lines)


def test_no_km_module_turns_a_caught_exception_into_text_without_describe_error():
    offenders = [
        f"{path.relative_to(_KM_DIR.parent)}:{line}"
        for path in sorted(_KM_DIR.rglob("*.py"))
        if path != _KM_DIR / "errors.py"
        for line in _offending_lines(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []


_FLAGGED = {
    "f-string field": 'f"failed: {e}"',
    "name inside a field": 'f"failed: {stderr or e}"',
    "str()": "str(e)",
    "repr()": "repr(e)",
    "format()": 'format(e, "")',
    "print()": "print(e)",
    "%": '"failed: %s" % e',
    "% tuple": '"%s: %s" % (path, e)',
    ".format()": '"failed: {}".format(e)',
    ".write()": "sys.stderr.write(e)",
}
_ALLOWED = {
    "describe_error": 'f"failed: {describe_error(e)}"',
    "an attribute": 'f"exited {e.returncode}: {e.stderr}"',
    "no text": "raise Other() from e",
    "another name": 'f"failed: {path}"',
}


def _handler(expr: str) -> str:
    return f"try:\n    pass\nexcept Exception as e:\n    {expr}\n"


@pytest.mark.parametrize("expr", _FLAGGED.values(), ids=_FLAGGED.keys())
def test_the_guard_flags_a_caught_name_turned_into_text(expr):
    assert _offending_lines(_handler(expr)) == [4]


@pytest.mark.parametrize("expr", _ALLOWED.values(), ids=_ALLOWED.keys())
def test_the_guard_allows_describe_error_and_attributes(expr):
    assert _offending_lines(_handler(expr)) == []
