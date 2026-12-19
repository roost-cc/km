"""The one way km turns a caught exception into text (F-176 Design D1).

An exception's own text can quote the input it failed on, and km's
manifests, target files and secret values are that input: a codec error
quotes the text it could not encode, and a YAML error quotes the source
lines and values it could not parse. Every place in km that prints an
exception, or builds a new exception's message from one, calls
:func:`describe_error` instead of formatting the exception itself.

A YAML library can also fail with an error that is not a YAML error, and
that error's text quotes the value too (``!!int x`` raises a
``ValueError``). km loads every YAML text through :func:`load_yaml`, which
turns such an error into a :class:`YAMLLoadError` that holds no text.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Any

import ruamel.yaml.error
import yaml
from jsonpath_rfc9535.exceptions import DetailedJSONPathError

_CODEC_ERRORS = (UnicodeEncodeError, UnicodeDecodeError, UnicodeTranslateError)
_YAML_ERRORS = (yaml.YAMLError, ruamel.yaml.error.YAMLError)


class YAMLLoadError(yaml.YAMLError, ruamel.yaml.error.YAMLError):
    """A YAML text failed to load with an error that is not a YAML error.

    It is a PyYAML and a ruamel ``YAMLError`` both, so a handler for
    either library's errors catches it. It has no message and no problem
    mark, so :func:`describe_error` gives its type alone."""


def load_yaml(load: Callable[[str], Any], text: str) -> Any:
    """``load(text)`` with a PyYAML or ruamel load function. A YAML error
    passes unchanged; any other failure is raised as :class:`YAMLLoadError`
    without its cause, whose text can quote a value of ``text``."""
    try:
        return load(text)
    except _YAML_ERRORS:
        raise
    except Exception:
        raise YAMLLoadError from None


def describe_error(err: BaseException) -> str:
    """``err`` as km prints it, on one line: ``<Type>: <detail>``, then each
    of its notes after ``; ``.

    The detail is, by type:

    - a Unicode encode, decode or translate error: its reason, never the
      text it failed on;
    - a PyYAML or ruamel YAML error: ``line <n>, column <m>`` (1-based) of
      its problem mark, never its problem, context, note or source
      snippet. Without a mark, there is no detail and the text is the
      type alone;
    - a JSONPath error with context: its message, without the lines that
      quote the query and point at the fault;
    - any other exception: its message.

    A message or note of several lines gives one line: its lines, each
    stripped, joined with a space.

    A wrapper builds its new message with this, so the text does not
    follow ``__cause__``.
    """
    name = type(err).__name__
    if isinstance(err, _CODEC_ERRORS):
        text = f"{name}: {err.reason}"
    elif isinstance(err, _YAML_ERRORS):
        mark = getattr(err, "problem_mark", None)
        text = f"{name}: line {mark.line + 1}, column {mark.column + 1}" if mark else name
    elif isinstance(err, DetailedJSONPathError):
        text = f"{name}: {err.message}"
    else:
        text = f"{name}: {err}"
    return "; ".join(one_line(part) for part in [text, *getattr(err, "__notes__", ())])


def one_line(text: str) -> str:
    """``text`` on one line: its lines, each stripped, joined with a space."""
    return " ".join(line.strip() for line in str(text).splitlines() if line.strip())


def report_error(msg: str) -> int:
    """Write ``error: <msg>`` to stderr and return 1, a command's exit
    status for it. ``msg`` is already safe to print: build any part of it
    from an exception with :func:`describe_error`."""
    sys.stderr.write(f"error: {msg}\n")
    return 1


__all__ = ["YAMLLoadError", "describe_error", "load_yaml", "one_line", "report_error"]
