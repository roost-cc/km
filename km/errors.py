"""The one way km turns a caught exception into text (F-176 Design D1).

An exception's own text can quote the input it failed on, and km's
manifests, target files and secret values are that input: a codec error
quotes the text it could not encode, and a YAML error quotes the source
lines and values it could not parse. Every place in km that prints an
exception, or builds a new exception's message from one, calls
:func:`describe_error` instead of formatting the exception itself.
"""

from __future__ import annotations

import ruamel.yaml.error
import yaml

_CODEC_ERRORS = (UnicodeEncodeError, UnicodeDecodeError, UnicodeTranslateError)
_YAML_ERRORS = (yaml.YAMLError, ruamel.yaml.error.YAMLError)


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
    - any other exception: its message.

    A wrapper builds its new message with this, so the text does not
    follow ``__cause__``.
    """
    name = type(err).__name__
    if isinstance(err, _CODEC_ERRORS):
        text = f"{name}: {err.reason}"
    elif isinstance(err, _YAML_ERRORS):
        mark = getattr(err, "problem_mark", None)
        text = f"{name}: line {mark.line + 1}, column {mark.column + 1}" if mark else name
    else:
        text = f"{name}: {err}"
    for note in getattr(err, "__notes__", ()):
        text += f"; {note}"
    return text


__all__ = ["describe_error"]
