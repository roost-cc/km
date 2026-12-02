"""The one check on a token before km puts it in an HTTP header (F-176).

An HTTP library refuses a header value that holds a character other than
visible ASCII, such as the trailing newline of a hand-edited ``token: |``
block, and its error quotes the whole header, token included. km checks
the token before it builds the header, so the error names the token and
never quotes it.
"""

from __future__ import annotations


def header_token(token: str, name: str) -> str:
    """``token`` unchanged; :class:`RuntimeError` naming ``name``, never
    the token, unless it is visible ASCII (the only text an HTTP header
    carries unchanged)."""
    if not all("!" <= c <= "~" for c in token):
        raise RuntimeError(f"{name} holds a character that is not visible ASCII")
    return token


__all__ = ["header_token"]
