"""Codec errors whose own text quotes a secret, shared by the describe_error
and km publish tests (S-1753, F-176)."""

SECRET = "PRE-secret-\ud800-POST"


def encode_error() -> UnicodeEncodeError:
    """The error a template_file publish raises for a value with a lone
    surrogate: its repr holds the whole text, secret included."""
    try:
        f"key: {SECRET}\n".encode()
    except UnicodeEncodeError as err:
        return err
    raise AssertionError("a lone surrogate encodes")


def decode_error() -> UnicodeDecodeError:
    """The error a template_file publish raises for a template that is not
    UTF-8: its message quotes the byte it failed on."""
    try:
        b"key: PRE-secret-\xff-POST\n".decode()
    except UnicodeDecodeError as err:
        return err
    raise AssertionError("a 0xff byte decodes")
